"""Extração e decodificação de mini preview (EXIF/IFD1 JPEG -> PPM) — stdlib pura."""

from __future__ import annotations

import ctypes
import io
import struct
import sys
import threading
from typing import Any

# Tags TIFF / EXIF
_TAG_ORIENTATION = 0x0112
_TAG_STRIP_OFFSETS = 0x0111
_TAG_STRIP_BYTE_COUNTS = 0x0117
_TAG_JPEG_INTERCHANGE_FORMAT = 0x0201
_TAG_JPEG_INTERCHANGE_FORMAT_LENGTH = 0x0202

# Constantes GDI+ (Windows)
_PIXEL_FORMAT_24BPP_RGB = 0x00021808
_IMAGE_LOCK_MODE_READ = 1
_INTERPOLATION_HIGH_QUALITY_BICUBIC = 7

# Mapeamento EXIF Orientation -> GDI+ RotateFlipType
_ORIENTATION_TO_ROTATE_FLIP: dict[int, int] = {
    3: 2,  # Rotate180FlipNone
    6: 1,  # Rotate90FlipNone
    8: 3,  # Rotate270FlipNone
}


def _read_tiff_int_value(endian: str, field_type: int, count: int, value_bytes: bytes) -> int | None:
    """Lê um inteiro escalar SHORT (3) ou LONG (4) embutido no campo value_bytes da entrada IFD."""
    if count != 1 or len(value_bytes) < 4:
        return None
    if field_type == 3:  # SHORT (uint16)
        return int(struct.unpack_from(f"{endian}H", value_bytes, 0)[0])
    if field_type == 4:  # LONG (uint32)
        return int(struct.unpack_from(f"{endian}I", value_bytes, 0)[0])
    return None


def _parse_ifd(
    buf: bytes,
    endian: str,
    ifd_offset: int,
) -> tuple[dict[int, int], int]:
    """Lê tags inteiras escalares de um IFD TIFF e retorna `(tags, next_ifd_offset)`."""
    if ifd_offset <= 0 or ifd_offset + 2 > len(buf):
        return {}, 0

    (num_entries,) = struct.unpack_from(f"{endian}H", buf, ifd_offset)
    pos = ifd_offset + 2
    int_tags: dict[int, int] = {}

    for _ in range(num_entries):
        if pos + 12 > len(buf):
            return int_tags, 0
        tag, field_type, count = struct.unpack_from(f"{endian}HHI", buf, pos)
        value_bytes = buf[pos + 8 : pos + 12]
        pos += 12

        if tag in (
            _TAG_ORIENTATION,
            _TAG_STRIP_OFFSETS,
            _TAG_STRIP_BYTE_COUNTS,
            _TAG_JPEG_INTERCHANGE_FORMAT,
            _TAG_JPEG_INTERCHANGE_FORMAT_LENGTH,
        ):
            val = _read_tiff_int_value(endian, field_type, count, value_bytes)
            if val is not None:
                int_tags[tag] = val

    next_ifd_offset = 0
    if pos + 4 <= len(buf):
        (next_ifd_offset,) = struct.unpack_from(f"{endian}I", buf, pos)
    return int_tags, next_ifd_offset


def _extract_from_tiff(tiff_buf: bytes) -> tuple[bytes, int] | None:
    """Extrai `(jpeg_bytes, orientation)` do IFD1 de um payload TIFF (ou `.CR2`)."""
    if len(tiff_buf) < 8:
        return None
    byte_order = tiff_buf[:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return None

    magic, ifd0_offset = struct.unpack_from(f"{endian}HI", tiff_buf, 2)
    if magic != 42:
        return None

    ifd0_tags, ifd1_offset = _parse_ifd(tiff_buf, endian, ifd0_offset)
    orientation = ifd0_tags.get(_TAG_ORIENTATION, 1)
    if orientation not in (1, 2, 3, 4, 5, 6, 7, 8):
        orientation = 1

    if ifd1_offset <= 0:
        return None

    ifd1_tags, _ = _parse_ifd(tiff_buf, endian, ifd1_offset)

    offset = ifd1_tags.get(_TAG_JPEG_INTERCHANGE_FORMAT)
    length = ifd1_tags.get(_TAG_JPEG_INTERCHANGE_FORMAT_LENGTH)
    if not offset or not length:
        offset = ifd1_tags.get(_TAG_STRIP_OFFSETS)
        length = ifd1_tags.get(_TAG_STRIP_BYTE_COUNTS)

    if not offset or not length or offset <= 0 or length <= 0:
        return None
    end = offset + length
    if end > len(tiff_buf):
        return None

    thumb = tiff_buf[offset:end]
    if len(thumb) < 2 or thumb[:2] != b"\xFF\xD8":
        return None
    return thumb, orientation


def extract_embedded_jpeg_thumbnail(buf: bytes) -> tuple[bytes, int] | None:
    """Extrai o thumbnail JPEG embutido (EXIF IFD1) de um `.CR2` (TIFF) ou `.JPG`.

    Retorna `(thumb_jpeg_bytes, orientation)` ou `None` se ainda não estiver completo no buffer.
    """
    if len(buf) < 8:
        return None

    if buf[:4] in (b"II*\x00", b"MM\x00*"):
        return _extract_from_tiff(buf)

    if buf[:2] == b"\xFF\xD8":
        pos = 2
        while pos + 4 <= len(buf):
            if buf[pos] != 0xFF:
                break
            marker = buf[pos + 1]
            pos += 2
            if marker in (0xDA, 0xD9):
                break
            if pos + 2 > len(buf):
                break
            (seg_len,) = struct.unpack_from(">H", buf, pos)
            if seg_len < 2 or pos + seg_len > len(buf):
                break
            if marker == 0xE1:
                payload = buf[pos + 2 : pos + seg_len]
                if payload.startswith(b"Exif\x00\x00"):
                    return _extract_from_tiff(payload[6:])
            pos += seg_len

    return None


def _fit_dimensions(src_w: int, src_h: int, max_w: int, max_h: int) -> tuple[int, int]:
    """Calcula dimensões proporcionais que cabem em `(max_w, max_h)`."""
    if src_w <= 0 or src_h <= 0:
        return 1, 1
    scale = min(max_w / src_w, max_h / src_h, 1.0)
    dst_w = max(1, int(round(src_w * scale)))
    dst_h = max(1, int(round(src_h * scale)))
    return dst_w, dst_h


# Estado global lazy do GDI+ (apenas Windows)
_gdip_lock = threading.Lock()
_gdip_initialized = False
_gdip_token = ctypes.c_size_t(0)
_gdip_dll: Any = None
_shlwapi_dll: Any = None


class _GdiplusStartupInput(ctypes.Structure):
    _fields_ = [
        ("GdiplusVersion", ctypes.c_uint32),
        ("DebugEventCallback", ctypes.c_void_p),
        ("SuppressBackgroundThread", ctypes.c_int32),
        ("SuppressExternalCodecs", ctypes.c_int32),
    ]


class _Rect(ctypes.Structure):
    _fields_ = [
        ("X", ctypes.c_int32),
        ("Y", ctypes.c_int32),
        ("Width", ctypes.c_int32),
        ("Height", ctypes.c_int32),
    ]


class _BitmapData(ctypes.Structure):
    _fields_ = [
        ("Width", ctypes.c_uint32),
        ("Height", ctypes.c_uint32),
        ("Stride", ctypes.c_int32),
        ("PixelFormat", ctypes.c_int32),
        ("Scan0", ctypes.c_void_p),
        ("Reserved", ctypes.c_size_t),
    ]


def _ensure_gdiplus() -> tuple[Any, Any] | None:
    """Inicializa `gdiplus.dll` e `shlwapi.dll` sob demanda com assinaturas seguras para 64-bit."""
    global _gdip_initialized, _gdip_token, _gdip_dll, _shlwapi_dll
    if sys.platform != "win32":
        return None
    if _gdip_initialized:
        return (_gdip_dll, _shlwapi_dll) if _gdip_dll is not None else None

    with _gdip_lock:
        if _gdip_initialized:
            return (_gdip_dll, _shlwapi_dll) if _gdip_dll is not None else None
        try:
            gdip = ctypes.windll.gdiplus
            shlwapi = ctypes.windll.shlwapi

            shlwapi.SHCreateMemStream.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            shlwapi.SHCreateMemStream.restype = ctypes.c_void_p

            gdip.GdiplusStartup.argtypes = [
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.POINTER(_GdiplusStartupInput),
                ctypes.c_void_p,
            ]
            gdip.GdiplusStartup.restype = ctypes.c_int32

            gdip.GdipLoadImageFromStream.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            gdip.GdipLoadImageFromStream.restype = ctypes.c_int32

            gdip.GdipImageRotateFlip.argtypes = [ctypes.c_void_p, ctypes.c_int32]
            gdip.GdipImageRotateFlip.restype = ctypes.c_int32

            gdip.GdipGetImageWidth.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            gdip.GdipGetImageWidth.restype = ctypes.c_int32

            gdip.GdipGetImageHeight.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            gdip.GdipGetImageHeight.restype = ctypes.c_int32

            gdip.GdipCreateBitmapFromScan0.argtypes = [
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            gdip.GdipCreateBitmapFromScan0.restype = ctypes.c_int32

            gdip.GdipGetImageGraphicsContext.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            gdip.GdipGetImageGraphicsContext.restype = ctypes.c_int32

            gdip.GdipSetInterpolationMode.argtypes = [ctypes.c_void_p, ctypes.c_int32]
            gdip.GdipSetInterpolationMode.restype = ctypes.c_int32

            gdip.GdipDrawImageRectI.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
            ]
            gdip.GdipDrawImageRectI.restype = ctypes.c_int32

            gdip.GdipBitmapLockBits.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_Rect),
                ctypes.c_uint32,
                ctypes.c_int32,
                ctypes.POINTER(_BitmapData),
            ]
            gdip.GdipBitmapLockBits.restype = ctypes.c_int32

            gdip.GdipBitmapUnlockBits.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_BitmapData),
            ]
            gdip.GdipBitmapUnlockBits.restype = ctypes.c_int32

            gdip.GdipDeleteGraphics.argtypes = [ctypes.c_void_p]
            gdip.GdipDeleteGraphics.restype = ctypes.c_int32

            gdip.GdipDisposeImage.argtypes = [ctypes.c_void_p]
            gdip.GdipDisposeImage.restype = ctypes.c_int32

            startup_input = _GdiplusStartupInput(1, None, 0, 0)
            status = gdip.GdiplusStartup(
                ctypes.byref(_gdip_token),
                ctypes.byref(startup_input),
                None,
            )
            if status != 0:
                _gdip_initialized = True
                return None

            _gdip_dll = gdip
            _shlwapi_dll = shlwapi
            _gdip_initialized = True
            return (_gdip_dll, _shlwapi_dll)
        except Exception:
            _gdip_initialized = True
            return None


def _release_com_stream(stream_ptr: ctypes.c_void_p) -> None:
    """Libera um ponteiro COM `IStream*` chamando `IUnknown::Release` (slot 2 da vtable)."""
    if not stream_ptr.value:
        return
    vtable_addr = ctypes.cast(stream_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
    if not vtable_addr:
        return
    vtable = ctypes.cast(ctypes.c_void_p(vtable_addr), ctypes.POINTER(ctypes.c_void_p))
    release_addr = vtable[2]
    if not release_addr:
        return
    release_fn = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)(release_addr)
    release_fn(stream_ptr)


def _decode_with_gdiplus(
    jpeg_bytes: bytes,
    max_width: int,
    max_height: int,
    orientation: int,
) -> bytes | None:
    """Decodifica, rotaciona e redimensiona um JPEG em memória via Windows GDI+ para PPM P6."""
    libs = _ensure_gdiplus()
    if libs is None or not jpeg_bytes:
        return None
    gdip, shlwapi = libs

    raw_buf = ctypes.create_string_buffer(jpeg_bytes, len(jpeg_bytes))
    stream_ptr = ctypes.c_void_p(shlwapi.SHCreateMemStream(raw_buf, len(jpeg_bytes)))
    if not stream_ptr.value:
        return None

    src_image = ctypes.c_void_p(None)
    dst_bitmap = ctypes.c_void_p(None)
    graphics = ctypes.c_void_p(None)
    locked = False
    bmp_data = _BitmapData()

    try:
        if gdip.GdipLoadImageFromStream(stream_ptr, ctypes.byref(src_image)) != 0:
            return None

        rf_type = _ORIENTATION_TO_ROTATE_FLIP.get(orientation)
        if rf_type is not None:
            gdip.GdipImageRotateFlip(src_image, rf_type)

        src_w = ctypes.c_uint32(0)
        src_h = ctypes.c_uint32(0)
        if gdip.GdipGetImageWidth(src_image, ctypes.byref(src_w)) != 0:
            return None
        if gdip.GdipGetImageHeight(src_image, ctypes.byref(src_h)) != 0:
            return None

        dst_w, dst_h = _fit_dimensions(src_w.value, src_h.value, max_width, max_height)

        if (
            gdip.GdipCreateBitmapFromScan0(
                dst_w,
                dst_h,
                0,
                _PIXEL_FORMAT_24BPP_RGB,
                None,
                ctypes.byref(dst_bitmap),
            )
            != 0
        ):
            return None

        if gdip.GdipGetImageGraphicsContext(dst_bitmap, ctypes.byref(graphics)) != 0:
            return None

        gdip.GdipSetInterpolationMode(graphics, _INTERPOLATION_HIGH_QUALITY_BICUBIC)
        if gdip.GdipDrawImageRectI(graphics, src_image, 0, 0, dst_w, dst_h) != 0:
            return None

        rect = _Rect(0, 0, dst_w, dst_h)
        if (
            gdip.GdipBitmapLockBits(
                dst_bitmap,
                ctypes.byref(rect),
                _IMAGE_LOCK_MODE_READ,
                _PIXEL_FORMAT_24BPP_RGB,
                ctypes.byref(bmp_data),
            )
            != 0
        ):
            return None
        locked = True

        stride = bmp_data.Stride
        scan0 = bmp_data.Scan0
        if not scan0 or stride == 0:
            return None

        row_bytes = dst_w * 3
        rgb_out = bytearray(row_bytes * dst_h)
        abs_stride = abs(stride)

        for y in range(dst_h):
            row_addr = scan0 + y * stride
            row_raw = ctypes.string_at(row_addr, min(row_bytes, abs_stride))
            if len(row_raw) < row_bytes:
                return None
            out_off = y * row_bytes
            row_slice = rgb_out[out_off : out_off + row_bytes]
            row_slice[0::3] = row_raw[2::3]
            row_slice[1::3] = row_raw[1::3]
            row_slice[2::3] = row_raw[0::3]
            rgb_out[out_off : out_off + row_bytes] = row_slice

        header = f"P6\n{dst_w} {dst_h}\n255\n".encode("ascii")
        return header + bytes(rgb_out)
    except Exception:
        return None
    finally:
        if locked and dst_bitmap.value:
            gdip.GdipBitmapUnlockBits(dst_bitmap, ctypes.byref(bmp_data))
        if graphics.value:
            gdip.GdipDeleteGraphics(graphics)
        if dst_bitmap.value:
            gdip.GdipDisposeImage(dst_bitmap)
        if src_image.value:
            gdip.GdipDisposeImage(src_image)
        _release_com_stream(stream_ptr)


def _decode_with_pillow(
    jpeg_bytes: bytes,
    max_width: int,
    max_height: int,
    orientation: int,
) -> bytes | None:
    """Fallback opcional usando Pillow caso instalado (ex.: Linux/macOS)."""
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError:
        return None

    try:
        with Image.open(io.BytesIO(jpeg_bytes)) as img:
            if orientation == 3:
                img = img.rotate(180, expand=True)
            elif orientation == 6:
                img = img.rotate(-90, expand=True)
            elif orientation == 8:
                img = img.rotate(90, expand=True)
            img = img.convert("RGB")
            dst_w, dst_h = _fit_dimensions(img.width, img.height, max_width, max_height)
            if (dst_w, dst_h) != img.size:
                img = img.resize((dst_w, dst_h))
            header = f"P6\n{dst_w} {dst_h}\n255\n".encode("ascii")
            return header + img.tobytes()
    except Exception:
        return None


def jpeg_bytes_to_ppm(
    jpeg_bytes: bytes,
    max_width: int = 128,
    max_height: int = 96,
    orientation: int = 1,
) -> bytes | None:
    """Converte bytes JPEG para PPM binário (`P6`) pronto para `tk.PhotoImage(data=...)`."""
    if not jpeg_bytes:
        return None
    if sys.platform == "win32":
        result = _decode_with_gdiplus(jpeg_bytes, max_width, max_height, orientation)
        if result is not None:
            return result
    return _decode_with_pillow(jpeg_bytes, max_width, max_height, orientation)
