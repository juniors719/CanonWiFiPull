"""Testes unitários e de integração loopback para o protocolo PTP/IP CanonWiFiPull."""

from __future__ import annotations

import base64
import io
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest

from canon_ptpip.client import (
    CanonPtpIpClient,
    _PreviewSniffingSink,
    build_dest_path,
    is_already_downloaded,
    load_or_create_guid,
    should_download,
)
from canon_ptpip.config import (
    AppConfig,
    extract_camera_mac_from_guid,
    get_user_config_dir,
    load_config,
    migrate_legacy_file_if_needed,
    save_config,
)
from canon_ptpip.discovery import parse_arp_table
from canon_ptpip.preview import extract_embedded_jpeg_thumbnail, jpeg_bytes_to_ppm
from canon_ptpip.protocol import (
    CANON_EVENT_MODE_EXTENDED,
    CANON_REMOTE_MODE_SMARTPHONE,
    CANON_SESSION_ID,
    DATA_PHASE_NONE_OR_IN,
    DATA_PHASE_OUT,
    EVT_CANON_REQUEST_GET_EVENT,
    EVT_OBJECT_ADDED,
    FMT_ASSOCIATION,
    FMT_CANON_CR2,
    FMT_EXIF_JPEG,
    INIT_FAIL_BUSY,
    INIT_FAIL_REJECTED,
    INIT_FAIL_UNSPECIFIED,
    OP_CANON_GET_EVENT,
    OP_CANON_GET_OBJECT_INFO_EX,
    OP_CANON_GET_PARTIAL_OBJECT_EX,
    OP_CANON_GET_STORAGE_IDS,
    OP_CANON_KEEP_ALIVE,
    OP_CANON_SET_EVENT_MODE,
    OP_CANON_SET_REMOTE_MODE,
    OP_CLOSE_SESSION,
    OP_GET_DEVICE_INFO,
    OP_GET_OBJECT,
    OP_GET_OBJECT_HANDLES,
    OP_GET_OBJECT_INFO,
    OP_GET_STORAGE_IDS,
    OP_OPEN_SESSION,
    PARENT_ALL_RECURSIVE,
    PARENT_ROOT,
    PKT_DATA_PACKET,
    PKT_END_DATA_PACKET,
    PKT_EVENT,
    PKT_INIT_COMMAND_ACK,
    PKT_INIT_COMMAND_REQUEST,
    PKT_INIT_EVENT_ACK,
    PKT_INIT_EVENT_REQUEST,
    PKT_INIT_FAIL,
    PKT_OPERATION_REQUEST,
    PKT_OPERATION_RESPONSE,
    PKT_PROBE_REQUEST,
    PKT_PROBE_RESPONSE,
    PKT_START_DATA_PACKET,
    PROTOCOL_VERSION,
    RESP_ACCESS_DENIED,
    RESP_OK,
    InitFailError,
    ObjectInfo,
    describe_init_fail,
    pack_init_command_request,
    pack_probe_request,
    pack_probe_response,
    pack_operation_request,
    parse_canon_object_info_ex,
    parse_device_info,
    parse_event_packet,
    parse_init_command_ack,
    parse_init_fail,
    parse_object_info,
    read_packet,
)


def _ptp_string(text: str) -> bytes:
    if not text:
        return b"\x00"
    encoded = (text + "\x00").encode("utf-16le")
    num_chars = len(text) + 1
    return bytes([num_chars]) + encoded


def _uint16_array(values: list[int]) -> bytes:
    return struct.pack(f"<I{len(values)}H", len(values), *values)


def _build_device_info(manufacturer: str = "Canon Inc.", model: str = "Canon EOS Rebel T6") -> bytes:
    return (
        struct.pack("<HIH", 100, 0x0000000B, 100)
        + _ptp_string("Canon Extension")
        + struct.pack("<H", 0)
        + _uint16_array([0x1001, 0x1002, 0x1003, 0x1004, 0x1007, 0x1008, 0x1009, 0x9103, 0x9109, 0x9114, 0x9115])
        + _uint16_array([EVT_OBJECT_ADDED])
        + _uint16_array([])
        + _uint16_array([FMT_CANON_CR2, FMT_EXIF_JPEG])
        + _uint16_array([FMT_CANON_CR2, FMT_EXIF_JPEG])
        + _ptp_string(manufacturer)
        + _ptp_string(model)
        + _ptp_string("1.2.0")
        + _ptp_string("0123456789AB")
    )


def _build_object_info(
    filename: str,
    size: int,
    obj_format: int = FMT_CANON_CR2,
    capture_date: str = "20261220T203000",
    storage_id: int = 0x00020001,
    parent: int = 0x00000001,
) -> bytes:
    header = struct.pack(
        "<IHHIHIIIIIIIHII",
        storage_id,
        obj_format,
        0,  # protection_status
        size,
        0,  # thumb_format
        0,  # thumb_compressed_size
        0,  # thumb_pix_width
        0,  # thumb_pix_height
        5184,  # image_pix_width
        3456,  # image_pix_height
        14,  # image_bit_depth
        parent,
        1 if obj_format == FMT_ASSOCIATION else 0,
        0,
        0,
    )
    return (
        header
        + _ptp_string(filename)
        + _ptp_string(capture_date)
        + _ptp_string(capture_date)
        + _ptp_string("")
    )


def _make_packet(pkt_type: int, payload: bytes) -> bytes:
    return struct.pack("<II", 8 + len(payload), pkt_type) + payload


def _make_op_response(code: int, tx_id: int, params: tuple[int, ...] = ()) -> bytes:
    payload = struct.pack("<HI", code, tx_id)
    if params:
        payload += struct.pack(f"<{len(params)}I", *params)
    return _make_packet(PKT_OPERATION_RESPONSE, payload)


def _make_data_sequence(tx_id: int, data: bytes, chunk_size: int = 0) -> list[bytes]:
    packets = [
        _make_packet(PKT_START_DATA_PACKET, struct.pack("<IQ", tx_id, len(data)))
    ]
    if chunk_size > 0 and len(data) > chunk_size:
        offset = 0
        while offset < len(data) - chunk_size:
            part = data[offset : offset + chunk_size]
            packets.append(_make_packet(PKT_DATA_PACKET, struct.pack("<I", tx_id) + part))
            offset += chunk_size
        packets.append(
            _make_packet(PKT_END_DATA_PACKET, struct.pack("<I", tx_id) + data[offset:])
        )
    else:
        packets.append(_make_packet(PKT_END_DATA_PACKET, struct.pack("<I", tx_id) + data))
    return packets


def _build_canon_ex_entry(
    handle: int,
    storage_id: int,
    obj_format: int,
    obj_size: int,
    parent_handle: int,
    filename: str,
    timestamp: int = 0x6B283994,
) -> bytes:
    name_bytes = filename.encode("ascii")[:15].ljust(16, b"\x00")
    return (
        struct.pack(
            "<IIIHHIIIII",
            56,  # entry_size
            handle,
            storage_id,
            obj_format,
            0,  # protection
            0,  # _unk1
            0x11 if obj_format == FMT_ASSOCIATION else 0x20,  # _attrs
            obj_size,
            parent_handle,
            0,  # _group
        )
        + name_bytes
        + struct.pack("<I", timestamp)
    )


def _build_minimal_cr2(exif_datetime: str = "2026:12:20 20:24:52", pad_len: int = 32) -> bytes:
    """Gera um cabeçalho CR2/TIFF mínimo contendo ExifIFD + DateTimeOriginal (0x9003)."""
    # Layout:
    #   0..8:   TIFF header ('II', 42, ifd0_offset=16)
    #   8..16:  CR2 magic ('CR', 2, 0, raw_ifd_offset=0)
    #   16..34: IFD0 (1 entry: ExifIFD tag 0x8769 -> offset 34)
    #   34..52: ExifIFD (1 entry: DateTimeOriginal 0x9003 -> offset 52)
    #   52..72: ASCII datetime ('YYYY:MM:DD HH:MM:SS\x00')
    header = struct.pack("<2sHI", b"II", 42, 16) + struct.pack("<2sBBI", b"CR", 2, 0, 0)
    ifd0 = struct.pack("<H", 1) + struct.pack("<HHII", 0x8769, 4, 1, 34) + struct.pack("<I", 0)
    dt_bytes = exif_datetime.encode("ascii") + b"\x00"
    exif_ifd = (
        struct.pack("<H", 1)
        + struct.pack("<HHII", 0x9003, 2, len(dt_bytes), 52)
        + struct.pack("<I", 0)
    )
    return header + ifd0 + exif_ifd + dt_bytes + (b"\x00" * pad_len)


class _MockCameraServer:
    """Servidor TCP loopback simulando uma Canon EOS Rebel T6."""

    def __init__(
        self,
        *,
        init_fail_reason: int | None = None,
        deny_recursive_handles: bool = False,
        file_bytes: bytes = b"CR2RAWDATA" * 1024,
    ) -> None:
        self.init_fail_reason = init_fail_reason
        self.deny_recursive_handles = deny_recursive_handles
        self.file_bytes = file_bytes
        self.storage_id = 0x00020001
        self.folder_handle = 0x10000001
        self.cr2_handle = 0x20000001
        self.jpg_handle = 0x20000002
        self.new_handle = 0x20000099

        self.received_ops: list[tuple[int, int, tuple[int, ...]]] = []
        self.probe_response_received = threading.Event()
        self.event_channel_ready = threading.Event()
        self._stop = threading.Event()
        self._event_conn: socket.socket | None = None

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._event_conn is not None:
            try:
                self._event_conn.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)

    def send_probe_request(self) -> None:
        assert self._event_conn is not None
        self._event_conn.sendall(pack_probe_request())

    def send_object_added(self, handle: int, tx_id: int = 0) -> None:
        assert self._event_conn is not None
        payload = struct.pack("<HII", EVT_OBJECT_ADDED, tx_id, handle)
        self._event_conn.sendall(_make_packet(PKT_EVENT, payload))

    def send_canon_request_get_event(self) -> None:
        assert self._event_conn is not None
        payload = struct.pack("<HIIII", EVT_CANON_REQUEST_GET_EVENT, 0xFFFFFFFF, 0, 0, 0)
        self._event_conn.sendall(_make_packet(PKT_EVENT, payload))

    def _serve(self) -> None:
        workers: list[threading.Thread] = []
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(2.0)
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()
            workers.append(t)
        for t in workers:
            t.join(timeout=1.0)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            pkt_type, payload, _ = read_packet(conn)
            if pkt_type == PKT_INIT_COMMAND_REQUEST:
                if self.init_fail_reason is not None:
                    conn.sendall(
                        _make_packet(PKT_INIT_FAIL, struct.pack("<I", self.init_fail_reason))
                    )
                    return
                ack_payload = (
                    struct.pack("<I", 0x11223344)
                    + (b"\xAA" * 16)
                    + "Canon EOS Rebel T6".encode("utf-16le")
                    + b"\x00\x00"
                    + struct.pack("<I", PROTOCOL_VERSION)
                )
                conn.sendall(_make_packet(PKT_INIT_COMMAND_ACK, ack_payload))
                self._command_loop(conn)
            elif pkt_type == PKT_INIT_EVENT_REQUEST:
                (conn_num,) = struct.unpack("<I", payload[:4])
                if conn_num != 0x11223344:
                    conn.sendall(_make_packet(PKT_INIT_FAIL, struct.pack("<I", 0x03)))
                    return
                self._event_conn = conn
                conn.sendall(_make_packet(PKT_INIT_EVENT_ACK, b""))
                self.event_channel_ready.set()
                self._event_loop(conn)
        except (ConnectionError, OSError, socket.timeout):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _event_loop(self, conn: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                pkt_type, _, _ = read_packet(conn)
            except socket.timeout:
                continue
            except (ConnectionError, OSError):
                break
            if pkt_type == PKT_PROBE_REQUEST:
                conn.sendall(pack_probe_response())
            elif pkt_type == PKT_PROBE_RESPONSE:
                self.probe_response_received.set()

    def _command_loop(self, conn: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                pkt_type, payload, _ = read_packet(conn)
            except socket.timeout:
                continue
            except (ConnectionError, OSError):
                break
            if pkt_type != PKT_OPERATION_REQUEST:
                continue
            data_phase, opcode, tx_id = struct.unpack_from("<IHI", payload, 0)
            pbytes = payload[10:]
            pcount = len(pbytes) // 4
            params = struct.unpack_from(f"<{pcount}I", pbytes, 0) if pcount else ()
            assert data_phase in (DATA_PHASE_NONE_OR_IN, DATA_PHASE_OUT)
            self.received_ops.append((opcode, tx_id, params))

            if opcode == OP_OPEN_SESSION:
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_CLOSE_SESSION:
                conn.sendall(_make_op_response(RESP_OK, tx_id))
                return
            elif opcode == OP_GET_DEVICE_INFO:
                data = _build_device_info()
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode in (OP_CANON_SET_REMOTE_MODE, OP_CANON_SET_EVENT_MODE, OP_CANON_KEEP_ALIVE):
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_CANON_GET_EVENT:
                data = struct.pack("<II", 8, 0)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_CANON_GET_STORAGE_IDS:
                data = struct.pack("<II", 1, self.storage_id)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_CANON_GET_OBJECT_INFO_EX:
                parent = params[1]
                if parent == PARENT_ROOT:
                    entries = [
                        _build_canon_ex_entry(
                            0x90000000, self.storage_id, FMT_ASSOCIATION, 0, PARENT_ROOT, "DCIM"
                        )
                    ]
                elif parent == 0x90000000:
                    entries = [
                        _build_canon_ex_entry(
                            0x91900000, self.storage_id, FMT_ASSOCIATION, 0, 0x90000000, "100CANON"
                        )
                    ]
                elif parent == 0x91900000:
                    entries = [
                        _build_canon_ex_entry(
                            0x91918231,
                            self.storage_id,
                            FMT_CANON_CR2,
                            len(self.file_bytes),
                            0x91900000,
                            "IMG_6179.CR2",
                        )
                    ]
                else:
                    entries = []
                data = struct.pack("<I", len(entries)) + b"".join(entries)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_CANON_GET_PARTIAL_OBJECT_EX:
                offset = params[1] | (params[3] << 32)
                length = params[2]
                chunk = self.file_bytes[offset : offset + length]
                for p in _make_data_sequence(tx_id, chunk, chunk_size=2048):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_GET_STORAGE_IDS:
                data = struct.pack("<II", 1, self.storage_id)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_GET_OBJECT_HANDLES:
                parent = params[2]
                if parent == PARENT_ALL_RECURSIVE:
                    if self.deny_recursive_handles:
                        conn.sendall(_make_op_response(RESP_ACCESS_DENIED, tx_id))
                        continue
                    handles = [self.cr2_handle, self.jpg_handle]
                elif parent == PARENT_ROOT:
                    handles = [self.folder_handle]
                elif parent == self.folder_handle:
                    handles = [self.cr2_handle, self.jpg_handle]
                else:
                    handles = []
                data = struct.pack(f"<I{len(handles)}I", len(handles), *handles)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_GET_OBJECT_INFO:
                handle = params[0]
                if handle == self.folder_handle:
                    data = _build_object_info("100CANON", 0, FMT_ASSOCIATION, parent=PARENT_ROOT)
                elif handle == self.cr2_handle:
                    data = _build_object_info("IMG_0001.CR2", len(self.file_bytes), FMT_CANON_CR2)
                elif handle == self.jpg_handle:
                    data = _build_object_info("IMG_0001.JPG", 1234, FMT_EXIF_JPEG)
                else:
                    data = _build_object_info("IMG_0099.cr2", len(self.file_bytes), FMT_CANON_CR2)
                for p in _make_data_sequence(tx_id, data):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            elif opcode == OP_GET_OBJECT:
                for p in _make_data_sequence(tx_id, self.file_bytes, chunk_size=2048):
                    conn.sendall(p)
                conn.sendall(_make_op_response(RESP_OK, tx_id))
            else:
                conn.sendall(_make_op_response(RESP_OK, tx_id))


class ProtocolUnitTests(unittest.TestCase):
    def test_pack_init_command_request(self) -> None:
        guid = bytes(range(16))
        pkt = pack_init_command_request(guid, "PC-Studio")
        total_len, pkt_type = struct.unpack_from("<II", pkt, 0)
        self.assertEqual(total_len, len(pkt))
        self.assertEqual(pkt_type, PKT_INIT_COMMAND_REQUEST)
        self.assertEqual(pkt[8:24], guid)
        expected_name = "PC-Studio".encode("utf-16le") + b"\x00\x00"
        self.assertEqual(pkt[24 : 24 + len(expected_name)], expected_name)
        (version,) = struct.unpack_from("<I", pkt, 24 + len(expected_name))
        self.assertEqual(version, PROTOCOL_VERSION)

    def test_pack_init_command_request_invalid_guid(self) -> None:
        with self.assertRaises(ValueError):
            pack_init_command_request(b"\x01\x02", "PC")

    def test_parse_init_command_ack(self) -> None:
        cam_guid = b"\xDE\xAD\xBE\xEF" * 4
        payload = (
            struct.pack("<I", 42)
            + cam_guid
            + "Canon EOS 1300D".encode("utf-16le")
            + b"\x00\x00"
            + struct.pack("<I", 0x00010000)
        )
        ack = parse_init_command_ack(payload)
        self.assertEqual(ack.connection_number, 42)
        self.assertEqual(ack.camera_guid, cam_guid)
        self.assertEqual(ack.camera_name, "Canon EOS 1300D")
        self.assertEqual(ack.protocol_version, 0x00010000)

    def test_parse_init_fail_and_diagnostics(self) -> None:
        for reason, keyword in (
            (INIT_FAIL_REJECTED, "Rejected"),
            (INIT_FAIL_BUSY, "Busy"),
            (INIT_FAIL_UNSPECIFIED, "Unspecified"),
        ):
            parsed = parse_init_fail(struct.pack("<I", reason))
            self.assertEqual(parsed, reason)
            self.assertIn(keyword, describe_init_fail(parsed))

    def test_pack_operation_request(self) -> None:
        pkt = pack_operation_request(
            opcode=OP_GET_OBJECT_HANDLES,
            transaction_id=7,
            params=(0x00020001, 0, 0xFFFFFFFF),
            data_phase_info=DATA_PHASE_NONE_OR_IN,
        )
        length, pkt_type, phase, opcode, tx_id = struct.unpack_from("<IIIHI", pkt, 0)
        self.assertEqual(length, len(pkt))
        self.assertEqual(pkt_type, PKT_OPERATION_REQUEST)
        self.assertEqual(phase, 1)
        self.assertEqual(opcode, OP_GET_OBJECT_HANDLES)
        self.assertEqual(tx_id, 7)
        self.assertEqual(struct.unpack_from("<III", pkt, 18), (0x00020001, 0, 0xFFFFFFFF))

        pkt_out = pack_operation_request(0x9114, 2, (1,), data_phase_info=DATA_PHASE_OUT)
        self.assertEqual(struct.unpack_from("<I", pkt_out, 8)[0], 2)

        with self.assertRaises(ValueError):
            pack_operation_request(0x1001, 1, (1, 2, 3, 4, 5, 6))

    def test_pack_probe_response(self) -> None:
        pkt = pack_probe_response()
        self.assertEqual(pkt, struct.pack("<II", 8, PKT_PROBE_RESPONSE))

    def test_parse_event_object_added(self) -> None:
        payload = struct.pack("<HII", EVT_OBJECT_ADDED, 99, 0x20000042)
        evt = parse_event_packet(payload)
        self.assertEqual(evt.event_code, EVT_OBJECT_ADDED)
        self.assertEqual(evt.transaction_id, 99)
        self.assertEqual(evt.params, (0x20000042,))

    def test_parse_device_and_object_info(self) -> None:
        dev = parse_device_info(_build_device_info())
        self.assertEqual(dev.manufacturer, "Canon Inc.")
        self.assertEqual(dev.model, "Canon EOS Rebel T6")
        self.assertIn(EVT_OBJECT_ADDED, dev.events_supported)

        info = parse_object_info(_build_object_info("IMG_1234.CR2", 24_500_000))
        self.assertEqual(info.filename, "IMG_1234.CR2")
        self.assertEqual(info.object_compressed_size, 24_500_000)
        self.assertEqual(info.object_format, FMT_CANON_CR2)
        self.assertEqual(info.capture_date, "20261220T203000")

    def test_filter_and_guid_persistence(self) -> None:
        cr2 = ObjectInfo(
            0, FMT_CANON_CR2, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            "PHOTO.cr2", "", "", "",
        )
        jpg = ObjectInfo(
            0, FMT_EXIF_JPEG, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            "PHOTO.JPG", "", "", "",
        )
        folder = ObjectInfo(
            0, FMT_ASSOCIATION, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            "100CANON", "", "", "",
        )
        self.assertTrue(should_download(cr2, include_all=False))
        self.assertFalse(should_download(jpg, include_all=False))
        self.assertTrue(should_download(jpg, include_all=True))
        self.assertFalse(should_download(folder, include_all=True))

        with tempfile.TemporaryDirectory() as tmp:
            guid_file = Path(tmp) / ".canon_ptpip_guid.json"
            g1 = load_or_create_guid(guid_file)
            g2 = load_or_create_guid(guid_file)
            self.assertEqual(g1, g2)
            self.assertEqual(len(g1), 16)

            dest = Path(tmp) / "IMG_0001.CR2"
            dest.write_bytes(b"12345")
            self.assertTrue(is_already_downloaded(dest, 5))
            self.assertFalse(is_already_downloaded(dest, 6))

    def test_parse_canon_object_info_ex(self) -> None:
        # Bytes reais capturados do PCAP da Canon EOS Rebel T6 (IMG_6179.CR2)
        raw_entry = bytes.fromhex(
            "01000000"
            "38000000"
            "31829191"
            "01000200"
            "03b10000"
            "00000000"
            "20000000"
            "017d4d01"
            "00009091"
            "30829191"
            "494d475f363137392e43523200000000"
            "9439286b"
        )
        entries = parse_canon_object_info_ex(raw_entry)
        self.assertEqual(len(entries), 1)
        handle, info = entries[0]
        self.assertEqual(handle, 0x91918231)
        self.assertEqual(info.storage_id, 0x00020001)
        self.assertEqual(info.object_format, FMT_CANON_CR2)
        self.assertEqual(info.object_compressed_size, 21855489)
        self.assertEqual(info.parent_object, 0x91900000)
        self.assertEqual(info.filename, "IMG_6179.CR2")
        self.assertFalse(info.is_folder)
        self.assertTrue(info.capture_date)

    def test_build_dest_path_by_capture_date(self) -> None:
        base = Path("out_root")
        info_dated = ObjectInfo(
            0, FMT_CANON_CR2, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            "IMG_6179.CR2", "20261220T202452", "", "",
        )
        info_nodate = ObjectInfo(
            0, FMT_CANON_CR2, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            "IMG_6179.CR2", "", "", "",
        )
        self.assertEqual(
            build_dest_path(base, info_dated, group_by_date=True),
            base / "2026-12-20" / "IMG_6179.CR2",
        )
        self.assertEqual(
            build_dest_path(base, info_nodate, group_by_date=True),
            base / "sem-data" / "IMG_6179.CR2",
        )
        self.assertEqual(
            build_dest_path(base, info_dated, group_by_date=False),
            base / "IMG_6179.CR2",
        )

    def test_is_already_downloaded_metadata_verification(self) -> None:
        cr2_bytes = _build_minimal_cr2("2026:12:20 20:24:52", pad_len=32)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "IMG_6179.CR2"
            dest.write_bytes(cr2_bytes)

            # Arquivo válido: tamanho + magic CR2 + EXIF DateTimeOriginal batem
            self.assertTrue(
                is_already_downloaded(dest, len(cr2_bytes), capture_date="20261220T202452")
            )
            # Diferença real da T6 (disparo EXIF 4s antes do fim da gravação no SD)
            self.assertTrue(
                is_already_downloaded(dest, len(cr2_bytes), capture_date="20261220T202456")
            )
            # Tamanho diferente -> deve baixar novamente
            self.assertFalse(
                is_already_downloaded(dest, len(cr2_bytes) + 1, capture_date="20261220T202452")
            )
            # Data EXIF divergente -> deve baixar novamente
            self.assertFalse(
                is_already_downloaded(dest, len(cr2_bytes), capture_date="20261220T210000")
            )
            # Cabeçalho corrompido com mesmo tamanho -> deve baixar novamente
            corrupt = Path(tmp) / "IMG_CORRUPT.CR2"
            corrupt.write_bytes(b"X" * len(cr2_bytes))
            self.assertFalse(
                is_already_downloaded(corrupt, len(cr2_bytes), capture_date="20261220T202452")
            )

    def test_config_persistence_and_mac_extraction(self) -> None:
        # Formato de camera_guid retornado pela Canon EOS Rebel T6 no Init_Command_Ack
        cam_guid = bytes.fromhex("00000000000000000001aabbccddeeff")
        self.assertEqual(extract_camera_mac_from_guid(cam_guid), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(extract_camera_mac_from_guid(b"\x00" * 16), "")

        self.assertTrue(AppConfig().show_welcome_guide)

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / ".canonwifipull_config.json"
            original = AppConfig(
                ip="192.0.2.10",
                port=15740,
                guid="00112233445566778899aabbccddeeff",
                friendly_name="TestCameraClient",
                out_dir=r"C:\Fotos\CanonT6",
                include_all=False,
                group_by_date=True,
                skip_existing=True,
                camera_name="EOST6",
                camera_mac="aa:bb:cc:dd:ee:ff",
                show_welcome_guide=False,
            )
            save_config(original, cfg_path)
            loaded = load_config(cfg_path)
            self.assertEqual(loaded, original)

    def test_user_config_dir_and_legacy_migration(self) -> None:
        self.assertEqual(get_user_config_dir().name, "CanonWiFiPull")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            legacy = base / ".canonwifipull_config.json"
            target = base / "profile" / "config.json"
            legacy.write_text('{"ip": "192.168.0.55"}', encoding="utf-8")

            migrated = migrate_legacy_file_if_needed(target, (legacy,))
            self.assertEqual(migrated, target)
            self.assertTrue(target.exists())
            self.assertEqual(target.read_text(encoding="utf-8"), '{"ip": "192.168.0.55"}')

            # Não deve sobrescrever um destino já existente
            legacy.write_text('{"ip": "192.168.0.99"}', encoding="utf-8")
            migrate_legacy_file_if_needed(target, (legacy,))
            self.assertEqual(target.read_text(encoding="utf-8"), '{"ip": "192.168.0.55"}')

    def test_parse_arp_table_windows(self) -> None:
        sample = (
            "Interface: 192.0.2.5 --- 0x10\n"
            "  Endereço IP           Endereço físico       Tipo\n"
            "  192.0.2.1             aa-bb-cc-dd-ee-01     dinâmico\n"
            "  192.0.2.19            aa-bb-cc-dd-ee-ff     dinâmico\n"
        )
        self.assertEqual(parse_arp_table(sample, "aa:bb:cc:dd:ee:ff"), "192.0.2.19")
        self.assertIsNone(parse_arp_table(sample, "11:22:33:44:55:66"))

    @staticmethod
    def _sample_jpeg_16x8() -> bytes:
        b64 = (
            "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsN"
            "DhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQU"
            "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCAAIABADASIAAhEBAxEB/8QA"
            "HwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIh"
            "MUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVW"
            "V1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXG"
            "x8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
            "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAV"
            "YnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOE"
            "hYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq"
            "8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDx+vU6KK+78H/+Y/8A7hf+5D6H6R3/ADKf+4//ALhP/9k="
        )
        return base64.b64decode(b64)

    @staticmethod
    def _build_tiff_with_ifd1_thumb(thumb_jpeg: bytes, orientation: int = 6) -> bytes:
        header = b"II*\x00" + struct.pack("<I", 16) + b"CR\x02\x00\x00\x00\x00\x00"
        ifd0_offset = len(header)
        # IFD0: 1 entrada (Orientation 0x0112, SHORT, count=1) + next_ifd_offset
        ifd1_offset = ifd0_offset + 2 + 12 + 4
        ifd0 = (
            struct.pack("<H", 1)
            + struct.pack("<HHIHH", 0x0112, 3, 1, orientation, 0)
            + struct.pack("<I", ifd1_offset)
        )
        # IFD1: 2 entradas (0x0201 JPEGInterchangeFormat, 0x0202 Length) + next=0
        thumb_offset = ifd1_offset + 2 + (2 * 12) + 4
        ifd1 = (
            struct.pack("<H", 2)
            + struct.pack("<HHII", 0x0201, 4, 1, thumb_offset)
            + struct.pack("<HHII", 0x0202, 4, 1, len(thumb_jpeg))
            + struct.pack("<I", 0)
        )
        return header + ifd0 + ifd1 + thumb_jpeg

    def test_extract_embedded_jpeg_thumbnail_cr2(self) -> None:
        thumb = self._sample_jpeg_16x8()
        cr2_buf = self._build_tiff_with_ifd1_thumb(thumb, orientation=6)
        extracted = extract_embedded_jpeg_thumbnail(cr2_buf)
        self.assertIsNotNone(extracted)
        assert extracted is not None
        out_bytes, orientation = extracted
        self.assertEqual(out_bytes, thumb)
        self.assertEqual(orientation, 6)

    def test_extract_embedded_jpeg_thumbnail_jpg(self) -> None:
        thumb = self._sample_jpeg_16x8()
        tiff_payload = self._build_tiff_with_ifd1_thumb(thumb, orientation=3)
        exif_payload = b"Exif\x00\x00" + tiff_payload
        app1 = b"\xFF\xE1" + struct.pack(">H", len(exif_payload) + 2) + exif_payload
        jpg_buf = b"\xFF\xD8" + app1 + b"\xFF\xDA\x00\x02\xFF\xD9"

        extracted = extract_embedded_jpeg_thumbnail(jpg_buf)
        self.assertIsNotNone(extracted)
        assert extracted is not None
        out_bytes, orientation = extracted
        self.assertEqual(out_bytes, thumb)
        self.assertEqual(orientation, 3)

    def test_preview_sniffing_sink_emits_once(self) -> None:
        thumb = self._sample_jpeg_16x8()
        cr2_buf = self._build_tiff_with_ifd1_thumb(thumb, orientation=6)
        emitted: list[tuple[str, bytes, int]] = []
        backing = io.BytesIO()
        sink = _PreviewSniffingSink(
            backing,
            "2026-12-20/IMG_6179.CR2",
            lambda name, jb, ori: emitted.append((name, jb, ori)),
        )
        sink.write(cr2_buf[:120])
        sink.write(cr2_buf[120:])
        sink.flush()
        self.assertEqual(backing.getvalue(), cr2_buf)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0], ("2026-12-20/IMG_6179.CR2", thumb, 6))

    @unittest.skipUnless(sys.platform == "win32", "Decodificação GDI+ específica do Windows")
    def test_jpeg_bytes_to_ppm_and_rotation(self) -> None:
        thumb = self._sample_jpeg_16x8()

        ppm_norm = jpeg_bytes_to_ppm(thumb, max_width=128, max_height=96, orientation=1)
        self.assertIsNotNone(ppm_norm)
        assert ppm_norm is not None
        lines = ppm_norm.split(b"\n", 3)
        self.assertEqual(lines[0], b"P6")
        self.assertEqual(lines[1], b"16 8")
        self.assertEqual(lines[2], b"255")
        rgb = lines[3]
        self.assertEqual(len(rgb), 16 * 8 * 3)
        # Pixel esquerdo deve ser avermelhado (R > B); direito azulado (B > R)
        left_r, _left_g, left_b = rgb[0], rgb[1], rgb[2]
        right_off = 15 * 3
        right_r, _right_g, right_b = rgb[right_off], rgb[right_off + 1], rgb[right_off + 2]
        self.assertGreater(left_r, left_b)
        self.assertGreater(right_b, right_r)

        ppm_rot = jpeg_bytes_to_ppm(thumb, max_width=128, max_height=96, orientation=6)
        self.assertIsNotNone(ppm_rot)
        assert ppm_rot is not None
        rot_lines = ppm_rot.split(b"\n", 3)
        self.assertEqual(rot_lines[0], b"P6")
        self.assertEqual(rot_lines[1], b"8 16")
        self.assertEqual(rot_lines[2], b"255")
        self.assertEqual(len(rot_lines[3]), 8 * 16 * 3)


class LoopbackIntegrationTests(unittest.TestCase):
    def test_init_fail_rejected(self) -> None:
        server = _MockCameraServer(init_fail_reason=INIT_FAIL_REJECTED)
        server.start()
        try:
            client = CanonPtpIpClient(
                ip="127.0.0.1",
                port=server.port,
                guid=b"\x01" * 16,
                log=lambda _: None,
            )
            with self.assertRaises(InitFailError) as ctx:
                client.connect()
            self.assertEqual(ctx.exception.reason, INIT_FAIL_REJECTED)
        finally:
            server.stop()

    def test_full_flow_keepalive_event_and_atomic_download(self) -> None:
        raw_payload = b"CANON_RAW_TEST_PAYLOAD_" * 500
        server = _MockCameraServer(file_bytes=raw_payload)
        server.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp)
                client = CanonPtpIpClient(
                    ip="127.0.0.1",
                    port=server.port,
                    guid=b"\x02" * 16,
                    log=lambda _: None,
                )
                with client:
                    self.assertTrue(server.event_channel_ready.wait(timeout=2.0))

                    # Testa keep-alive: servidor envia Probe_Request e cliente responde Probe_Response
                    server.send_probe_request()
                    self.assertTrue(server.probe_response_received.wait(timeout=2.0))

                    # Testa evento ObjectAdded (0x4002)
                    server.send_object_added(server.new_handle)
                    queued_handle = client.event_queue.get(timeout=2.0)
                    self.assertEqual(queued_handle, server.new_handle)

                    # Testa listagem + metadados + download em streaming com escrita atômica
                    storages = client.get_storage_ids()
                    self.assertEqual(storages, [server.storage_id])
                    handles = client.list_all_object_handles(storages[0])
                    self.assertEqual(handles, [server.cr2_handle, server.jpg_handle])

                    info = client.get_object_info(server.cr2_handle)
                    self.assertEqual(info.filename, "IMG_0001.CR2")
                    self.assertEqual(info.object_compressed_size, len(raw_payload))

                    dest = out_dir / info.filename
                    received = client.download_object(
                        server.cr2_handle,
                        dest,
                        expected_size=info.object_compressed_size,
                    )
                    self.assertEqual(received, len(raw_payload))
                    self.assertEqual(dest.read_bytes(), raw_payload)
                    self.assertFalse(dest.with_name(f"{dest.name}.part").exists())

            # Valida tx_id=0 no OpenSession e presença de CloseSession
            self.assertEqual(server.received_ops[0], (OP_OPEN_SESSION, 0, (1,)))
            self.assertEqual(server.received_ops[-1][0], OP_CLOSE_SESSION)
        finally:
            server.stop()

    def test_recursive_fallback_on_access_denied(self) -> None:
        server = _MockCameraServer(deny_recursive_handles=True)
        server.start()
        try:
            client = CanonPtpIpClient(
                ip="127.0.0.1",
                port=server.port,
                guid=b"\x03" * 16,
                log=lambda _: None,
            )
            with client:
                handles = client.list_all_object_handles(server.storage_id)
                self.assertEqual(handles, [server.cr2_handle, server.jpg_handle])
        finally:
            server.stop()

    def test_canon_smartphone_mode_full_flow(self) -> None:
        raw_cr2 = b"II*\x00\x10\x00\x00\x00CR\x02\x00" + (b"\x42" * 5000)
        server = _MockCameraServer(file_bytes=raw_cr2)
        server.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp)
                client = CanonPtpIpClient(
                    ip="127.0.0.1",
                    port=server.port,
                    guid=b"\x05" * 16,
                    canon_smartphone_mode=True,
                    log=lambda _: None,
                )
                with client:
                    self.assertTrue(server.event_channel_ready.wait(timeout=2.0))

                    # Evento proprietário Canon 0xC101 deve ativar canon_event_flag
                    server.send_canon_request_get_event()
                    self.assertTrue(client.canon_event_flag.wait(timeout=2.0))

                    storages = client.canon_get_storage_ids()
                    self.assertEqual(storages, [server.storage_id])

                    entries = client.list_objects_canon(storages[0])
                    self.assertEqual(len(entries), 1)
                    handle, info = entries[0]
                    self.assertEqual(handle, 0x91918231)
                    self.assertEqual(info.filename, "IMG_6179.CR2")

                    dest = out_dir / info.filename
                    received = client.download_object_canon(
                        handle=handle,
                        dest_path=dest,
                        expected_size=info.object_compressed_size,
                        chunk_size=1500,
                    )
                    self.assertEqual(received, len(raw_cr2))
                    self.assertEqual(dest.read_bytes(), raw_cr2)
                    self.assertFalse(dest.with_name(f"{dest.name}.part").exists())

                    # Valida stop_event em download_batch (usado pelo botão Parar da GUI)
                    already_stopped = threading.Event()
                    already_stopped.set()
                    self.assertEqual(
                        client.download_batch(out_dir=out_dir, stop_event=already_stopped),
                        0,
                    )

            ops = [(op, params) for op, _, params in server.received_ops]
            self.assertEqual(
                ops[:5],
                [
                    (OP_OPEN_SESSION, (CANON_SESSION_ID,)),
                    (OP_CANON_SET_REMOTE_MODE, (CANON_REMOTE_MODE_SMARTPHONE,)),
                    (OP_CANON_KEEP_ALIVE, ()),
                    (OP_CANON_SET_EVENT_MODE, (CANON_EVENT_MODE_EXTENDED,)),
                    (OP_CANON_GET_EVENT, ()),
                ],
            )
            self.assertIn((OP_CANON_GET_PARTIAL_OBJECT_EX, (0x91918231, 0, 1500, 0)), ops)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
