"""Cliente PTP/IP de alto nível para Canon EOS Rebel T6 / 1300D."""

from __future__ import annotations

from datetime import datetime
import io
import json
import os
from pathlib import Path
import queue
import socket
import struct
import threading
import time
from typing import BinaryIO, Callable
import uuid

from .preview import extract_embedded_jpeg_thumbnail
from .protocol import (
    CANON_EVENT_MODE_EXTENDED,
    CANON_REMOTE_MODE_SMARTPHONE,
    CANON_SESSION_ID,
    DATA_PHASE_NONE_OR_IN,
    DEFAULT_IP,
    DEFAULT_PORT,
    EVT_CANON_REQUEST_GET_EVENT,
    EVT_OBJECT_ADDED,
    FMT_ASSOCIATION,
    OBJ_FORMAT_ALL,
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
    PKT_INIT_EVENT_ACK,
    PKT_INIT_FAIL,
    PKT_OPERATION_RESPONSE,
    PKT_PROBE_REQUEST,
    PKT_START_DATA_PACKET,
    PROTOCOL_VERSION,
    RESP_ACCESS_DENIED,
    RESP_OK,
    RESP_SESSION_ALREADY_OPEN,
    DeviceInfo,
    InitCommandAck,
    InitFailError,
    ObjectInfo,
    OperationResponse,
    PtpIpError,
    PtpResponseError,
    describe_event_code,
    describe_opcode,
    describe_packet_type,
    describe_response_code,
    format_hex_dump,
    pack_init_command_request,
    pack_init_event_request,
    pack_operation_request,
    pack_probe_response,
    parse_canon_object_info_ex,
    parse_device_info,
    parse_event_packet,
    parse_init_command_ack,
    parse_init_fail,
    parse_object_info,
    parse_operation_response,
    parse_start_data_packet,
    parse_uint32_array,
    read_packet,
    read_packet_header,
    recv_exact,
)

DEFAULT_GUID_FILE: Path = Path(".canon_ptpip_guid.json")
DEFAULT_FRIENDLY_NAME: str = "CanonWiFiPull"
STREAM_CHUNK_SIZE: int = 64 * 1024  # 64 KiB por leitura do socket
CANON_CHUNK_SIZE: int = 1024 * 1024  # 1 MiB por chamada Canon_GetPartialObjectEx (0x912C)
# O timestamp em 0x9109 é o fim da gravação no SD; o EXIF DateTimeOriginal é o disparo.
EXIF_TIMESTAMP_TOLERANCE_SECONDS: float = 120.0
MTIME_FALLBACK_TOLERANCE_SECONDS: float = 5.0

ProgressCallback = Callable[[int, int, float], None]
PreviewCallback = Callable[[str, bytes, int], None]
LogCallback = Callable[[str], None]
PREVIEW_SNIFF_LIMIT: int = 256 * 1024
_PREVIEW_SNIFF_THRESHOLDS: tuple[int, ...] = (64 * 1024, 128 * 1024, PREVIEW_SNIFF_LIMIT)


class _PreviewSniffingSink:
    """Wrapper sobre o arquivo `.part` que extrai o thumbnail EXIF/IFD1 durante o streaming."""

    def __init__(
        self,
        fh: BinaryIO,
        display_name: str,
        preview_cb: PreviewCallback,
    ) -> None:
        self._fh = fh
        self._display_name = display_name
        self._preview_cb = preview_cb
        self._buf = bytearray()
        self._next_threshold_idx = 0
        self._done = False

    def _try_emit(self, force: bool = False) -> None:
        if self._done or not self._buf:
            return
        result = extract_embedded_jpeg_thumbnail(bytes(self._buf))
        if result is not None:
            thumb_bytes, orientation = result
            self._done = True
            self._buf.clear()
            try:
                self._preview_cb(self._display_name, thumb_bytes, orientation)
            except Exception:
                pass
        elif force or len(self._buf) >= PREVIEW_SNIFF_LIMIT:
            self._done = True
            self._buf.clear()

    def write(self, data: bytes) -> int:
        written = self._fh.write(data)
        if not self._done and data:
            room = PREVIEW_SNIFF_LIMIT - len(self._buf)
            if room > 0:
                self._buf.extend(data[:room])
            while (
                self._next_threshold_idx < len(_PREVIEW_SNIFF_THRESHOLDS)
                and len(self._buf) >= _PREVIEW_SNIFF_THRESHOLDS[self._next_threshold_idx]
            ):
                self._next_threshold_idx += 1
                self._try_emit(force=False)
                if self._done:
                    break
        return written

    def flush(self) -> None:
        self._try_emit(force=True)
        self._fh.flush()

    def fileno(self) -> int:
        return self._fh.fileno()


def _default_log(message: str) -> None:
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{timestamp}] {message}", flush=True)


def parse_guid_string(guid_str: str) -> bytes:
    """Converte uma string UUID ou hexadecimal (32 dígitos) em 16 bytes."""
    cleaned = guid_str.strip()
    try:
        return uuid.UUID(cleaned).bytes
    except ValueError:
        hex_only = cleaned.replace("-", "").replace(":", "").replace(" ", "")
        try:
            raw = bytes.fromhex(hex_only)
        except ValueError as exc:
            raise ValueError(
                f"GUID inválido '{guid_str}': informe um UUID ou 32 dígitos hexadecimais."
            ) from exc
        if len(raw) != 16:
            raise ValueError(
                f"GUID inválido '{guid_str}': deve representar exatamente 16 bytes."
            )
        return raw


def load_or_create_guid(
    guid_path: Path = DEFAULT_GUID_FILE,
    override_guid: str | None = None,
) -> bytes:
    """Carrega o GUID persistente do JSON ou gera um novo na primeira execução."""
    if override_guid:
        return parse_guid_string(override_guid)

    if guid_path.exists():
        try:
            data = json.loads(guid_path.read_text(encoding="utf-8"))
            raw_hex = data.get("guid") or data.get("uuid")
            if isinstance(raw_hex, str) and raw_hex.strip():
                return parse_guid_string(raw_hex)
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    generated = uuid.uuid4()
    payload = {
        "guid": generated.hex,
        "uuid": str(generated),
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    try:
        guid_path.parent.mkdir(parents=True, exist_ok=True)
        guid_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass
    return generated.bytes


def should_download(info: ObjectInfo, include_all: bool = False) -> bool:
    """Retorna True se o objeto deve ser baixado conforme o filtro ativo."""
    if info.is_folder or not info.filename:
        return False
    if include_all:
        return True
    return Path(info.filename).suffix.upper() == ".CR2"


def parse_capture_datetime(capture_date: str) -> datetime | None:
    """Interpreta uma data PTP/Canon ('YYYYMMDDTHHMMSS' ou 'YYYYMMDD') em datetime local naive."""
    cleaned = capture_date.strip()
    if not cleaned:
        return None
    for fmt, length in (("%Y%m%dT%H%M%S", 15), ("%Y%m%d", 8)):
        if len(cleaned) >= length:
            try:
                return datetime.strptime(cleaned[:length], fmt)
            except ValueError:
                continue
    return None


def build_dest_path(out_dir: Path, info: ObjectInfo, group_by_date: bool = True) -> Path:
    """Calcula o caminho de destino, opcionalmente agrupando em subpasta `YYYY-MM-DD`."""
    safe_name = _sanitize_filename(info.filename)
    if not group_by_date:
        return out_dir / safe_name
    dt = parse_capture_datetime(info.capture_date)
    folder = dt.strftime("%Y-%m-%d") if dt is not None else "sem-data"
    return out_dir / folder / safe_name


def _parse_exif_datetime_str(raw: str) -> datetime | None:
    cleaned = raw.split("\x00", 1)[0].strip()
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(cleaned[:19], fmt)
        except ValueError:
            continue
    return None


def _read_tiff_ascii_value(
    buf: bytes,
    endian: str,
    count: int,
    value_bytes: bytes,
) -> str | None:
    if count <= 0:
        return None
    if count <= 4:
        return value_bytes[:count].decode("ascii", errors="ignore")
    (val_offset,) = struct.unpack(f"{endian}I", value_bytes)
    if val_offset + count > len(buf):
        return None
    return buf[val_offset : val_offset + count].decode("ascii", errors="ignore")


def _parse_tiff_ifd(buf: bytes, endian: str, ifd_offset: int) -> tuple[dict[int, str], int | None]:
    if ifd_offset <= 0 or ifd_offset + 2 > len(buf):
        return {}, None
    (num_entries,) = struct.unpack_from(f"{endian}H", buf, ifd_offset)
    pos = ifd_offset + 2
    ascii_tags: dict[int, str] = {}
    exif_ifd_offset: int | None = None

    for _ in range(num_entries):
        if pos + 12 > len(buf):
            break
        tag, field_type, count = struct.unpack_from(f"{endian}HHI", buf, pos)
        value_bytes = buf[pos + 8 : pos + 12]
        pos += 12

        if tag == 0x8769 and field_type == 4 and count == 1:
            (exif_ifd_offset,) = struct.unpack(f"{endian}I", value_bytes)
        elif tag in (0x0132, 0x9003, 0x9004) and field_type == 2:
            val = _read_tiff_ascii_value(buf, endian, count, value_bytes)
            if val is not None:
                ascii_tags[tag] = val

    return ascii_tags, exif_ifd_offset


def _parse_tiff_exif_datetime(buf: bytes) -> datetime | None:
    """Extrai DateTimeOriginal (0x9003), DateTimeDigitized (0x9004) ou DateTime (0x0132)."""
    if len(buf) < 8:
        return None
    byte_order = buf[:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return None

    (magic, ifd0_offset) = struct.unpack_from(f"{endian}HI", buf, 2)
    if magic != 42:
        return None

    ifd0_tags, exif_ifd_offset = _parse_tiff_ifd(buf, endian, ifd0_offset)
    exif_tags: dict[int, str] = {}
    if exif_ifd_offset is not None:
        exif_tags, _ = _parse_tiff_ifd(buf, endian, exif_ifd_offset)

    for candidate in (
        exif_tags.get(0x9003),
        exif_tags.get(0x9004),
        ifd0_tags.get(0x0132),
    ):
        if candidate:
            parsed = _parse_exif_datetime_str(candidate)
            if parsed is not None:
                return parsed
    return None


def _read_exif_capture_datetime(path: Path) -> datetime | None:
    """Lê a data/hora de captura EXIF dos primeiros 64 KiB de um arquivo `.CR2` ou `.JPG`."""
    try:
        with path.open("rb") as fh:
            buf = fh.read(64 * 1024)
    except OSError:
        return None

    if buf[:4] in (b"II*\x00", b"MM\x00*"):
        return _parse_tiff_exif_datetime(buf)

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
                    return _parse_tiff_exif_datetime(payload[6:])
            pos += seg_len

    return None


def _has_valid_magic_header(path: Path) -> bool:
    """Valida a assinatura binária básica de arquivos `.CR2` e `.JPG`/`.JPEG`."""
    suffix = path.suffix.upper()
    if suffix not in (".CR2", ".JPG", ".JPEG"):
        return True
    try:
        with path.open("rb") as fh:
            header = fh.read(16)
    except OSError:
        return False

    if suffix == ".CR2":
        return len(header) >= 10 and header[:4] in (b"II*\x00", b"MM\x00*") and header[8:10] == b"CR"
    return len(header) >= 3 and header[:3] == b"\xFF\xD8\xFF"


def _apply_capture_mtime(dest_path: Path, capture_date: str) -> None:
    """Ajusta o `mtime` do arquivo local para a data/hora de captura informada pela câmera."""
    dt = parse_capture_datetime(capture_date)
    if dt is None:
        return
    try:
        ts = dt.timestamp()
        os.utime(dest_path, (ts, ts))
    except OSError:
        pass


def is_already_downloaded(
    dest_path: Path,
    expected_size: int,
    capture_date: str = "",
) -> bool:
    """Verifica se o arquivo já existe com tamanho, assinatura e data EXIF/mtime compatíveis."""
    if not dest_path.exists() or not dest_path.is_file():
        return False
    try:
        st = dest_path.stat()
    except OSError:
        return False

    if expected_size > 0 and (st.st_size == 0 or st.st_size != expected_size):
        return False

    if capture_date:
        if not _has_valid_magic_header(dest_path):
            return False
        camera_dt = parse_capture_datetime(capture_date)
        if camera_dt is not None:
            exif_dt = _read_exif_capture_datetime(dest_path)
            if exif_dt is not None:
                return abs((exif_dt - camera_dt).total_seconds()) <= EXIF_TIMESTAMP_TOLERANCE_SECONDS
            return abs(st.st_mtime - camera_dt.timestamp()) <= MTIME_FALLBACK_TOLERANCE_SECONDS

    return True


def _sanitize_filename(filename: str) -> str:
    """Remove componentes de caminho para evitar escrita fora do diretório de destino."""
    return Path(filename).name.strip()


class CanonPtpIpClient:
    """Cliente PTP/IP com Command Channel, Event Channel daemon e escrita atômica."""

    def __init__(
        self,
        ip: str = DEFAULT_IP,
        port: int = DEFAULT_PORT,
        guid: bytes | None = None,
        friendly_name: str = DEFAULT_FRIENDLY_NAME,
        timeout: float = 15.0,
        connect_timeout: float = 4.0,
        verbose: bool = False,
        probe_mode: bool = False,
        canon_smartphone_mode: bool = False,
        log: LogCallback | None = None,
    ) -> None:
        self.ip = ip
        self.port = port
        self.guid = guid if guid is not None else load_or_create_guid()
        self.friendly_name = friendly_name
        self.timeout = timeout
        self.connect_timeout = connect_timeout
        self.verbose = verbose
        self.probe_mode = probe_mode
        self.canon_smartphone_mode = canon_smartphone_mode
        self._log = log or _default_log

        self._cmd_sock: socket.socket | None = None
        self._event_sock: socket.socket | None = None
        self._cmd_lock = threading.Lock()
        self._event_send_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._event_thread: threading.Thread | None = None

        self.event_queue: queue.Queue[int] = queue.Queue()
        self.canon_event_flag = threading.Event()
        self.ack_info: InitCommandAck | None = None
        self._session_open: bool = False
        self._canon_eos_mode: bool = False
        self._session_id: int = 1
        self._transaction_id: int = 0
        self._connected: bool = False

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def is_session_open(self) -> bool:
        return self._session_open

    def __enter__(self) -> CanonPtpIpClient:
        self.connect()
        try:
            if self.canon_smartphone_mode:
                self.open_canon_smartphone_session()
            else:
                self.open_session(1)
        except Exception:
            self.disconnect()
            raise
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        try:
            self.close_session()
        finally:
            self.disconnect()

    def _trace(self, direction: str, label: str, raw: bytes) -> None:
        """Exibe pacotes formatados em hexadecimal nos modos `--probe` ou `--verbose`."""
        if not (self.probe_mode or self.verbose):
            return
        self._log(f"{direction} {label} ({len(raw)} bytes)")
        for line in format_hex_dump(raw).splitlines():
            print(line, flush=True)

    def _next_transaction_id(self, opcode: int) -> int:
        if opcode == OP_OPEN_SESSION:
            self._transaction_id = 0
            return 0
        self._transaction_id = (self._transaction_id + 1) & 0xFFFFFFFF
        if self._transaction_id == 0:
            self._transaction_id = 1
        return self._transaction_id

    def connect(self) -> InitCommandAck:
        """Estabelece Command Channel, Event Channel e inicia a thread de eventos/keep-alive."""
        if self._connected:
            assert self.ack_info is not None
            return self.ack_info

        self._stop_event.clear()
        self._log(f"Conectando ao Command Channel em {self.ip}:{self.port}...")
        cmd_sock = socket.create_connection(
            (self.ip, self.port),
            timeout=min(self.timeout, self.connect_timeout),
        )
        cmd_sock.settimeout(self.timeout)
        cmd_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._cmd_sock = cmd_sock

        try:
            init_cmd_pkt = pack_init_command_request(
                self.guid,
                self.friendly_name,
                PROTOCOL_VERSION,
            )
            self._trace(
                "TX [CMD]",
                f"Init_Command_Request | GUID={self.guid.hex()} | Nome='{self.friendly_name}'",
                init_cmd_pkt,
            )
            cmd_sock.sendall(init_cmd_pkt)

            pkt_type, payload, raw = read_packet(cmd_sock)
            self._trace("RX [CMD]", describe_packet_type(pkt_type), raw)

            if pkt_type == PKT_INIT_FAIL:
                raise InitFailError(parse_init_fail(payload))
            if pkt_type != PKT_INIT_COMMAND_ACK:
                raise PtpIpError(
                    f"Resposta inesperada ao Init_Command_Request: "
                    f"{describe_packet_type(pkt_type)}"
                )

            ack = parse_init_command_ack(payload)
            self.ack_info = ack
            self._log(
                f"Command Channel OK: câmera='{ack.camera_name}', "
                f"connection_number=0x{ack.connection_number:08X}, "
                f"versão=0x{ack.protocol_version:08X}"
            )

            self._log(f"Conectando ao Event Channel em {self.ip}:{self.port}...")
            event_sock = socket.create_connection((self.ip, self.port), timeout=self.timeout)
            event_sock.settimeout(self.timeout)
            event_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._event_sock = event_sock

            init_evt_pkt = pack_init_event_request(ack.connection_number)
            self._trace(
                "TX [EVT]",
                f"Init_Event_Request | connection_number=0x{ack.connection_number:08X}",
                init_evt_pkt,
            )
            event_sock.sendall(init_evt_pkt)

            evt_type, evt_payload, evt_raw = read_packet(event_sock)
            self._trace("RX [EVT]", describe_packet_type(evt_type), evt_raw)

            if evt_type == PKT_INIT_FAIL:
                raise InitFailError(parse_init_fail(evt_payload))
            if evt_type != PKT_INIT_EVENT_ACK:
                raise PtpIpError(
                    f"Resposta inesperada ao Init_Event_Request: "
                    f"{describe_packet_type(evt_type)}"
                )

            event_sock.settimeout(1.0)
            self._event_thread = threading.Thread(
                target=self._event_loop,
                name="CanonEventChannel",
                daemon=True,
            )
            self._event_thread.start()
            self._connected = True
            self._log("Event Channel OK (keep-alive e escuta de eventos ativos).")
            return ack
        except Exception:
            self.disconnect()
            raise

    def disconnect(self) -> None:
        """Encerra a thread do Event Channel e fecha ambos os sockets."""
        self._stop_event.set()
        self._connected = False
        self._session_open = False
        self._canon_eos_mode = False

        for sock_attr in ("_event_sock", "_cmd_sock"):
            sock: socket.socket | None = getattr(self, sock_attr)
            setattr(self, sock_attr, None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

        thread = self._event_thread
        self._event_thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _event_loop(self) -> None:
        """Monitora continuamente o Event Channel (`Probe_Request`, `0x4002` e `0xC101`)."""
        sock = self._event_sock
        if sock is None:
            return

        while not self._stop_event.is_set():
            try:
                pkt_type, payload, raw = read_packet(sock)
            except socket.timeout:
                continue
            except (ConnectionError, OSError, PtpIpError) as exc:
                if not self._stop_event.is_set():
                    self._log(f"Event Channel encerrado: {exc}")
                break

            if pkt_type == PKT_PROBE_REQUEST:
                probe_resp = pack_probe_response()
                if self.verbose or self.probe_mode:
                    self._trace("RX [EVT]", "Probe_Request (keep-alive)", raw)
                    self._trace("TX [EVT]", "Probe_Response (keep-alive)", probe_resp)
                try:
                    with self._event_send_lock:
                        sock.sendall(probe_resp)
                except OSError as exc:
                    if not self._stop_event.is_set():
                        self._log(f"Falha ao responder Probe_Response: {exc}")
                    break
                continue

            if pkt_type == PKT_EVENT:
                try:
                    evt = parse_event_packet(payload)
                except PtpIpError as exc:
                    if self.verbose:
                        self._log(f"Falha ao decodificar pacote Event: {exc}")
                    continue

                if evt.event_code == EVT_OBJECT_ADDED and evt.params:
                    handle = evt.params[0]
                    self.event_queue.put(handle)
                    if self.verbose or self.probe_mode:
                        self._trace(
                            "RX [EVT]",
                            f"Event {describe_event_code(evt.event_code)} | "
                            f"tx={evt.transaction_id} | handle=0x{handle:08X}",
                            raw,
                        )
                elif evt.event_code == EVT_CANON_REQUEST_GET_EVENT:
                    self.canon_event_flag.set()
                    if self.verbose or self.probe_mode:
                        self._log(
                            f"Evento Canon {describe_event_code(evt.event_code)} recebido "
                            "(sinalizando GetEvent 0x9116)."
                        )
                elif self.verbose or self.probe_mode:
                    params_hex = ", ".join(f"0x{p:08X}" for p in evt.params)
                    self._log(
                        f"Evento recebido: {describe_event_code(evt.event_code)} "
                        f"(tx={evt.transaction_id}, params=[{params_hex}])"
                    )
                continue

            if self.verbose or self.probe_mode:
                self._trace(
                    "RX [EVT]",
                    f"Pacote não tratado {describe_packet_type(pkt_type)}",
                    raw,
                )

    def _stream_data_packet(
        self,
        sock: socket.socket,
        length: int,
        pkt_type: int,
        sink: BinaryIO,
        total_expected: int,
        received_so_far: int,
        start_time: float,
        progress_cb: ProgressCallback | None,
    ) -> int:
        """Lê `Data_Packet` (0x0A) ou `End_Data_Packet` (0x0C) direto para `sink` em chunks."""
        if length < 12:
            raise PtpIpError(
                f"Pacote de dados {describe_packet_type(pkt_type)} inválido: "
                f"length={length} (mínimo 12)."
            )
        (tx_id,) = struct.unpack("<I", recv_exact(sock, 4))
        remaining = length - 12
        received = received_so_far
        sample = bytearray() if (self.probe_mode or self.verbose) else None

        while remaining > 0:
            chunk = recv_exact(sock, min(STREAM_CHUNK_SIZE, remaining))
            sink.write(chunk)
            received += len(chunk)
            remaining -= len(chunk)

            if sample is not None and len(sample) < 256:
                sample.extend(chunk[: 256 - len(sample)])

            if progress_cb is not None:
                elapsed = max(time.monotonic() - start_time, 1e-6)
                progress_cb(received, total_expected, elapsed)

        if self.probe_mode or self.verbose:
            preview = struct.pack("<III", length, pkt_type, tx_id)
            if sample is not None:
                preview += bytes(sample)
            self._trace(
                "RX [CMD]",
                f"{describe_packet_type(pkt_type)} | tx={tx_id} | data={length - 12}B",
                preview,
            )

        return received

    def execute_operation(
        self,
        opcode: int,
        params: tuple[int, ...] = (),
        data_phase_info: int = DATA_PHASE_NONE_OR_IN,
        transaction_id: int | None = None,
        data_sink: BinaryIO | None = None,
        progress_cb: ProgressCallback | None = None,
        check_response: bool = True,
    ) -> tuple[OperationResponse, bytes, int]:
        """Envia um `Operation_Request` e processa respostas com ou sem fase de dados."""
        with self._cmd_lock:
            sock = self._cmd_sock
            if sock is None:
                raise PtpIpError("Não conectado à câmera.")

            tx_id = (
                self._next_transaction_id(opcode)
                if transaction_id is None
                else transaction_id
            )
            req_pkt = pack_operation_request(
                opcode=opcode,
                transaction_id=tx_id,
                params=params,
                data_phase_info=data_phase_info,
            )
            params_desc = ", ".join(f"0x{p:08X}" for p in params)
            self._trace(
                "TX [CMD]",
                f"Operation_Request {describe_opcode(opcode)} | "
                f"phase={data_phase_info} | tx={tx_id} | params=[{params_desc}]",
                req_pkt,
            )
            sock.sendall(req_pkt)

            sink: BinaryIO = data_sink if data_sink is not None else io.BytesIO()
            total_expected = 0
            received = 0
            start_time = time.monotonic()

            while True:
                length, pkt_type = read_packet_header(sock)

                if pkt_type == PKT_PROBE_REQUEST:
                    if length > 8:
                        recv_exact(sock, length - 8)
                    sock.sendall(pack_probe_response())
                    continue

                if pkt_type == PKT_START_DATA_PACKET:
                    payload = recv_exact(sock, length - 8)
                    data_tx, total_expected = parse_start_data_packet(payload)
                    self._trace(
                        "RX [CMD]",
                        f"Start_Data_Packet | tx={data_tx} | total={total_expected}B",
                        struct.pack("<II", length, pkt_type) + payload,
                    )
                    continue

                if pkt_type in (PKT_DATA_PACKET, PKT_END_DATA_PACKET):
                    received = self._stream_data_packet(
                        sock=sock,
                        length=length,
                        pkt_type=pkt_type,
                        sink=sink,
                        total_expected=total_expected,
                        received_so_far=received,
                        start_time=start_time,
                        progress_cb=progress_cb,
                    )
                    continue

                if pkt_type == PKT_OPERATION_RESPONSE:
                    payload = recv_exact(sock, length - 8)
                    resp = parse_operation_response(payload)
                    self._trace(
                        "RX [CMD]",
                        f"Operation_Response {describe_response_code(resp.response_code)} | "
                        f"tx={resp.transaction_id}",
                        struct.pack("<II", length, pkt_type) + payload,
                    )
                    break

                payload = recv_exact(sock, length - 8)
                self._trace(
                    "RX [CMD]",
                    f"Inesperado {describe_packet_type(pkt_type)}",
                    struct.pack("<II", length, pkt_type) + payload,
                )
                raise PtpIpError(
                    f"Pacote inesperado durante {describe_opcode(opcode)}: "
                    f"{describe_packet_type(pkt_type)}"
                )

            data_bytes = sink.getvalue() if data_sink is None else b""
            if check_response and resp.response_code != RESP_OK:
                raise PtpResponseError(opcode, resp.response_code)
            return resp, data_bytes, received

    def open_session(self, session_id: int = 1) -> OperationResponse:
        """Abre uma sessão PTP (`OpenSession` 0x1002 com `transaction_id = 0`)."""
        self._session_id = session_id
        resp, _, _ = self.execute_operation(
            OP_OPEN_SESSION,
            params=(session_id,),
            data_phase_info=DATA_PHASE_NONE_OR_IN,
            transaction_id=0,
            check_response=False,
        )
        if resp.response_code in (RESP_OK, RESP_SESSION_ALREADY_OPEN):
            self._session_open = True
            self._transaction_id = 0
            if resp.response_code == RESP_SESSION_ALREADY_OPEN:
                self._log("Sessão PTP já estava aberta na câmera; reutilizando.")
            else:
                self._log(f"Sessão PTP aberta (session_id={session_id}).")
            return resp
        raise PtpResponseError(OP_OPEN_SESSION, resp.response_code)

    def open_canon_smartphone_session(self) -> None:
        """Executa o handshake real do Canon Camera Connect na EOS Rebel T6.

        Sequência:
          1. OpenSession (0x1002, session_id=0x41, tx=0)
          2. Canon_SetRemoteMode (0x9114, param=0x15)
          3. Canon_KeepAlive (0x902F)
          4. Canon_SetEventMode (0x9115, param=2)
          5. Canon_GetEvent (0x9116) para drenar eventos iniciais
        """
        self.open_session(CANON_SESSION_ID)

        resp, _, _ = self.execute_operation(
            OP_CANON_SET_REMOTE_MODE,
            params=(CANON_REMOTE_MODE_SMARTPHONE,),
            check_response=False,
        )
        self._log(
            f"Canon SetRemoteMode(0x{CANON_REMOTE_MODE_SMARTPHONE:02X}): "
            f"{describe_response_code(resp.response_code)}"
        )
        if resp.response_code != RESP_OK:
            raise PtpResponseError(OP_CANON_SET_REMOTE_MODE, resp.response_code)

        self.canon_keep_alive()

        resp, _, _ = self.execute_operation(
            OP_CANON_SET_EVENT_MODE,
            params=(CANON_EVENT_MODE_EXTENDED,),
            check_response=False,
        )
        self._log(
            f"Canon SetEventMode({CANON_EVENT_MODE_EXTENDED}): "
            f"{describe_response_code(resp.response_code)}"
        )
        if resp.response_code != RESP_OK:
            raise PtpResponseError(OP_CANON_SET_EVENT_MODE, resp.response_code)

        self._canon_eos_mode = True
        initial_events = self.canon_get_event()
        if self.verbose:
            self._log(f"Eventos iniciais Canon drenados ({len(initial_events)} bytes).")

    def close_session(self) -> None:
        """Fecha a sessão PTP com segurança (desativa modo estendido Canon se ativo)."""
        if not self._session_open or self._cmd_sock is None:
            return
        try:
            if self._canon_eos_mode:
                for opcode in (OP_CANON_SET_EVENT_MODE, OP_CANON_SET_REMOTE_MODE):
                    try:
                        self.execute_operation(opcode, params=(0,), check_response=False)
                    except Exception:
                        pass
                self._canon_eos_mode = False

            resp, _, _ = self.execute_operation(OP_CLOSE_SESSION, check_response=False)
            if resp.response_code == RESP_OK:
                self._log("Sessão PTP encerrada corretamente (CloseSession).")
            else:
                self._log(
                    f"CloseSession retornou {describe_response_code(resp.response_code)}."
                )
        except Exception as exc:
            self._log(f"Aviso ao enviar CloseSession: {exc}")
        finally:
            self._session_open = False
            self._canon_eos_mode = False

    def canon_keep_alive(self) -> None:
        """Envia `Canon_KeepAlive` (0x902F) para manter a sessão ativa na câmera."""
        self.execute_operation(OP_CANON_KEEP_ALIVE, check_response=False)

    def canon_get_event(self) -> bytes:
        """Drena a fila de eventos proprietários via `Canon_GetEvent` (0x9116)."""
        _, data, _ = self.execute_operation(OP_CANON_GET_EVENT, check_response=False)
        return data

    def canon_get_storage_ids(self) -> list[int]:
        """Obtém os StorageIDs via `Canon_GetStorageIDs` (0x9101), com fallback para 0x1004."""
        try:
            _, data, _ = self.execute_operation(OP_CANON_GET_STORAGE_IDS)
            ids = parse_uint32_array(data)
            if ids:
                return ids
        except PtpResponseError:
            pass
        return self.get_storage_ids()

    def get_device_info(self) -> DeviceInfo:
        """Consulta e decodifica `GetDeviceInfo` (0x1001)."""
        _, data, _ = self.execute_operation(OP_GET_DEVICE_INFO)
        return parse_device_info(data)

    def get_storage_ids(self) -> list[int]:
        """Retorna a lista de `storage_id` disponíveis (`GetStorageIDs` 0x1004)."""
        _, data, _ = self.execute_operation(OP_GET_STORAGE_IDS)
        return parse_uint32_array(data)

    def get_object_handles(
        self,
        storage_id: int,
        object_format: int = OBJ_FORMAT_ALL,
        parent: int = PARENT_ALL_RECURSIVE,
    ) -> list[int]:
        """Executa `GetObjectHandles` (0x1007) para um `storage_id` e `parent`."""
        _, data, _ = self.execute_operation(
            OP_GET_OBJECT_HANDLES,
            params=(storage_id, object_format, parent),
        )
        return parse_uint32_array(data)

    def get_object_info(self, handle: int) -> ObjectInfo:
        """Consulta metadados de um objeto via `GetObjectInfo` padrão (0x1008)."""
        _, data, _ = self.execute_operation(OP_GET_OBJECT_INFO, params=(handle,))
        return parse_object_info(data)

    def get_object_info_ex(
        self,
        storage_id: int,
        parent_handle: int,
        max_size: int = 0x00200000,
    ) -> bytes:
        """Executa `Canon_GetObjectInfoEx` (0x9109) retornando os bytes brutos do dataset."""
        _, data, _ = self.execute_operation(
            OP_CANON_GET_OBJECT_INFO_EX,
            params=(storage_id, parent_handle, max_size),
        )
        return data

    def list_objects_canon(self, storage_id: int) -> list[tuple[int, ObjectInfo]]:
        """Lista recursivamente arquivos no cartão usando `Canon_GetObjectInfoEx` (0x9109)."""
        files: list[tuple[int, ObjectInfo]] = []
        visited_folders: set[int] = set()
        folder_queue: list[int] = [PARENT_ROOT]

        while folder_queue:
            parent = folder_queue.pop(0)
            if parent in visited_folders:
                continue
            visited_folders.add(parent)

            raw = self.get_object_info_ex(storage_id, parent, max_size=0x00200000)
            entries = parse_canon_object_info_ex(raw)
            if self.verbose:
                self._log(
                    f"Canon_GetObjectInfoEx(parent=0x{parent:08X}): {len(entries)} entrada(s)."
                )
            for handle, info in entries:
                if info.is_folder:
                    if handle not in visited_folders:
                        folder_queue.append(handle)
                else:
                    files.append((handle, info))

        return files

    def list_all_object_handles(self, storage_id: int) -> list[int]:
        """Lista handles via `GetObjectHandles` (0x1007), com fallback recursivo da raiz."""
        try:
            handles = self.get_object_handles(
                storage_id,
                object_format=OBJ_FORMAT_ALL,
                parent=PARENT_ALL_RECURSIVE,
            )
            if handles:
                return handles
            self._log(
                f"GetObjectHandles(storage=0x{storage_id:08X}, "
                f"parent=0x{PARENT_ALL_RECURSIVE:08X}) retornou vazio. "
                f"Tentando navegação recursiva a partir da raiz (0x{PARENT_ROOT:08X})."
            )
        except PtpResponseError as exc:
            if exc.response_code != RESP_ACCESS_DENIED:
                raise
            self._log(
                f"GetObjectHandles retornou AccessDenied (0x{RESP_ACCESS_DENIED:04X}). "
                f"Tentando navegação recursiva a partir da raiz (0x{PARENT_ROOT:08X})."
            )

        discovered: list[int] = []
        visited_folders: set[int] = set()
        queue_parents: list[int] = [PARENT_ROOT]

        while queue_parents:
            parent = queue_parents.pop(0)
            if parent in visited_folders:
                continue
            visited_folders.add(parent)

            try:
                children = self.get_object_handles(
                    storage_id,
                    object_format=OBJ_FORMAT_ALL,
                    parent=parent,
                )
            except PtpResponseError as exc:
                if self.verbose:
                    self._log(
                        f"Falha ao listar pasta 0x{parent:08X}: "
                        f"{describe_response_code(exc.response_code)}"
                    )
                continue

            for handle in children:
                try:
                    info = self.get_object_info(handle)
                except PtpResponseError:
                    discovered.append(handle)
                    continue
                if info.object_format == FMT_ASSOCIATION:
                    if handle not in visited_folders:
                        queue_parents.append(handle)
                else:
                    discovered.append(handle)

        return discovered

    def download_object(
        self,
        handle: int,
        dest_path: Path,
        expected_size: int | None = None,
        progress_cb: ProgressCallback | None = None,
        preview_cb: PreviewCallback | None = None,
        display_name: str = "",
    ) -> int:
        """Baixa um objeto via `GetObject` (0x1009) com escrita atômica (`.part` -> final)."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = dest_path.with_name(f"{dest_path.name}.part")
        try:
            with part_path.open("wb") as fh:
                sink: BinaryIO = (
                    _PreviewSniffingSink(fh, display_name or dest_path.name, preview_cb)  # type: ignore[assignment]
                    if preview_cb is not None
                    else fh
                )
                _, _, received = self.execute_operation(
                    OP_GET_OBJECT,
                    params=(handle,),
                    data_phase_info=DATA_PHASE_NONE_OR_IN,
                    data_sink=sink,
                    progress_cb=progress_cb,
                )
                sink.flush()
                os.fsync(fh.fileno())

            if expected_size is not None and expected_size > 0 and received != expected_size:
                raise PtpIpError(
                    f"Transferência incompleta para '{dest_path.name}': "
                    f"recebido {received} bytes, esperado {expected_size} bytes."
                )

            os.replace(part_path, dest_path)
            return received
        except Exception:
            if part_path.exists():
                try:
                    part_path.unlink()
                except OSError:
                    pass
            raise

    def download_object_canon(
        self,
        handle: int,
        dest_path: Path,
        expected_size: int,
        chunk_size: int = CANON_CHUNK_SIZE,
        progress_cb: ProgressCallback | None = None,
        preview_cb: PreviewCallback | None = None,
        display_name: str = "",
    ) -> int:
        """Baixa um arquivo em chunks via `Canon_GetPartialObjectEx` (0x912C) com escrita atômica."""
        if expected_size <= 0:
            raise PtpIpError(
                f"Tamanho inválido ({expected_size}) para download Canon de '{dest_path.name}'."
            )

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = dest_path.with_name(f"{dest_path.name}.part")
        offset = 0
        chunks_since_keepalive = 0
        start_time = time.monotonic()

        try:
            with part_path.open("wb") as fh:
                sink: BinaryIO = (
                    _PreviewSniffingSink(fh, display_name or dest_path.name, preview_cb)  # type: ignore[assignment]
                    if preview_cb is not None
                    else fh
                )
                while offset < expected_size:
                    to_read = min(chunk_size, expected_size - offset)
                    offset_lo = offset & 0xFFFFFFFF
                    offset_hi = (offset >> 32) & 0xFFFFFFFF

                    def _chunk_progress(
                        rec: int, _tot: int, _el: float, _base: int = offset
                    ) -> None:
                        if progress_cb is not None:
                            elapsed = max(time.monotonic() - start_time, 1e-6)
                            progress_cb(_base + rec, expected_size, elapsed)

                    _, _, received = self.execute_operation(
                        OP_CANON_GET_PARTIAL_OBJECT_EX,
                        params=(handle, offset_lo, to_read, offset_hi),
                        data_sink=sink,
                        progress_cb=_chunk_progress if progress_cb is not None else None,
                    )
                    if received == 0:
                        raise PtpIpError(
                            f"Chunk vazio recebido em offset={offset} para '{dest_path.name}'."
                        )
                    offset += received
                    chunks_since_keepalive += 1

                    if offset < expected_size and chunks_since_keepalive >= 2:
                        self.canon_keep_alive()
                        chunks_since_keepalive = 0

                sink.flush()
                os.fsync(fh.fileno())

            if offset != expected_size:
                raise PtpIpError(
                    f"Transferência incompleta para '{dest_path.name}': "
                    f"recebido {offset} bytes, esperado {expected_size} bytes."
                )

            os.replace(part_path, dest_path)
            return offset
        except Exception:
            if part_path.exists():
                try:
                    part_path.unlink()
                except OSError:
                    pass
            raise

    def process_object(
        self,
        handle: int,
        info: ObjectInfo,
        out_dir: Path,
        include_all: bool,
        skip_existing: bool,
        dry_run: bool,
        progress_cb: ProgressCallback | None,
        seen_handles: set[int],
        group_by_date: bool = True,
        preview_cb: PreviewCallback | None = None,
    ) -> bool:
        """Filtra e baixa (ou simula) um arquivo, marcando seu handle como visto."""
        seen_handles.add(handle)
        if not should_download(info, include_all=include_all):
            if self.verbose:
                self._log(
                    f"Ignorado pelo filtro: {info.filename or f'handle=0x{handle:08X}'} "
                    f"(formato=0x{info.object_format:04X})"
                )
            return False

        dest_path = build_dest_path(out_dir, info, group_by_date=group_by_date)
        try:
            display_name = dest_path.relative_to(out_dir).as_posix()
        except ValueError:
            display_name = dest_path.name
        size_mb = info.object_compressed_size / (1024 * 1024)

        if skip_existing and is_already_downloaded(
            dest_path,
            info.object_compressed_size,
            capture_date=info.capture_date,
        ):
            self._log(f"Pulando (já existe e metadados conferem, {size_mb:.2f} MB): {display_name}")
            return False

        if dry_run:
            self._log(
                f"[dry-run] Baixaria {display_name} ({size_mb:.2f} MB, data={info.capture_date or 'N/D'})"
            )
            return True

        self._log(f"Baixando {display_name} ({size_mb:.2f} MB)...")
        t0 = time.monotonic()
        if self.canon_smartphone_mode:
            received = self.download_object_canon(
                handle=handle,
                dest_path=dest_path,
                expected_size=info.object_compressed_size,
                progress_cb=progress_cb,
                preview_cb=preview_cb,
                display_name=display_name,
            )
        else:
            received = self.download_object(
                handle=handle,
                dest_path=dest_path,
                expected_size=info.object_compressed_size or None,
                progress_cb=progress_cb,
                preview_cb=preview_cb,
                display_name=display_name,
            )
        _apply_capture_mtime(dest_path, info.capture_date)
        elapsed = max(time.monotonic() - t0, 1e-6)
        speed = (received / (1024 * 1024)) / elapsed
        self._log(
            f"Concluído: {display_name} ({received / (1024 * 1024):.2f} MB em {elapsed:.1f}s — {speed:.2f} MB/s)"
        )
        return True

    def _process_standard_handle(
        self,
        handle: int,
        out_dir: Path,
        include_all: bool,
        skip_existing: bool,
        dry_run: bool,
        progress_cb: ProgressCallback | None,
        seen_handles: set[int],
        group_by_date: bool = True,
        preview_cb: PreviewCallback | None = None,
    ) -> bool:
        """Consulta `GetObjectInfo` (0x1008) e processa um handle no modo PTP padrão."""
        seen_handles.add(handle)
        try:
            info = self.get_object_info(handle)
        except PtpResponseError as exc:
            self._log(
                f"Ignorando handle 0x{handle:08X}: {describe_response_code(exc.response_code)}"
            )
            return False
        return self.process_object(
            handle=handle,
            info=info,
            out_dir=out_dir,
            include_all=include_all,
            skip_existing=skip_existing,
            dry_run=dry_run,
            progress_cb=progress_cb,
            seen_handles=seen_handles,
            group_by_date=group_by_date,
            preview_cb=preview_cb,
        )

    def _get_active_storages(self) -> list[int]:
        if self.canon_smartphone_mode:
            return self.canon_get_storage_ids()
        return self.get_storage_ids()

    def run_probe(self) -> None:
        """Executa diagnóstico completo com hex dumps dos pacotes trocados."""
        prev_probe = self.probe_mode
        self.probe_mode = True
        try:
            self.connect()
            try:
                if self.canon_smartphone_mode:
                    self.open_canon_smartphone_session()
                else:
                    self.open_session(1)

                dev = self.get_device_info()
                self._log(
                    f"Dispositivo: {dev.manufacturer} {dev.model} | "
                    f"Firmware: {dev.device_version} | Serial: {dev.serial_number}"
                )
                storages = self._get_active_storages()
                self._log(
                    "StorageIDs encontrados: "
                    + (", ".join(f"0x{sid:08X}" for sid in storages) if storages else "(nenhum)")
                )
                if self.canon_smartphone_mode and storages:
                    entries = self.list_objects_canon(storages[0])
                    self._log(
                        f"Arquivos encontrados via Canon_GetObjectInfoEx (0x9109): {len(entries)}"
                    )
                    for handle, info in entries:
                        size_mb = info.object_compressed_size / (1024 * 1024)
                        self._log(
                            f"  - {info.filename} | handle=0x{handle:08X} | "
                            f"format=0x{info.object_format:04X} | {size_mb:.2f} MB | "
                            f"data={info.capture_date or 'N/D'}"
                        )
            finally:
                self.close_session()
        finally:
            self.disconnect()
            self.probe_mode = prev_probe

    def download_batch(
        self,
        out_dir: Path,
        include_all: bool = False,
        skip_existing: bool = True,
        dry_run: bool = False,
        progress_cb: ProgressCallback | None = None,
        group_by_date: bool = True,
        stop_event: threading.Event | None = None,
        preview_cb: PreviewCallback | None = None,
    ) -> int:
        """Baixa (ou simula) todos os arquivos elegíveis presentes no cartão."""
        storages = self._get_active_storages()
        if not storages:
            self._log("Nenhum cartão de memória (StorageID) disponível.")
            return 0

        out_dir.mkdir(parents=True, exist_ok=True)
        seen_handles: set[int] = set()
        downloaded = 0

        for storage_id in storages:
            if stop_event is not None and stop_event.is_set():
                break
            if self.canon_smartphone_mode:
                entries = self.list_objects_canon(storage_id)
                self._log(
                    f"Storage 0x{storage_id:08X}: {len(entries)} arquivo(s) encontrado(s)."
                )
                for handle, info in entries:
                    if stop_event is not None and stop_event.is_set():
                        break
                    if handle in seen_handles:
                        continue
                    if self.process_object(
                        handle=handle,
                        info=info,
                        out_dir=out_dir,
                        include_all=include_all,
                        skip_existing=skip_existing,
                        dry_run=dry_run,
                        progress_cb=progress_cb,
                        seen_handles=seen_handles,
                        group_by_date=group_by_date,
                        preview_cb=preview_cb,
                    ):
                        downloaded += 1
            else:
                handles = self.list_all_object_handles(storage_id)
                self._log(
                    f"Storage 0x{storage_id:08X}: {len(handles)} objeto(s) encontrado(s)."
                )
                for handle in handles:
                    if stop_event is not None and stop_event.is_set():
                        break
                    if handle in seen_handles:
                        continue
                    if self._process_standard_handle(
                        handle=handle,
                        out_dir=out_dir,
                        include_all=include_all,
                        skip_existing=skip_existing,
                        dry_run=dry_run,
                        progress_cb=progress_cb,
                        seen_handles=seen_handles,
                        group_by_date=group_by_date,
                        preview_cb=preview_cb,
                    ):
                        downloaded += 1

        return downloaded
