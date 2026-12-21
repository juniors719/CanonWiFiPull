"""Camada binária do protocolo PTP/IP (Little-Endian) e datasets ISO 15740.

Compatível com câmeras Canon EOS via Wi-Fi (ex.: EOS Rebel T6 / 1300D).
Usa exclusivamente a biblioteca padrão do Python 3.11+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import socket
import struct
from typing import Sequence

# Configuração de rede e versão padrão do protocolo PTP/IP
DEFAULT_IP: str = "192.168.1.2"
DEFAULT_PORT: int = 15740
PROTOCOL_VERSION: int = 0x00010000

# Tipos de pacote PTP/IP (campo uint32 logo após length)
PKT_INIT_COMMAND_REQUEST: int = 0x00000001
PKT_INIT_COMMAND_ACK: int = 0x00000002
PKT_INIT_EVENT_REQUEST: int = 0x00000003
PKT_INIT_EVENT_ACK: int = 0x00000004
PKT_INIT_FAIL: int = 0x00000005
PKT_OPERATION_REQUEST: int = 0x00000006
PKT_OPERATION_RESPONSE: int = 0x00000007
PKT_EVENT: int = 0x00000008
PKT_START_DATA_PACKET: int = 0x00000009
PKT_DATA_PACKET: int = 0x0000000A
PKT_CANCEL: int = 0x0000000B
PKT_END_DATA_PACKET: int = 0x0000000C
PKT_PROBE_REQUEST: int = 0x0000000D
PKT_PROBE_RESPONSE: int = 0x0000000E

PACKET_TYPE_NAMES: dict[int, str] = {
    PKT_INIT_COMMAND_REQUEST: "Init_Command_Request",
    PKT_INIT_COMMAND_ACK: "Init_Command_Ack",
    PKT_INIT_EVENT_REQUEST: "Init_Event_Request",
    PKT_INIT_EVENT_ACK: "Init_Event_Ack",
    PKT_INIT_FAIL: "Init_Fail",
    PKT_OPERATION_REQUEST: "Operation_Request",
    PKT_OPERATION_RESPONSE: "Operation_Response",
    PKT_EVENT: "Event",
    PKT_START_DATA_PACKET: "Start_Data_Packet",
    PKT_DATA_PACKET: "Data_Packet",
    PKT_CANCEL: "Cancel",
    PKT_END_DATA_PACKET: "End_Data_Packet",
    PKT_PROBE_REQUEST: "Probe_Request",
    PKT_PROBE_RESPONSE: "Probe_Response",
}

# Informação de fase de dados em Operation_Request
DATA_PHASE_NONE_OR_IN: int = 1  # No Data ou Data-In (câmera -> PC)
DATA_PHASE_OUT: int = 2  # Data-Out (PC -> câmera)

# Códigos de motivo de Init_Fail (0x00000005)
INIT_FAIL_REJECTED: int = 0x00000001
INIT_FAIL_BUSY: int = 0x00000002
INIT_FAIL_UNSPECIFIED: int = 0x00000003

# Opcodes PTP padrão e estendidos Canon
CANON_SESSION_ID: int = 0x00000041
CANON_REMOTE_MODE_SMARTPHONE: int = 0x00000015
CANON_EVENT_MODE_EXTENDED: int = 0x00000002

OP_GET_DEVICE_INFO: int = 0x1001
OP_OPEN_SESSION: int = 0x1002
OP_CLOSE_SESSION: int = 0x1003
OP_GET_STORAGE_IDS: int = 0x1004
OP_GET_STORAGE_INFO: int = 0x1005
OP_GET_NUM_OBJECTS: int = 0x1006
OP_GET_OBJECT_HANDLES: int = 0x1007
OP_GET_OBJECT_INFO: int = 0x1008
OP_GET_OBJECT: int = 0x1009
OP_GET_PARTIAL_OBJECT: int = 0x101B
OP_CANON_KEEP_ALIVE: int = 0x902F
OP_CANON_GET_STORAGE_IDS: int = 0x9101
OP_CANON_GET_STORAGE_INFO: int = 0x9102
OP_CANON_GET_OBJECT_INFO: int = 0x9103
OP_CANON_GET_OBJECT: int = 0x9104
OP_CANON_GET_OBJECT_INFO_EX: int = 0x9109
OP_CANON_SET_REMOTE_MODE: int = 0x9114
OP_CANON_SET_EVENT_MODE: int = 0x9115
OP_CANON_GET_EVENT: int = 0x9116
OP_CANON_GET_PARTIAL_OBJECT_EX: int = 0x912C

OPCODE_NAMES: dict[int, str] = {
    OP_GET_DEVICE_INFO: "GetDeviceInfo",
    OP_OPEN_SESSION: "OpenSession",
    OP_CLOSE_SESSION: "CloseSession",
    OP_GET_STORAGE_IDS: "GetStorageIDs",
    OP_GET_STORAGE_INFO: "GetStorageInfo",
    OP_GET_NUM_OBJECTS: "GetNumObjects",
    OP_GET_OBJECT_HANDLES: "GetObjectHandles",
    OP_GET_OBJECT_INFO: "GetObjectInfo",
    OP_GET_OBJECT: "GetObject",
    OP_GET_PARTIAL_OBJECT: "GetPartialObject",
    OP_CANON_KEEP_ALIVE: "Canon_KeepAlive",
    OP_CANON_GET_STORAGE_IDS: "Canon_GetStorageIDs",
    OP_CANON_GET_STORAGE_INFO: "Canon_GetStorageInfo",
    OP_CANON_GET_OBJECT_INFO: "Canon_GetObjectInfo",
    OP_CANON_GET_OBJECT: "Canon_GetObject",
    OP_CANON_GET_OBJECT_INFO_EX: "Canon_GetObjectInfoEx",
    OP_CANON_SET_REMOTE_MODE: "Canon_SetRemoteMode",
    OP_CANON_SET_EVENT_MODE: "Canon_SetEventMode",
    OP_CANON_GET_EVENT: "Canon_GetEvent",
    OP_CANON_GET_PARTIAL_OBJECT_EX: "Canon_GetPartialObjectEx",
}

# Códigos de evento PTP
EVT_OBJECT_ADDED: int = 0x4002
EVT_OBJECT_REMOVED: int = 0x4003
EVT_STORE_ADDED: int = 0x4004
EVT_STORE_REMOVED: int = 0x4005
EVT_CAPTURE_COMPLETE: int = 0x400D
EVT_CANON_REQUEST_GET_EVENT: int = 0xC101

EVENT_CODE_NAMES: dict[int, str] = {
    EVT_OBJECT_ADDED: "ObjectAdded",
    EVT_OBJECT_REMOVED: "ObjectRemoved",
    EVT_STORE_ADDED: "StoreAdded",
    EVT_STORE_REMOVED: "StoreRemoved",
    EVT_CAPTURE_COMPLETE: "CaptureComplete",
    EVT_CANON_REQUEST_GET_EVENT: "Canon_RequestGetEvent",
}

# Códigos de resposta PTP
RESP_OK: int = 0x2001
RESP_GENERAL_ERROR: int = 0x2002
RESP_SESSION_NOT_OPEN: int = 0x2003
RESP_INVALID_TRANSACTION_ID: int = 0x2004
RESP_OPERATION_NOT_SUPPORTED: int = 0x2005
RESP_PARAMETER_NOT_SUPPORTED: int = 0x2006
RESP_INCOMPLETE_TRANSFER: int = 0x2007
RESP_INVALID_STORAGE_ID: int = 0x2008
RESP_INVALID_OBJECT_HANDLE: int = 0x2009
RESP_ACCESS_DENIED: int = 0x200F
RESP_STORE_NOT_AVAILABLE: int = 0x2013
RESP_DEVICE_BUSY: int = 0x2019
RESP_SESSION_ALREADY_OPEN: int = 0x201E

RESPONSE_CODE_NAMES: dict[int, str] = {
    RESP_OK: "OK",
    RESP_GENERAL_ERROR: "GeneralError",
    RESP_SESSION_NOT_OPEN: "SessionNotOpen",
    RESP_INVALID_TRANSACTION_ID: "InvalidTransactionID",
    RESP_OPERATION_NOT_SUPPORTED: "OperationNotSupported",
    RESP_PARAMETER_NOT_SUPPORTED: "ParameterNotSupported",
    RESP_INCOMPLETE_TRANSFER: "IncompleteTransfer",
    RESP_INVALID_STORAGE_ID: "InvalidStorageID",
    RESP_INVALID_OBJECT_HANDLE: "InvalidObjectHandle",
    RESP_ACCESS_DENIED: "AccessDenied",
    RESP_STORE_NOT_AVAILABLE: "StoreNotAvailable",
    RESP_DEVICE_BUSY: "DeviceBusy",
    RESP_SESSION_ALREADY_OPEN: "SessionAlreadyOpen",
}

# Formatos de objeto PTP
FMT_ASSOCIATION: int = 0x3001  # Pasta / diretório
FMT_EXIF_JPEG: int = 0x3801
FMT_CANON_CR2: int = 0xB103

# Constantes de consulta de objetos (ISO 15740)
OBJ_FORMAT_ALL: int = 0x00000000
PARENT_ALL_RECURSIVE: int = 0x00000000  # 0x00000000 = todos os objetos (sem filtro de pasta pai)
PARENT_ROOT: int = 0xFFFFFFFF  # 0xFFFFFFFF = apenas objetos na raiz do storage

# Cabeçalho fixo do dataset ObjectInfo (ISO 15740): 52 bytes Little-Endian
# StorageID(I), ObjectFormat(H), ProtectionStatus(H), ObjectCompressedSize(I),
# ThumbFormat(H), ThumbCompressedSize(I), ThumbPixWidth(I), ThumbPixHeight(I),
# ImagePixWidth(I), ImagePixHeight(I), ImageBitDepth(I), ParentObject(I),
# AssociationType(H), AssociationDesc(I), SequenceNumber(I)
_OBJECT_INFO_HEADER = struct.Struct("<IHHIHIIIIIIIHII")


class PtpIpError(Exception):
    """Erro base de comunicação ou parsing do protocolo PTP/IP."""


class InitFailError(PtpIpError):
    """Erro levantado quando a câmera responde Init_Fail (0x00000005)."""

    def __init__(self, reason: int) -> None:
        self.reason = reason
        super().__init__(describe_init_fail(reason))


class PtpResponseError(PtpIpError):
    """Erro levantado quando uma operação PTP retorna response_code != OK."""

    def __init__(self, opcode: int, response_code: int, message: str | None = None) -> None:
        self.opcode = opcode
        self.response_code = response_code
        detail = message or (
            f"Operação {describe_opcode(opcode)} falhou com "
            f"{describe_response_code(response_code)}"
        )
        super().__init__(detail)


@dataclass(slots=True)
class InitCommandAck:
    """Payload decodificado de Init_Command_Ack (0x00000002)."""

    connection_number: int
    camera_guid: bytes
    camera_name: str
    protocol_version: int = PROTOCOL_VERSION


@dataclass(slots=True)
class OperationResponse:
    """Payload decodificado de Operation_Response (0x00000007)."""

    response_code: int
    transaction_id: int
    params: tuple[int, ...] = ()


@dataclass(slots=True)
class PtpEvent:
    """Payload decodificado de Event (0x00000008)."""

    event_code: int
    transaction_id: int
    params: tuple[int, ...] = ()


@dataclass(slots=True)
class DeviceInfo:
    """Dataset DeviceInfo retornado por GetDeviceInfo (0x1001)."""

    standard_version: int
    vendor_extension_id: int
    vendor_extension_version: int
    vendor_extension_desc: str
    functional_mode: int
    operations_supported: list[int] = field(default_factory=list)
    events_supported: list[int] = field(default_factory=list)
    device_properties_supported: list[int] = field(default_factory=list)
    capture_formats: list[int] = field(default_factory=list)
    image_formats: list[int] = field(default_factory=list)
    manufacturer: str = ""
    model: str = ""
    device_version: str = ""
    serial_number: str = ""


@dataclass(slots=True)
class ObjectInfo:
    """Dataset ObjectInfo retornado por GetObjectInfo (0x1008)."""

    storage_id: int
    object_format: int
    protection_status: int
    object_compressed_size: int
    thumb_format: int
    thumb_compressed_size: int
    thumb_pix_width: int
    thumb_pix_height: int
    image_pix_width: int
    image_pix_height: int
    image_bit_depth: int
    parent_object: int
    association_type: int
    association_desc: int
    sequence_number: int
    filename: str
    capture_date: str
    modification_date: str
    keywords: str

    @property
    def is_folder(self) -> bool:
        """Indica se o objeto é uma pasta/associação PTP (0x3001)."""
        return self.object_format == FMT_ASSOCIATION


def describe_init_fail(reason: int) -> str:
    """Retorna diagnóstico claro em português para o código de Init_Fail."""
    if reason == INIT_FAIL_REJECTED:
        return (
            "Init_Fail (0x01 - Rejected): conexão rejeitada ou aguardando "
            "pareamento/confirmação na tela LCD da Canon T6."
        )
    if reason == INIT_FAIL_BUSY:
        return (
            "Init_Fail (0x02 - Busy): câmera ocupada ou com sessão Wi-Fi presa. "
            "Aguarde alguns segundos ou reinicie o Wi-Fi da Canon T6."
        )
    if reason == INIT_FAIL_UNSPECIFIED:
        return (
            "Init_Fail (0x03 - Unspecified): falha não especificada pela câmera. "
            "Verifique se o modo 'Conectar a smartphone' está ativo."
        )
    return f"Init_Fail (0x{reason:02X} - Desconhecido): câmera recusou a conexão."


def describe_packet_type(pkt_type: int) -> str:
    name = PACKET_TYPE_NAMES.get(pkt_type, "Desconhecido")
    return f"0x{pkt_type:08X} ({name})"


def describe_opcode(opcode: int) -> str:
    name = OPCODE_NAMES.get(opcode, "Desconhecido")
    return f"0x{opcode:04X} ({name})"


def describe_response_code(response_code: int) -> str:
    name = RESPONSE_CODE_NAMES.get(response_code, "Desconhecido")
    return f"0x{response_code:04X} ({name})"


def describe_event_code(event_code: int) -> str:
    name = EVENT_CODE_NAMES.get(event_code, "Desconhecido")
    return f"0x{event_code:04X} ({name})"


def format_hex_dump(data: bytes, max_bytes: int = 256, width: int = 16) -> str:
    """Formata bytes em hexadecimal estilo hexdump (offset + hex + ASCII)."""
    if not data:
        return "  (vazio)"
    truncated = len(data) > max_bytes
    view = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {offset:04X}: {hex_part:<{width * 3 - 1}}  {ascii_part}")
    if truncated:
        lines.append(f"  ... ({len(data) - max_bytes} bytes omitidos; total {len(data)} bytes)")
    return "\n".join(lines)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Lê exatamente `n` bytes de um stream TCP ou levanta ConnectionError."""
    if n < 0:
        raise ValueError(f"Quantidade de bytes inválida: {n}")
    if n == 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(
                f"Conexão encerrada pelo peer após {len(buf)} de {n} bytes."
            )
        buf.extend(chunk)
    return bytes(buf)


def read_packet_header(sock: socket.socket) -> tuple[int, int]:
    """Lê o cabeçalho PTP/IP de 8 bytes e retorna `(length, pkt_type)`."""
    header = recv_exact(sock, 8)
    length, pkt_type = struct.unpack("<II", header)
    if length < 8:
        raise PtpIpError(
            f"Tamanho de pacote PTP/IP inválido: {length} (tipo 0x{pkt_type:08X})."
        )
    return length, pkt_type


def read_packet(sock: socket.socket) -> tuple[int, bytes, bytes]:
    """Lê um pacote PTP/IP completo e retorna `(pkt_type, payload, raw_packet)`."""
    header = recv_exact(sock, 8)
    length, pkt_type = struct.unpack("<II", header)
    if length < 8:
        raise PtpIpError(
            f"Tamanho de pacote PTP/IP inválido: {length} (tipo 0x{pkt_type:08X})."
        )
    payload = recv_exact(sock, length - 8)
    return pkt_type, payload, header + payload


def pack_init_command_request(
    guid: bytes,
    friendly_name: str,
    protocol_version: int = PROTOCOL_VERSION,
) -> bytes:
    """Empacota `Init_Command_Request` (0x00000001).

    Layout: [length: u32][type=1: u32][guid: 16B][friendly_name: UTF-16LE + NUL][version: u32]
    """
    if len(guid) != 16:
        raise ValueError(f"GUID deve ter exatamente 16 bytes (recebido {len(guid)}).")
    encoded_name = friendly_name.encode("utf-16le") + b"\x00\x00"
    body = guid + encoded_name + struct.pack("<I", protocol_version)
    total_len = 8 + len(body)
    return struct.pack("<II", total_len, PKT_INIT_COMMAND_REQUEST) + body


def pack_init_event_request(connection_number: int) -> bytes:
    """Empacota `Init_Event_Request` (0x00000003).

    Layout: [12: u32][type=3: u32][connection_number: u32]
    """
    return struct.pack("<III", 12, PKT_INIT_EVENT_REQUEST, connection_number)


def pack_probe_request() -> bytes:
    """Empacota `Probe_Request` (0x0000000D): [8: u32][0x0D: u32]."""
    return struct.pack("<II", 8, PKT_PROBE_REQUEST)


def pack_probe_response() -> bytes:
    """Empacota `Probe_Response` (0x0000000E): [8: u32][0x0E: u32]."""
    return struct.pack("<II", 8, PKT_PROBE_RESPONSE)


def pack_operation_request(
    opcode: int,
    transaction_id: int,
    params: Sequence[int] = (),
    data_phase_info: int = DATA_PHASE_NONE_OR_IN,
) -> bytes:
    """Empacota `Operation_Request` (0x00000006).

    Layout:
      [length: u32][type=6: u32][data_phase_info: u32]
      [opcode: u16][transaction_id: u32][params: 0..5 x u32]
    """
    if len(params) > 5:
        raise ValueError(f"PTP permite no máximo 5 parâmetros (recebido {len(params)}).")
    if data_phase_info not in (DATA_PHASE_NONE_OR_IN, DATA_PHASE_OUT):
        raise ValueError(f"data_phase_info inválido: {data_phase_info} (esperado 1 ou 2).")
    body = struct.pack("<IHI", data_phase_info, opcode & 0xFFFF, transaction_id & 0xFFFFFFFF)
    if params:
        body += struct.pack(f"<{len(params)}I", *(p & 0xFFFFFFFF for p in params))
    total_len = 8 + len(body)
    return struct.pack("<II", total_len, PKT_OPERATION_REQUEST) + body


def parse_init_command_ack(payload: bytes) -> InitCommandAck:
    """Decodifica o payload de `Init_Command_Ack` (0x00000002)."""
    if len(payload) < 20:
        raise PtpIpError(
            f"Payload de Init_Command_Ack muito curto: {len(payload)} bytes (mínimo 20)."
        )
    (connection_number,) = struct.unpack_from("<I", payload, 0)
    camera_guid = payload[4:20]
    rest = payload[20:]

    # Localiza terminador UTF-16LE (\x00\x00) alinhado em 2 bytes
    name_bytes = b""
    version_offset: int | None = None
    for pos in range(0, len(rest) - 1, 2):
        if rest[pos : pos + 2] == b"\x00\x00":
            name_bytes = rest[:pos]
            version_offset = pos + 2
            break
    else:
        # Caso não haja terminador explícito, tenta ler versão nos últimos 4 bytes se couber
        if len(rest) >= 4:
            name_bytes = rest[:-4]
            version_offset = len(rest) - 4
        else:
            name_bytes = rest

    camera_name = name_bytes.decode("utf-16le", errors="replace")
    protocol_version = PROTOCOL_VERSION
    if version_offset is not None and len(rest) - version_offset >= 4:
        (protocol_version,) = struct.unpack_from("<I", rest, version_offset)

    return InitCommandAck(
        connection_number=connection_number,
        camera_guid=camera_guid,
        camera_name=camera_name,
        protocol_version=protocol_version,
    )


def parse_init_fail(payload: bytes) -> int:
    """Decodifica o código `reason` (uint32) de `Init_Fail` (0x00000005)."""
    if len(payload) < 4:
        raise PtpIpError(
            f"Payload de Init_Fail muito curto: {len(payload)} bytes (mínimo 4)."
        )
    (reason,) = struct.unpack_from("<I", payload, 0)
    return reason


def parse_operation_response(payload: bytes) -> OperationResponse:
    """Decodifica o payload de `Operation_Response` (0x00000007)."""
    if len(payload) < 6:
        raise PtpIpError(
            f"Payload de Operation_Response muito curto: {len(payload)} bytes (mínimo 6)."
        )
    response_code, transaction_id = struct.unpack_from("<HI", payload, 0)
    params_bytes = payload[6:]
    param_count = len(params_bytes) // 4
    params = (
        struct.unpack_from(f"<{param_count}I", params_bytes, 0)
        if param_count > 0
        else ()
    )
    return OperationResponse(
        response_code=response_code,
        transaction_id=transaction_id,
        params=params,
    )


def parse_event_packet(payload: bytes) -> PtpEvent:
    """Decodifica o payload de `Event` (0x00000008).

    Layout após header: [event_code: u16][transaction_id: u32][params: 0..3 x u32]
    """
    if len(payload) < 6:
        raise PtpIpError(
            f"Payload de Event muito curto: {len(payload)} bytes (mínimo 6)."
        )
    event_code, transaction_id = struct.unpack_from("<HI", payload, 0)
    params_bytes = payload[6:]
    param_count = len(params_bytes) // 4
    params = (
        struct.unpack_from(f"<{param_count}I", params_bytes, 0)
        if param_count > 0
        else ()
    )
    return PtpEvent(
        event_code=event_code,
        transaction_id=transaction_id,
        params=params,
    )


def parse_start_data_packet(payload: bytes) -> tuple[int, int]:
    """Decodifica `Start_Data_Packet` (0x00000009): `(transaction_id, total_data_length)`."""
    if len(payload) < 12:
        raise PtpIpError(
            f"Payload de Start_Data_Packet muito curto: {len(payload)} bytes (mínimo 12)."
        )
    transaction_id, total_data_length = struct.unpack_from("<IQ", payload, 0)
    return transaction_id, total_data_length


def _read_ptp_string(data: bytes, offset: int) -> tuple[str, int]:
    """Lê uma string PTP (num_chars: uint8 + UTF-16LE incluindo NUL)."""
    if offset >= len(data):
        return "", offset
    num_chars = data[offset]
    offset += 1
    if num_chars == 0:
        return "", offset
    byte_len = num_chars * 2
    end = offset + byte_len
    if end > len(data):
        raise PtpIpError(
            f"String PTP truncada no offset {offset} (esperado {byte_len} bytes, "
            f"disponível {len(data) - offset})."
        )
    raw = data[offset:end]
    # Remove terminador NUL final se presente
    text = raw.decode("utf-16le", errors="replace").rstrip("\x00")
    return text, end


def _read_uint16_array(data: bytes, offset: int) -> tuple[list[int], int]:
    """Lê um array PTP de uint16 (count: uint32 + count x uint16)."""
    if offset + 4 > len(data):
        raise PtpIpError(f"Array uint16 truncado no offset {offset}.")
    (count,) = struct.unpack_from("<I", data, offset)
    offset += 4
    byte_len = count * 2
    if offset + byte_len > len(data):
        raise PtpIpError(f"Dados de array uint16 truncados no offset {offset}.")
    values = list(struct.unpack_from(f"<{count}H", data, offset)) if count else []
    return values, offset + byte_len


def parse_uint32_array(data: bytes) -> list[int]:
    """Lê um array PTP de uint32 (count: uint32 + count x uint32)."""
    if len(data) < 4:
        raise PtpIpError(f"Array uint32 muito curto: {len(data)} bytes (mínimo 4).")
    (count,) = struct.unpack_from("<I", data, 0)
    expected = 4 + count * 4
    if len(data) < expected:
        raise PtpIpError(
            f"Array uint32 truncado: esperado {expected} bytes, recebido {len(data)}."
        )
    return list(struct.unpack_from(f"<{count}I", data, 4)) if count else []


def parse_device_info(data: bytes) -> DeviceInfo:
    """Decodifica o dataset `DeviceInfo` retornado por `GetDeviceInfo` (0x1001)."""
    if len(data) < 8:
        raise PtpIpError(f"DeviceInfo muito curto: {len(data)} bytes.")
    std_ver, vendor_ext_id, vendor_ext_ver = struct.unpack_from("<HIH", data, 0)
    offset = 8
    vendor_ext_desc, offset = _read_ptp_string(data, offset)
    if offset + 2 > len(data):
        raise PtpIpError("DeviceInfo truncado antes de FunctionalMode.")
    (functional_mode,) = struct.unpack_from("<H", data, offset)
    offset += 2
    ops_supported, offset = _read_uint16_array(data, offset)
    events_supported, offset = _read_uint16_array(data, offset)
    props_supported, offset = _read_uint16_array(data, offset)
    capture_formats, offset = _read_uint16_array(data, offset)
    image_formats, offset = _read_uint16_array(data, offset)
    manufacturer, offset = _read_ptp_string(data, offset)
    model, offset = _read_ptp_string(data, offset)
    device_version, offset = _read_ptp_string(data, offset)
    serial_number, offset = _read_ptp_string(data, offset)

    return DeviceInfo(
        standard_version=std_ver,
        vendor_extension_id=vendor_ext_id,
        vendor_extension_version=vendor_ext_ver,
        vendor_extension_desc=vendor_ext_desc,
        functional_mode=functional_mode,
        operations_supported=ops_supported,
        events_supported=events_supported,
        device_properties_supported=props_supported,
        capture_formats=capture_formats,
        image_formats=image_formats,
        manufacturer=manufacturer,
        model=model,
        device_version=device_version,
        serial_number=serial_number,
    )


def parse_object_info(data: bytes) -> ObjectInfo:
    """Decodifica o dataset `ObjectInfo` retornado por `GetObjectInfo` (0x1008)."""
    if len(data) < _OBJECT_INFO_HEADER.size:
        raise PtpIpError(
            f"ObjectInfo muito curto: {len(data)} bytes "
            f"(mínimo {_OBJECT_INFO_HEADER.size})."
        )
    fields = _OBJECT_INFO_HEADER.unpack_from(data, 0)
    offset = _OBJECT_INFO_HEADER.size
    filename, offset = _read_ptp_string(data, offset)
    capture_date, offset = _read_ptp_string(data, offset)
    modification_date, offset = _read_ptp_string(data, offset)
    keywords, offset = _read_ptp_string(data, offset)

    return ObjectInfo(
        storage_id=fields[0],
        object_format=fields[1],
        protection_status=fields[2],
        object_compressed_size=fields[3],
        thumb_format=fields[4],
        thumb_compressed_size=fields[5],
        thumb_pix_width=fields[6],
        thumb_pix_height=fields[7],
        image_pix_width=fields[8],
        image_pix_height=fields[9],
        image_bit_depth=fields[10],
        parent_object=fields[11],
        association_type=fields[12],
        association_desc=fields[13],
        sequence_number=fields[14],
        filename=filename,
        capture_date=capture_date,
        modification_date=modification_date,
        keywords=keywords,
    )


def parse_canon_object_info_ex(data: bytes) -> list[tuple[int, ObjectInfo]]:
    """Decodifica a lista de entradas retornada por `Canon_GetObjectInfoEx` (0x9109).

    Formato observado na Canon EOS Rebel T6:
      [count: u32] seguido de `count` registros (normalmente 56 bytes / 0x38):
        +0x00 entry_size: u32
        +0x04 handle: u32
        +0x08 storage_id: u32
        +0x0C obj_format: u16
        +0x0E protection: u16
        +0x10 _unk1: u32
        +0x14 _attrs: u32
        +0x18 obj_size: u32
        +0x1C parent_handle: u32
        +0x20 _group: u32
        +0x24 filename: 16 bytes ASCII NUL-padded
        +0x34 timestamp: u32 (Unix epoch)
    """
    if len(data) < 4:
        return []
    (count,) = struct.unpack_from("<I", data, 0)
    offset = 4
    entries: list[tuple[int, ObjectInfo]] = []

    for _ in range(count):
        if offset + 56 > len(data):
            break
        (entry_size,) = struct.unpack_from("<I", data, offset)
        if entry_size < 56 or offset + entry_size > len(data):
            break
        (
            handle,
            storage_id,
            obj_format,
            protection,
            _unk1,
            _attrs,
            obj_size,
            parent_handle,
            _group,
        ) = struct.unpack_from("<IIHHIIIII", data, offset + 4)
        raw_name = data[offset + 36 : offset + 52]
        filename = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        (ts,) = struct.unpack_from("<I", data, offset + 52)
        if ts > 0:
            capture_date = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y%m%dT%H%M%S")
        else:
            capture_date = ""

        info = ObjectInfo(
            storage_id=storage_id,
            object_format=obj_format,
            protection_status=protection,
            object_compressed_size=obj_size,
            thumb_format=0,
            thumb_compressed_size=0,
            thumb_pix_width=0,
            thumb_pix_height=0,
            image_pix_width=0,
            image_pix_height=0,
            image_bit_depth=0,
            parent_object=parent_handle,
            association_type=1 if obj_format == FMT_ASSOCIATION else 0,
            association_desc=0,
            sequence_number=0,
            filename=filename,
            capture_date=capture_date,
            modification_date=capture_date,
            keywords="",
        )
        entries.append((handle, info))
        offset += entry_size

    return entries
