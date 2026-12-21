"""CanonWiFiPull — Cliente PTP/IP em Python puro para Canon EOS Rebel T6 / 1300D."""

from .client import (
    DEFAULT_GUID_FILE,
    CanonPtpIpClient,
    build_dest_path,
    is_already_downloaded,
    load_or_create_guid,
    parse_capture_datetime,
    should_download,
)
from .config import (
    DEFAULT_CONFIG_FILE,
    AppConfig,
    extract_camera_mac_from_guid,
    load_config,
    save_config,
)
from .discovery import DiscoveredCamera, discover_camera
from .protocol import (
    DEFAULT_IP,
    DEFAULT_PORT,
    DeviceInfo,
    InitCommandAck,
    InitFailError,
    ObjectInfo,
    OperationResponse,
    PtpEvent,
    PtpIpError,
    PtpResponseError,
)

__all__ = [
    "AppConfig",
    "CanonPtpIpClient",
    "DEFAULT_CONFIG_FILE",
    "DEFAULT_GUID_FILE",
    "DEFAULT_IP",
    "DEFAULT_PORT",
    "DeviceInfo",
    "DiscoveredCamera",
    "InitCommandAck",
    "InitFailError",
    "ObjectInfo",
    "OperationResponse",
    "PtpEvent",
    "PtpIpError",
    "PtpResponseError",
    "build_dest_path",
    "discover_camera",
    "extract_camera_mac_from_guid",
    "is_already_downloaded",
    "load_config",
    "load_or_create_guid",
    "parse_capture_datetime",
    "save_config",
    "should_download",
]
