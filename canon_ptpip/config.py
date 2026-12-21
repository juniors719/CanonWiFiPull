"""Persistência de configuração e perfil local do CanonWiFiPull."""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
import json
import os
from pathlib import Path
import sys

from .protocol import DEFAULT_IP, DEFAULT_PORT

APP_DIR_NAME: str = "CanonWiFiPull"
DEFAULT_CONFIG_FILE: Path = Path(".canonwifipull_config.json")
DEFAULT_FRIENDLY_NAME: str = "CanonWiFiPull"


def get_user_config_dir() -> Path:
    """Retorna o diretório persistente de configuração do usuário no SO atual."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / APP_DIR_NAME
        return Path.home() / "AppData" / "Roaming" / APP_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else Path.home() / ".config") / APP_DIR_NAME


def get_default_config_path() -> Path:
    """Retorna o caminho padrão do perfil salvo (`%APPDATA%\\CanonWiFiPull\\config.json`)."""
    return get_user_config_dir() / "config.json"


def get_default_guid_path() -> Path:
    """Retorna o caminho padrão do GUID persistente (`%APPDATA%\\CanonWiFiPull\\guid.json`)."""
    return get_user_config_dir() / "guid.json"


def migrate_legacy_file_if_needed(
    target: Path,
    legacy_candidates: tuple[Path, ...],
) -> Path:
    """Copia atomicamente o primeiro arquivo legado encontrado caso `target` ainda não exista."""
    if target.exists():
        return target
    for candidate in legacy_candidates:
        try:
            if not candidate.is_file() or candidate.resolve() == target.resolve():
                continue
            data = candidate.read_bytes()
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_name(f"{target.name}.tmp")
            tmp_path.write_bytes(data)
            os.replace(tmp_path, target)
            break
        except OSError:
            continue
    return target


@dataclass(slots=True)
class AppConfig:
    """Preferências salvas localmente para facilitar conexões futuras."""

    ip: str = DEFAULT_IP
    port: int = DEFAULT_PORT
    guid: str = ""
    friendly_name: str = DEFAULT_FRIENDLY_NAME
    out_dir: str = "./downloads"
    include_all: bool = False
    group_by_date: bool = True
    skip_existing: bool = True
    standard_ptp: bool = False
    camera_name: str = ""
    camera_mac: str = ""
    show_welcome_guide: bool = True


def extract_camera_mac_from_guid(camera_guid: bytes) -> str:
    """Extrai o endereço MAC dos últimos 6 bytes do `camera_guid` Canon (ex.: aa:bb:cc:dd:ee:ff)."""
    if len(camera_guid) != 16:
        return ""
    mac_bytes = camera_guid[-6:]
    if mac_bytes == b"\x00" * 6:
        return ""
    return ":".join(f"{b:02x}" for b in mac_bytes)


def load_config(path: Path = DEFAULT_CONFIG_FILE) -> AppConfig:
    """Carrega o perfil local JSON; retorna valores padrão se ausente ou inválido."""
    if not path.exists():
        return AppConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return AppConfig()
    if not isinstance(raw, dict):
        return AppConfig()

    allowed = {f.name for f in fields(AppConfig)}
    filtered = {k: v for k, v in raw.items() if k in allowed}
    cfg = AppConfig()
    for key, value in filtered.items():
        if key == "port":
            try:
                setattr(cfg, key, int(value))
            except (TypeError, ValueError):
                continue
        elif key in (
            "include_all",
            "group_by_date",
            "skip_existing",
            "standard_ptp",
            "show_welcome_guide",
        ):
            setattr(cfg, key, bool(value))
        elif isinstance(value, str):
            setattr(cfg, key, value)
    return cfg


def save_config(cfg: AppConfig, path: Path = DEFAULT_CONFIG_FILE) -> None:
    """Salva o perfil local JSON de forma atômica (`.tmp` + `os.replace`)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    content = json.dumps(asdict(cfg), indent=2, ensure_ascii=False) + "\n"
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
