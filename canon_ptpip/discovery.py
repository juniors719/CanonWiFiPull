"""Descoberta automática de câmeras Canon via SSDP/UPnP, ARP e probe TCP."""

from __future__ import annotations

from dataclasses import dataclass
import re
import socket
import subprocess
import sys
import time

from .protocol import DEFAULT_PORT

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
SSDP_SEARCH_TARGETS = (
    "urn:schemas-canon-com:service:ICPO-SmartPhoneEOSSystemService:1",
    "urn:schemas-canon-com:service:ICPO-WFTEOSSystemService:1",
    "ssdp:all",
)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")


@dataclass(slots=True)
class DiscoveredCamera:
    """Representa uma câmera Canon encontrada na rede local."""

    ip: str
    source: str
    description: str = ""


def _normalize_mac(mac: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", mac).lower()


def _parse_ssdp_headers(raw_text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in raw_text.splitlines()[1:]:
        if ":" in line:
            key, val = line.split(":", 1)
            headers[key.strip().lower()] = val.strip()
    return headers


def _send_ssdp_burst(sock: socket.socket) -> None:
    """Envia uma rajada de consultas M-SEARCH SSDP para serviços Canon."""
    for target in SSDP_SEARCH_TARGETS:
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            f"ST: {target}\r\n"
            "\r\n"
        ).encode("ascii")
        try:
            sock.sendto(msg, (SSDP_ADDR, SSDP_PORT))
        except OSError:
            continue


def discover_via_ssdp(timeout: float = 3.5, bursts: int = 2) -> list[DiscoveredCamera]:
    """Envia rajadas M-SEARCH SSDP multicast e retorna assim que uma Canon responder."""
    found: dict[str, DiscoveredCamera] = {}
    total_timeout = max(timeout, 0.5)
    num_bursts = max(1, bursts)
    burst_interval = total_timeout / num_bursts

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.35)

        start = time.monotonic()
        deadline = start + total_timeout
        sent_bursts = 0

        while time.monotonic() < deadline:
            now = time.monotonic()
            if sent_bursts < num_bursts and now >= start + sent_bursts * burst_interval:
                _send_ssdp_burst(sock)
                sent_bursts += 1

            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            text = data.decode("utf-8", errors="ignore")
            lower = text.lower()
            if "canon" not in lower and "icpo-" not in lower:
                continue

            ip = addr[0]
            headers = _parse_ssdp_headers(text)
            desc = (
                headers.get("st")
                or headers.get("server")
                or headers.get("location")
                or "Canon SSDP"
            )
            if ip not in found:
                found[ip] = DiscoveredCamera(ip=ip, source="ssdp", description=desc)
                break
    finally:
        sock.close()

    return list(found.values())


def parse_arp_table(arp_output: str, target_mac: str) -> str | None:
    """Procura o IP associado a `target_mac` na saída de `arp -a` (Windows ou Linux)."""
    target = _normalize_mac(target_mac)
    if len(target) != 12:
        return None

    for line in arp_output.splitlines():
        mac_match = _MAC_RE.search(line)
        if not mac_match:
            continue
        if _normalize_mac(mac_match.group(1)) != target:
            continue
        ip_match = _IP_RE.search(line)
        if ip_match:
            return ip_match.group(1)
    return None


def _subprocess_kwargs() -> dict[str, object]:
    """Oculta janelas de console ao executar `arp`/`ping` dentro do `.exe` sem terminal."""
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def discover_via_arp(camera_mac: str) -> DiscoveredCamera | None:
    """Tenta localizar o IP atual da câmera na tabela ARP usando o MAC salvo."""
    if len(_normalize_mac(camera_mac)) != 12:
        return None
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
            **_subprocess_kwargs(),  # type: ignore[arg-type]
        )
    except (OSError, subprocess.SubprocessError):
        return None

    ip = parse_arp_table(proc.stdout or "", camera_mac)
    if ip:
        return DiscoveredCamera(ip=ip, source="arp", description=f"MAC {camera_mac}")
    return None


def is_host_reachable(ip: str, timeout: float = 1.0) -> bool:
    """Verifica via ICMP ping se o host responde sem abrir conexão na porta PTP/IP 15740."""
    if not ip:
        return False
    timeout_ms = max(250, int(timeout * 1000))
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(1.5, timeout + 1.0),
            check=False,
            **_subprocess_kwargs(),  # type: ignore[arg-type]
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def discover_camera(
    last_ip: str | None = None,
    camera_mac: str = "",
    port: int = DEFAULT_PORT,
    timeout: float = 3.5,
) -> DiscoveredCamera | None:
    """Encontra a Canon na rede sem abrir/fechar sockets descartáveis na porta 15740."""
    _ = port
    ssdp_cams = discover_via_ssdp(timeout=timeout)
    if ssdp_cams:
        return ssdp_cams[0]

    if camera_mac:
        arp_cam = discover_via_arp(camera_mac)
        if arp_cam is not None and is_host_reachable(arp_cam.ip):
            return arp_cam

    if last_ip and last_ip.lower() != "auto":
        if is_host_reachable(last_ip):
            return DiscoveredCamera(ip=last_ip, source="last_ip", description="último IP salvo")

    return None
