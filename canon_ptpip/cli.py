"""Interface de linha de comando (CLI) do CanonWiFiPull."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .client import (
    DEFAULT_GUID_FILE,
    CanonPtpIpClient,
    load_or_create_guid,
)
from .config import (
    DEFAULT_CONFIG_FILE,
    AppConfig,
    extract_camera_mac_from_guid,
    get_default_config_path,
    get_default_guid_path,
    load_config,
    migrate_legacy_file_if_needed,
    save_config,
)
from .discovery import discover_camera
from .protocol import DEFAULT_IP, PtpIpError


def build_parser(cfg: AppConfig | None = None) -> argparse.ArgumentParser:
    defaults = cfg or AppConfig()
    parser = argparse.ArgumentParser(
        prog="canonwifipull",
        description=(
            "Cliente PTP/IP em Python puro para Canon EOS Rebel T6 (1300D). "
            "Baixa arquivos .CR2 originais via Wi-Fi organizados por data, via CLI ou GUI (--gui)."
        ),
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Abre a interface gráfica (tkinter).",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Procura automaticamente a Canon na rede (SSDP / ARP pelo MAC salvo / último IP).",
    )
    parser.add_argument(
        "--ip",
        default=defaults.ip,
        help=f"Endereço IP da câmera ou 'auto' para descoberta automática (padrão salvo: {defaults.ip or DEFAULT_IP}).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=defaults.port,
        help=f"Porta TCP PTP/IP (padrão: {defaults.port}).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(defaults.out_dir),
        help=f"Pasta de destino para salvar os arquivos (padrão salvo: {defaults.out_dir}).",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Executa diagnóstico com hexdump dos pacotes e lista arquivos encontrados.",
    )
    parser.add_argument(
        "--all",
        dest="include_all",
        action="store_true",
        default=defaults.include_all,
        help="Inclui .JPG/.MOV e outros formatos além de .CR2 (padrão: somente .CR2).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula a listagem/seleção sem baixar arquivos.",
    )
    parser.add_argument(
        "--skip-existing",
        action=argparse.BooleanOptionalAction,
        default=defaults.skip_existing,
        help="Pula arquivos já presentes no destino validando tamanho e metadados EXIF/data (padrão: ativo).",
    )
    parser.add_argument(
        "--group-by-date",
        action=argparse.BooleanOptionalAction,
        default=defaults.group_by_date,
        help="Organiza os arquivos em subpastas YYYY-MM-DD pelo dia da captura (padrão: ativo).",
    )
    parser.add_argument(
        "--guid",
        default=defaults.guid or None,
        help=(
            "Sobrescreve o GUID de 16 bytes (UUID ou 32 dígitos hex) em vez de usar "
            f"{DEFAULT_GUID_FILE}."
        ),
    )
    parser.add_argument(
        "--name",
        default=defaults.friendly_name,
        help=f"Nome amigável enviado no Init_Command_Request (padrão salvo: {defaults.friendly_name}).",
    )
    parser.add_argument(
        "--standard-ptp",
        action="store_true",
        default=defaults.standard_ptp,
        help=(
            "Usa apenas comandos PTP/IP padrão (0x1007/0x1008/0x1009) em vez do "
            "modo smartphone Canon (0x9114/0x9115/0x9109/0x912C)."
        ),
    )
    parser.add_argument(
        "--no-save-config",
        action="store_true",
        help=f"Não atualiza o perfil salvo em {DEFAULT_CONFIG_FILE} após conectar.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Ativa logs detalhados e hexdump dos pacotes/eventos.",
    )
    return parser


def _make_progress_printer() -> object:
    last_len = 0

    def _printer(received: int, total: int, elapsed: float) -> None:
        nonlocal last_len
        rec_mb = received / (1024 * 1024)
        speed = rec_mb / max(elapsed, 1e-6)
        if total > 0:
            tot_mb = total / (1024 * 1024)
            pct = min(100.0, (received / total) * 100.0)
            line = f"  Progresso: {rec_mb:.2f}/{tot_mb:.2f} MB ({pct:5.1f}%) | {speed:.2f} MB/s"
        else:
            line = f"  Progresso: {rec_mb:.2f} MB | {speed:.2f} MB/s"
        pad = " " * max(0, last_len - len(line))
        sys.stdout.write(f"\r{line}{pad}")
        sys.stdout.flush()
        last_len = len(line)
        if total > 0 and received >= total:
            sys.stdout.write("\n")
            sys.stdout.flush()
            last_len = 0

    return _printer


def _persist_profile(
    cfg: AppConfig,
    args: argparse.Namespace,
    client: CanonPtpIpClient,
    target_ip: str,
    config_path: Path,
) -> None:
    if args.no_save_config:
        return
    cfg.ip = target_ip
    cfg.port = args.port
    cfg.friendly_name = args.name
    if args.guid:
        cfg.guid = args.guid
    cfg.out_dir = str(args.out)
    cfg.include_all = bool(args.include_all)
    cfg.group_by_date = bool(args.group_by_date)
    cfg.skip_existing = bool(args.skip_existing)
    cfg.standard_ptp = bool(args.standard_ptp)
    if client.ack_info is not None:
        cfg.camera_name = client.ack_info.camera_name
        mac = extract_camera_mac_from_guid(client.ack_info.camera_guid)
        if mac:
            cfg.camera_mac = mac
    try:
        save_config(cfg, config_path)
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    config_path = migrate_legacy_file_if_needed(
        get_default_config_path(),
        (DEFAULT_CONFIG_FILE,),
    )
    guid_path = migrate_legacy_file_if_needed(
        get_default_guid_path(),
        (DEFAULT_GUID_FILE,),
    )
    cfg = load_config(config_path)
    parser = build_parser(cfg)
    args = parser.parse_args(argv)

    if args.gui:
        from .gui import launch_gui

        return launch_gui()

    target_ip: str = args.ip
    if args.discover or target_ip.lower() == "auto":
        print("Procurando Canon na rede (SSDP / ARP / último IP)...", flush=True)
        found = discover_camera(
            last_ip=cfg.ip if cfg.ip and cfg.ip.lower() != "auto" else DEFAULT_IP,
            camera_mac=cfg.camera_mac,
            port=args.port,
            timeout=3.5,
        )
        if found is None:
            print(
                "Nenhuma câmera Canon encontrada na rede. "
                "Verifique se o Wi-Fi da câmera está ativo ou informe --ip <IP>.",
                file=sys.stderr,
            )
            return 1
        target_ip = found.ip
        print(
            f"Câmera encontrada em {target_ip} (via {found.source}: {found.description}).",
            flush=True,
        )

    try:
        guid = load_or_create_guid(guid_path, override_guid=args.guid)
    except ValueError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2

    if args.verbose:
        print(f"GUID ativo: {guid.hex()} (arquivo padrão: {guid_path})", flush=True)

    client = CanonPtpIpClient(
        ip=target_ip,
        port=args.port,
        guid=guid,
        friendly_name=args.name,
        verbose=args.verbose,
        probe_mode=args.probe,
        canon_smartphone_mode=not args.standard_ptp,
    )

    if args.probe:
        try:
            client.run_probe()
            _persist_profile(cfg, args, client, target_ip, config_path)
            return 0
        except KeyboardInterrupt:
            print("\nDiagnóstico interrompido pelo usuário.", flush=True)
            return 130
        except (PtpIpError, OSError) as exc:
            print(f"\nErro durante diagnóstico: {exc}", file=sys.stderr)
            return 1

    progress_cb = _make_progress_printer()
    out_dir: Path = args.out

    try:
        with client:
            _persist_profile(cfg, args, client, target_ip, config_path)
            dev = client.get_device_info()
            print(
                f"Câmera conectada: {dev.manufacturer} {dev.model} (FW {dev.device_version})",
                flush=True,
            )

            downloaded = client.download_batch(
                out_dir=out_dir,
                include_all=args.include_all,
                skip_existing=args.skip_existing,
                dry_run=args.dry_run,
                progress_cb=progress_cb,
                group_by_date=args.group_by_date,
            )
            print(
                f"Concluído. {downloaded} arquivo(s) "
                f"{'simulado(s)' if args.dry_run else 'baixado(s)'} em '{out_dir}'.",
                flush=True,
            )
            return 0
    except KeyboardInterrupt:
        print("\nOperação interrompida pelo usuário (Ctrl+C). Sessão fechada.", flush=True)
        return 130
    except (PtpIpError, OSError) as exc:
        print(f"\nErro: {exc}", file=sys.stderr)
        return 1
