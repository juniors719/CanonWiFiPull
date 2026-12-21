"""Interface gráfica Dark Studio (tkinter/ttk) do CanonWiFiPull — zero dependências externas."""

from __future__ import annotations

import ctypes
from datetime import datetime
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .client import DEFAULT_GUID_FILE, CanonPtpIpClient, load_or_create_guid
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
from .preview import jpeg_bytes_to_ppm
from .protocol import INIT_FAIL_REJECTED, InitFailError, PtpIpError

# Paleta Dark Studio
BG_WINDOW = "#111317"
BG_CARD = "#1A1D24"
BG_INPUT = "#12151B"
BG_LOG = "#0D0F14"
BG_BTN = "#252A34"
BG_BTN_HOVER = "#303644"
BG_BTN_PRESSED = "#1F242D"
BG_BTN_DISABLED = "#1E222A"

BORDER = "#2A2F3A"
BORDER_FOCUS = "#3B82F6"

TEXT_PRIMARY = "#E8ECF3"
TEXT_SECONDARY = "#8B95A7"
TEXT_MUTED = "#5E6778"
TEXT_DISABLED = "#555D6E"

CANON_RED = "#DC2626"
CANON_RED_HOVER = "#EF4444"
CANON_RED_PRESSED = "#B91C1C"
CANON_RED_DISABLED = "#4B2226"

COLOR_OK = "#22C55E"
COLOR_ERR = "#F87171"
COLOR_ACCENT = "#60A5FA"
COLOR_LOG_TEXT = "#D5DBE6"

FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_SUBTITLE = ("Segoe UI", 9)
FONT_UI = ("Segoe UI", 9)
FONT_UI_BOLD = ("Segoe UI", 9, "bold")
FONT_SMALL = ("Segoe UI", 8)
FONT_SMALL_BOLD = ("Segoe UI", 8, "bold")
FONT_LOG = ("Consolas", 9)

# Tons para a pílula de status: (dot, text, border, bg)
STATUS_TONES: dict[str, tuple[str, str, str, str]] = {
    "idle": (TEXT_SECONDARY, "#CBD5E1", BORDER, BG_CARD),
    "working": (COLOR_ACCENT, "#93C5FD", "#1D4ED8", "#152033"),
    "downloading": (CANON_RED_HOVER, "#FCA5A5", "#991B1B", "#261519"),
    "ok": (COLOR_OK, "#86EFAC", "#166534", "#12231B"),
    "error": (COLOR_ERR, "#FCA5A5", "#991B1B", "#2A1517"),
}


def _find_icon_path() -> Path | None:
    """Localiza `icon/icon.ico` tanto em código-fonte quanto empacotado via PyInstaller."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "icon" / "icon.ico")
    candidates.append(Path(__file__).resolve().parent.parent / "icon" / "icon.ico")
    candidates.append(Path("icon") / "icon.ico")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _set_windows_app_id() -> None:
    """Define AppUserModelID no Windows para exibir o ícone próprio na barra de tarefas."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CanonWiFiPull.App")
    except Exception:
        pass


def _enable_dark_title_bar(root: tk.Tk) -> None:
    """Ativa a barra de título escura nativa no Windows 10/11 (ignora erros fora do Windows)."""
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        if not hwnd:
            hwnd = root.winfo_id()
        enabled = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10)
            result = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd,
                attr,
                ctypes.byref(enabled),
                ctypes.sizeof(enabled),
            )
            if result == 0:
                break
    except Exception:
        pass


def _classify_log_tag(msg: str) -> str:
    """Classifica uma linha de log para aplicação de cor."""
    low = msg.lower()
    if any(
        token in low
        for token in (
            "erro",
            "falha",
            "não encontrada",
            "nenhuma câmera",
            "aviso",
            "inválid",
            "init_fail",
        )
    ):
        return "err"
    if any(token in low for token in ("pulando", "ignorado")):
        return "skip"
    if any(
        token in low
        for token in (
            "concluído",
            "encontrada em",
            "conectada:",
            "perfil salvo",
            "ok",
            "sessão ptp aberta",
            "sessão ptp encerrada",
        )
    ):
        return "ok"
    if any(
        token in low
        for token in (
            "procurando",
            "conectando",
            "baixando",
            "parada solicitada",
            "storage ",
            "executando diagnóstico",
        )
    ):
        return "accent"
    return "default"


def _classify_done_tone(status: str) -> str:
    """Determina o tom visual da pílula de status ao concluir uma tarefa."""
    low = status.lower()
    if any(token in low for token in ("erro", "inválido", "não encontrada", "aguardando")):
        return "error"
    return "ok"


class CanonWiFiPullGUI:
    """Janela principal do CanonWiFiPull com tema Dark Studio e execução assíncrona."""

    def __init__(self, root: tk.Tk, config_path: Path = DEFAULT_CONFIG_FILE) -> None:
        self.root = root
        self.config_path = config_path
        self.cfg = load_config(config_path)

        self.root.title("CanonWiFiPull — Canon EOS Rebel T6 / 1300D")
        self.root.geometry("820x650")
        self.root.minsize(720, 540)
        self.root.configure(bg=BG_WINDOW)
        icon_path = _find_icon_path()
        if icon_path is not None:
            try:
                self.root.iconbitmap(default=str(icon_path))
            except tk.TclError:
                pass
        _enable_dark_title_bar(self.root)

        self._ui_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._busy = False
        self._advanced_visible = False
        self._preview_photo: tk.PhotoImage | None = None

        # Variáveis de formulário
        self.ip_var = tk.StringVar(value=self.cfg.ip)
        self.port_var = tk.StringVar(value=str(self.cfg.port))
        self.name_var = tk.StringVar(value=self.cfg.friendly_name)
        self.guid_var = tk.StringVar(value=self.cfg.guid)
        self.out_var = tk.StringVar(value=self.cfg.out_dir)
        self.only_cr2_var = tk.BooleanVar(value=not self.cfg.include_all)
        self.group_by_date_var = tk.BooleanVar(value=self.cfg.group_by_date)
        self.skip_existing_var = tk.BooleanVar(value=self.cfg.skip_existing)
        self.status_var = tk.StringVar(value="Pronto")
        self.current_file_var = tk.StringVar(value="Aguardando...")
        self.preview_meta_var = tk.StringVar(
            value="Preview em baixa resolução extraído durante o download"
        )
        self.progress_label_var = tk.StringVar(value="0.00 MB  •  0.00 MB/s")
        self.progress_var = tk.DoubleVar(value=0.0)

        self._configure_styles()
        self._build_ui()
        self._set_status("Pronto", "idle")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_ui_queue)

        if self.cfg.camera_mac:
            self._append_log(
                f"Perfil carregado: última câmera '{self.cfg.camera_name or 'Canon'}' "
                f"(IP {self.cfg.ip}, MAC {self.cfg.camera_mac})."
            )
        else:
            self._append_log("Perfil pronto. Use 'Procurar (Auto)' se o IP mudar.")

        if self.cfg.show_welcome_guide and not self.cfg.camera_mac:
            self.root.after(200, lambda: self._show_help_dialog(first_run=True))

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        # Frames e labels base
        style.configure("App.TFrame", background=BG_WINDOW)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("App.TLabel", background=BG_WINDOW, foreground=TEXT_PRIMARY, font=FONT_UI)
        style.configure(
            "AppMuted.TLabel", background=BG_WINDOW, foreground=TEXT_SECONDARY, font=FONT_SMALL
        )
        style.configure(
            "Card.TLabel", background=BG_CARD, foreground=TEXT_PRIMARY, font=FONT_UI
        )
        style.configure(
            "CardMuted.TLabel", background=BG_CARD, foreground=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        )
        style.configure(
            "Section.TLabel", background=BG_CARD, foreground=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        )
        style.configure(
            "LogTitle.TLabel", background=BG_WINDOW, foreground=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        )
        style.configure(
            "Readout.TLabel", background=BG_CARD, foreground=TEXT_SECONDARY, font=FONT_SMALL
        )

        # Entradas de texto
        style.configure(
            "Dark.TEntry",
            fieldbackground=BG_INPUT,
            foreground=TEXT_PRIMARY,
            insertcolor=TEXT_PRIMARY,
            bordercolor=BORDER,
            lightcolor=BG_INPUT,
            darkcolor=BG_INPUT,
            padding=(8, 6),
            font=FONT_UI,
        )
        style.map(
            "Dark.TEntry",
            bordercolor=[("focus", BORDER_FOCUS), ("disabled", BORDER)],
            fieldbackground=[("disabled", "#161920")],
            foreground=[("disabled", TEXT_DISABLED)],
        )

        # Checkbuttons
        style.configure(
            "Dark.TCheckbutton",
            background=BG_CARD,
            foreground=TEXT_PRIMARY,
            indicatorbackground=BG_INPUT,
            indicatorforeground="#FFFFFF",
            indicatorcolor=BG_INPUT,
            upperbordercolor=BORDER,
            lowerbordercolor=BORDER,
            focuscolor=BG_CARD,
            font=FONT_UI,
            padding=(2, 2),
        )
        style.map(
            "Dark.TCheckbutton",
            background=[("active", BG_CARD), ("disabled", BG_CARD)],
            foreground=[("disabled", TEXT_DISABLED)],
            indicatorcolor=[
                ("selected", CANON_RED),
                ("active", BG_BTN_HOVER),
                ("!selected", BG_INPUT),
            ],
            indicatorbackground=[
                ("selected", CANON_RED),
                ("active", BG_BTN_HOVER),
                ("!selected", BG_INPUT),
            ],
            indicatorforeground=[("selected", "#FFFFFF")],
            upperbordercolor=[("selected", CANON_RED), ("active", TEXT_SECONDARY)],
            lowerbordercolor=[("selected", CANON_RED), ("active", TEXT_SECONDARY)],
        )

        # Checkbutton sobre fundo da janela (modais)
        style.configure(
            "Window.TCheckbutton",
            background=BG_WINDOW,
            foreground=TEXT_SECONDARY,
            indicatorbackground=BG_INPUT,
            indicatorforeground="#FFFFFF",
            indicatorcolor=BG_INPUT,
            upperbordercolor=BORDER,
            lowerbordercolor=BORDER,
            focuscolor=BG_WINDOW,
            font=FONT_SMALL,
            padding=(2, 2),
        )
        style.map(
            "Window.TCheckbutton",
            background=[("active", BG_WINDOW), ("disabled", BG_WINDOW)],
            foreground=[("active", TEXT_PRIMARY), ("disabled", TEXT_DISABLED)],
            indicatorcolor=[
                ("selected", CANON_RED),
                ("active", BG_BTN_HOVER),
                ("!selected", BG_INPUT),
            ],
            indicatorbackground=[
                ("selected", CANON_RED),
                ("active", BG_BTN_HOVER),
                ("!selected", BG_INPUT),
            ],
            indicatorforeground=[("selected", "#FFFFFF")],
            upperbordercolor=[("selected", CANON_RED), ("active", TEXT_SECONDARY)],
            lowerbordercolor=[("selected", CANON_RED), ("active", TEXT_SECONDARY)],
        )

        # Botão primário (Canon Red)
        style.configure(
            "Primary.TButton",
            background=CANON_RED,
            foreground="#FFFFFF",
            bordercolor=CANON_RED,
            lightcolor=CANON_RED,
            darkcolor=CANON_RED,
            focuscolor=CANON_RED_HOVER,
            font=FONT_UI_BOLD,
            padding=(16, 8),
        )
        style.map(
            "Primary.TButton",
            background=[
                ("disabled", CANON_RED_DISABLED),
                ("pressed", CANON_RED_PRESSED),
                ("active", CANON_RED_HOVER),
            ],
            bordercolor=[
                ("disabled", CANON_RED_DISABLED),
                ("pressed", CANON_RED_PRESSED),
                ("active", CANON_RED_HOVER),
            ],
            lightcolor=[
                ("disabled", CANON_RED_DISABLED),
                ("pressed", CANON_RED_PRESSED),
                ("active", CANON_RED_HOVER),
            ],
            darkcolor=[
                ("disabled", CANON_RED_DISABLED),
                ("pressed", CANON_RED_PRESSED),
                ("active", CANON_RED_HOVER),
            ],
            foreground=[("disabled", "#9CA3AF")],
        )

        # Botão secundário
        style.configure(
            "Secondary.TButton",
            background=BG_BTN,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER,
            lightcolor=BG_BTN,
            darkcolor=BG_BTN,
            focuscolor=BORDER_FOCUS,
            font=FONT_UI,
            padding=(12, 6),
        )
        style.map(
            "Secondary.TButton",
            background=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            bordercolor=[("disabled", BORDER), ("active", "#3D4555")],
            lightcolor=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            darkcolor=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            foreground=[("disabled", TEXT_DISABLED)],
        )

        # Botão de ação secundária com altura igual à primária
        style.configure(
            "Action.TButton",
            background=BG_BTN,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER,
            lightcolor=BG_BTN,
            darkcolor=BG_BTN,
            focuscolor=BORDER_FOCUS,
            font=FONT_UI,
            padding=(14, 8),
        )
        style.map(
            "Action.TButton",
            background=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            bordercolor=[("disabled", BORDER), ("active", "#3D4555")],
            lightcolor=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            darkcolor=[
                ("disabled", BG_BTN_DISABLED),
                ("pressed", BG_BTN_PRESSED),
                ("active", BG_BTN_HOVER),
            ],
            foreground=[("disabled", TEXT_DISABLED)],
        )

        # Botão sutil (toggle Avançado / Limpar log)
        style.configure(
            "Ghost.TButton",
            background=BG_CARD,
            foreground=TEXT_SECONDARY,
            bordercolor=BG_CARD,
            lightcolor=BG_CARD,
            darkcolor=BG_CARD,
            focuscolor=BG_CARD,
            font=FONT_SMALL_BOLD,
            padding=(8, 4),
        )
        style.map(
            "Ghost.TButton",
            background=[("active", BG_BTN), ("pressed", BG_BTN_PRESSED)],
            foreground=[("active", TEXT_PRIMARY)],
            bordercolor=[("active", BORDER)],
            lightcolor=[("active", BG_BTN)],
            darkcolor=[("active", BG_BTN)],
        )

        # Botão ghost sobre fundo da janela
        style.configure(
            "WindowGhost.TButton",
            background=BG_WINDOW,
            foreground=TEXT_SECONDARY,
            bordercolor=BG_WINDOW,
            lightcolor=BG_WINDOW,
            darkcolor=BG_WINDOW,
            focuscolor=BG_WINDOW,
            font=FONT_SMALL_BOLD,
            padding=(8, 3),
        )
        style.map(
            "WindowGhost.TButton",
            background=[("active", BG_CARD), ("pressed", BG_BTN_PRESSED)],
            foreground=[("active", TEXT_PRIMARY)],
            bordercolor=[("active", BORDER)],
            lightcolor=[("active", BG_CARD)],
            darkcolor=[("active", BG_CARD)],
        )

        # Barra de progresso fina e contínua
        style.configure(
            "Studio.Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=CANON_RED,
            bordercolor=BG_INPUT,
            lightcolor=CANON_RED,
            darkcolor=CANON_RED,
            thickness=6,
        )
        style.configure(
            "StudioOk.Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=COLOR_OK,
            bordercolor=BG_INPUT,
            lightcolor=COLOR_OK,
            darkcolor=COLOR_OK,
            thickness=6,
        )

        # Scrollbar escura para o log
        style.configure(
            "Dark.Vertical.TScrollbar",
            background="#2B313D",
            troughcolor=BG_LOG,
            bordercolor=BG_LOG,
            lightcolor="#2B313D",
            darkcolor="#2B313D",
            arrowcolor=TEXT_SECONDARY,
            gripcount=0,
            width=10,
        )
        style.map(
            "Dark.Vertical.TScrollbar",
            background=[("pressed", "#4B5568"), ("active", "#3A4252")],
            lightcolor=[("pressed", "#4B5568"), ("active", "#3A4252")],
            darkcolor=[("pressed", "#4B5568"), ("active", "#3A4252")],
            arrowcolor=[("active", TEXT_PRIMARY)],
        )

    def _make_card(self, parent: tk.Widget) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER,
            padx=16,
            pady=14,
        )

    def _build_ui(self) -> None:
        container = tk.Frame(self.root, bg=BG_WINDOW, padx=18, pady=16)
        container.pack(fill=tk.BOTH, expand=True)

        # Cabeçalho com pílula de status
        header = tk.Frame(container, bg=BG_WINDOW)
        header.pack(fill=tk.X, pady=(0, 14))

        title_col = tk.Frame(header, bg=BG_WINDOW)
        title_col.pack(side=tk.LEFT, fill=tk.Y)

        title_row = tk.Frame(title_col, bg=BG_WINDOW)
        title_row.pack(anchor=tk.W)

        tk.Label(
            title_row,
            text="CanonWiFiPull",
            bg=BG_WINDOW,
            fg=TEXT_PRIMARY,
            font=FONT_TITLE,
        ).pack(side=tk.LEFT)

        tk.Label(
            title_col,
            text="Canon EOS Rebel T6 / 1300D  •  PTP/IP RAW Transfer",
            bg=BG_WINDOW,
            fg=TEXT_SECONDARY,
            font=FONT_SUBTITLE,
        ).pack(anchor=tk.W, pady=(1, 0))

        # Pílula de status à direita
        self.status_pill = tk.Frame(
            header,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER,
            padx=11,
            pady=5,
        )
        self.status_pill.pack(side=tk.RIGHT, anchor=tk.CENTER)

        self.status_dot = tk.Label(
            self.status_pill,
            text="●",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9),
        )
        self.status_dot.pack(side=tk.LEFT, padx=(0, 6))

        self.status_pill_label = tk.Label(
            self.status_pill,
            textvariable=self.status_var,
            bg=BG_CARD,
            fg="#CBD5E1",
            font=FONT_SMALL_BOLD,
        )
        self.status_pill_label.pack(side=tk.LEFT)

        ttk.Button(
            header,
            text="? Ajuda",
            style="WindowGhost.TButton",
            command=self._show_help_dialog,
        ).pack(side=tk.RIGHT, anchor=tk.CENTER, padx=(0, 8))

        # Card principal (Conexão + Destino + Opções + Avançado colapsável)
        main_card = self._make_card(container)
        main_card.pack(fill=tk.X, pady=(0, 12))

        grid_frame = tk.Frame(main_card, bg=BG_CARD)
        grid_frame.pack(fill=tk.X)
        grid_frame.columnconfigure(1, weight=1)

        # Linha 0: IP + Procurar (Auto) + Toggle Avançado
        tk.Label(
            grid_frame,
            text="IP DA CÂMERA",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=FONT_SMALL_BOLD,
        ).grid(row=0, column=0, sticky=tk.W, padx=(0, 12), pady=(0, 10))

        ip_row = tk.Frame(grid_frame, bg=BG_CARD)
        ip_row.grid(row=0, column=1, sticky=tk.EW, pady=(0, 10))

        self.entry_ip = ttk.Entry(ip_row, textvariable=self.ip_var, style="Dark.TEntry", width=20)
        self.entry_ip.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.btn_discover = ttk.Button(
            ip_row,
            text="Procurar (Auto)",
            style="Secondary.TButton",
            command=self._start_discover,
        )
        self.btn_discover.pack(side=tk.LEFT, padx=(8, 6))

        self.btn_advanced = ttk.Button(
            ip_row,
            text="▸ Avançado",
            style="Ghost.TButton",
            command=self._toggle_advanced,
        )
        self.btn_advanced.pack(side=tk.LEFT)

        # Linha 1: Pasta de destino + Escolher... + Abrir pasta
        tk.Label(
            grid_frame,
            text="DESTINO",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=FONT_SMALL_BOLD,
        ).grid(row=1, column=0, sticky=tk.W, padx=(0, 12), pady=(0, 12))

        path_row = tk.Frame(grid_frame, bg=BG_CARD)
        path_row.grid(row=1, column=1, sticky=tk.EW, pady=(0, 12))

        self.entry_out = ttk.Entry(path_row, textvariable=self.out_var, style="Dark.TEntry")
        self.entry_out.pack(side=tk.LEFT, fill=tk.X, expand=True)

        ttk.Button(
            path_row,
            text="Escolher...",
            style="Secondary.TButton",
            command=self._choose_folder,
        ).pack(side=tk.LEFT, padx=(8, 6))

        ttk.Button(
            path_row,
            text="Abrir pasta",
            style="Secondary.TButton",
            command=self._open_folder,
        ).pack(side=tk.LEFT)

        # Checkboxes de opções
        checks_row = tk.Frame(main_card, bg=BG_CARD)
        checks_row.pack(fill=tk.X)

        ttk.Checkbutton(
            checks_row,
            text="Somente .CR2",
            variable=self.only_cr2_var,
            style="Dark.TCheckbutton",
        ).pack(side=tk.LEFT, padx=(0, 18))

        ttk.Checkbutton(
            checks_row,
            text="Separar por dia (YYYY-MM-DD)",
            variable=self.group_by_date_var,
            style="Dark.TCheckbutton",
        ).pack(side=tk.LEFT, padx=(0, 18))

        ttk.Checkbutton(
            checks_row,
            text="Pular existentes (EXIF/tamanho)",
            variable=self.skip_existing_var,
            style="Dark.TCheckbutton",
        ).pack(side=tk.LEFT)

        # Painel Avançado (colapsado por padrão)
        self.advanced_panel = tk.Frame(main_card, bg=BG_CARD)
        tk.Frame(self.advanced_panel, bg=BORDER, height=1).pack(fill=tk.X, pady=(12, 12))

        adv_grid = tk.Frame(self.advanced_panel, bg=BG_CARD)
        adv_grid.pack(fill=tk.X)
        adv_grid.columnconfigure(1, weight=1)
        adv_grid.columnconfigure(3, weight=2)

        tk.Label(
            adv_grid, text="PORTA", bg=BG_CARD, fg=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        ).grid(row=0, column=0, sticky=tk.W, padx=(0, 10), pady=(0, 8))
        ttk.Entry(adv_grid, textvariable=self.port_var, style="Dark.TEntry", width=10).grid(
            row=0, column=1, sticky=tk.W, padx=(0, 16), pady=(0, 8)
        )

        tk.Label(
            adv_grid, text="NOME", bg=BG_CARD, fg=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        ).grid(row=0, column=2, sticky=tk.W, padx=(0, 10), pady=(0, 8))
        ttk.Entry(adv_grid, textvariable=self.name_var, style="Dark.TEntry").grid(
            row=0, column=3, sticky=tk.EW, pady=(0, 8)
        )

        tk.Label(
            adv_grid, text="GUID", bg=BG_CARD, fg=TEXT_SECONDARY, font=FONT_SMALL_BOLD
        ).grid(row=1, column=0, sticky=tk.W, padx=(0, 10))

        guid_row = tk.Frame(adv_grid, bg=BG_CARD)
        guid_row.grid(row=1, column=1, columnspan=3, sticky=tk.EW)
        ttk.Entry(guid_row, textvariable=self.guid_var, style="Dark.TEntry").pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )
        ttk.Button(
            guid_row,
            text="Salvar Perfil",
            style="Secondary.TButton",
            command=self._save_current_config,
        ).pack(side=tk.LEFT, padx=(8, 0))

        # Barra de ações
        action_bar = tk.Frame(container, bg=BG_WINDOW)
        action_bar.pack(fill=tk.X, pady=(0, 12))

        self.btn_download = ttk.Button(
            action_bar,
            text="Baixar Fotos",
            style="Primary.TButton",
            command=self._start_batch,
        )
        self.btn_download.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_stop = ttk.Button(
            action_bar,
            text="Parar",
            style="Action.TButton",
            command=self._request_stop,
            state=tk.DISABLED,
        )
        self.btn_stop.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_probe = ttk.Button(
            action_bar,
            text="Diagnóstico",
            style="Action.TButton",
            command=self._start_probe,
        )
        self.btn_probe.pack(side=tk.LEFT)

        ttk.Button(
            action_bar,
            text="Limpar log",
            style="WindowGhost.TButton",
            command=self._clear_log,
        ).pack(side=tk.RIGHT, anchor=tk.CENTER)

        # Card de transferência com mini preview em baixa resolução
        transfer_card = self._make_card(container)
        transfer_card.pack(fill=tk.X, pady=(0, 12))

        preview_box = tk.Frame(
            transfer_card,
            bg=BG_LOG,
            width=128,
            height=96,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER,
        )
        preview_box.pack(side=tk.LEFT, padx=(0, 14))
        preview_box.pack_propagate(False)

        self.preview_label = tk.Label(
            preview_box,
            text="SEM\nPREVIEW",
            bg=BG_LOG,
            fg=TEXT_MUTED,
            font=FONT_SMALL_BOLD,
            justify=tk.CENTER,
        )
        self.preview_label.pack(fill=tk.BOTH, expand=True)

        transfer_info = tk.Frame(transfer_card, bg=BG_CARD)
        transfer_info.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        prog_meta = tk.Frame(transfer_info, bg=BG_CARD)
        prog_meta.pack(fill=tk.X, pady=(4, 8))

        file_col = tk.Frame(prog_meta, bg=BG_CARD)
        file_col.pack(side=tk.LEFT, fill=tk.X, expand=True)

        tk.Label(
            file_col,
            text="TRANSFERÊNCIA",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=FONT_SMALL_BOLD,
        ).pack(anchor=tk.W)

        tk.Label(
            file_col,
            textvariable=self.current_file_var,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=FONT_UI_BOLD,
        ).pack(anchor=tk.W, pady=(2, 0))

        ttk.Label(
            prog_meta,
            textvariable=self.progress_label_var,
            style="Readout.TLabel",
        ).pack(side=tk.RIGHT, anchor=tk.S)

        self.progressbar = ttk.Progressbar(
            transfer_info,
            variable=self.progress_var,
            maximum=100.0,
            mode="determinate",
            style="Studio.Horizontal.TProgressbar",
        )
        self.progressbar.pack(fill=tk.X, pady=(0, 8))

        tk.Label(
            transfer_info,
            textvariable=self.preview_meta_var,
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
        ).pack(anchor=tk.W)

        # Seção Log
        log_header = tk.Frame(container, bg=BG_WINDOW)
        log_header.pack(fill=tk.X, pady=(0, 4))
        ttk.Label(log_header, text="ATIVIDADE", style="LogTitle.TLabel").pack(side=tk.LEFT)

        log_shell = tk.Frame(
            container,
            bg=BG_LOG,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER,
        )
        log_shell.pack(fill=tk.BOTH, expand=True)

        self.log_text = tk.Text(
            log_shell,
            state=tk.DISABLED,
            wrap=tk.WORD,
            font=FONT_LOG,
            bg=BG_LOG,
            fg=COLOR_LOG_TEXT,
            insertbackground=TEXT_PRIMARY,
            selectbackground="#264F78",
            selectforeground="#FFFFFF",
            relief=tk.FLAT,
            borderwidth=0,
            padx=10,
            pady=8,
            highlightthickness=0,
        )
        log_scrollbar = ttk.Scrollbar(
            log_shell,
            orient=tk.VERTICAL,
            command=self.log_text.yview,
            style="Dark.Vertical.TScrollbar",
        )
        self.log_text.configure(yscrollcommand=log_scrollbar.set)

        log_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Tags de cor no log
        self.log_text.tag_configure("ts", foreground=TEXT_MUTED)
        self.log_text.tag_configure("ok", foreground=COLOR_OK)
        self.log_text.tag_configure("skip", foreground=TEXT_SECONDARY)
        self.log_text.tag_configure("err", foreground=COLOR_ERR)
        self.log_text.tag_configure("accent", foreground=COLOR_ACCENT)
        self.log_text.tag_configure("default", foreground=COLOR_LOG_TEXT)

    def _toggle_advanced(self) -> None:
        self._advanced_visible = not self._advanced_visible
        if self._advanced_visible:
            self.advanced_panel.pack(fill=tk.X)
            self.btn_advanced.configure(text="▾ Avançado")
        else:
            self.advanced_panel.pack_forget()
            self.btn_advanced.configure(text="▸ Avançado")

    def _set_status(self, text: str, tone: str = "idle") -> None:
        dot_fg, label_fg, border_fg, bg = STATUS_TONES.get(tone, STATUS_TONES["idle"])
        self.status_var.set(text)
        self.status_pill.configure(bg=bg, highlightbackground=border_fg, highlightcolor=border_fg)
        self.status_dot.configure(bg=bg, fg=dot_fg)
        self.status_pill_label.configure(bg=bg, fg=label_fg)

        if tone == "ok":
            self.progressbar.configure(style="StudioOk.Horizontal.TProgressbar")
        else:
            self.progressbar.configure(style="Studio.Horizontal.TProgressbar")

    def _choose_folder(self) -> None:
        initial = self.out_var.get().strip() or "."
        chosen = filedialog.askdirectory(initialdir=initial, title="Escolher pasta de destino")
        if chosen:
            self.out_var.set(chosen)

    def _open_folder(self) -> None:
        folder = Path(self.out_var.get().strip() or ".")
        if not folder.exists():
            try:
                folder.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                messagebox.showerror("Erro ao abrir pasta", str(exc))
                return
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(folder))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(folder)])
            else:
                subprocess.Popen(["xdg-open", str(folder)])
        except OSError as exc:
            messagebox.showerror("Erro ao abrir pasta", str(exc))

    def _clear_log(self) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _collect_config(self) -> AppConfig | None:
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("Porta inválida", "Informe um número de porta válido (ex.: 15740).")
            return None

        self.cfg.ip = self.ip_var.get().strip() or "192.168.1.2"
        self.cfg.port = port
        self.cfg.friendly_name = self.name_var.get().strip() or "CanonWiFiPull"
        self.cfg.guid = self.guid_var.get().strip()
        self.cfg.out_dir = self.out_var.get().strip() or "./downloads"
        self.cfg.include_all = not self.only_cr2_var.get()
        self.cfg.group_by_date = self.group_by_date_var.get()
        self.cfg.skip_existing = self.skip_existing_var.get()
        return self.cfg

    def _save_current_config(self, silent: bool = False) -> None:
        cfg = self._collect_config()
        if cfg is None:
            return
        try:
            save_config(cfg, self.config_path)
            if not silent:
                self._append_log(f"Perfil salvo em '{self.config_path}'.")
        except OSError as exc:
            if not silent:
                messagebox.showerror("Erro ao salvar", str(exc))

    def _set_busy(self, busy: bool, status: str, tone: str | None = None) -> None:
        self._busy = busy
        state_idle = tk.DISABLED if busy else tk.NORMAL
        state_busy = tk.NORMAL if busy else tk.DISABLED
        self.btn_discover.config(state=state_idle)
        self.btn_download.config(state=state_idle)
        self.btn_probe.config(state=state_idle)
        self.btn_stop.config(state=state_busy)
        if tone is None:
            tone = "working" if busy else _classify_done_tone(status)
        self._set_status(status, tone)

    def _append_log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        tag = _classify_log_tag(msg)
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{ts}] ", "ts")
        self.log_text.insert(tk.END, f"{msg}\n", tag)
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _q_log(self, msg: str) -> None:
        self._ui_queue.put(("log", msg))

    def _q_progress(self, received: int, total: int, elapsed: float) -> None:
        self._ui_queue.put(("progress", (received, total, elapsed)))

    def _q_preview(self, display_name: str, jpeg_bytes: bytes, orientation: int) -> None:
        ppm = jpeg_bytes_to_ppm(
            jpeg_bytes,
            max_width=124,
            max_height=92,
            orientation=orientation,
        )
        self._ui_queue.put(("preview", (display_name, ppm)))

    def _poll_ui_queue(self) -> None:
        while True:
            try:
                kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self._append_log(str(payload))
            elif kind == "progress":
                received, total, elapsed = payload  # type: ignore[misc]
                rec_mb = received / (1024 * 1024)
                speed = rec_mb / max(elapsed, 1e-6)
                if total > 0:
                    tot_mb = total / (1024 * 1024)
                    pct = min(100.0, (received / total) * 100.0)
                    self.progress_var.set(pct)
                    self.progress_label_var.set(
                        f"{rec_mb:.2f} / {tot_mb:.2f} MB ({pct:5.1f}%)  •  {speed:.2f} MB/s"
                    )
                else:
                    self.progress_label_var.set(f"{rec_mb:.2f} MB  •  {speed:.2f} MB/s")
            elif kind == "preview":
                display_name, ppm = payload  # type: ignore[misc]
                self.current_file_var.set(str(display_name))
                if ppm:
                    try:
                        photo = tk.PhotoImage(data=ppm)
                    except tk.TclError:
                        photo = None
                    if photo is not None:
                        self._preview_photo = photo
                        self.preview_label.configure(image=photo, text="")
                        self.preview_meta_var.set("Preview em baixa resolução (EXIF/RAW)")
            elif kind == "ip_found":
                self.ip_var.set(str(payload))
            elif kind == "status":
                text, tone = payload  # type: ignore[misc]
                self._set_status(str(text), str(tone))
            elif kind == "pairing_help":
                self._show_pairing_dialog(str(payload))
            elif kind == "done":
                status = str(payload)
                self._set_busy(False, status, _classify_done_tone(status))
        self.root.after(100, self._poll_ui_queue)

    def _start_worker(self, status: str, fn: object, tone: str = "working") -> None:
        if self._busy:
            return
        self._stop_event.clear()
        self.progress_var.set(0.0)
        self._set_busy(True, status, tone)
        self._worker = threading.Thread(target=fn, daemon=True)  # type: ignore[arg-type]
        self._worker.start()

    def _request_stop(self) -> None:
        if self._busy and not self._stop_event.is_set():
            self._stop_event.set()
            self._set_status("Encerrando...", "working")
            self._append_log("Parada solicitada. Aguardando conclusão da transferência atual...")

    def _start_discover(self) -> None:
        cfg = self._collect_config()
        if cfg is None:
            return

        def _work() -> None:
            self._q_log("Procurando Canon na rede (SSDP / ARP / último IP)...")
            cam = discover_camera(
                last_ip=cfg.ip,
                camera_mac=cfg.camera_mac,
                port=cfg.port,
                timeout=3.0,
            )
            if cam is not None:
                self._q_log(f"Câmera encontrada em {cam.ip} (via {cam.source}: {cam.description}).")
                self._ui_queue.put(("ip_found", cam.ip))
                cfg.ip = cam.ip
                try:
                    save_config(cfg, self.config_path)
                except OSError as exc:
                    self._q_log(f"Aviso ao salvar perfil: {exc}")
                self._ui_queue.put(("done", f"Encontrada em {cam.ip}"))
            else:
                self._q_log(
                    "Nenhuma câmera Canon respondeu. Verifique se o Wi-Fi da T6 está ativo."
                )
                self._ui_queue.put(("done", "Câmera não encontrada"))

        self._start_worker("Procurando...", _work, tone="working")

    def _make_dark_dialog(self, title: str) -> tk.Toplevel:
        """Cria um modal Dark Studio com dimensionamento automático."""
        dlg = tk.Toplevel(self.root)
        dlg.withdraw()
        dlg.title(title)
        dlg.configure(bg=BG_WINDOW)
        dlg.resizable(False, False)
        dlg.transient(self.root)
        icon_path = _find_icon_path()
        if icon_path is not None:
            try:
                dlg.iconbitmap(default=str(icon_path))
            except tk.TclError:
                pass
        return dlg

    def _finish_dark_dialog(self, dlg: tk.Toplevel, min_width: int = 490) -> None:
        """Calcula o tamanho natural do modal, centraliza, aplica barra escura e exibe."""
        dlg.update_idletasks()
        w = max(min_width, dlg.winfo_reqwidth())
        h = dlg.winfo_reqheight()
        self.root.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - w) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - h) // 2)
        dlg.geometry(f"{w}x{h}+{x}+{y}")
        dlg.deiconify()
        _enable_dark_title_bar(dlg)  # type: ignore[arg-type]
        try:
            dlg.grab_set()
        except tk.TclError:
            pass

    def _show_help_dialog(self, first_run: bool = False) -> None:
        """Exibe o guia de conexão inicial com a Canon EOS Rebel T6."""
        title = (
            "Bem-vindo — Como conectar"
            if first_run
            else "Como conectar — CanonWiFiPull"
        )
        dlg = self._make_dark_dialog(title)
        body = tk.Frame(dlg, bg=BG_WINDOW, padx=20, pady=18)
        body.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            body,
            text=(
                "Guia rápido de primeira conexão"
                if first_run
                else "Como conectar a Canon EOS Rebel T6"
            ),
            bg=BG_WINDOW,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor=tk.W, pady=(0, 10))

        card = self._make_card(body)
        card.pack(fill=tk.X, pady=(0, 12))

        steps = (
            (
                "1. Na Canon T6",
                "Menu → Configurações sem fio → Função Wi-Fi → Conectar a smartphone. "
                "Conecte na mesma rede Wi-Fi do PC e deixe na tela aguardando conexão.",
            ),
            (
                "2. No PC",
                "Escolha a pasta de destino e clique direto em 'Baixar Fotos' "
                "(o app encontra a câmera automaticamente).",
            ),
            (
                "3. No LCD da câmera",
                "Na primeira conexão, pressione OK quando aparecer o pedido de pareamento "
                "do CanonWiFiPull.",
            ),
        )
        for idx, (heading, detail) in enumerate(steps):
            tk.Label(
                card,
                text=heading,
                bg=BG_CARD,
                fg=TEXT_PRIMARY,
                font=FONT_UI_BOLD,
            ).pack(anchor=tk.W, pady=(0 if idx == 0 else 8, 1))
            tk.Label(
                card,
                text=detail,
                bg=BG_CARD,
                fg=TEXT_SECONDARY,
                font=FONT_SMALL,
                wraplength=425,
                justify=tk.LEFT,
            ).pack(anchor=tk.W)

        tk.Label(
            body,
            text=(
                "Seu perfil e pareamento são salvos automaticamente na pasta do usuário "
                "(%APPDATA%\\CanonWiFiPull) — mesmo se você mover o executável."
            ),
            bg=BG_WINDOW,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            wraplength=455,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 14))

        dont_show_var = tk.BooleanVar(value=not self.cfg.show_welcome_guide)

        def _close_help() -> None:
            self.cfg.show_welcome_guide = not dont_show_var.get()
            try:
                save_config(self.cfg, self.config_path)
            except OSError:
                pass
            dlg.destroy()

        btn_row = tk.Frame(body, bg=BG_WINDOW)
        btn_row.pack(fill=tk.X)
        ttk.Checkbutton(
            btn_row,
            text="Não mostrar novamente ao abrir",
            variable=dont_show_var,
            style="Window.TCheckbutton",
        ).pack(side=tk.LEFT, anchor=tk.CENTER)
        ttk.Button(
            btn_row,
            text="Entendi",
            style="Primary.TButton",
            command=_close_help,
        ).pack(side=tk.RIGHT)

        dlg.protocol("WM_DELETE_WINDOW", _close_help)
        self._finish_dark_dialog(dlg, min_width=500)

    def _show_pairing_dialog(self, retry_mode: str) -> None:
        """Exibe orientação clara quando a Canon T6 rejeita a conexão (Init_Fail 0x01)."""
        dlg = self._make_dark_dialog("Confirmação necessária na câmera")
        body = tk.Frame(dlg, bg=BG_WINDOW, padx=20, pady=18)
        body.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            body,
            text="A Canon T6 recusou ou aguarda pareamento",
            bg=BG_WINDOW,
            fg=COLOR_ERR,
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor=tk.W, pady=(0, 10))

        card = self._make_card(body)
        card.pack(fill=tk.X, pady=(0, 14))

        tips = (
            "• Olhe para a tela LCD da câmera: se aparecer um pedido de conexão, pressione OK.",
            "• Se a T6 já estiver pareada com outro celular, vá em 'Alterar dispositivo' no menu Wi-Fi.",
            "• Se quiser reutilizar um pareamento existente, clique em '▸ Avançado' e preencha Nome e GUID.",
        )
        for idx, tip in enumerate(tips):
            tk.Label(
                card,
                text=tip,
                bg=BG_CARD,
                fg=TEXT_PRIMARY,
                font=FONT_UI,
                wraplength=415,
                justify=tk.LEFT,
            ).pack(anchor=tk.W, pady=(0 if idx == 0 else 8, 0))

        def _retry() -> None:
            dlg.destroy()
            self._run_session(retry_mode)

        btn_row = tk.Frame(body, bg=BG_WINDOW)
        btn_row.pack(fill=tk.X)
        ttk.Button(
            btn_row,
            text="Tentar novamente",
            style="Primary.TButton",
            command=_retry,
        ).pack(side=tk.RIGHT, padx=(8, 0))
        ttk.Button(
            btn_row,
            text="Fechar",
            style="Action.TButton",
            command=dlg.destroy,
        ).pack(side=tk.RIGHT)
        self._finish_dark_dialog(dlg, min_width=490)

    def _make_client(self, cfg: AppConfig, probe_mode: bool = False) -> CanonPtpIpClient | None:
        try:
            guid = load_or_create_guid(
                guid_path=self.config_path.with_name("guid.json"),
                override_guid=cfg.guid or None,
            )
        except ValueError as exc:
            self._q_log(f"Erro no GUID: {exc}")
            return None
        return CanonPtpIpClient(
            ip=cfg.ip,
            port=cfg.port,
            guid=guid,
            friendly_name=cfg.friendly_name,
            probe_mode=probe_mode,
            canon_smartphone_mode=not cfg.standard_ptp,
            log=self._q_log,
        )

    def _remember_camera(self, cfg: AppConfig, client: CanonPtpIpClient) -> None:
        cfg.show_welcome_guide = False
        if client.ack_info is not None:
            cfg.camera_name = client.ack_info.camera_name
            mac = extract_camera_mac_from_guid(client.ack_info.camera_guid)
            if mac:
                cfg.camera_mac = mac
        try:
            save_config(cfg, self.config_path)
        except OSError as exc:
            self._q_log(f"Aviso ao salvar perfil: {exc}")

    def _run_session(self, mode: str) -> None:
        cfg = self._collect_config()
        if cfg is None:
            return
        try:
            save_config(cfg, self.config_path)
        except OSError as exc:
            self._append_log(f"Aviso ao salvar perfil: {exc}")

        def _try_auto_discover(current_ip: str) -> bool:
            self._ui_queue.put(("status", ("Procurando...", "working")))
            self._q_log(
                f"IP {current_ip} não respondeu. Procurando câmera automaticamente na rede..."
            )
            cam = discover_camera(
                last_ip=None,
                camera_mac=cfg.camera_mac,
                port=cfg.port,
                timeout=3.5,
            )
            if cam is None:
                self._q_log(
                    "Nenhuma câmera Canon encontrada na rede. Verifique se o Wi-Fi "
                    "da T6 está ativo no modo 'Conectar a smartphone'."
                )
                self._ui_queue.put(("done", "Câmera não encontrada"))
                return False
            cfg.ip = cam.ip
            self._ui_queue.put(("ip_found", cam.ip))
            try:
                save_config(cfg, self.config_path)
            except OSError:
                pass
            self._q_log(
                f"Câmera encontrada em {cam.ip} (via {cam.source}: {cam.description})."
            )
            if mode == "batch":
                self._ui_queue.put(("status", ("Baixando...", "downloading")))
            else:
                self._ui_queue.put(("status", ("Diagnóstico...", "working")))
            return True

        def _work() -> None:
            if cfg.ip.lower() == "auto":
                if not _try_auto_discover(cfg.ip):
                    return

            retried = False
            while True:
                client_ref = self._make_client(cfg, probe_mode=(mode == "probe"))
                if client_ref is None:
                    self._ui_queue.put(("done", "GUID inválido"))
                    return
                try:
                    if mode == "probe":
                        client_ref.run_probe()
                        self._remember_camera(cfg, client_ref)
                        self._ui_queue.put(("done", "Diagnóstico OK"))
                        return

                    with client_ref:
                        self._remember_camera(cfg, client_ref)
                        dev = client_ref.get_device_info()
                        self._q_log(
                            f"Conectada: {dev.manufacturer} {dev.model} (FW {dev.device_version})"
                        )
                        out_dir = Path(cfg.out_dir)

                        count = client_ref.download_batch(
                            out_dir=out_dir,
                            include_all=cfg.include_all,
                            skip_existing=cfg.skip_existing,
                            progress_cb=self._q_progress,
                            group_by_date=cfg.group_by_date,
                            stop_event=self._stop_event,
                            preview_cb=self._q_preview,
                        )
                        self._q_log(f"Concluído. {count} arquivo(s) baixado(s) em '{out_dir}'.")
                        self._ui_queue.put(("done", f"Concluído ({count})"))
                        return
                except InitFailError as exc:
                    self._q_log(f"Erro: {exc}")
                    if exc.reason == INIT_FAIL_REJECTED:
                        self._ui_queue.put(("done", "Aguardando pareamento"))
                        self._ui_queue.put(("pairing_help", mode))
                    else:
                        self._ui_queue.put(("done", "Erro na conexão"))
                    return
                except OSError as exc:
                    # Só aciona descoberta automática se falhou antes de conectar
                    # (evita repetir o fluxo após erro de transferência no meio do download).
                    if not retried and not client_ref.is_connected and client_ref.ack_info is None:
                        retried = True
                        if _try_auto_discover(cfg.ip):
                            continue
                        return
                    self._q_log(f"Erro: {exc}")
                    self._ui_queue.put(("done", "Erro na conexão"))
                    return
                except PtpIpError as exc:
                    self._q_log(f"Erro: {exc}")
                    self._ui_queue.put(("done", "Erro na conexão"))
                    return

        if mode == "batch":
            self.current_file_var.set("Preparando download...")
            self.preview_meta_var.set("Aguardando primeiro arquivo...")
            self._start_worker("Baixando...", _work, tone="downloading")
        else:
            self._start_worker("Diagnóstico...", _work, tone="working")

    def _start_batch(self) -> None:
        self._run_session("batch")

    def _start_probe(self) -> None:
        self._run_session("probe")

    def _on_close(self) -> None:
        self._stop_event.set()
        self._save_current_config(silent=True)
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=1.5)
        self.root.destroy()


def launch_gui() -> int:
    _set_windows_app_id()
    root = tk.Tk()
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        legacy_cfg = (exe_dir / DEFAULT_CONFIG_FILE.name, DEFAULT_CONFIG_FILE)
        legacy_guid = (exe_dir / DEFAULT_GUID_FILE.name, DEFAULT_GUID_FILE)
    else:
        legacy_cfg = (DEFAULT_CONFIG_FILE,)
        legacy_guid = (DEFAULT_GUID_FILE,)
    config_path = migrate_legacy_file_if_needed(get_default_config_path(), legacy_cfg)
    migrate_legacy_file_if_needed(get_default_guid_path(), legacy_guid)
    CanonWiFiPullGUI(root, config_path=config_path)
    root.mainloop()
    return 0
