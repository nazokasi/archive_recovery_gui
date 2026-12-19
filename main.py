from __future__ import annotations

import re
import threading
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from attack_runner import (
    AttackConfig,
    AttackRunner,
    DeviceInfo,
    TelemetryData,
    compute_mask_keyspace,
    format_duration,
    query_devices,
)
from config_manager import AppSettings, ConfigManager
from engine_manager import EngineManager, EnginePaths, EngineUpdateInfo, GitHubRateLimitError
from hash_extractor import HashExtractionError, HashExtractor, HashTarget
from potfile_manager import PotfileManager

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

NAV_TITLES: dict[str, str] = {
    "mask": "Maske Saldırısı (-a 3)",
    "dictionary": "Sözlük Saldırısı (-a 0)",
    "ram_pipe": "Akıllı Kombinasyon (RAM Pipe)",
    "hybrid": "Hibrit Saldırı (-a 6 / -a 7)",
    "potfile": "Kırılan Şifreler (Potfile)",
    "logs": "Log & Tanılama",
    "settings": "Ayarlar & Özelleştirme",
}

ATTACK_SECTIONS = {"mask", "dictionary", "ram_pipe", "hybrid"}

ACCENT_PALETTES: dict[str, tuple[str, str, str]] = {
    "apple_blue": ("#0A84FF", "#0066CC", "#16335A"),
    "indigo": ("#5E5CE6", "#4B48C9", "#282761"),
    "emerald": ("#30D158", "#24A845", "#134324"),
    "amber": ("#FF9F0A", "#D98200", "#4A3006"),
}

ACCENT_LABELS = {
    "Apple Mavi": "apple_blue",
    "Kraliyet İndigo": "indigo",
    "Zümrüt Yeşili": "emerald",
    "Kehribar Turuncu": "amber",
}
ACCENT_REVERSE = {v: k for k, v in ACCENT_LABELS.items()}

WORKLOAD_MAP = {
    "1 - Düşük (Arka Plan)": 1,
    "2 - Varsayılan (Dengeli)": 2,
    "3 - Yüksek (Performans)": 3,
    "4 - Maksimum (Nightmare)": 4,
}
WORKLOAD_REVERSE = {v: k for k, v in WORKLOAD_MAP.items()}

DEVICE_TYPE_MAP = {
    "Otomatik (Önerilen)": "",
    "Sadece GPU (-D 2)": "2",
    "Sadece CPU (-D 1)": "1",
    "GPU + CPU (-D 1,2)": "1,2",
}
DEVICE_TYPE_REVERSE = {v: k for k, v in DEVICE_TYPE_MAP.items()}


class ArchiveRecoveryApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Modern Arşiv Şifre Kurtarma")
        self.geometry("1060x830")
        self.minsize(920, 720)

        self.engine_manager = EngineManager()
        self.config_manager = ConfigManager(self.engine_manager.data_dir / "config.json")
        self.potfile_manager = PotfileManager(self.engine_manager.potfile_path)
        self.settings: AppSettings = self.config_manager.load()

        self.engine_paths: EnginePaths | None = None
        self.attack_runner: AttackRunner | None = None

        self.selected_archive: Path | None = None
        self.extracted_targets: list[HashTarget] = []
        self.selected_wordlist: Path | None = (
            Path(self.settings.last_wordlist)
            if self.settings.last_wordlist and Path(self.settings.last_wordlist).exists()
            else None
        )
        self.rule_files: list[Path] = []
        self.custom_rule_path: Path | None = None
        self.detected_devices: list[DeviceInfo] = []
        self.device_vars: dict[int, ctk.BooleanVar] = {}

        self._indeterminate_active = False
        self._sidebar_open = False
        self._active_section = (
            self.settings.last_section if self.settings.last_section in NAV_TITLES else "mask"
        )
        self._last_attack_section = (
            self._active_section if self._active_section in ATTACK_SECTIONS else "mask"
        )
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._views: dict[str, ctk.CTkFrame] = {}

        self._build_ui()
        self._apply_accent_theme()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._start_engine_check)

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        self.configure(fg_color="#0D1017")
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # 1. Top Header Bar
        self.header_frame = ctk.CTkFrame(self, corner_radius=0, height=62, fg_color="#141923")
        self.header_frame.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.header_frame.grid_columnconfigure(2, weight=1)

        self.menu_btn = ctk.CTkButton(
            self.header_frame,
            text="☰",
            width=42,
            height=36,
            corner_radius=10,
            font=ctk.CTkFont(size=20, weight="bold"),
            fg_color="#1F2937",
            hover_color="#374151",
            text_color="#FFFFFF",
            command=self._toggle_sidebar,
        )
        self.menu_btn.grid(row=0, column=0, padx=(14, 10), pady=12)

        self.title_label = ctk.CTkLabel(
            self.header_frame,
            text="Arşiv Şifre Kurtarma",
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color="#FFFFFF",
        )
        self.title_label.grid(row=0, column=1, padx=(0, 12), pady=12, sticky="w")

        self.active_mode_badge = ctk.CTkLabel(
            self.header_frame,
            text=NAV_TITLES[self._active_section],
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#16335A",
            text_color="#FFFFFF",
            corner_radius=8,
            padx=12,
            pady=4,
        )
        self.active_mode_badge.grid(row=0, column=2, padx=6, pady=12, sticky="w")

        engine_box = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        engine_box.grid(row=0, column=3, padx=(8, 16), pady=8, sticky="e")

        self.engine_status_badge = ctk.CTkLabel(
            engine_box,
            text="Motorlar kontrol ediliyor...",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#E5E7EB",
        )
        self.engine_status_badge.grid(row=0, column=0, sticky="e")

        self.engine_progress = ctk.CTkProgressBar(engine_box, width=190, height=7, corner_radius=4)
        self.engine_progress.grid(row=1, column=0, pady=(4, 0), sticky="e")
        self.engine_progress.set(0)

        # 2. Collapsible Left Sidebar Drawer (Settings pinned at bottom)
        self.sidebar_frame = ctk.CTkFrame(self, width=240, corner_radius=0, fg_color="#111622")
        self.sidebar_frame.grid(row=1, column=0, sticky="ns")
        self.sidebar_frame.grid_propagate(False)
        self._build_sidebar()
        if not self._sidebar_open:
            self.sidebar_frame.grid_remove()

        # 3. Main Content Container
        self.content_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.content_frame.grid(row=1, column=1, padx=16, pady=12, sticky="nsew")
        self.content_frame.grid_columnconfigure(0, weight=1)
        self.content_frame.grid_rowconfigure(1, weight=1)

        self._build_archive_card()
        self._build_workspace_views()
        self._build_control_card()
        self._build_result_card()

        self._select_section(self._active_section)
        self._refresh_resume_button()

    def _build_sidebar(self) -> None:
        self.sidebar_frame.grid_columnconfigure(0, weight=1)
        self.sidebar_frame.grid_rowconfigure(9, weight=1)  # Spacer pushes Settings to bottom

        ctk.CTkLabel(
            self.sidebar_frame,
            text="SALDIRI MODLARI",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#9CA3AF",
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(16, 6), sticky="ew")

        attack_items = [
            ("mask", "Maske Saldırısı"),
            ("dictionary", "Sözlük Saldırısı"),
            ("ram_pipe", "Akıllı Kombinasyon"),
            ("hybrid", "Hibrit Saldırı"),
        ]
        for row_idx, (key, label) in enumerate(attack_items, start=1):
            btn = ctk.CTkButton(
                self.sidebar_frame,
                text=label,
                anchor="w",
                height=38,
                corner_radius=10,
                fg_color="transparent",
                hover_color="#1F2937",
                text_color="#FFFFFF",
                font=ctk.CTkFont(size=13, weight="bold"),
                command=lambda k=key: self._select_section(k),
            )
            btn.grid(row=row_idx, column=0, padx=10, pady=3, sticky="ew")
            self._nav_buttons[key] = btn

        ctk.CTkFrame(self.sidebar_frame, height=1, fg_color="#1F2937").grid(
            row=5, column=0, padx=14, pady=12, sticky="ew"
        )

        ctk.CTkLabel(
            self.sidebar_frame,
            text="ARAÇLAR",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#9CA3AF",
            anchor="w",
        ).grid(row=6, column=0, padx=16, pady=(2, 6), sticky="ew")

        for row_idx, (key, label) in enumerate(
            [("potfile", "Kırılan Şifreler"), ("logs", "Log & Tanılama")], start=7
        ):
            btn = ctk.CTkButton(
                self.sidebar_frame,
                text=label,
                anchor="w",
                height=36,
                corner_radius=10,
                fg_color="transparent",
                hover_color="#1F2937",
                text_color="#FFFFFF",
                font=ctk.CTkFont(size=13),
                command=lambda k=key: self._select_section(k),
            )
            btn.grid(row=row_idx, column=0, padx=10, pady=3, sticky="ew")
            self._nav_buttons[key] = btn

        # Bottom separator & pinned Settings button
        ctk.CTkFrame(self.sidebar_frame, height=1, fg_color="#1F2937").grid(
            row=10, column=0, padx=14, pady=(8, 6), sticky="ew"
        )
        settings_btn = ctk.CTkButton(
            self.sidebar_frame,
            text="⚙  Ayarlar",
            anchor="w",
            height=40,
            corner_radius=10,
            fg_color="transparent",
            hover_color="#1F2937",
            text_color="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self._select_section("settings"),
        )
        settings_btn.grid(row=11, column=0, padx=10, pady=(2, 14), sticky="ew")
        self._nav_buttons["settings"] = settings_btn

    def _build_archive_card(self) -> None:
        self.file_frame = ctk.CTkFrame(self.content_frame, corner_radius=14, fg_color="#171C28")
        self.file_frame.grid(row=0, column=0, pady=(0, 8), sticky="ew")
        self.file_frame.grid_columnconfigure(1, weight=1)

        self.select_file_btn = ctk.CTkButton(
            self.file_frame,
            text="Arşiv Seç (.zip / .rar)",
            corner_radius=10,
            width=185,
            height=36,
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_select_archive,
            state="disabled",
        )
        self.select_file_btn.grid(row=0, column=0, padx=14, pady=10)

        self.file_path_label = ctk.CTkLabel(
            self.file_frame,
            text="Henüz arşiv dosyası seçilmedi.",
            anchor="w",
            text_color="#D1D5DB",
        )
        self.file_path_label.grid(row=0, column=1, padx=(4, 10), pady=10, sticky="ew")

        self.target_var = ctk.StringVar(value="Tümü (Otomatik Sıra)")
        self.target_dropdown = ctk.CTkOptionMenu(
            self.file_frame,
            variable=self.target_var,
            values=["Tümü (Otomatik Sıra)"],
            width=215,
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            state="disabled",
        )
        self.target_dropdown.grid(row=0, column=2, padx=(0, 14), pady=10)

        self.hash_info_label = ctk.CTkLabel(
            self.file_frame,
            text="Hash Durumu: Bekleniyor",
            anchor="w",
            font=ctk.CTkFont(size=12),
            text_color="#93C5FD",
        )
        self.hash_info_label.grid(row=1, column=0, columnspan=3, padx=14, pady=(0, 10), sticky="ew")

    def _build_workspace_views(self) -> None:
        self.workspace_container = ctk.CTkFrame(self.content_frame, corner_radius=14, fg_color="#171C28")
        self.workspace_container.grid(row=1, column=0, pady=4, sticky="nsew")
        self.workspace_container.grid_columnconfigure(0, weight=1)
        self.workspace_container.grid_rowconfigure(0, weight=1)

        for key in NAV_TITLES:
            frame = ctk.CTkFrame(self.workspace_container, fg_color="transparent")
            frame.grid(row=0, column=0, sticky="nsew")
            frame.grid_remove()
            self._views[key] = frame

        self._build_mask_view(self._views["mask"])
        self._build_dict_view(self._views["dictionary"])
        self._build_pipe_view(self._views["ram_pipe"])
        self._build_hybrid_view(self._views["hybrid"])
        self._build_potfile_view(self._views["potfile"])
        self._build_logs_view(self._views["logs"])
        self._build_settings_view(self._views["settings"])

    def _build_mask_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            parent,
            text="Maske Saldırısı (-a 3)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(14, 4), sticky="w")

        self.mask_mode_var = ctk.StringVar(value="Aralık + Karakter Seti")
        self.mask_mode_seg = ctk.CTkSegmentedButton(
            parent,
            values=["Aralık + Karakter Seti", "Özel Maske Şablonu"],
            variable=self.mask_mode_var,
            text_color="#FFFFFF",
            command=self._on_mask_submode_change,
        )
        self.mask_mode_seg.grid(row=1, column=0, padx=16, pady=(4, 10), sticky="w")

        self.mask_range_frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.mask_range_frame.grid(row=2, column=0, padx=16, pady=4, sticky="ew")
        self.mask_range_frame.grid_columnconfigure((0, 1), weight=1)

        len_row = ctk.CTkFrame(self.mask_range_frame, fg_color="transparent")
        len_row.grid(row=0, column=0, columnspan=2, pady=(0, 8), sticky="ew")

        ctk.CTkLabel(len_row, text="Min Uzunluk:", text_color="#FFFFFF").grid(row=0, column=0, padx=(0, 8))
        self.min_len_var = ctk.StringVar(value="1")
        self.min_len_var.trace_add("write", lambda *_: self._update_mask_keyspace_preview())
        ctk.CTkEntry(len_row, textvariable=self.min_len_var, width=65, text_color="#FFFFFF").grid(
            row=0, column=1, padx=(0, 20)
        )

        ctk.CTkLabel(len_row, text="Max Uzunluk:", text_color="#FFFFFF").grid(row=0, column=2, padx=(0, 8))
        self.max_len_var = ctk.StringVar(value="6")
        self.max_len_var.trace_add("write", lambda *_: self._update_mask_keyspace_preview())
        ctk.CTkEntry(len_row, textvariable=self.max_len_var, width=65, text_color="#FFFFFF").grid(
            row=0, column=3
        )

        charset_frame = ctk.CTkFrame(self.mask_range_frame, corner_radius=10, fg_color="#1E2534")
        charset_frame.grid(row=1, column=0, columnspan=2, sticky="ew")
        charset_frame.grid_columnconfigure((0, 1), weight=1)

        self.chk_digits = ctk.BooleanVar(value=True)
        self.chk_lower = ctk.BooleanVar(value=True)
        self.chk_upper = ctk.BooleanVar(value=False)
        self.chk_special = ctk.BooleanVar(value=False)
        for var in (self.chk_digits, self.chk_lower, self.chk_upper, self.chk_special):
            var.trace_add("write", lambda *_: self._update_mask_keyspace_preview())

        ctk.CTkCheckBox(charset_frame, text="Rakam (?d)", variable=self.chk_digits, text_color="#FFFFFF").grid(
            row=0, column=0, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Küçük Harf (?l)", variable=self.chk_lower, text_color="#FFFFFF").grid(
            row=0, column=1, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Büyük Harf (?u)", variable=self.chk_upper, text_color="#FFFFFF").grid(
            row=1, column=0, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Sembol (?s)", variable=self.chk_special, text_color="#FFFFFF").grid(
            row=1, column=1, padx=14, pady=10, sticky="w"
        )

        self.mask_pattern_frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.mask_pattern_frame.grid(row=2, column=0, padx=16, pady=4, sticky="ew")
        self.mask_pattern_frame.grid_columnconfigure(0, weight=1)
        self.mask_pattern_frame.grid_remove()

        ctk.CTkLabel(
            self.mask_pattern_frame,
            text="Özel Maske Şablonu (Örnek: Sirket?d?d?d?d veya ?u?l?l?l?d?d):",
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, pady=(0, 6), sticky="w")

        self.custom_mask_var = ctk.StringVar(value="?u?l?l?l?d?d")
        self.custom_mask_var.trace_add("write", lambda *_: self._update_mask_keyspace_preview())
        ctk.CTkEntry(self.mask_pattern_frame, textvariable=self.custom_mask_var, height=36, text_color="#FFFFFF").grid(
            row=1, column=0, sticky="ew"
        )

        preset_row = ctk.CTkFrame(self.mask_pattern_frame, fg_color="transparent")
        preset_row.grid(row=2, column=0, pady=(8, 0), sticky="w")
        for idx, pat in enumerate(("?d?d?d?d", "?d?d?d?d?d?d", "?u?l?l?l?d?d", "202?d?l?l?l")):
            ctk.CTkButton(
                preset_row,
                text=pat,
                width=105,
                height=28,
                fg_color="#252D3F",
                hover_color="#374151",
                text_color="#FFFFFF",
                command=lambda p=pat: self.custom_mask_var.set(p),
            ).grid(row=0, column=idx, padx=(0, 8))

        self.keyspace_label = ctk.CTkLabel(
            parent,
            text="",
            anchor="w",
            font=ctk.CTkFont(size=12),
            text_color="#93C5FD",
        )
        self.keyspace_label.grid(row=3, column=0, padx=16, pady=(12, 10), sticky="ew")
        self._update_mask_keyspace_preview()

    def _build_dict_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            parent,
            text="Sözlük Saldırısı (-a 0)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, padx=16, pady=(14, 8), sticky="w")

        self.select_wordlist_btn = ctk.CTkButton(
            parent,
            text="Wordlist Seç (.txt)",
            corner_radius=10,
            width=170,
            height=36,
            text_color="#FFFFFF",
            command=self._on_select_wordlist,
        )
        self.select_wordlist_btn.grid(row=1, column=0, padx=16, pady=8, sticky="w")

        self.wordlist_label = ctk.CTkLabel(
            parent,
            text=str(self.selected_wordlist) if self.selected_wordlist else "Henüz sözlük seçilmedi.",
            anchor="w",
            text_color="#F3F4F6" if self.selected_wordlist else "#D1D5DB",
        )
        self.wordlist_label.grid(row=1, column=1, padx=(4, 16), pady=8, sticky="ew")

        ctk.CTkLabel(
            parent,
            text="Hashcat Kural Dosyası (.rule — Opsiyonel):",
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=2, column=0, columnspan=2, padx=16, pady=(12, 4), sticky="w")

        rule_row = ctk.CTkFrame(parent, fg_color="transparent")
        rule_row.grid(row=3, column=0, columnspan=2, padx=16, pady=4, sticky="ew")
        rule_row.grid_columnconfigure(0, weight=1)

        self.rule_var = ctk.StringVar(value="Kural Yok (Saf Sözlük)")
        self.rule_dropdown = ctk.CTkOptionMenu(
            rule_row,
            variable=self.rule_var,
            values=["Kural Yok (Saf Sözlük)"],
            text_color="#FFFFFF",
        )
        self.rule_dropdown.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        ctk.CTkButton(
            rule_row,
            text="Harici .rule Seç",
            width=140,
            fg_color="#252D3F",
            hover_color="#374151",
            text_color="#FFFFFF",
            command=self._on_select_custom_rule,
        ).grid(row=0, column=1)

    def _build_pipe_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(parent, fg_color="transparent")
        header.grid(row=0, column=0, padx=16, pady=(14, 6), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Akıllı Kombinasyon (Princeprocessor RAM Pipe)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.keyword_count_label = ctk.CTkLabel(
            header, text="0 kelime", text_color="#D1D5DB", font=ctk.CTkFont(size=12)
        )
        self.keyword_count_label.grid(row=0, column=1, padx=(0, 10))

        ctk.CTkButton(
            header,
            text="Temizle",
            width=80,
            height=28,
            fg_color="#252D3F",
            hover_color="#374151",
            text_color="#FFFFFF",
            command=self._clear_keywords,
        ).grid(row=0, column=2)

        self.keywords_textbox = ctk.CTkTextbox(parent, corner_radius=10, height=130, text_color="#FFFFFF")
        self.keywords_textbox.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="nsew")
        self.keywords_textbox.bind("<KeyRelease>", lambda _e: self._update_keyword_count())

        opts = ctk.CTkFrame(parent, corner_radius=10, fg_color="#1E2534")
        opts.grid(row=2, column=0, padx=16, pady=(0, 12), sticky="ew")

        ctk.CTkLabel(opts, text="Şifre Min:", text_color="#FFFFFF").grid(row=0, column=0, padx=(12, 4), pady=10)
        self.pp_pw_min_var = ctk.StringVar(value="1")
        ctk.CTkEntry(opts, textvariable=self.pp_pw_min_var, width=52, text_color="#FFFFFF").grid(
            row=0, column=1, padx=(0, 12)
        )

        ctk.CTkLabel(opts, text="Şifre Max:", text_color="#FFFFFF").grid(row=0, column=2, padx=(0, 4))
        self.pp_pw_max_var = ctk.StringVar(value="16")
        ctk.CTkEntry(opts, textvariable=self.pp_pw_max_var, width=52, text_color="#FFFFFF").grid(
            row=0, column=3, padx=(0, 16)
        )

        ctk.CTkLabel(opts, text="Eleman Min:", text_color="#FFFFFF").grid(row=0, column=4, padx=(0, 4))
        self.pp_elem_min_var = ctk.StringVar(value="1")
        ctk.CTkEntry(opts, textvariable=self.pp_elem_min_var, width=52, text_color="#FFFFFF").grid(
            row=0, column=5, padx=(0, 12)
        )

        ctk.CTkLabel(opts, text="Eleman Max:", text_color="#FFFFFF").grid(row=0, column=6, padx=(0, 4))
        self.pp_elem_max_var = ctk.StringVar(value="4")
        ctk.CTkEntry(opts, textvariable=self.pp_elem_max_var, width=52, text_color="#FFFFFF").grid(
            row=0, column=7, padx=(0, 16)
        )

        self.pp_case_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(opts, text="Harf Permütasyonu", variable=self.pp_case_var, text_color="#FFFFFF").grid(
            row=0, column=8, padx=(0, 12)
        )

    def _build_hybrid_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            parent,
            text="Hibrit Saldırı (-a 6 / -a 7)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, padx=16, pady=(14, 8), sticky="w")

        self.hybrid_dir_var = ctk.StringVar(value="Sözlük + Maske (-a 6)")
        ctk.CTkSegmentedButton(
            parent,
            values=["Sözlük + Maske (-a 6)", "Maske + Sözlük (-a 7)"],
            variable=self.hybrid_dir_var,
            text_color="#FFFFFF",
        ).grid(row=1, column=0, columnspan=2, padx=16, pady=(0, 10), sticky="w")

        ctk.CTkButton(
            parent,
            text="Wordlist Seç (.txt)",
            width=170,
            height=36,
            text_color="#FFFFFF",
            command=self._on_select_wordlist,
        ).grid(row=2, column=0, padx=16, pady=6, sticky="w")

        self.hybrid_wordlist_label = ctk.CTkLabel(
            parent,
            text=str(self.selected_wordlist) if self.selected_wordlist else "Henüz sözlük seçilmedi.",
            anchor="w",
            text_color="#F3F4F6" if self.selected_wordlist else "#D1D5DB",
        )
        self.hybrid_wordlist_label.grid(row=2, column=1, padx=(4, 16), pady=6, sticky="ew")

        ctk.CTkLabel(parent, text="Eklenecek Maske (Örnek: ?d?d?d?d):", text_color="#FFFFFF", anchor="w").grid(
            row=3, column=0, columnspan=2, padx=16, pady=(10, 4), sticky="w"
        )
        self.hybrid_mask_var = ctk.StringVar(value="?d?d?d?d")
        ctk.CTkEntry(parent, textvariable=self.hybrid_mask_var, height=36, text_color="#FFFFFF").grid(
            row=4, column=0, columnspan=2, padx=16, pady=4, sticky="ew"
        )

        preset_row = ctk.CTkFrame(parent, fg_color="transparent")
        preset_row.grid(row=5, column=0, columnspan=2, padx=16, pady=(6, 12), sticky="w")
        for idx, pat in enumerate(("?d?d", "?d?d?d?d", "202?d", "!?d?d", "?s?d?d")):
            ctk.CTkButton(
                preset_row,
                text=pat,
                width=88,
                height=28,
                fg_color="#252D3F",
                hover_color="#374151",
                text_color="#FFFFFF",
                command=lambda p=pat: self.hybrid_mask_var.set(p),
            ).grid(row=0, column=idx, padx=(0, 8))

    def _build_potfile_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            parent,
            text="Kırılan Şifreler (cracked.potfile)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(14, 6), sticky="w")

        top_bar = ctk.CTkFrame(parent, fg_color="transparent")
        top_bar.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)

        self.pot_search_var = ctk.StringVar()
        self.pot_search_var.trace_add("write", lambda *_: self._refresh_potfile_view())
        ctk.CTkEntry(
            top_bar,
            textvariable=self.pot_search_var,
            placeholder_text="Şifre, format veya hash ara...",
            text_color="#FFFFFF",
        ).grid(row=0, column=0, padx=(0, 8), sticky="ew")

        ctk.CTkButton(
            top_bar,
            text="Yenile",
            width=90,
            text_color="#FFFFFF",
            command=self._refresh_potfile_view,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            top_bar,
            text="Tümünü Temizle",
            width=125,
            fg_color="#B91C1C",
            hover_color="#991B1B",
            text_color="#FFFFFF",
            command=self._on_clear_potfile,
        ).grid(row=0, column=2)

        self.pot_scroll = ctk.CTkScrollableFrame(parent, corner_radius=10, fg_color="#121722")
        self.pot_scroll.grid(row=2, column=0, padx=16, pady=(0, 12), sticky="nsew")
        self.pot_scroll.grid_columnconfigure(1, weight=1)

    def _build_logs_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(parent, fg_color="transparent")
        top.grid(row=0, column=0, padx=16, pady=(14, 6), sticky="ew")
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text="Log & Tanılama Çıktısı",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            top,
            text="Kopyala",
            width=90,
            fg_color="#252D3F",
            hover_color="#374151",
            text_color="#FFFFFF",
            command=self._copy_logs,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            top,
            text="Temizle",
            width=90,
            fg_color="#252D3F",
            hover_color="#374151",
            text_color="#FFFFFF",
            command=self._clear_logs,
        ).grid(row=0, column=2)

        self.logs_textbox = ctk.CTkTextbox(
            parent,
            corner_radius=10,
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#E5E7EB",
            state="disabled",
        )
        self.logs_textbox.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="nsew")

    def _build_settings_view(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        scroll.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        scroll.grid_columnconfigure(1, weight=1)

        # Appearance & Customization
        ctk.CTkLabel(
            scroll,
            text="Arayüz Özelleştirme",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, padx=8, pady=(6, 8), sticky="w")

        ctk.CTkLabel(scroll, text="Vurgu Rengi (Tema):", text_color="#FFFFFF", anchor="w").grid(
            row=1, column=0, padx=8, pady=6, sticky="w"
        )
        self.accent_var = ctk.StringVar(
            value=ACCENT_REVERSE.get(self.settings.accent_theme, "Apple Mavi")
        )
        ctk.CTkOptionMenu(
            scroll,
            variable=self.accent_var,
            values=list(ACCENT_LABELS.keys()),
            text_color="#FFFFFF",
            command=self._on_accent_changed,
        ).grid(row=1, column=1, padx=8, pady=6, sticky="ew")

        self.auto_update_var = ctk.BooleanVar(value=self.settings.auto_check_updates)
        ctk.CTkCheckBox(
            scroll,
            text="Açılışta motor güncellemelerini otomatik denetle",
            variable=self.auto_update_var,
            text_color="#FFFFFF",
            command=self._save_settings,
        ).grid(row=2, column=0, columnspan=2, padx=8, pady=6, sticky="w")

        # Hardware Tuning
        ctk.CTkLabel(
            scroll,
            text="Donanım & Performans Ayarları",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=3, column=0, columnspan=2, padx=8, pady=(14, 8), sticky="w")

        ctk.CTkButton(
            scroll,
            text="Cihazları Tara (hashcat -I)",
            width=195,
            text_color="#FFFFFF",
            command=self._on_scan_devices,
        ).grid(row=4, column=0, padx=8, pady=6, sticky="w")

        self.devices_info_label = ctk.CTkLabel(
            scroll,
            text="Henüz taranmadı (varsayılan cihazlar kullanılır).",
            anchor="w",
            text_color="#D1D5DB",
        )
        self.devices_info_label.grid(row=4, column=1, padx=8, pady=6, sticky="ew")

        self.devices_box = ctk.CTkFrame(scroll, corner_radius=8, fg_color="#121722")
        self.devices_box.grid(row=5, column=0, columnspan=2, padx=8, pady=(0, 10), sticky="ew")

        ctk.CTkLabel(scroll, text="Cihaz Tipi (-D):", text_color="#FFFFFF", anchor="w").grid(
            row=6, column=0, padx=8, pady=6, sticky="w"
        )
        self.device_type_var = ctk.StringVar(
            value=DEVICE_TYPE_REVERSE.get(self.settings.opencl_device_types, "Otomatik (Önerilen)")
        )
        ctk.CTkOptionMenu(
            scroll,
            variable=self.device_type_var,
            values=list(DEVICE_TYPE_MAP.keys()),
            text_color="#FFFFFF",
            command=lambda _v: self._save_settings(),
        ).grid(row=6, column=1, padx=8, pady=6, sticky="ew")

        ctk.CTkLabel(scroll, text="İş Yükü Profili (-w):", text_color="#FFFFFF", anchor="w").grid(
            row=7, column=0, padx=8, pady=6, sticky="w"
        )
        self.workload_var = ctk.StringVar(
            value=WORKLOAD_REVERSE.get(self.settings.workload_profile, "2 - Varsayılan (Dengeli)")
        )
        ctk.CTkOptionMenu(
            scroll,
            variable=self.workload_var,
            values=list(WORKLOAD_MAP.keys()),
            text_color="#FFFFFF",
            command=lambda _v: self._save_settings(),
        ).grid(row=7, column=1, padx=8, pady=6, sticky="ew")

        ctk.CTkLabel(scroll, text="Sıcaklık Limiti °C (0 = Kapalı):", text_color="#FFFFFF", anchor="w").grid(
            row=8, column=0, padx=8, pady=6, sticky="w"
        )
        self.temp_abort_var = ctk.StringVar(value=str(self.settings.temp_abort))
        ctk.CTkEntry(scroll, textvariable=self.temp_abort_var, width=100, text_color="#FFFFFF").grid(
            row=8, column=1, padx=8, pady=6, sticky="w"
        )

        self.force_var = ctk.BooleanVar(value=self.settings.force)
        ctk.CTkCheckBox(
            scroll,
            text="Uyarıları yoksay (--force)",
            variable=self.force_var,
            text_color="#FFFFFF",
            command=self._save_settings,
        ).grid(row=9, column=0, columnspan=2, padx=8, pady=6, sticky="w")

        self.optimized_kernel_var = ctk.BooleanVar(value=self.settings.optimized_kernel)
        ctk.CTkCheckBox(
            scroll,
            text="Optimize Çekirdek (-O — daha hızlı ama şifre uzunluğunu sınırlar)",
            variable=self.optimized_kernel_var,
            text_color="#FFFFFF",
            command=self._save_settings,
        ).grid(row=10, column=0, columnspan=2, padx=8, pady=6, sticky="w")

        # Engine Reinstall & Updates
        ctk.CTkLabel(
            scroll,
            text="Motor Yönetimi & Güncelleme",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        ).grid(row=11, column=0, columnspan=2, padx=8, pady=(16, 6), sticky="w")

        self.versions_label = ctk.CTkLabel(
            scroll,
            text="Kurulu sürümler okunuyor...",
            anchor="w",
            justify="left",
            text_color="#93C5FD",
        )
        self.versions_label.grid(row=12, column=0, columnspan=2, padx=8, pady=(0, 8), sticky="ew")

        engine_btns = ctk.CTkFrame(scroll, fg_color="transparent")
        engine_btns.grid(row=13, column=0, columnspan=2, padx=8, pady=(4, 12), sticky="w")

        self.check_updates_btn = ctk.CTkButton(
            engine_btns,
            text="Güncellemeleri Denetle & Kur",
            fg_color="#0A84FF",
            hover_color="#0066CC",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            command=self._on_check_and_install_updates,
        )
        self.check_updates_btn.grid(row=0, column=0, padx=(0, 10))

        self.repair_engines_btn = ctk.CTkButton(
            engine_btns,
            text="Motorları Sıfırdan Yeniden Yükle",
            fg_color="#D97706",
            hover_color="#B45309",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            command=self._on_repair_engines,
        )
        self.repair_engines_btn.grid(row=0, column=1)

        self._refresh_versions_label()

    def _build_control_card(self) -> None:
        self.control_frame = ctk.CTkFrame(self.content_frame, corner_radius=14, fg_color="#171C28")
        self.control_frame.grid(row=2, column=0, pady=(8, 4), sticky="ew")
        self.control_frame.grid_columnconfigure(0, weight=1)

        top_ctrl = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        top_ctrl.grid(row=0, column=0, padx=14, pady=(12, 6), sticky="ew")
        top_ctrl.grid_columnconfigure(1, weight=1)

        switches = ctk.CTkFrame(top_ctrl, fg_color="transparent")
        switches.grid(row=0, column=0, sticky="w")

        self.ignore_potfile_var = ctk.BooleanVar(value=self.settings.ignore_previous_cracked)
        ctk.CTkSwitch(
            switches,
            text="Önceki kırılanları yoksay",
            variable=self.ignore_potfile_var,
            text_color="#FFFFFF",
            command=self._save_settings,
        ).grid(row=0, column=0, padx=(0, 16))

        self.use_session_var = ctk.BooleanVar(value=self.settings.use_session)
        ctk.CTkSwitch(
            switches,
            text="Duraklat/Devam Desteği",
            variable=self.use_session_var,
            text_color="#FFFFFF",
            command=self._save_settings,
        ).grid(row=0, column=1)

        btn_group = ctk.CTkFrame(top_ctrl, fg_color="transparent")
        btn_group.grid(row=0, column=2, sticky="e")

        self.resume_btn = ctk.CTkButton(
            btn_group,
            text="Devam Et",
            corner_radius=10,
            width=105,
            height=36,
            fg_color="#D97706",
            hover_color="#B45309",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_resume_attack,
            state="disabled",
        )
        self.resume_btn.grid(row=0, column=0, padx=(0, 8))

        self.pause_btn = ctk.CTkButton(
            btn_group,
            text="Duraklat",
            corner_radius=10,
            width=95,
            height=36,
            fg_color="#D97706",
            hover_color="#B45309",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_pause_attack,
            state="disabled",
        )
        self.pause_btn.grid(row=0, column=1, padx=(0, 8))

        self.start_btn = ctk.CTkButton(
            btn_group,
            text="Saldırıyı Başlat",
            corner_radius=10,
            width=145,
            height=36,
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_start_attack,
            state="disabled",
        )
        self.start_btn.grid(row=0, column=2, padx=(0, 8))

        self.stop_btn = ctk.CTkButton(
            btn_group,
            text="Durdur",
            corner_radius=10,
            width=90,
            height=36,
            fg_color="#EF4444",
            hover_color="#DC2626",
            text_color="#FFFFFF",
            text_color_disabled="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_stop_attack,
            state="disabled",
        )
        self.stop_btn.grid(row=0, column=3)

        prog_row = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        prog_row.grid(row=1, column=0, padx=14, pady=(4, 6), sticky="ew")
        prog_row.grid_columnconfigure(0, weight=1)

        self.attack_progress = ctk.CTkProgressBar(prog_row, height=12, corner_radius=6)
        self.attack_progress.grid(row=0, column=0, padx=(0, 10), sticky="ew")
        self.attack_progress.set(0)

        self.lbl_pct = ctk.CTkLabel(prog_row, text="%0.0", width=62, anchor="e", text_color="#FFFFFF")
        self.lbl_pct.grid(row=0, column=1, sticky="e")

        metrics_row = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        metrics_row.grid(row=2, column=0, padx=14, pady=(0, 12), sticky="ew")
        metrics_row.grid_columnconfigure((0, 1, 2, 3, 4, 5), weight=1)

        self.lbl_status = ctk.CTkLabel(metrics_row, text="Durum: Hazır", anchor="w", text_color="#E5E7EB")
        self.lbl_status.grid(row=0, column=0, sticky="w")

        self.lbl_speed = ctk.CTkLabel(metrics_row, text="Hız: -", anchor="center", text_color="#E5E7EB")
        self.lbl_speed.grid(row=0, column=1)

        self.lbl_eta = ctk.CTkLabel(metrics_row, text="Kalan: -", anchor="center", text_color="#E5E7EB")
        self.lbl_eta.grid(row=0, column=2)

        self.lbl_elapsed = ctk.CTkLabel(metrics_row, text="Süre: -", anchor="center", text_color="#E5E7EB")
        self.lbl_elapsed.grid(row=0, column=3)

        self.lbl_temp = ctk.CTkLabel(metrics_row, text="GPU Sıcaklık: -", anchor="center", text_color="#E5E7EB")
        self.lbl_temp.grid(row=0, column=4)

        self.lbl_util = ctk.CTkLabel(metrics_row, text="GPU Kullanım: -", anchor="e", text_color="#E5E7EB")
        self.lbl_util.grid(row=0, column=5, sticky="e")

    def _build_result_card(self) -> None:
        self.result_frame = ctk.CTkFrame(
            self.content_frame,
            corner_radius=14,
            fg_color="#13221B",
            border_width=1,
            border_color="#10B981",
        )
        self.result_frame.grid(row=3, column=0, pady=(4, 0), sticky="ew")
        self.result_frame.grid_columnconfigure(1, weight=1)
        self.result_frame.grid_remove()

        self.result_title = ctk.CTkLabel(
            self.result_frame,
            text="Kırılan Şifre:",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#34D399",
        )
        self.result_title.grid(row=0, column=0, padx=14, pady=12)

        self.result_entry = ctk.CTkEntry(
            self.result_frame,
            font=ctk.CTkFont(size=15, weight="bold"),
            corner_radius=8,
            text_color="#FFFFFF",
            state="readonly",
        )
        self.result_entry.grid(row=0, column=1, padx=8, pady=12, sticky="ew")

        self.copy_btn = ctk.CTkButton(
            self.result_frame,
            text="Kopyala",
            corner_radius=8,
            width=100,
            text_color="#FFFFFF",
            command=self._on_copy_password,
        )
        self.copy_btn.grid(row=0, column=2, padx=14, pady=12)

    # ------------------------------------------------------------------
    # Theme, Sidebar & Navigation
    # ------------------------------------------------------------------

    def _on_accent_changed(self, _val: str) -> None:
        self._save_settings()
        self._apply_accent_theme()

    def _apply_accent_theme(self) -> None:
        key = self.settings.accent_theme
        primary, hover, soft = ACCENT_PALETTES.get(key, ACCENT_PALETTES["apple_blue"])
        self.active_mode_badge.configure(fg_color=soft, text_color="#FFFFFF")
        self.select_file_btn.configure(fg_color=primary, hover_color=hover)
        self.select_wordlist_btn.configure(fg_color=primary, hover_color=hover)
        self.check_updates_btn.configure(fg_color=primary, hover_color=hover)
        self.attack_progress.configure(progress_color=primary)
        self.engine_progress.configure(progress_color=primary)
        self._select_section(self._active_section)

    def _toggle_sidebar(self) -> None:
        self._sidebar_open = not self._sidebar_open
        if self._sidebar_open:
            self.sidebar_frame.grid()
        else:
            self.sidebar_frame.grid_remove()
        self._save_settings()

    def _select_section(self, section: str) -> None:
        if section not in self._views:
            return
        for key, frame in self._views.items():
            if key == section:
                frame.grid()
            else:
                frame.grid_remove()

        _primary, _hover, soft = ACCENT_PALETTES.get(
            self.settings.accent_theme, ACCENT_PALETTES["apple_blue"]
        )
        for key, btn in self._nav_buttons.items():
            if key == section:
                btn.configure(fg_color=soft, text_color="#FFFFFF")
            else:
                btn.configure(fg_color="transparent", text_color="#FFFFFF")

        self._active_section = section
        if section in ATTACK_SECTIONS:
            self._last_attack_section = section
        self.active_mode_badge.configure(text=NAV_TITLES[section])

        if section == "potfile":
            self._refresh_potfile_view()
        elif section == "settings":
            self._refresh_versions_label()

        self._save_settings()

    # ------------------------------------------------------------------
    # Engine Initialization, Reinstall & Updates
    # ------------------------------------------------------------------

    def _refresh_versions_label(self) -> None:
        if not hasattr(self, "versions_label"):
            return
        v = self.engine_manager.get_installed_versions()
        self.versions_label.configure(
            text=(
                f"Hashcat: {v['hashcat']}   |   "
                f"Prince (pp64): {v['prince']}   |   "
                f"John the Ripper: {v['john']}"
            )
        )

    def _start_engine_check(self) -> None:
        def _worker() -> None:
            try:
                paths = self.engine_manager.ensure_all_engines(
                    progress_cb=lambda pct, msg: self.after(0, self._update_engine_ui, pct, msg)
                )
                self.after(0, self._on_engines_ready, paths)
                if self.settings.auto_check_updates:
                    self._check_updates_silently()
            except GitHubRateLimitError as exc:
                self.after(0, self._on_engine_error, str(exc))
            except Exception as exc:
                self.after(0, self._on_engine_error, f"Motor kurulum hatası: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _check_updates_silently(self) -> None:
        try:
            updates = self.engine_manager.check_for_updates()
            outdated = [u for u in updates if u.update_available]
            if outdated:
                names = ", ".join(f"{u.display_name} ({u.latest_version})" for u in outdated)
                self.after(
                    0,
                    lambda: (
                        self.engine_status_badge.configure(
                            text="Güncelleme Mevcut (Ayarlar'dan kurun)", text_color="#FBBF24"
                        ),
                        self._append_log(f"[GÜNCELLEME] Yeni sürüm bulundu: {names}"),
                    ),
                )
        except Exception:
            pass

    def _update_engine_ui(self, pct: float, msg: str) -> None:
        self.engine_progress.set(pct)
        self.engine_status_badge.configure(text=msg, text_color="#93C5FD")

    def _on_engines_ready(self, paths: EnginePaths) -> None:
        self.engine_paths = paths
        self.engine_progress.set(1.0)
        self.engine_status_badge.configure(text="Motorlar Hazır", text_color="#34D399")
        self.select_file_btn.configure(state="normal")
        self.repair_engines_btn.configure(state="normal")
        self.check_updates_btn.configure(state="normal")

        self.attack_runner = AttackRunner(
            hashcat_exe=paths.hashcat,  # type: ignore[arg-type]
            pp64_exe=paths.pp64,  # type: ignore[arg-type]
            temp_dir=self.engine_manager.temp_dir,
            potfile_path=self.engine_manager.potfile_path,
        )
        self._refresh_rule_files()
        self._refresh_versions_label()
        self._refresh_resume_button()

    def _on_engine_error(self, message: str) -> None:
        self.engine_status_badge.configure(text="Motor Hatası", text_color="#F87171")
        self.repair_engines_btn.configure(state="normal")
        self.check_updates_btn.configure(state="normal")
        self._append_log(f"[MOTOR HATASI] {message}")
        messagebox.showwarning("Motor İndirme Uyarısı", message)

    def _run_clean_engine_install(self, label: str) -> None:
        self.repair_engines_btn.configure(state="disabled")
        self.check_updates_btn.configure(state="disabled")
        self.select_file_btn.configure(state="disabled")
        self.start_btn.configure(state="disabled")
        self.engine_progress.set(0)
        self.engine_status_badge.configure(text=label, text_color="#FBBF24")

        def _worker() -> None:
            try:
                paths = self.engine_manager.reinstall_engines(
                    progress_cb=lambda pct, msg: self.after(0, self._update_engine_ui, pct, msg)
                )
                self.after(0, self._on_engines_ready, paths)
                self.after(
                    0,
                    lambda: messagebox.showinfo(
                        "Tamamlandı",
                        "Motor klasörü temizlendi ve en güncel sürümler sıfırdan kuruldu.",
                    ),
                )
            except Exception as exc:
                self.after(0, self._on_engine_error, f"Kurulum hatası: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _on_repair_engines(self) -> None:
        if self.attack_runner and self.attack_runner.is_running:
            messagebox.showwarning("Uyarı", "Aktif saldırı varken motorlar yeniden yüklenemez.")
            return
        if not messagebox.askyesno(
            "Motorları Yeniden Yükle",
            "engines/ klasörünün içi tamamen silinecek ve tüm motorlar en baştan indirilecek. Devam edilsin mi?",
        ):
            return
        self._run_clean_engine_install("Motorlar sıfırdan yükleniyor...")

    def _on_check_and_install_updates(self) -> None:
        if self.attack_runner and self.attack_runner.is_running:
            messagebox.showwarning("Uyarı", "Aktif saldırı varken güncelleme yapılamaz.")
            return
        self.check_updates_btn.configure(state="disabled")
        self.engine_status_badge.configure(text="Güncellemeler denetleniyor...", text_color="#93C5FD")

        def _worker() -> None:
            try:
                updates = self.engine_manager.check_for_updates()
                self.after(0, self._handle_update_results, updates)
            except Exception as exc:
                self.after(
                    0,
                    lambda: (
                        self.check_updates_btn.configure(state="normal"),
                        self.engine_status_badge.configure(text="Güncelleme Hatası", text_color="#F87171"),
                        messagebox.showwarning("Güncelleme Denetimi", f"Denetim başarısız: {exc}"),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _handle_update_results(self, updates: list[EngineUpdateInfo]) -> None:
        self.check_updates_btn.configure(state="normal")
        lines = [
            f"• {u.display_name}: Kurulu {u.installed_version} -> Güncel {u.latest_version}"
            + (" [YENİ]" if u.update_available else " [Güncel]")
            for u in updates
        ]
        summary = "\n".join(lines)
        has_update = any(u.update_available for u in updates)
        if has_update:
            if messagebox.askyesno(
                "Güncelleme Bulundu",
                f"{summary}\n\nMotor klasörü temizlenip en yeni sürümler en baştan kurulsun mu?",
            ):
                self._run_clean_engine_install("En yeni sürümler kuruluyor...")
        else:
            self.engine_status_badge.configure(text="Tüm Motorlar Güncel", text_color="#34D399")
            messagebox.showinfo("Güncel", f"Tüm motorlar zaten en son sürümde:\n\n{summary}")

    def _refresh_rule_files(self) -> None:
        self.rule_files = self.engine_manager.list_rule_files()
        names = ["Kural Yok (Saf Sözlük)"] + [p.name for p in self.rule_files]
        self.rule_dropdown.configure(values=names)
        if self.settings.last_rule and self.settings.last_rule in names:
            self.rule_var.set(self.settings.last_rule)
        elif self.rule_var.get() not in names:
            self.rule_var.set("Kural Yok (Saf Sözlük)")

    # ------------------------------------------------------------------
    # File, Hash & Option Selection
    # ------------------------------------------------------------------

    def _on_select_archive(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Şifreli Arşiv Seç",
            filetypes=[("Desteklenen Arşivler", "*.zip *.rar"), ("ZIP", "*.zip"), ("RAR", "*.rar")],
        )
        if not file_path:
            return

        self.selected_archive = Path(file_path)
        self.file_path_label.configure(text=str(self.selected_archive), text_color="#FFFFFF")
        self.hash_info_label.configure(text="Hash çıkarılıyor...", text_color="#FBBF24")
        self.start_btn.configure(state="disabled")
        self.result_frame.grid_remove()

        def _extract_worker() -> None:
            try:
                assert self.engine_paths is not None
                extractor = HashExtractor(
                    zip2john_path=self.engine_paths.zip2john,  # type: ignore[arg-type]
                    rar2john_path=self.engine_paths.rar2john,  # type: ignore[arg-type]
                    hashcat_path=self.engine_paths.hashcat,
                    temp_dir=self.engine_manager.temp_dir,
                )
                targets = extractor.extract(self.selected_archive)  # type: ignore[arg-type]
                self.after(0, self._on_hash_extracted, targets)
            except HashExtractionError as exc:
                self.after(0, self._on_hash_error, str(exc))
            except Exception as exc:
                self.after(0, self._on_hash_error, f"Hash çıkarma hatası: {exc}")

        threading.Thread(target=_extract_worker, daemon=True).start()

    def _on_hash_extracted(self, targets: list[HashTarget]) -> None:
        self.extracted_targets = targets
        summary = " -> ".join(f"{t.format_tag} (-m {t.mode})" for t in targets)
        self.hash_info_label.configure(
            text=f"Tespit Edilen Mod: {summary}",
            text_color="#34D399",
        )
        options = ["Tümü (Otomatik Sıra)"] + [
            f"#{i + 1}: {t.format_tag} (-m {t.mode})" + (f" [{t.entry_name}]" if t.entry_name else "")
            for i, t in enumerate(targets)
        ]
        self.target_dropdown.configure(values=options, state="normal" if len(targets) > 1 else "disabled")
        self.target_var.set(options[0])
        self.start_btn.configure(state="normal")
        self._append_log(f"[HASH] {self.selected_archive}: {summary}")

    def _on_hash_error(self, err_msg: str) -> None:
        self.extracted_targets = []
        self.target_dropdown.configure(values=["Tümü (Otomatik Sıra)"], state="disabled")
        self.target_var.set("Tümü (Otomatik Sıra)")
        self.hash_info_label.configure(text=f"Hata: {err_msg}", text_color="#F87171")
        self.start_btn.configure(state="disabled")
        self._append_log(f"[HASH HATA] {err_msg}")

    def _on_select_wordlist(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Sözlük Dosyası Seç",
            filetypes=[("Metin Dosyaları", "*.txt"), ("Tüm Dosyalar", "*.*")],
        )
        if file_path:
            self.selected_wordlist = Path(file_path)
            size_mb = self.selected_wordlist.stat().st_size / (1024 * 1024)
            display = f"{self.selected_wordlist} ({size_mb:.2f} MB)"
            self.wordlist_label.configure(text=display, text_color="#FFFFFF")
            self.hybrid_wordlist_label.configure(text=display, text_color="#FFFFFF")
            self._save_settings()

    def _on_select_custom_rule(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Kural Dosyası Seç (.rule)",
            filetypes=[("Hashcat Rule", "*.rule"), ("Tüm Dosyalar", "*.*")],
        )
        if file_path:
            self.custom_rule_path = Path(file_path)
            label = f"Harici: {self.custom_rule_path.name}"
            values = list(self.rule_dropdown.cget("values"))
            if label not in values:
                values.append(label)
                self.rule_dropdown.configure(values=values)
            self.rule_var.set(label)

    # ------------------------------------------------------------------
    # Mask, Keywords & Hardware Helpers
    # ------------------------------------------------------------------

    def _on_mask_submode_change(self, value: str) -> None:
        if value == "Aralık + Karakter Seti":
            self.mask_pattern_frame.grid_remove()
            self.mask_range_frame.grid()
        else:
            self.mask_range_frame.grid_remove()
            self.mask_pattern_frame.grid()
        self._update_mask_keyspace_preview()

    def _build_mask_charset(self) -> str:
        charset = ""
        if self.chk_digits.get():
            charset += "?d"
        if self.chk_lower.get():
            charset += "?l"
        if self.chk_upper.get():
            charset += "?u"
        if self.chk_special.get():
            charset += "?s"
        return charset

    def _update_mask_keyspace_preview(self) -> None:
        if not hasattr(self, "keyspace_label"):
            return
        try:
            if self.mask_mode_var.get() == "Özel Maske Şablonu":
                pat = self.custom_mask_var.get().strip()
                if not pat:
                    self.keyspace_label.configure(text="Şablon bekleniyor...", text_color="#D1D5DB")
                    return
                total = compute_mask_keyspace(
                    AttackConfig(mode="mask", custom_mask=pat, charset=self._build_mask_charset())
                )
            else:
                min_l = int(self.min_len_var.get().strip())
                max_l = int(self.max_len_var.get().strip())
                cs = self._build_mask_charset()
                if not cs or min_l < 1 or max_l < min_l:
                    self.keyspace_label.configure(
                        text="Geçerli uzunluk ve karakter seti seçin.", text_color="#FBBF24"
                    )
                    return
                total = compute_mask_keyspace(
                    AttackConfig(mode="mask", min_len=min_l, max_len=max_l, charset=cs)
                )

            if total >= 10_000_000_000:
                self.keyspace_label.configure(
                    text=f"⚠️ Tahmini Kombinasyon: {total:,} — Çok büyük arama alanı, uzun sürebilir!",
                    text_color="#FBBF24",
                )
            else:
                self.keyspace_label.configure(
                    text=f"Tahmini Kombinasyon: {total:,}",
                    text_color="#93C5FD",
                )
        except ValueError:
            self.keyspace_label.configure(text="Geçersiz uzunluk değeri.", text_color="#FBBF24")

    def _clear_keywords(self) -> None:
        self.keywords_textbox.delete("1.0", "end")
        self._update_keyword_count()

    def _update_keyword_count(self) -> None:
        raw = self.keywords_textbox.get("1.0", "end").strip()
        words = [w for w in re.split(r"[\s,;]+", raw) if w]
        self.keyword_count_label.configure(text=f"{len(words)} kelime")

    def _on_scan_devices(self) -> None:
        if not self.engine_paths or not self.engine_paths.hashcat:
            messagebox.showwarning("Uyarı", "Hashcat henüz hazır değil.")
            return
        self.devices_info_label.configure(text="Cihazlar taranıyor...", text_color="#FBBF24")

        def _worker() -> None:
            assert self.engine_paths and self.engine_paths.hashcat
            devs = query_devices(self.engine_paths.hashcat)
            self.after(0, self._on_devices_scanned, devs)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_devices_scanned(self, devices: list[DeviceInfo]) -> None:
        self.detected_devices = devices
        for child in self.devices_box.winfo_children():
            child.destroy()
        self.device_vars.clear()

        if not devices:
            self.devices_info_label.configure(text="OpenCL/CUDA cihazı bulunamadı.", text_color="#F87171")
            return

        self.devices_info_label.configure(
            text=f"{len(devices)} cihaz tespit edildi.", text_color="#34D399"
        )
        saved_ids = {s.strip() for s in self.settings.backend_devices.split(",") if s.strip()}
        for idx, dev in enumerate(devices):
            checked = str(dev.device_id) in saved_ids if saved_ids else False
            var = ctk.BooleanVar(value=checked)
            self.device_vars[dev.device_id] = var
            ctk.CTkCheckBox(
                self.devices_box,
                text=f"#{dev.device_id} [{dev.device_type}] {dev.name} ({dev.vendor})",
                variable=var,
                text_color="#FFFFFF",
                command=self._save_settings,
            ).grid(row=idx, column=0, padx=10, pady=6, sticky="w")

    # ------------------------------------------------------------------
    # Potfile History & Logs
    # ------------------------------------------------------------------

    def _refresh_potfile_view(self) -> None:
        for child in self.pot_scroll.winfo_children():
            child.destroy()

        query = self.pot_search_var.get() if hasattr(self, "pot_search_var") else ""
        entries = self.potfile_manager.list_entries(query=query)
        if not entries:
            ctk.CTkLabel(
                self.pot_scroll,
                text="Kayıtlı kırılmış şifre bulunamadı.",
                text_color="#D1D5DB",
            ).grid(row=0, column=0, padx=12, pady=16, sticky="w")
            return

        for row_idx, entry in enumerate(entries):
            card = ctk.CTkFrame(self.pot_scroll, corner_radius=8, fg_color="#1E2534")
            card.grid(row=row_idx, column=0, columnspan=3, padx=4, pady=4, sticky="ew")
            card.grid_columnconfigure(1, weight=1)

            ctk.CTkLabel(
                card,
                text=entry.format_tag,
                width=95,
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#93C5FD",
            ).grid(row=0, column=0, padx=(10, 8), pady=8, sticky="w")

            ctk.CTkLabel(
                card,
                text=f"Şifre: {entry.password}   ({entry.hash_preview})",
                text_color="#FFFFFF",
                anchor="w",
            ).grid(row=0, column=1, padx=4, pady=8, sticky="ew")

            ctk.CTkButton(
                card,
                text="Kopyala",
                width=76,
                height=28,
                text_color="#FFFFFF",
                command=lambda pw=entry.password: self._copy_text(pw),
            ).grid(row=0, column=2, padx=(4, 6), pady=6)

            ctk.CTkButton(
                card,
                text="Sil",
                width=58,
                height=28,
                fg_color="#B91C1C",
                hover_color="#991B1B",
                text_color="#FFFFFF",
                command=lambda raw=entry.raw_line: self._delete_potfile_entry(raw),
            ).grid(row=0, column=3, padx=(0, 10), pady=6)

    def _delete_potfile_entry(self, raw_line: str) -> None:
        self.potfile_manager.delete_entry(raw_line)
        self._refresh_potfile_view()

    def _on_clear_potfile(self) -> None:
        if messagebox.askyesno("Onay", "cracked.potfile içindeki tüm kayıtlar silinsin mi?"):
            self.potfile_manager.clear_all()
            self._refresh_potfile_view()

    def _append_log(self, text: str) -> None:
        if not hasattr(self, "logs_textbox"):
            return
        self.logs_textbox.configure(state="normal")
        self.logs_textbox.insert("end", text + "\n")
        self.logs_textbox.see("end")
        self.logs_textbox.configure(state="disabled")

    def _clear_logs(self) -> None:
        self.logs_textbox.configure(state="normal")
        self.logs_textbox.delete("1.0", "end")
        self.logs_textbox.configure(state="disabled")

    def _copy_logs(self) -> None:
        content = self.logs_textbox.get("1.0", "end").strip()
        if content:
            self._copy_text(content)

    def _copy_text(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)

    # ------------------------------------------------------------------
    # Attack Execution
    # ------------------------------------------------------------------

    def _selected_targets(self) -> list[HashTarget]:
        choice = self.target_var.get()
        if choice.startswith("#"):
            try:
                idx = int(choice.split(":", 1)[0][1:]) - 1
                if 0 <= idx < len(self.extracted_targets):
                    return [self.extracted_targets[idx]]
            except ValueError:
                pass
        return list(self.extracted_targets)

    def _resolve_selected_rule(self) -> Path | None:
        val = self.rule_var.get()
        if val == "Kural Yok (Saf Sözlük)":
            return None
        if val.startswith("Harici: ") and self.custom_rule_path and self.custom_rule_path.exists():
            return self.custom_rule_path
        for p in self.rule_files:
            if p.name == val:
                return p
        return None

    def _collect_hardware_kwargs(self) -> dict:
        selected_ids = [str(did) for did, var in self.device_vars.items() if var.get()]
        backend_devices = ",".join(selected_ids) if selected_ids else self.settings.backend_devices
        try:
            temp_abort = int(self.temp_abort_var.get().strip())
        except ValueError as exc:
            raise ValueError("Sıcaklık limiti tam sayı olmalıdır.") from exc

        return {
            "workload_profile": WORKLOAD_MAP.get(self.workload_var.get(), 2),
            "backend_devices": backend_devices,
            "opencl_device_types": DEVICE_TYPE_MAP.get(self.device_type_var.get(), ""),
            "temp_abort": max(0, temp_abort),
            "force": self.force_var.get(),
            "optimized_kernel": self.optimized_kernel_var.get(),
            "use_session": self.use_session_var.get(),
        }

    def _build_attack_config(self) -> AttackConfig:
        attack_section = (
            self._active_section if self._active_section in ATTACK_SECTIONS else self._last_attack_section
        )
        ignore_pot = self.ignore_potfile_var.get()
        hw = self._collect_hardware_kwargs()

        if attack_section == "mask":
            charset = self._build_mask_charset()
            if self.mask_mode_var.get() == "Özel Maske Şablonu":
                pat = self.custom_mask_var.get().strip()
                if not pat:
                    raise ValueError("Lütfen geçerli bir özel maske şablonu girin.")
                if "?1" in pat and not charset:
                    raise ValueError("Şablonda '?1' kullanıldığı için en az bir karakter seti seçmelisiniz.")
                return AttackConfig(
                    mode="mask", ignore_previous_cracked=ignore_pot, custom_mask=pat, charset=charset, **hw
                )

            try:
                min_len = int(self.min_len_var.get().strip())
                max_len = int(self.max_len_var.get().strip())
            except ValueError as exc:
                raise ValueError("Min ve Max uzunluk tam sayı olmalıdır.") from exc
            if not charset:
                raise ValueError("En az bir karakter seti seçmelisiniz.")
            return AttackConfig(
                mode="mask",
                ignore_previous_cracked=ignore_pot,
                min_len=min_len,
                max_len=max_len,
                charset=charset,
                **hw,
            )

        if attack_section == "dictionary":
            if not self.selected_wordlist or not self.selected_wordlist.exists():
                raise ValueError("Lütfen geçerli bir sözlük (.txt) dosyası seçin.")
            return AttackConfig(
                mode="dictionary",
                ignore_previous_cracked=ignore_pot,
                wordlist_path=self.selected_wordlist,
                rule_path=self._resolve_selected_rule(),
                **hw,
            )

        if attack_section == "hybrid":
            if not self.selected_wordlist or not self.selected_wordlist.exists():
                raise ValueError("Lütfen geçerli bir sözlük (.txt) dosyası seçin.")
            mask_part = self.hybrid_mask_var.get().strip()
            if not mask_part:
                raise ValueError("Lütfen hibrit saldırı için bir maske girin.")
            mode = "hybrid_wl_mask" if self.hybrid_dir_var.get().startswith("Sözlük") else "hybrid_mask_wl"
            return AttackConfig(
                mode=mode,
                ignore_previous_cracked=ignore_pot,
                wordlist_path=self.selected_wordlist,
                custom_mask=mask_part,
                charset=self._build_mask_charset(),
                **hw,
            )

        raw_text = self.keywords_textbox.get("1.0", "end").strip()
        keywords = [w for w in re.split(r"[\s,;]+", raw_text) if w]
        if not keywords:
            raise ValueError("Lütfen en az bir anahtar kelime girin.")
        try:
            pw_min = int(self.pp_pw_min_var.get().strip())
            pw_max = int(self.pp_pw_max_var.get().strip())
            elem_min = int(self.pp_elem_min_var.get().strip())
            elem_max = int(self.pp_elem_max_var.get().strip())
        except ValueError as exc:
            raise ValueError("pp64 uzunluk ve eleman değerleri tam sayı olmalıdır.") from exc

        return AttackConfig(
            mode="ram_pipe",
            ignore_previous_cracked=ignore_pot,
            keywords=keywords,
            pp_pw_min=pw_min,
            pp_pw_max=pw_max,
            pp_elem_min=elem_min,
            pp_elem_max=elem_max,
            pp_case_permute=self.pp_case_var.get(),
            **hw,
        )

    def _on_start_attack(self) -> None:
        if not self.attack_runner or not self.extracted_targets:
            return

        try:
            config = self._build_attack_config()
        except ValueError as exc:
            messagebox.showwarning("Eksik veya Hatalı Ayar", str(exc))
            return

        if config.mode == "mask":
            keyspace = compute_mask_keyspace(config)
            if keyspace >= 100_000_000_000:
                if not messagebox.askyesno(
                    "Büyük Arama Alanı",
                    f"Seçilen maske {keyspace:,} kombinasyon içeriyor ve çok uzun sürebilir.\nYine de başlatılsın mı?",
                ):
                    return

        self._launch_runner(self._selected_targets(), config)

    def _on_resume_attack(self) -> None:
        if not self.attack_runner or not self.attack_runner.has_saved_session():
            return
        targets = self.attack_runner.load_saved_session_targets()
        if not targets:
            messagebox.showwarning("Hata", "Kayıtlı oturum hedefleri okunamadı.")
            self.attack_runner.clear_saved_session()
            self._refresh_resume_button()
            return
        config = AttackConfig(mode="mask", use_session=True, resume_session=True)
        self._launch_runner(targets, config)

    def _launch_runner(self, targets: list[HashTarget], config: AttackConfig) -> None:
        assert self.attack_runner is not None
        self._save_settings()

        self.result_frame.grid_remove()
        self.start_btn.configure(state="disabled")
        self.resume_btn.configure(state="disabled")
        self.select_file_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.pause_btn.configure(
            state="normal" if (config.use_session and config.mode != "ram_pipe") else "disabled"
        )
        self.lbl_status.configure(text="Durum: Başlatılıyor...")
        self.lbl_speed.configure(text="Hız: -")
        self.lbl_eta.configure(text="Kalan: -")
        self.lbl_elapsed.configure(text="Süre: 0 sn")
        self.lbl_temp.configure(text="GPU Sıcaklık: -")
        self.lbl_util.configure(text="GPU Kullanım: -")

        if config.mode == "ram_pipe":
            self.attack_progress.configure(mode="indeterminate")
            self.attack_progress.start()
            self._indeterminate_active = True
            self.lbl_pct.configure(text="RAM Pipe")
        else:
            self.attack_progress.configure(mode="determinate")
            self.attack_progress.set(0)
            self._indeterminate_active = False
            self.lbl_pct.configure(text="%0.0")

        self.attack_runner.start(
            targets=targets,
            config=config,
            on_telemetry=lambda t: self.after(0, self._on_telemetry, t),
            on_cracked=lambda pw, tgt: self.after(0, self._on_cracked, pw, tgt),
            on_finished=lambda ok, msg: self.after(0, self._on_finished, ok, msg),
            on_log=lambda line: self.after(0, self._append_log, line),
        )

    def _on_pause_attack(self) -> None:
        if self.attack_runner:
            self.attack_runner.pause()
            self.pause_btn.configure(state="disabled")
            self.lbl_status.configure(text="Durum: Checkpoint alınıyor...")

    def _on_stop_attack(self) -> None:
        if self.attack_runner:
            self.attack_runner.stop(discard_session=True)
            self.pause_btn.configure(state="disabled")
            self.lbl_status.configure(text="Durum: Durduruluyor...")

    def _on_telemetry(self, t: TelemetryData) -> None:
        self.lbl_status.configure(text=f"Durum: {t.status_text} ({t.format_tag})")
        self.lbl_speed.configure(text=f"Hız: {t.speed_formatted}")
        self.lbl_eta.configure(text=f"Kalan: {t.eta_formatted}")
        self.lbl_elapsed.configure(text=f"Süre: {format_duration(t.elapsed_sec)}")
        self.lbl_temp.configure(
            text=f"GPU Sıcaklık: {t.gpu_temp}°C" if t.gpu_temp is not None else "GPU Sıcaklık: -"
        )
        self.lbl_util.configure(
            text=f"GPU Kullanım: %{t.gpu_util}" if t.gpu_util is not None else "GPU Kullanım: -"
        )
        if t.progress_ratio is not None and not self._indeterminate_active:
            self.attack_progress.set(t.progress_ratio)
            self.lbl_pct.configure(text=f"%{t.progress_ratio * 100:.1f}")

    def _on_cracked(self, password: str, target: HashTarget) -> None:
        self.result_entry.configure(state="normal")
        self.result_entry.delete(0, "end")
        self.result_entry.insert(0, password)
        self.result_entry.configure(state="readonly")
        self.result_title.configure(text=f"Kırılan Şifre ({target.format_tag}):")
        self.result_frame.grid()
        self._append_log(f"[BAŞARILI] Şifre kırıldı ({target.format_tag}): {password}")

    def _on_finished(self, success: bool, message: str) -> None:
        if self._indeterminate_active:
            self.attack_progress.stop()
            self.attack_progress.configure(mode="determinate")
            self._indeterminate_active = False
        if success:
            self.attack_progress.set(1.0)
            self.lbl_pct.configure(text="%100.0")
        self.lbl_status.configure(text=f"Durum: {message}")
        self.start_btn.configure(state="normal" if self.extracted_targets else "disabled")
        self.select_file_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.pause_btn.configure(state="disabled")
        self._refresh_resume_button()
        if self._active_section == "potfile":
            self._refresh_potfile_view()

    def _refresh_resume_button(self) -> None:
        if self.attack_runner and not self.attack_runner.is_running and self.attack_runner.has_saved_session():
            self.resume_btn.configure(state="normal")
        else:
            self.resume_btn.configure(state="disabled")

    def _on_copy_password(self) -> None:
        pw = self.result_entry.get()
        if pw:
            self._copy_text(pw)
            self.copy_btn.configure(text="Kopyalandı!")
            self.after(1500, lambda: self.copy_btn.configure(text="Kopyala"))

    # ------------------------------------------------------------------
    # Persistence & Clean Exit
    # ------------------------------------------------------------------

    def _save_settings(self) -> None:
        try:
            temp_abort = int(self.temp_abort_var.get().strip())
        except Exception:
            temp_abort = self.settings.temp_abort

        selected_ids = [str(did) for did, var in self.device_vars.items() if var.get()]
        backend_devices = ",".join(selected_ids) if self.device_vars else self.settings.backend_devices

        self.settings = AppSettings(
            last_section=self._active_section,
            last_wordlist=str(self.selected_wordlist) if self.selected_wordlist else "",
            last_rule=self.rule_var.get() if hasattr(self, "rule_var") else "",
            workload_profile=WORKLOAD_MAP.get(self.workload_var.get(), 2)
            if hasattr(self, "workload_var")
            else 2,
            backend_devices=backend_devices,
            opencl_device_types=DEVICE_TYPE_MAP.get(self.device_type_var.get(), "")
            if hasattr(self, "device_type_var")
            else "",
            temp_abort=max(0, temp_abort),
            force=self.force_var.get() if hasattr(self, "force_var") else False,
            optimized_kernel=self.optimized_kernel_var.get()
            if hasattr(self, "optimized_kernel_var")
            else False,
            use_session=self.use_session_var.get() if hasattr(self, "use_session_var") else True,
            ignore_previous_cracked=self.ignore_potfile_var.get()
            if hasattr(self, "ignore_potfile_var")
            else False,
            sidebar_open=self._sidebar_open,
            auto_check_updates=self.auto_update_var.get()
            if hasattr(self, "auto_update_var")
            else True,
            accent_theme=ACCENT_LABELS.get(self.accent_var.get(), "apple_blue")
            if hasattr(self, "accent_var")
            else "apple_blue",
        )
        self.config_manager.save(self.settings)

    def _on_close(self) -> None:
        self._save_settings()
        if self.attack_runner and self.attack_runner.is_running:
            self.attack_runner.stop(discard_session=False)
        self.destroy()


if __name__ == "__main__":
    app = ArchiveRecoveryApp()
    app.mainloop()
