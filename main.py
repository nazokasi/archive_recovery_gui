from __future__ import annotations

import re
import threading
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from attack_runner import AttackConfig, AttackRunner, TelemetryData
from engine_manager import EngineManager, EnginePaths, GitHubRateLimitError
from hash_extractor import HashExtractionError, HashExtractor, HashTarget

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class ArchiveRecoveryApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Modern Arşiv Şifre Kurtarma Arayüzü (Prototip 1)")
        self.geometry("880x760")
        self.minsize(780, 680)

        self.engine_manager = EngineManager()
        self.engine_paths: EnginePaths | None = None
        self.attack_runner: AttackRunner | None = None

        self.selected_archive: Path | None = None
        self.extracted_targets: list[HashTarget] = []
        self.selected_wordlist: Path | None = None
        self._indeterminate_active = False

        self._build_ui()
        self.after(150, self._start_engine_check)

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # 1. Header & Engine Status Banner
        self.engine_frame = ctk.CTkFrame(self, corner_radius=12)
        self.engine_frame.grid(row=0, column=0, padx=18, pady=(16, 8), sticky="ew")
        self.engine_frame.grid_columnconfigure(0, weight=1)

        header_row = ctk.CTkFrame(self.engine_frame, fg_color="transparent")
        header_row.grid(row=0, column=0, padx=14, pady=(10, 4), sticky="ew")
        header_row.grid_columnconfigure(0, weight=1)

        self.title_label = ctk.CTkLabel(
            header_row,
            text="Arşiv Şifre Kurtarma",
            font=ctk.CTkFont(size=20, weight="bold"),
        )
        self.title_label.grid(row=0, column=0, sticky="w")

        self.engine_status_badge = ctk.CTkLabel(
            header_row,
            text="Motorlar kontrol ediliyor...",
            font=ctk.CTkFont(size=12),
            text_color="#9CA3AF",
        )
        self.engine_status_badge.grid(row=0, column=1, sticky="e")

        self.engine_progress = ctk.CTkProgressBar(self.engine_frame, height=8, corner_radius=4)
        self.engine_progress.grid(row=1, column=0, padx=14, pady=(2, 10), sticky="ew")
        self.engine_progress.set(0)

        # 2. Archive Selection Card
        self.file_frame = ctk.CTkFrame(self, corner_radius=12)
        self.file_frame.grid(row=1, column=0, padx=18, pady=8, sticky="ew")
        self.file_frame.grid_columnconfigure(1, weight=1)

        self.select_file_btn = ctk.CTkButton(
            self.file_frame,
            text="Arşiv Seç (.zip / .rar)",
            corner_radius=8,
            width=180,
            height=36,
            command=self._on_select_archive,
            state="disabled",
        )
        self.select_file_btn.grid(row=0, column=0, padx=14, pady=12)

        self.file_path_label = ctk.CTkLabel(
            self.file_frame,
            text="Henüz arşiv dosyası seçilmedi.",
            anchor="w",
            text_color="#9CA3AF",
        )
        self.file_path_label.grid(row=0, column=1, padx=(4, 14), pady=12, sticky="ew")

        self.hash_info_label = ctk.CTkLabel(
            self.file_frame,
            text="Hash Durumu: Bekleniyor",
            anchor="w",
            font=ctk.CTkFont(size=12),
            text_color="#60A5FA",
        )
        self.hash_info_label.grid(row=1, column=0, columnspan=2, padx=14, pady=(0, 10), sticky="ew")

        # 3. Attack Mode Tabs (3 Tabs Only - No Advanced CLI)
        self.tabview = ctk.CTkTabview(self, corner_radius=12)
        self.tabview.grid(row=2, column=0, padx=18, pady=8, sticky="nsew")

        self.tab_mask = self.tabview.add("Maske Saldırısı (-a 3)")
        self.tab_dict = self.tabview.add("Sözlük Saldırısı (-a 0)")
        self.tab_pipe = self.tabview.add("Akıllı Kombinasyon (RAM Pipe)")

        self._build_mask_tab()
        self._build_dict_tab()
        self._build_pipe_tab()

        # 4. Options, Controls & Telemetry Card
        self.control_frame = ctk.CTkFrame(self, corner_radius=12)
        self.control_frame.grid(row=3, column=0, padx=18, pady=8, sticky="ew")
        self.control_frame.grid_columnconfigure(0, weight=1)

        top_ctrl = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        top_ctrl.grid(row=0, column=0, padx=14, pady=(12, 6), sticky="ew")
        top_ctrl.grid_columnconfigure(0, weight=1)

        self.ignore_potfile_var = ctk.BooleanVar(value=False)
        self.ignore_potfile_switch = ctk.CTkSwitch(
            top_ctrl,
            text="Önceki kırılanları yoksay (Tekrar dene)",
            variable=self.ignore_potfile_var,
        )
        self.ignore_potfile_switch.grid(row=0, column=0, sticky="w")

        btn_group = ctk.CTkFrame(top_ctrl, fg_color="transparent")
        btn_group.grid(row=0, column=1, sticky="e")

        self.start_btn = ctk.CTkButton(
            btn_group,
            text="Saldırıyı Başlat",
            corner_radius=8,
            width=150,
            height=36,
            fg_color="#10B981",
            hover_color="#059669",
            command=self._on_start_attack,
            state="disabled",
        )
        self.start_btn.grid(row=0, column=0, padx=(0, 8))

        self.stop_btn = ctk.CTkButton(
            btn_group,
            text="Durdur",
            corner_radius=8,
            width=100,
            height=36,
            fg_color="#EF4444",
            hover_color="#DC2626",
            command=self._on_stop_attack,
            state="disabled",
        )
        self.stop_btn.grid(row=0, column=1)

        self.attack_progress = ctk.CTkProgressBar(self.control_frame, height=12, corner_radius=6)
        self.attack_progress.grid(row=1, column=0, padx=14, pady=(6, 8), sticky="ew")
        self.attack_progress.set(0)

        metrics_row = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        metrics_row.grid(row=2, column=0, padx=14, pady=(0, 12), sticky="ew")
        metrics_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.lbl_status = ctk.CTkLabel(metrics_row, text="Durum: Hazır", anchor="w")
        self.lbl_status.grid(row=0, column=0, sticky="w")

        self.lbl_speed = ctk.CTkLabel(metrics_row, text="Hız: -", anchor="center")
        self.lbl_speed.grid(row=0, column=1)

        self.lbl_temp = ctk.CTkLabel(metrics_row, text="GPU Sıcaklık: -", anchor="center")
        self.lbl_temp.grid(row=0, column=2)

        self.lbl_util = ctk.CTkLabel(metrics_row, text="GPU Kullanım: -", anchor="e")
        self.lbl_util.grid(row=0, column=3, sticky="e")

        # 5. Result Card (Cracked Password)
        self.result_frame = ctk.CTkFrame(
            self,
            corner_radius=12,
            border_width=1,
            border_color="#10B981",
        )
        self.result_frame.grid(row=4, column=0, padx=18, pady=(8, 16), sticky="ew")
        self.result_frame.grid_columnconfigure(1, weight=1)
        self.result_frame.grid_remove()

        self.result_title = ctk.CTkLabel(
            self.result_frame,
            text="Kırılan Şifre:",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#10B981",
        )
        self.result_title.grid(row=0, column=0, padx=14, pady=12)

        self.result_entry = ctk.CTkEntry(
            self.result_frame,
            font=ctk.CTkFont(size=15, weight="bold"),
            corner_radius=8,
            state="readonly",
        )
        self.result_entry.grid(row=0, column=1, padx=8, pady=12, sticky="ew")

        self.copy_btn = ctk.CTkButton(
            self.result_frame,
            text="Kopyala",
            corner_radius=8,
            width=100,
            command=self._on_copy_password,
        )
        self.copy_btn.grid(row=0, column=2, padx=14, pady=12)

    def _build_mask_tab(self) -> None:
        self.tab_mask.grid_columnconfigure((0, 1), weight=1)

        len_frame = ctk.CTkFrame(self.tab_mask, fg_color="transparent")
        len_frame.grid(row=0, column=0, columnspan=2, padx=12, pady=(12, 8), sticky="ew")

        ctk.CTkLabel(len_frame, text="Min Uzunluk:").grid(row=0, column=0, padx=(0, 8))
        self.min_len_var = ctk.StringVar(value="1")
        self.min_len_entry = ctk.CTkEntry(len_frame, textvariable=self.min_len_var, width=60)
        self.min_len_entry.grid(row=0, column=1, padx=(0, 20))

        ctk.CTkLabel(len_frame, text="Max Uzunluk:").grid(row=0, column=2, padx=(0, 8))
        self.max_len_var = ctk.StringVar(value="6")
        self.max_len_entry = ctk.CTkEntry(len_frame, textvariable=self.max_len_var, width=60)
        self.max_len_entry.grid(row=0, column=3)

        charset_frame = ctk.CTkFrame(self.tab_mask, corner_radius=10)
        charset_frame.grid(row=1, column=0, columnspan=2, padx=12, pady=8, sticky="ew")
        charset_frame.grid_columnconfigure((0, 1), weight=1)

        self.chk_digits = ctk.BooleanVar(value=True)
        self.chk_lower = ctk.BooleanVar(value=True)
        self.chk_upper = ctk.BooleanVar(value=False)
        self.chk_special = ctk.BooleanVar(value=False)

        ctk.CTkCheckBox(charset_frame, text="Rakam (?d)", variable=self.chk_digits).grid(
            row=0, column=0, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Küçük Harf (?l)", variable=self.chk_lower).grid(
            row=0, column=1, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Büyük Harf (?u)", variable=self.chk_upper).grid(
            row=1, column=0, padx=14, pady=10, sticky="w"
        )
        ctk.CTkCheckBox(charset_frame, text="Sembol (?s)", variable=self.chk_special).grid(
            row=1, column=1, padx=14, pady=10, sticky="w"
        )

    def _build_dict_tab(self) -> None:
        self.tab_dict.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            self.tab_dict,
            text="Sözlük (.txt) dosyası seçin:",
            font=ctk.CTkFont(size=13),
        ).grid(row=0, column=0, columnspan=2, padx=14, pady=(16, 8), sticky="w")

        self.select_wordlist_btn = ctk.CTkButton(
            self.tab_dict,
            text="Wordlist Seç (.txt)",
            corner_radius=8,
            width=160,
            command=self._on_select_wordlist,
        )
        self.select_wordlist_btn.grid(row=1, column=0, padx=14, pady=8)

        self.wordlist_label = ctk.CTkLabel(
            self.tab_dict,
            text="Henüz sözlük seçilmedi.",
            anchor="w",
            text_color="#9CA3AF",
        )
        self.wordlist_label.grid(row=1, column=1, padx=(4, 14), pady=8, sticky="ew")

    def _build_pipe_tab(self) -> None:
        self.tab_pipe.grid_columnconfigure(0, weight=1)
        self.tab_pipe.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            self.tab_pipe,
            text="Anahtar kelimeleri girin (satır, virgül veya boşlukla ayrılmış — diske yazılmadan RAM üzerinden aktarılır):",
            anchor="w",
            wraplength=760,
        ).grid(row=0, column=0, padx=14, pady=(12, 6), sticky="ew")

        self.keywords_textbox = ctk.CTkTextbox(self.tab_pipe, corner_radius=8, height=130)
        self.keywords_textbox.grid(row=1, column=0, padx=14, pady=(0, 12), sticky="nsew")

    # --- Engine Initialization ---

    def _start_engine_check(self) -> None:
        def _worker() -> None:
            try:
                paths = self.engine_manager.ensure_all_engines(
                    progress_cb=lambda pct, msg: self.after(
                        0, self._update_engine_ui, pct, msg
                    )
                )
                self.after(0, self._on_engines_ready, paths)
            except GitHubRateLimitError as exc:
                self.after(0, self._on_engine_error, str(exc))
            except Exception as exc:
                self.after(0, self._on_engine_error, f"Motor kurulum hatası: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _update_engine_ui(self, pct: float, msg: str) -> None:
        self.engine_progress.set(pct)
        self.engine_status_badge.configure(text=msg, text_color="#60A5FA")

    def _on_engines_ready(self, paths: EnginePaths) -> None:
        self.engine_paths = paths
        self.engine_progress.set(1.0)
        self.engine_status_badge.configure(text="Motorlar Hazır", text_color="#10B981")
        self.select_file_btn.configure(state="normal")
        self.attack_runner = AttackRunner(
            hashcat_exe=paths.hashcat,  # type: ignore[arg-type]
            pp64_exe=paths.pp64,  # type: ignore[arg-type]
            temp_dir=self.engine_manager.temp_dir,
            potfile_path=self.engine_manager.potfile_path,
        )

    def _on_engine_error(self, message: str) -> None:
        self.engine_status_badge.configure(text="Motor Hatası", text_color="#EF4444")
        messagebox.showwarning("Motor İndirme Uyarısı", message)

    # --- File & Hash Extraction ---

    def _on_select_archive(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Şifreli Arşiv Seç",
            filetypes=[("Desteklenen Arşivler", "*.zip *.rar"), ("ZIP", "*.zip"), ("RAR", "*.rar")],
        )
        if not file_path:
            return

        self.selected_archive = Path(file_path)
        self.file_path_label.configure(text=str(self.selected_archive), text_color="#F3F4F6")
        self.hash_info_label.configure(text="Hash çıkarılıyor...", text_color="#FBBF24")
        self.start_btn.configure(state="disabled")
        self.result_frame.grid_remove()

        def _extract_worker() -> None:
            try:
                assert self.engine_paths is not None
                extractor = HashExtractor(
                    zip2john_path=self.engine_paths.zip2john,  # type: ignore[arg-type]
                    rar2john_path=self.engine_paths.rar2john,  # type: ignore[arg-type]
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
            text_color="#10B981",
        )
        self.start_btn.configure(state="normal")

    def _on_hash_error(self, err_msg: str) -> None:
        self.extracted_targets = []
        self.hash_info_label.configure(text=f"Hata: {err_msg}", text_color="#EF4444")
        self.start_btn.configure(state="disabled")

    def _on_select_wordlist(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Sözlük Dosyası Seç",
            filetypes=[("Metin Dosyaları", "*.txt"), ("Tüm Dosyalar", "*.*")],
        )
        if file_path:
            self.selected_wordlist = Path(file_path)
            self.wordlist_label.configure(text=str(self.selected_wordlist), text_color="#F3F4F6")

    # --- Attack Execution ---

    def _build_attack_config(self) -> AttackConfig:
        active_tab = self.tabview.get()
        ignore_pot = self.ignore_potfile_var.get()

        if active_tab.startswith("Maske"):
            try:
                min_len = int(self.min_len_var.get().strip())
                max_len = int(self.max_len_var.get().strip())
            except ValueError as exc:
                raise ValueError("Min ve Max uzunluk tam sayı olmalıdır.") from exc

            charset = ""
            if self.chk_digits.get():
                charset += "?d"
            if self.chk_lower.get():
                charset += "?l"
            if self.chk_upper.get():
                charset += "?u"
            if self.chk_special.get():
                charset += "?s"
            if not charset:
                raise ValueError("En az bir karakter seti seçmelisiniz.")

            return AttackConfig(
                mode="mask",
                ignore_previous_cracked=ignore_pot,
                min_len=min_len,
                max_len=max_len,
                charset=charset,
            )

        if active_tab.startswith("Sözlük"):
            if not self.selected_wordlist or not self.selected_wordlist.exists():
                raise ValueError("Lütfen geçerli bir sözlük (.txt) dosyası seçin.")
            return AttackConfig(
                mode="dictionary",
                ignore_previous_cracked=ignore_pot,
                wordlist_path=self.selected_wordlist,
            )

        # RAM Pipe
        raw_text = self.keywords_textbox.get("1.0", "end").strip()
        keywords = [w for w in re.split(r"[\s,;]+", raw_text) if w]
        if not keywords:
            raise ValueError("Lütfen en az bir anahtar kelime girin.")
        return AttackConfig(
            mode="ram_pipe",
            ignore_previous_cracked=ignore_pot,
            keywords=keywords,
        )

    def _on_start_attack(self) -> None:
        if not self.attack_runner or not self.extracted_targets:
            return

        try:
            config = self._build_attack_config()
        except ValueError as exc:
            messagebox.showwarning("Eksik veya Hatalı Ayar", str(exc))
            return

        self.result_frame.grid_remove()
        self.start_btn.configure(state="disabled")
        self.select_file_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.lbl_status.configure(text="Durum: Başlatılıyor...")
        self.lbl_speed.configure(text="Hız: -")
        self.lbl_temp.configure(text="GPU Sıcaklık: -")
        self.lbl_util.configure(text="GPU Kullanım: -")

        if config.mode == "ram_pipe":
            self.attack_progress.configure(mode="indeterminate")
            self.attack_progress.start()
            self._indeterminate_active = True
        else:
            self.attack_progress.configure(mode="determinate")
            self.attack_progress.set(0)
            self._indeterminate_active = False

        self.attack_runner.start(
            targets=self.extracted_targets,
            config=config,
            on_telemetry=lambda t: self.after(0, self._on_telemetry, t),
            on_cracked=lambda pw, tgt: self.after(0, self._on_cracked, pw, tgt),
            on_finished=lambda ok, msg: self.after(0, self._on_finished, ok, msg),
        )

    def _on_stop_attack(self) -> None:
        if self.attack_runner:
            self.attack_runner.stop()
            self.lbl_status.configure(text="Durum: Durduruluyor...")

    def _on_telemetry(self, t: TelemetryData) -> None:
        self.lbl_status.configure(text=f"Durum: {t.status_text} ({t.format_tag})")
        self.lbl_speed.configure(text=f"Hız: {t.speed_formatted}")
        self.lbl_temp.configure(
            text=f"GPU Sıcaklık: {t.gpu_temp}°C" if t.gpu_temp is not None else "GPU Sıcaklık: -"
        )
        self.lbl_util.configure(
            text=f"GPU Kullanım: %{t.gpu_util}" if t.gpu_util is not None else "GPU Kullanım: -"
        )
        if t.progress_ratio is not None and not self._indeterminate_active:
            self.attack_progress.set(t.progress_ratio)

    def _on_cracked(self, password: str, target: HashTarget) -> None:
        self.result_entry.configure(state="normal")
        self.result_entry.delete(0, "end")
        self.result_entry.insert(0, password)
        self.result_entry.configure(state="readonly")
        self.result_title.configure(text=f"Kırılan Şifre ({target.format_tag}):")
        self.result_frame.grid()

    def _on_finished(self, success: bool, message: str) -> None:
        if self._indeterminate_active:
            self.attack_progress.stop()
            self.attack_progress.configure(mode="determinate")
            self._indeterminate_active = False
        if success:
            self.attack_progress.set(1.0)
        self.lbl_status.configure(text=f"Durum: {message}")
        self.start_btn.configure(state="normal" if self.extracted_targets else "disabled")
        self.select_file_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _on_copy_password(self) -> None:
        pw = self.result_entry.get()
        if pw:
            self.clipboard_clear()
            self.clipboard_append(pw)
            self.copy_btn.configure(text="Kopyalandı!")
            self.after(1500, lambda: self.copy_btn.configure(text="Kopyala"))


if __name__ == "__main__":
    app = ArchiveRecoveryApp()
    app.mainloop()
