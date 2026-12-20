from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class AppSettings:
    settings_version: int = 3
    last_section: str = "mask"
    last_wordlist: str = ""
    last_rule: str = ""
    workload_profile: int = 2
    backend_devices: str = ""
    opencl_device_types: str = ""
    temp_abort: int = 90
    force: bool = False
    optimized_kernel: bool = False
    use_session: bool = True
    ignore_previous_cracked: bool = False
    sidebar_open: bool = False
    auto_check_updates: bool = True
    accent_theme: str = "apple_blue"
    colorful_buttons: bool = False
    animations_enabled: bool = True
    compact_mode: bool = True


class ConfigManager:
    """Persists user preferences inside appdata/data/config.json."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = config_path

    def load(self) -> AppSettings:
        if not self.config_path.exists():
            return AppSettings()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            defaults = AppSettings()
            return AppSettings(
                settings_version=defaults.settings_version,
                last_section=str(raw.get("last_section", defaults.last_section)),
                last_wordlist=str(raw.get("last_wordlist", defaults.last_wordlist)),
                last_rule=str(raw.get("last_rule", defaults.last_rule)),
                workload_profile=int(raw.get("workload_profile", defaults.workload_profile)),
                backend_devices=str(raw.get("backend_devices", defaults.backend_devices)),
                opencl_device_types=str(raw.get("opencl_device_types", defaults.opencl_device_types)),
                temp_abort=int(raw.get("temp_abort", defaults.temp_abort)),
                force=bool(raw.get("force", defaults.force)),
                optimized_kernel=bool(raw.get("optimized_kernel", defaults.optimized_kernel)),
                use_session=bool(raw.get("use_session", defaults.use_session)),
                ignore_previous_cracked=bool(
                    raw.get("ignore_previous_cracked", defaults.ignore_previous_cracked)
                ),
                sidebar_open=bool(raw.get("sidebar_open", defaults.sidebar_open)),
                auto_check_updates=bool(raw.get("auto_check_updates", defaults.auto_check_updates)),
                accent_theme=str(raw.get("accent_theme", defaults.accent_theme)),
                colorful_buttons=bool(raw.get("colorful_buttons", defaults.colorful_buttons)),
                animations_enabled=bool(raw.get("animations_enabled", defaults.animations_enabled)),
                compact_mode=True,
            )
        except Exception:
            return AppSettings()

    def save(self, settings: AppSettings) -> None:
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(
                json.dumps(asdict(settings), indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError:
            pass
