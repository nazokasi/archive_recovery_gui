from __future__ import annotations

import gc
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import requests

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

GITHUB_HEADERS = {"User-Agent": "ArchiveRecoveryGUI"}
HASHCAT_API_URL = "https://api.github.com/repos/hashcat/hashcat/releases/latest"
PRINCE_API_URL = "https://api.github.com/repos/hashcat/princeprocessor/releases/latest"
JOHN_DIRECT_URL = "https://www.openwall.com/john/k/john-1.9.0-jumbo-1-win64.7z"
JOHN_VERSION = "1.9.0-jumbo-1"
SEVEN_ZIP_URL = "https://www.7-zip.org/a/7zr.exe"

RATE_LIMIT_MESSAGE = (
    "GitHub saatlik indirme limiti doldu, lütfen daha sonra tekrar deneyin "
    "veya motorları manuel olarak engines/ klasörüne ekleyin"
)


class GitHubRateLimitError(RuntimeError):
    """Raised when GitHub API returns HTTP 403 rate limit."""


@dataclass(frozen=True)
class EnginePaths:
    hashcat: Path | None
    rar2john: Path | None
    zip2john: Path | None
    pp64: Path | None

    @property
    def all_ready(self) -> bool:
        return all([self.hashcat, self.rar2john, self.zip2john, self.pp64])

    def missing_names(self) -> list[str]:
        missing: list[str] = []
        if not self.hashcat:
            missing.append("hashcat.exe")
        if not self.rar2john:
            missing.append("rar2john.exe")
        if not self.zip2john:
            missing.append("zip2john.exe")
        if not self.pp64:
            missing.append("pp64.exe")
        return missing


@dataclass(frozen=True)
class EngineUpdateInfo:
    engine: str
    display_name: str
    installed_version: str
    latest_version: str
    update_available: bool


def resolve_default_base_dir() -> Path:
    """
    Returns writable root directory for engines/ and appdata/:
    - Honors ARCHIVE_RECOVERY_DATA_DIR if set.
    - When frozen (installed via NSIS/PyInstaller into Program Files), uses %LOCALAPPDATA%\\ArchiveRecoveryGUI.
    - Otherwise uses the repository root directory.
    """
    env_dir = os.environ.get("ARCHIVE_RECOVERY_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if getattr(sys, "frozen", False):
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "ArchiveRecoveryGUI"
        return Path.home() / ".archive_recovery_gui"
    return Path(__file__).resolve().parent


def _normalize_version(ver: str) -> str:
    return ver.strip().lstrip("vV").lower()


class EngineManager:
    """Manages engine verification, downloading, updates, and extraction with strict folder isolation."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else resolve_default_base_dir()
        self.engines_dir = self.base_dir / "engines"
        self.hashcat_dir = self.engines_dir / "hashcat"
        self.john_dir = self.engines_dir / "john"
        self.prince_dir = self.engines_dir / "prince"
        self.versions_file = self.engines_dir / "versions.json"

        self.appdata_dir = self.base_dir / "appdata"
        self.temp_dir = self.appdata_dir / "temp"
        self.data_dir = self.appdata_dir / "data"
        self.potfile_path = self.data_dir / "cracked.potfile"

        self.ensure_directories()

    @staticmethod
    def _safe_delete(file_path: Path) -> None:
        gc.collect()
        for _ in range(5):
            try:
                file_path.unlink(missing_ok=True)
                return
            except (PermissionError, OSError):
                time.sleep(0.5)

    def ensure_directories(self) -> None:
        for directory in (
            self.hashcat_dir,
            self.john_dir,
            self.prince_dir,
            self.temp_dir,
            self.data_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

        if not self.potfile_path.exists():
            self.potfile_path.touch()

    @staticmethod
    def _find_executable(root: Path, filename: str) -> Path | None:
        if not root.exists():
            return None
        target_lower = filename.lower()
        for candidate in root.rglob("*"):
            if candidate.is_file() and candidate.name.lower() == target_lower:
                return candidate
        return None

    def scan_engines(self) -> EnginePaths:
        return EnginePaths(
            hashcat=self._find_executable(self.hashcat_dir, "hashcat.exe"),
            rar2john=self._find_executable(self.john_dir, "rar2john.exe"),
            zip2john=self._find_executable(self.john_dir, "zip2john.exe"),
            pp64=self._find_executable(self.prince_dir, "pp64.exe"),
        )

    def _load_versions(self) -> dict[str, str]:
        if self.versions_file.exists():
            try:
                data = json.loads(self.versions_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return {str(k): str(v) for k, v in data.items()}
            except Exception:
                pass
        return {}

    def _save_version(self, engine: str, version: str) -> None:
        versions = self._load_versions()
        versions[engine] = version
        self.versions_file.parent.mkdir(parents=True, exist_ok=True)
        self.versions_file.write_text(
            json.dumps(versions, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def get_installed_versions(self) -> dict[str, str]:
        saved = self._load_versions()
        paths = self.scan_engines()

        hc_ver = saved.get("hashcat", "")
        if not hc_ver and paths.hashcat:
            m = re.search(r"hashcat-([0-9][0-9A-Za-z.\-]+)", str(paths.hashcat))
            hc_ver = f"v{m.group(1)}" if m else "Kurulu"

        pp_ver = saved.get("prince", "")
        if not pp_ver and paths.pp64:
            m = re.search(r"princeprocessor-([0-9][0-9A-Za-z.\-]+)", str(paths.pp64))
            pp_ver = f"v{m.group(1)}" if m else "Kurulu"

        john_ver = saved.get("john", "")
        if not john_ver and (paths.rar2john and paths.zip2john):
            john_ver = JOHN_VERSION

        return {
            "hashcat": hc_ver or "Kurulu Değil",
            "prince": pp_ver or "Kurulu Değil",
            "john": john_ver or "Kurulu Değil",
        }

    @staticmethod
    def select_asset_url(release_json: dict, extensions: tuple[str, ...]) -> str:
        assets = release_json.get("assets", [])
        for asset in assets:
            name = str(asset.get("name", "")).lower()
            if any(name.endswith(ext.lower()) for ext in extensions):
                url = asset.get("browser_download_url")
                if url:
                    return str(url)
        raise RuntimeError(f"Uygun arşiv varlığı bulunamadı ({', '.join(extensions)}).")

    def _fetch_github_release(self, api_url: str, timeout: int = 20) -> dict:
        response = requests.get(api_url, headers=GITHUB_HEADERS, timeout=timeout)
        if response.status_code == 403:
            raise GitHubRateLimitError(RATE_LIMIT_MESSAGE)
        response.raise_for_status()
        return response.json()

    def _fetch_github_asset_url(
        self, api_url: str, extensions: tuple[str, ...], timeout: int = 20
    ) -> tuple[str, str]:
        release = self._fetch_github_release(api_url, timeout=timeout)
        tag = str(release.get("tag_name") or "").strip()
        url = self.select_asset_url(release, extensions)
        return url, tag

    def check_for_updates(self) -> list[EngineUpdateInfo]:
        """Checks GitHub latest releases for Hashcat and Princeprocessor against installed versions."""
        installed = self.get_installed_versions()
        results: list[EngineUpdateInfo] = []

        for key, label, api_url in (
            ("hashcat", "Hashcat", HASHCAT_API_URL),
            ("prince", "Princeprocessor (pp64)", PRINCE_API_URL),
        ):
            rel = self._fetch_github_release(api_url, timeout=15)
            latest_tag = str(rel.get("tag_name") or "").strip()
            cur_ver = installed.get(key, "Kurulu Değil")
            is_missing = cur_ver == "Kurulu Değil"
            needs_update = is_missing or (
                bool(latest_tag) and _normalize_version(cur_ver) != _normalize_version(latest_tag)
            )
            results.append(
                EngineUpdateInfo(
                    engine=key,
                    display_name=label,
                    installed_version=cur_ver,
                    latest_version=latest_tag or "-",
                    update_available=needs_update,
                )
            )

        john_cur = installed.get("john", "Kurulu Değil")
        results.append(
            EngineUpdateInfo(
                engine="john",
                display_name="John the Ripper (zip2john/rar2john)",
                installed_version=john_cur,
                latest_version=JOHN_VERSION,
                update_available=(john_cur == "Kurulu Değil"),
            )
        )
        return results

    def _download_file(
        self,
        url: str,
        dest_path: Path,
        progress_cb: Callable[[float, str], None] | None = None,
        label: str = "İndiriliyor",
    ) -> Path:
        headers = GITHUB_HEADERS if "github.com" in url or "githubusercontent.com" in url else {}
        part_path = dest_path.with_name(f"{dest_path.name}.part")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with requests.get(url, headers=headers, stream=True, timeout=60) as resp:
                if resp.status_code == 403:
                    raise GitHubRateLimitError(RATE_LIMIT_MESSAGE)
                resp.raise_for_status()
                total_size = int(resp.headers.get("Content-Length", 0) or 0)
                downloaded = 0
                with open(part_path, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        f.write(chunk)
                        downloaded += len(chunk)
                        if progress_cb and total_size > 0:
                            pct = min(downloaded / total_size, 1.0)
                            mb_done = downloaded / (1024 * 1024)
                            mb_total = total_size / (1024 * 1024)
                            progress_cb(pct, f"{label}: {mb_done:.1f} / {mb_total:.1f} MB")
                        elif progress_cb:
                            mb_done = downloaded / (1024 * 1024)
                            progress_cb(0.5, f"{label}: {mb_done:.1f} MB indirildi")
            if downloaded == 0:
                raise RuntimeError(f"İndirilen dosya boş: {url}")
            part_path.replace(dest_path)
            return dest_path
        finally:
            if part_path.exists():
                self._safe_delete(part_path)

    def _ensure_7zr(self, progress_cb: Callable[[float, str], None] | None = None) -> Path:
        seven_zip_exe = self.temp_dir / "7zr.exe"
        is_valid = seven_zip_exe.exists() and seven_zip_exe.stat().st_size > 100_000
        if not is_valid:
            if seven_zip_exe.exists():
                self._safe_delete(seven_zip_exe)
            self._download_file(
                SEVEN_ZIP_URL,
                seven_zip_exe,
                progress_cb=progress_cb,
                label="7zr.exe indiriliyor",
            )
        return seven_zip_exe

    def extract_7z_safe(
        self,
        archive_path: Path,
        target_dir: Path,
        progress_cb: Callable[[float, str], None] | None = None,
    ) -> None:
        """Extracts a .7z archive using 7zr.exe (supports BCJ2 and overwrites case collisions)."""
        target_dir.mkdir(parents=True, exist_ok=True)
        seven_zip_exe = self._ensure_7zr(progress_cb=progress_cb)
        subprocess.run(
            [str(seven_zip_exe), "x", str(archive_path), f"-o{target_dir}", "-y"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
            timeout=180,
            check=True,
        )

    @staticmethod
    def extract_zip_safe(archive_path: Path, target_dir: Path) -> None:
        target_dir.mkdir(parents=True, exist_ok=True)
        resolved_root = target_dir.resolve()
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.namelist():
                member_path = (resolved_root / member).resolve()
                if member_path != resolved_root and resolved_root not in member_path.parents:
                    raise RuntimeError(f"Güvensiz ZIP arşiv yolu tespit edildi: {member}")
            zf.extractall(path=resolved_root)

    def _extract_archive(
        self,
        archive_path: Path,
        target_dir: Path,
        progress_cb: Callable[[float, str], None] | None = None,
    ) -> None:
        suffix = archive_path.suffix.lower()
        if suffix == ".7z":
            self.extract_7z_safe(archive_path, target_dir, progress_cb=progress_cb)
        elif suffix == ".zip":
            self.extract_zip_safe(archive_path, target_dir)
        else:
            raise RuntimeError(f"Desteklenmeyen arşiv formatı: {suffix}")

    def ensure_all_engines(
        self,
        progress_cb: Callable[[float, str], None] | None = None,
    ) -> EnginePaths:
        """Checks missing engines and downloads/extracts them into engines/."""
        self.ensure_directories()
        paths = self.scan_engines()
        if paths.all_ready:
            if progress_cb:
                progress_cb(1.0, "Tüm motorlar hazır.")
            return paths

        tasks: list[tuple[str, Callable[[Callable[[float, str], None] | None], None]]] = []

        if not paths.hashcat:
            tasks.append(("Hashcat", self._install_hashcat))
        if not paths.pp64:
            tasks.append(("Princeprocessor", self._install_prince))
        if not (paths.rar2john and paths.zip2john):
            tasks.append(("John the Ripper", self._install_john))

        total_tasks = len(tasks)
        for idx, (name, installer) in enumerate(tasks):
            base_pct = idx / total_tasks
            span = 1.0 / total_tasks

            def _sub_progress(sub_pct: float, msg: str, _b=base_pct, _s=span) -> None:
                if progress_cb:
                    progress_cb(_b + sub_pct * _s, msg)

            if progress_cb:
                progress_cb(base_pct, f"{name} hazırlanıyor...")
            installer(_sub_progress)

        final_paths = self.scan_engines()
        if not final_paths.all_ready:
            missing = ", ".join(final_paths.missing_names())
            raise RuntimeError(f"Motor kurulumu sonrası eksik dosyalar: {missing}")

        if progress_cb:
            progress_cb(1.0, "Tüm motorlar başarıyla kuruldu.")
        return final_paths

    def clean_engines_folder(self, engine_names: tuple[str, ...] = ("hashcat", "john", "prince")) -> None:
        """Completely clears the engines directory (or selected engines) before fresh installation."""
        gc.collect()
        if set(engine_names) >= {"hashcat", "john", "prince"}:
            if self.engines_dir.exists():
                shutil.rmtree(self.engines_dir, ignore_errors=False)
        else:
            dir_map = {
                "hashcat": self.hashcat_dir,
                "john": self.john_dir,
                "prince": self.prince_dir,
            }
            versions = self._load_versions()
            for name in engine_names:
                target = dir_map.get(name)
                if target and target.exists():
                    shutil.rmtree(target, ignore_errors=False)
                versions.pop(name, None)
            if self.versions_file.exists():
                self.versions_file.write_text(
                    json.dumps(versions, indent=2, ensure_ascii=False), encoding="utf-8"
                )
        self.ensure_directories()

    def reinstall_engines(
        self,
        engine_names: tuple[str, ...] = ("hashcat", "john", "prince"),
        progress_cb: Callable[[float, str], None] | None = None,
    ) -> EnginePaths:
        """Wipes engine folders completely and downloads/installs latest versions from scratch."""
        if progress_cb:
            progress_cb(0.02, "Eski motor dosyaları temizleniyor...")
        self.clean_engines_folder(engine_names=engine_names)
        return self.ensure_all_engines(progress_cb=progress_cb)

    def list_rule_files(self) -> list[Path]:
        """Discovers bundled Hashcat .rule files inside engines/hashcat."""
        if not self.hashcat_dir.exists():
            return []
        return sorted(self.hashcat_dir.rglob("*.rule"), key=lambda p: p.name.lower())

    def list_mask_files(self) -> list[Path]:
        """Discovers bundled Hashcat .hcmask files inside engines/hashcat."""
        if not self.hashcat_dir.exists():
            return []
        return sorted(self.hashcat_dir.rglob("*.hcmask"), key=lambda p: p.name.lower())

    def _install_hashcat(
        self, progress_cb: Callable[[float, str], None] | None = None
    ) -> None:
        url, tag = self._fetch_github_asset_url(HASHCAT_API_URL, (".7z",))
        archive_name = url.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                url,
                temp_archive,
                progress_cb=progress_cb,
                label="Hashcat indiriliyor",
            )
            if progress_cb:
                progress_cb(0.95, "Hashcat çıkartılıyor...")
            self._extract_archive(temp_archive, self.hashcat_dir, progress_cb=progress_cb)
            if tag:
                self._save_version("hashcat", tag)
        finally:
            self._safe_delete(temp_archive)

    def _install_prince(
        self, progress_cb: Callable[[float, str], None] | None = None
    ) -> None:
        url, tag = self._fetch_github_asset_url(PRINCE_API_URL, (".7z", ".zip"))
        archive_name = url.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                url,
                temp_archive,
                progress_cb=progress_cb,
                label="Princeprocessor indiriliyor",
            )
            if progress_cb:
                progress_cb(0.95, "Princeprocessor çıkartılıyor...")
            self._extract_archive(temp_archive, self.prince_dir, progress_cb=progress_cb)
            if tag:
                self._save_version("prince", tag)
        finally:
            self._safe_delete(temp_archive)

    def _install_john(
        self, progress_cb: Callable[[float, str], None] | None = None
    ) -> None:
        archive_name = JOHN_DIRECT_URL.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                JOHN_DIRECT_URL,
                temp_archive,
                progress_cb=progress_cb,
                label="John the Ripper indiriliyor",
            )
            if progress_cb:
                progress_cb(0.95, "John the Ripper çıkartılıyor...")
            self._extract_archive(temp_archive, self.john_dir, progress_cb=progress_cb)
            self._save_version("john", JOHN_VERSION)
        finally:
            self._safe_delete(temp_archive)
