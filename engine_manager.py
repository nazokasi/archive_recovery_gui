from __future__ import annotations

import gc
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


class EngineManager:
    """Manages engine verification, downloading, and extraction with strict folder isolation."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parent
        self.engines_dir = self.base_dir / "engines"
        self.hashcat_dir = self.engines_dir / "hashcat"
        self.john_dir = self.engines_dir / "john"
        self.prince_dir = self.engines_dir / "prince"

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
                time.sleep(1)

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

    def _fetch_github_asset_url(
        self, api_url: str, extensions: tuple[str, ...], timeout: int = 20
    ) -> str:
        response = requests.get(api_url, headers=GITHUB_HEADERS, timeout=timeout)
        if response.status_code == 403:
            raise GitHubRateLimitError(RATE_LIMIT_MESSAGE)
        response.raise_for_status()
        return self.select_asset_url(response.json(), extensions)

    def _download_file(
        self,
        url: str,
        dest_path: Path,
        progress_cb: Callable[[float, str], None] | None = None,
        label: str = "İndiriliyor",
    ) -> Path:
        headers = GITHUB_HEADERS if "github.com" in url or "githubusercontent.com" in url else {}
        with requests.get(url, headers=headers, stream=True, timeout=60) as resp:
            if resp.status_code == 403:
                raise GitHubRateLimitError(RATE_LIMIT_MESSAGE)
            resp.raise_for_status()
            total_size = int(resp.headers.get("Content-Length", 0) or 0)
            downloaded = 0
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            with open(dest_path, "wb") as f:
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
        return dest_path

    def _ensure_7zr(self) -> Path:
        seven_zip_exe = self.temp_dir / "7zr.exe"
        if not seven_zip_exe.exists():
            self._download_file(
                SEVEN_ZIP_URL,
                seven_zip_exe,
                progress_cb=getattr(self, "_current_progress_cb", None),
                label="7zr.exe indiriliyor",
            )
        return seven_zip_exe

    def extract_7z_safe(self, archive_path: Path, target_dir: Path) -> None:
        """Extracts a .7z archive using 7zr.exe (supports BCJ2 and overwrites case collisions)."""
        target_dir.mkdir(parents=True, exist_ok=True)
        seven_zip_exe = self._ensure_7zr()
        subprocess.run(
            [str(seven_zip_exe), "x", str(archive_path), f"-o{target_dir}", "-y"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
            check=True,
        )

    @staticmethod
    def extract_zip_safe(archive_path: Path, target_dir: Path) -> None:
        target_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(path=target_dir)

    def _extract_archive(self, archive_path: Path, target_dir: Path) -> None:
        suffix = archive_path.suffix.lower()
        if suffix == ".7z":
            self.extract_7z_safe(archive_path, target_dir)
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

        tasks: list[tuple[str, Callable[[], None]]] = []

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
            self._current_progress_cb = _sub_progress
            installer()

        final_paths = self.scan_engines()
        if not final_paths.all_ready:
            missing = ", ".join(final_paths.missing_names())
            raise RuntimeError(f"Motor kurulumu sonrası eksik dosyalar: {missing}")

        if progress_cb:
            progress_cb(1.0, "Tüm motorlar başarıyla kuruldu.")
        return final_paths

    def _install_hashcat(self) -> None:
        url = self._fetch_github_asset_url(HASHCAT_API_URL, (".7z",))
        archive_name = url.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                url,
                temp_archive,
                progress_cb=getattr(self, "_current_progress_cb", None),
                label="Hashcat indiriliyor",
            )
            if getattr(self, "_current_progress_cb", None):
                self._current_progress_cb(0.95, "Hashcat çıkartılıyor...")
            self._extract_archive(temp_archive, self.hashcat_dir)
        finally:
            self._safe_delete(temp_archive)

    def _install_prince(self) -> None:
        url = self._fetch_github_asset_url(PRINCE_API_URL, (".7z", ".zip"))
        archive_name = url.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                url,
                temp_archive,
                progress_cb=getattr(self, "_current_progress_cb", None),
                label="Princeprocessor indiriliyor",
            )
            if getattr(self, "_current_progress_cb", None):
                self._current_progress_cb(0.95, "Princeprocessor çıkartılıyor...")
            self._extract_archive(temp_archive, self.prince_dir)
        finally:
            self._safe_delete(temp_archive)

    def _install_john(self) -> None:
        archive_name = JOHN_DIRECT_URL.rsplit("/", 1)[-1]
        temp_archive = self.temp_dir / archive_name
        try:
            self._download_file(
                JOHN_DIRECT_URL,
                temp_archive,
                progress_cb=getattr(self, "_current_progress_cb", None),
                label="John the Ripper indiriliyor",
            )
            if getattr(self, "_current_progress_cb", None):
                self._current_progress_cb(0.95, "John the Ripper çıkartılıyor...")
            self._extract_archive(temp_archive, self.john_dir)
        finally:
            self._safe_delete(temp_archive)
