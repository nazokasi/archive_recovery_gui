from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

HASH_MODE_MAP: dict[str, int] = {
    "$rar5$": 13000,
    "$RAR3$": 12500,
    "$zip2$": 13600,
    "$pkzip2$": 17200,
}


@dataclass(frozen=True)
class HashTarget:
    mode: int
    hash_str: str
    format_tag: str


class HashExtractionError(RuntimeError):
    """Raised when hash extraction fails or archive is unsupported/unencrypted."""


def clean_hash_line(raw_line: str) -> HashTarget | None:
    """
    Applies strict parsing rules to a single stdout line from *2john.exe:
    1. Slice from the first '$' to avoid Windows 'C:\\' drive letter colon collisions.
    2. Strip trailing ':filename:archive.zip' suffixes (must end at zip2/pkzip2 closing tag).
    3. Map signature prefix to Hashcat mode.
    """
    line = raw_line.strip()
    if not line:
        return None

    dollar_idx = line.find("$")
    if dollar_idx == -1:
        return None

    cleaned = line[dollar_idx:]

    # Determine format tag & strip trailing :filename:archive.zip metadata
    if cleaned.startswith("$zip2$"):
        mode = HASH_MODE_MAP["$zip2$"]
        format_tag = "$zip2$"
        end_marker = "$/zip2$"
        end_idx = cleaned.find(end_marker)
        if end_idx != -1:
            cleaned = cleaned[: end_idx + len(end_marker)]
        else:
            # Fallback if closing tag is '$zip2$' or ':' separated
            second_tag = cleaned.find("$zip2$", len("$zip2$"))
            if second_tag != -1:
                cleaned = cleaned[: second_tag + len("$zip2$")]
            elif ":" in cleaned:
                cleaned = cleaned.split(":", 1)[0]

    elif cleaned.startswith("$pkzip2$"):
        mode = HASH_MODE_MAP["$pkzip2$"]
        format_tag = "$pkzip2$"
        end_marker = "$/pkzip2$"
        end_idx = cleaned.find(end_marker)
        if end_idx != -1:
            cleaned = cleaned[: end_idx + len(end_marker)]
        else:
            second_tag = cleaned.find("$pkzip2$", len("$pkzip2$"))
            if second_tag != -1:
                cleaned = cleaned[: second_tag + len("$pkzip2$")]
            elif ":" in cleaned:
                cleaned = cleaned.split(":", 1)[0]

    elif cleaned.startswith("$rar5$"):
        mode = HASH_MODE_MAP["$rar5$"]
        format_tag = "$rar5$"
        if ":" in cleaned:
            cleaned = cleaned.split(":", 1)[0]

    elif cleaned.startswith("$RAR3$"):
        mode = HASH_MODE_MAP["$RAR3$"]
        format_tag = "$RAR3$"
        if ":" in cleaned:
            cleaned = cleaned.split(":", 1)[0]

    else:
        return None

    cleaned = cleaned.strip()
    if not cleaned:
        return None

    return HashTarget(mode=mode, hash_str=cleaned, format_tag=format_tag)


def parse_john_stdout(stdout_text: str) -> list[HashTarget]:
    """
    Parses stdout from rar2john.exe / zip2john.exe and returns ordered HashTarget candidates:
    - Picks the shortest character-length hash per format in multi-file archives.
    - If both $zip2$ and $pkzip2$ exist, orders $zip2$ (13600) first, then $pkzip2$ (17200).
    """
    shortest_by_tag: dict[str, HashTarget] = {}

    for raw_line in stdout_text.splitlines():
        target = clean_hash_line(raw_line)
        if target is None:
            continue
        existing = shortest_by_tag.get(target.format_tag)
        if existing is None or len(target.hash_str) < len(existing.hash_str):
            shortest_by_tag[target.format_tag] = target

    if not shortest_by_tag:
        return []

    ordered_targets: list[HashTarget] = []
    # Priority order: $zip2$ before $pkzip2$, then RAR5, then RAR3
    for tag in ("$zip2$", "$pkzip2$", "$rar5$", "$RAR3$"):
        if tag in shortest_by_tag:
            ordered_targets.append(shortest_by_tag[tag])

    return ordered_targets


class HashExtractor:
    """Extracts and normalizes archive hashes using zip2john.exe / rar2john.exe."""

    SUPPORTED_EXTENSIONS = {".zip", ".rar"}

    def __init__(self, zip2john_path: Path, rar2john_path: Path) -> None:
        self.zip2john_path = zip2john_path
        self.rar2john_path = rar2john_path

    def extract(self, archive_path: Path | str) -> list[HashTarget]:
        archive = Path(archive_path)
        if not archive.exists() or not archive.is_file():
            raise HashExtractionError("Seçilen arşiv dosyası bulunamadı.")

        ext = archive.suffix.lower()
        if ext not in self.SUPPORTED_EXTENSIONS:
            raise HashExtractionError(
                f"Prototip 1 yalnızca .zip ve .rar dosyalarını destekler (seçilen: {ext})."
            )

        tool_path = self.zip2john_path if ext == ".zip" else self.rar2john_path
        if not tool_path or not tool_path.exists():
            raise HashExtractionError(f"Gerekli motor bulunamadı: {tool_path}")

        # Ignore stderr completely ("is not encrypted!" etc.); read only stdout
        proc = subprocess.run(
            [str(tool_path), str(archive)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )

        targets = parse_john_stdout(proc.stdout or "")
        if not targets:
            raise HashExtractionError(
                "Arşivden geçerli bir şifreli hash çıkarılamadı. "
                "Dosya şifresiz olabilir veya desteklenmeyen bir sıkıştırma kullanıyor olabilir."
            )
        return targets
