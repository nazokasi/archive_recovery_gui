from __future__ import annotations

import re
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

PKZIP_MODES = (17200, 17210, 17220, 17225, 17230)


@dataclass(frozen=True)
class HashTarget:
    mode: int
    hash_str: str
    format_tag: str
    entry_name: str = ""


class HashExtractionError(RuntimeError):
    """Raised when hash extraction fails or archive is unsupported/unencrypted."""


def infer_pkzip_mode(hash_str: str) -> int:
    """Infers the most likely Hashcat PKZIP mode (17200-17230) from $pkzip2$ fields."""
    if not hash_str.startswith("$pkzip2$"):
        return HASH_MODE_MAP["$pkzip2$"]
    body = hash_str[len("$pkzip2$") :]
    fields = body.split("*")
    try:
        file_count = int(fields[0], 16) if fields and fields[0] else 1
    except ValueError:
        file_count = 1

    if file_count <= 1:
        # Single file: field[9] is compression type (0 = stored/uncompressed, 8 = deflated)
        if len(fields) > 9 and fields[9] == "0":
            return 17210
        return 17200

    # Multi-file: check if any file entry indicates stored/uncompressed compression
    if len(fields) > 9 and fields[9] == "0":
        return 17225
    return 17220


def _extract_entry_name(raw_line: str, dollar_idx: int) -> str:
    """Extracts the archived file name from *2john stdout line metadata."""
    prefix = raw_line[:dollar_idx].rstrip(":")
    if "/" in prefix:
        return prefix.rsplit("/", 1)[-1].strip()
    if "\\" in prefix:
        return prefix.rsplit("\\", 1)[-1].strip()
    return prefix.strip()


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

    entry_name = _extract_entry_name(line, dollar_idx)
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
            second_tag = cleaned.find("$zip2$", len("$zip2$"))
            if second_tag != -1:
                cleaned = cleaned[: second_tag + len("$zip2$")]
            elif ":" in cleaned:
                cleaned = cleaned.split(":", 1)[0]

    elif cleaned.startswith("$pkzip2$"):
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
        mode = infer_pkzip_mode(cleaned)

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

    return HashTarget(mode=mode, hash_str=cleaned, format_tag=format_tag, entry_name=entry_name)


def parse_john_stdout(stdout_text: str, deduplicate: bool = True) -> list[HashTarget]:
    """
    Parses stdout from rar2john.exe / zip2john.exe and returns ordered HashTarget candidates:
    - When deduplicate=True, picks the shortest character-length hash per format in multi-file archives.
    - If both $zip2$ and $pkzip2$ exist, orders $zip2$ (13600) first, then $pkzip2$ (172xx).
    """
    if not deduplicate:
        all_targets = [t for raw in stdout_text.splitlines() if (t := clean_hash_line(raw)) is not None]
        tag_rank = {"$zip2$": 0, "$pkzip2$": 1, "$rar5$": 2, "$RAR3$": 3}
        all_targets.sort(key=lambda t: (tag_rank.get(t.format_tag, 99), len(t.hash_str)))
        return all_targets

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
    for tag in ("$zip2$", "$pkzip2$", "$rar5$", "$RAR3$"):
        if tag in shortest_by_tag:
            ordered_targets.append(shortest_by_tag[tag])

    return ordered_targets


class HashExtractor:
    """Extracts and normalizes archive hashes using zip2john.exe / rar2john.exe."""

    SUPPORTED_EXTENSIONS = {".zip", ".rar"}

    def __init__(
        self,
        zip2john_path: Path,
        rar2john_path: Path,
        hashcat_path: Path | None = None,
        temp_dir: Path | None = None,
    ) -> None:
        self.zip2john_path = zip2john_path
        self.rar2john_path = rar2john_path
        self.hashcat_path = hashcat_path
        self.temp_dir = temp_dir

    def _identify_pkzip_modes(self, target: HashTarget) -> list[HashTarget]:
        """Uses hashcat --identify to refine $pkzip2$ modes when available."""
        if not self.hashcat_path or not self.hashcat_path.exists() or not self.temp_dir:
            return [target]

        self.temp_dir.mkdir(parents=True, exist_ok=True)
        probe_file = self.temp_dir / "identify_probe.hash"
        try:
            probe_file.write_text(target.hash_str + "\n", encoding="utf-8")
            proc = subprocess.run(
                [str(self.hashcat_path), "--identify", str(probe_file.resolve())],
                cwd=str(self.temp_dir.resolve()),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=20,
                check=False,
            )
            detected_modes: list[int] = []
            for line in (proc.stdout or "").splitlines():
                m = re.match(r"^\s*(172\d{2})\s*\|", line)
                if m:
                    mode_num = int(m.group(1))
                    if mode_num not in detected_modes:
                        detected_modes.append(mode_num)
            if detected_modes:
                return [
                    HashTarget(
                        mode=m,
                        hash_str=target.hash_str,
                        format_tag=target.format_tag,
                        entry_name=target.entry_name,
                    )
                    for m in detected_modes
                ]
        except Exception:
            pass
        finally:
            try:
                probe_file.unlink(missing_ok=True)
            except OSError:
                pass
        return [target]

    def extract(self, archive_path: Path | str, deduplicate: bool = True) -> list[HashTarget]:
        archive = Path(archive_path)
        if not archive.exists() or not archive.is_file():
            raise HashExtractionError("Seçilen arşiv dosyası bulunamadı.")

        ext = archive.suffix.lower()
        if ext not in self.SUPPORTED_EXTENSIONS:
            raise HashExtractionError(
                f"Yalnızca .zip ve .rar arşivleri desteklenir (seçilen: {ext})."
            )

        tool_path = self.zip2john_path if ext == ".zip" else self.rar2john_path
        if not tool_path or not tool_path.exists():
            raise HashExtractionError(f"Gerekli motor bulunamadı: {tool_path}")

        try:
            proc = subprocess.run(
                [str(tool_path), str(archive)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise HashExtractionError(
                "Hash çıkarma işlemi zaman aşımına uğradı (arşiv çok büyük veya bozuk olabilir)."
            ) from exc

        targets = parse_john_stdout(proc.stdout or "", deduplicate=deduplicate)
        if not targets:
            stderr_hint = (proc.stderr or "").strip().splitlines()
            detail = f" ({stderr_hint[-1]})" if stderr_hint else ""
            raise HashExtractionError(
                "Arşivden geçerli bir şifreli hash çıkarılamadı. "
                f"Dosya şifresiz olabilir veya desteklenmeyen bir sıkıştırma kullanıyor olabilir.{detail}"
            )

        refined: list[HashTarget] = []
        seen_pairs: set[tuple[int, str]] = set()
        for t in targets:
            expanded = self._identify_pkzip_modes(t) if t.format_tag == "$pkzip2$" else [t]
            for item in expanded:
                key = (item.mode, item.hash_str)
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    refined.append(item)
        return refined
