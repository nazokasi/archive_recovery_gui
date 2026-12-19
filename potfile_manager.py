from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from attack_runner import decode_hashcat_plain


@dataclass(frozen=True)
class PotfileEntry:
    index: int
    format_tag: str
    hash_preview: str
    raw_hash: str
    password: str
    raw_line: str


def _detect_format_tag(hash_part: str) -> str:
    for prefix, label in (
        ("$rar5$", "RAR5"),
        ("$RAR3$", "RAR3"),
        ("$zip2$", "WinZip AES"),
        ("$pkzip2$", "PKZIP"),
        ("$7z$", "7-Zip"),
    ):
        if hash_part.startswith(prefix):
            return label
    return "Diğer"


class PotfileManager:
    """Reads and manages cracked password history stored in cracked.potfile."""

    def __init__(self, potfile_path: Path) -> None:
        self.potfile_path = potfile_path

    def list_entries(self, query: str = "") -> list[PotfileEntry]:
        if not self.potfile_path.exists():
            return []
        try:
            lines = self.potfile_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

        q = query.strip().lower()
        entries: list[PotfileEntry] = []
        for idx, raw_line in enumerate(lines):
            if ":" not in raw_line:
                continue
            raw_hash, raw_pw = raw_line.split(":", 1)
            password = decode_hashcat_plain(raw_pw)
            tag = _detect_format_tag(raw_hash)
            preview = f"{raw_hash[:34]}..." if len(raw_hash) > 37 else raw_hash
            if q and q not in password.lower() and q not in tag.lower() and q not in raw_hash.lower():
                continue
            entries.append(
                PotfileEntry(
                    index=idx,
                    format_tag=tag,
                    hash_preview=preview,
                    raw_hash=raw_hash,
                    password=password,
                    raw_line=raw_line,
                )
            )
        return list(reversed(entries))

    def delete_entry(self, raw_line: str) -> bool:
        if not self.potfile_path.exists():
            return False
        try:
            lines = self.potfile_path.read_text(encoding="utf-8", errors="replace").splitlines()
            new_lines = [line for line in lines if line != raw_line]
            if len(new_lines) == len(lines):
                return False
            content = "\n".join(new_lines) + ("\n" if new_lines else "")
            self.potfile_path.write_text(content, encoding="utf-8")
            return True
        except OSError:
            return False

    def clear_all(self) -> None:
        try:
            self.potfile_path.parent.mkdir(parents=True, exist_ok=True)
            self.potfile_path.write_text("", encoding="utf-8")
        except OSError:
            pass
