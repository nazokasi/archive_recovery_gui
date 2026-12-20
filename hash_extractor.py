from __future__ import annotations

import bz2
import lzma
import re
import subprocess
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

HASH_MODE_MAP: dict[str, int] = {
    "$rar5$": 13000,
    "$RAR3$": 12500,
    "$zip2$": 13600,
    "$pkzip2$": 17200,
    "$7z$": 11600,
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

    elif cleaned.startswith("$7z$"):
        mode = HASH_MODE_MAP["$7z$"]
        format_tag = "$7z$"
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
        tag_rank = {"$zip2$": 0, "$pkzip2$": 1, "$rar5$": 2, "$RAR3$": 3, "$7z$": 4}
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
    for tag in ("$zip2$", "$pkzip2$", "$rar5$", "$RAR3$", "$7z$"):
        if tag in shortest_by_tag:
            ordered_targets.append(shortest_by_tag[tag])

    return ordered_targets


# ---------------------------------------------------------------------------
# Pure-Python .7z archive parser (Hashcat mode 11600 / $7z$...)
# ---------------------------------------------------------------------------

_SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
_SEVEN_ZIP_SIGNATURE_HEADER_SIZE = 32

_ZIP_END = 0x00
_ZIP_HEADER = 0x01
_ZIP_ARCHIVE_PROPERTIES = 0x02
_ZIP_ADDITIONAL_STREAMS_INFO = 0x03
_ZIP_MAIN_STREAMS_INFO = 0x04
_ZIP_FILES_INFO = 0x05
_ZIP_PACK_INFO = 0x06
_ZIP_UNPACK_INFO = 0x07
_ZIP_SUBSTREAMS_INFO = 0x08
_ZIP_SIZE = 0x09
_ZIP_CRC = 0x0A
_ZIP_FOLDER = 0x0B
_ZIP_UNPACK_SIZE = 0x0C
_ZIP_NUM_UNPACK_STREAM = 0x0D
_ZIP_NAME = 0x11
_ZIP_ENCODED_HEADER = 0x17

_ZIP_CODEC_AES = bytes.fromhex("06f10701")
_ZIP_CODEC_COPY = b"\x00"
_ZIP_CODEC_LZMA1 = bytes.fromhex("030101")
_ZIP_CODEC_LZMA2 = bytes.fromhex("21")
_ZIP_CODEC_PPMD = bytes.fromhex("030401")
_ZIP_CODEC_BCJ = bytes.fromhex("03030103")
_ZIP_CODEC_BCJ2 = bytes.fromhex("0303011b")
_ZIP_CODEC_BZIP2 = bytes.fromhex("040202")
_ZIP_CODEC_DEFLATE = bytes.fromhex("040108")

_ZIP_COMPRESSOR_TYPES: dict[bytes, int] = {
    _ZIP_CODEC_LZMA1: 1,
    _ZIP_CODEC_LZMA2: 2,
    _ZIP_CODEC_PPMD: 3,
    _ZIP_CODEC_BCJ: 4,
    _ZIP_CODEC_BCJ2: 5,
    _ZIP_CODEC_BZIP2: 6,
    _ZIP_CODEC_DEFLATE: 7,
}

_ZIP_DEFAULT_CYCLES = 19
_ZIP_DEFAULT_IV = b"\x00" * 16
_ZIP_MAX_DATA_LIMIT = 0x80000000


class _SevenZipParseError(Exception):
    """Internal parse error for malformed/truncated .7z data."""


class _ByteReader:
    """Bounds-checked reader over an in-memory header byte buffer."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def tell(self) -> int:
        return self._pos

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def read_byte(self) -> int:
        if self._pos >= len(self._data):
            raise _SevenZipParseError("başlık beklenmedik şekilde sona erdi")
        value = self._data[self._pos]
        self._pos += 1
        return value

    def read(self, size: int) -> bytes:
        if size < 0 or self._pos + size > len(self._data):
            raise _SevenZipParseError("başlık beklenmedik şekilde sona erdi")
        chunk = self._data[self._pos : self._pos + size]
        self._pos += size
        return chunk


@dataclass
class _ZipDigest:
    defined: bool
    crc: int = 0


@dataclass
class _ZipCoder:
    codec_id: bytes
    num_in: int
    num_out: int
    attributes: bytes | None


@dataclass
class _ZipFolder:
    coders: list[_ZipCoder]
    bind_pairs: list[tuple[int, int]]
    packed_indices: list[int]
    total_in: int
    total_out: int
    main_out_index: int
    out_base: int = 0

    @property
    def packed_count(self) -> int:
        return len(self.packed_indices)

    def coder_input_start(self, coder_index: int) -> int:
        return sum(c.num_in for c in self.coders[:coder_index])

    def coder_output_start(self, coder_index: int) -> int:
        return sum(c.num_out for c in self.coders[:coder_index])


@dataclass
class _ZipPackInfo:
    pack_pos: int
    pack_sizes: list[int]


@dataclass
class _ZipUnpackInfo:
    folders: list[_ZipFolder]
    unpack_sizes: list[int]
    digests: list[_ZipDigest]


@dataclass
class _ZipSubStreamsInfo:
    num_unpack_streams: list[int]
    unpack_sizes: list[int]
    digests: list[_ZipDigest]


@dataclass
class _ZipStreamsInfo:
    pack_info: _ZipPackInfo | None
    unpack_info: _ZipUnpackInfo | None
    substreams_info: _ZipSubStreamsInfo | None


def _zip_read_number(reader: _ByteReader) -> int:
    first = reader.read_byte()
    if (first & 0x80) == 0:
        return first
    value = reader.read_byte()
    for i in range(1, 8):
        mask = 0x80 >> i
        if (first & mask) == 0:
            high = first & (mask - 1)
            return value | (high << (i * 8))
        value |= reader.read_byte() << (i * 8)
    return value


def _zip_read_id(reader: _ByteReader) -> int:
    return _zip_read_number(reader)


def _zip_read_uint32(reader: _ByteReader) -> int:
    return int.from_bytes(reader.read(4), "little")


def _zip_read_bit_vector(reader: _ByteReader, num_items: int) -> list[bool]:
    values: list[bool] = []
    byte_val = 0
    mask = 0
    for _ in range(num_items):
        if mask == 0:
            byte_val = reader.read_byte()
            mask = 0x80
        values.append(bool(byte_val & mask))
        mask >>= 1
    return values


def _zip_read_boolean_vector_all_defined(reader: _ByteReader, num_items: int) -> list[bool]:
    all_defined = reader.read_byte()
    if all_defined != 0:
        return [True] * num_items
    return _zip_read_bit_vector(reader, num_items)


def _zip_read_digests(reader: _ByteReader, num_items: int) -> list[_ZipDigest]:
    defined = _zip_read_boolean_vector_all_defined(reader, num_items)
    digests: list[_ZipDigest] = []
    for is_defined in defined:
        if is_defined:
            digests.append(_ZipDigest(True, _zip_read_uint32(reader)))
        else:
            digests.append(_ZipDigest(False, 0))
    return digests


def _zip_skip_data(reader: _ByteReader) -> None:
    size = _zip_read_number(reader)
    if size:
        reader.read(size)


def _zip_wait_for_id(reader: _ByteReader, expected: int) -> None:
    while True:
        token = _zip_read_id(reader)
        if token == expected:
            return
        if token == _ZIP_END:
            raise _SevenZipParseError("beklenen başlık bölümü bulunamadı")
        _zip_skip_data(reader)


def _zip_read_pack_info(reader: _ByteReader) -> _ZipPackInfo:
    pack_pos = _zip_read_number(reader)
    num_pack_streams = _zip_read_number(reader)
    _zip_wait_for_id(reader, _ZIP_SIZE)
    pack_sizes = [_zip_read_number(reader) for _ in range(num_pack_streams)]

    while True:
        token = _zip_read_id(reader)
        if token == _ZIP_END:
            return _ZipPackInfo(pack_pos=pack_pos, pack_sizes=pack_sizes)
        if token == _ZIP_CRC:
            _zip_read_digests(reader, num_pack_streams)
        else:
            _zip_skip_data(reader)


def _zip_read_folder(reader: _ByteReader) -> _ZipFolder:
    num_coders = _zip_read_number(reader)
    if num_coders <= 0 or num_coders > 64:
        raise _SevenZipParseError("geçersiz kodlayıcı sayısı")

    coders: list[_ZipCoder] = []
    for _ in range(num_coders):
        main_byte = reader.read_byte()
        if main_byte & 0xC0:
            raise _SevenZipParseError("desteklenmeyen kodlayıcı bayrağı")
        codec_id_size = main_byte & 0x0F
        if codec_id_size > 15:
            raise _SevenZipParseError("geçersiz kodlayıcı kimliği")
        codec_id = reader.read(codec_id_size)
        num_in = 1
        num_out = 1
        if main_byte & 0x10:
            num_in = _zip_read_number(reader)
            num_out = _zip_read_number(reader)
        attributes: bytes | None = None
        if main_byte & 0x20:
            prop_size = _zip_read_number(reader)
            attributes = reader.read(prop_size)
        if num_in < 1 or num_out < 1:
            raise _SevenZipParseError("geçersiz kodlayıcı akış sayısı")
        coders.append(_ZipCoder(codec_id=codec_id, num_in=num_in, num_out=num_out, attributes=attributes))

    total_in = sum(c.num_in for c in coders)
    total_out = sum(c.num_out for c in coders)
    num_bind_pairs = total_out - 1
    input_used = [False] * total_in
    output_used = [False] * total_out
    bind_pairs: list[tuple[int, int]] = []

    for _ in range(num_bind_pairs):
        in_index = _zip_read_number(reader)
        out_index = _zip_read_number(reader)
        if in_index >= total_in or out_index >= total_out:
            raise _SevenZipParseError("geçersiz akış bağlantısı")
        if input_used[in_index] or output_used[out_index]:
            raise _SevenZipParseError("yinelenen akış bağlantısı")
        input_used[in_index] = True
        output_used[out_index] = True
        bind_pairs.append((in_index, out_index))

    num_packed = total_in - num_bind_pairs
    if num_packed < 1:
        raise _SevenZipParseError("geçersiz paketlenmiş akış sayısı")
    packed_indices: list[int] = []
    if num_packed > 1:
        for _ in range(num_packed):
            idx = _zip_read_number(reader)
            if idx >= total_in or input_used[idx]:
                raise _SevenZipParseError("geçersiz paketlenmiş akış indeksi")
            input_used[idx] = True
            packed_indices.append(idx)
    else:
        for idx in range(total_in):
            if not input_used[idx]:
                packed_indices.append(idx)
                break
        if not packed_indices:
            raise _SevenZipParseError("paketlenmiş akış girdisi bulunamadı")

    main_out_index = -1
    for idx in range(total_out):
        if not output_used[idx]:
            main_out_index = idx
            break
    if main_out_index < 0:
        raise _SevenZipParseError("klasör ana çıkış akışı bulunamadı")

    return _ZipFolder(
        coders=coders,
        bind_pairs=bind_pairs,
        packed_indices=packed_indices,
        total_in=total_in,
        total_out=total_out,
        main_out_index=main_out_index,
    )


def _zip_read_unpack_info(reader: _ByteReader) -> _ZipUnpackInfo:
    _zip_wait_for_id(reader, _ZIP_FOLDER)
    num_folders = _zip_read_number(reader)
    external = reader.read_byte()
    folders: list[_ZipFolder] = []
    if external == 0:
        out_base = 0
        for _ in range(num_folders):
            folder = _zip_read_folder(reader)
            folder.out_base = out_base
            out_base += folder.total_out
            folders.append(folder)
    elif external == 1:
        # External folder definitions live in an additional stream; not supported.
        raise HashExtractionError(
            "Desteklenmeyen .7z başlık yapısı: harici klasör tanımları desteklenmiyor."
        )
    else:
        raise _SevenZipParseError("geçersiz harici klasör işareti")

    _zip_wait_for_id(reader, _ZIP_UNPACK_SIZE)
    total_outputs = sum(f.total_out for f in folders)
    unpack_sizes = [_zip_read_number(reader) for _ in range(total_outputs)]

    digests: list[_ZipDigest] = []
    while True:
        token = _zip_read_id(reader)
        if token == _ZIP_END:
            break
        if token == _ZIP_CRC:
            digests = _zip_read_digests(reader, len(folders))
        else:
            _zip_skip_data(reader)

    return _ZipUnpackInfo(folders=folders, unpack_sizes=unpack_sizes, digests=digests)


def _zip_has_valid_folder_crc(digests: list[_ZipDigest], folder_idx: int) -> bool:
    return folder_idx < len(digests) and digests[folder_idx].defined


def _zip_folder_unpack_size(unpack_info: _ZipUnpackInfo, folder_idx: int) -> int:
    folder = unpack_info.folders[folder_idx]
    size_idx = folder.out_base + folder.main_out_index
    if size_idx >= len(unpack_info.unpack_sizes):
        raise _SevenZipParseError("klasör açılmış boyutu eksik")
    return unpack_info.unpack_sizes[size_idx]


def _zip_read_substreams_info(
    reader: _ByteReader, unpack_info: _ZipUnpackInfo
) -> _ZipSubStreamsInfo:
    folders = unpack_info.folders
    num_folders = len(folders)
    num_unpack_streams = [1] * num_folders

    token = _zip_read_id(reader)
    while token not in (_ZIP_CRC, _ZIP_SIZE, _ZIP_END):
        if token == _ZIP_NUM_UNPACK_STREAM:
            num_unpack_streams = [_zip_read_number(reader) for _ in range(num_folders)]
        else:
            _zip_skip_data(reader)
        token = _zip_read_id(reader)

    unpack_sizes: list[int] = []
    if token == _ZIP_SIZE:
        for idx in range(num_folders):
            count = num_unpack_streams[idx]
            if count == 0:
                continue
            total = 0
            for _ in range(1, count):
                size = _zip_read_number(reader)
                unpack_sizes.append(size)
                total += size
            folder_size = _zip_folder_unpack_size(unpack_info, idx)
            if folder_size < total:
                raise _SevenZipParseError("alt akış boyutları klasör boyutunu aşıyor")
            unpack_sizes.append(folder_size - total)
        token = _zip_read_id(reader)
    else:
        for idx in range(num_folders):
            count = num_unpack_streams[idx]
            if count > 1:
                raise _SevenZipParseError("alt akış boyutları eksik")
            if count == 1:
                unpack_sizes.append(_zip_folder_unpack_size(unpack_info, idx))

    number_digests = 0
    for idx in range(num_folders):
        count = num_unpack_streams[idx]
        if count == 1 and _zip_has_valid_folder_crc(unpack_info.digests, idx):
            continue
        number_digests += count

    crc_flags: list[bool] | None = None
    crc_values: list[int] = []
    while token != _ZIP_END:
        if token == _ZIP_CRC:
            crc_flags = _zip_read_boolean_vector_all_defined(reader, number_digests)
            crc_values = []
            for flag in crc_flags:
                crc_values.append(_zip_read_uint32(reader) if flag else 0)
        else:
            _zip_skip_data(reader)
        token = _zip_read_id(reader)

    digests: list[_ZipDigest] = []
    flag_idx = 0
    for idx in range(num_folders):
        count = num_unpack_streams[idx]
        if count == 1 and _zip_has_valid_folder_crc(unpack_info.digests, idx):
            digests.append(unpack_info.digests[idx])
        else:
            for _ in range(count):
                if crc_flags is not None and flag_idx < len(crc_flags) and crc_flags[flag_idx]:
                    digests.append(_ZipDigest(True, crc_values[flag_idx]))
                else:
                    digests.append(_ZipDigest(False, 0))
                flag_idx += 1

    return _ZipSubStreamsInfo(
        num_unpack_streams=num_unpack_streams,
        unpack_sizes=unpack_sizes,
        digests=digests,
    )


def _zip_read_streams_info(reader: _ByteReader) -> _ZipStreamsInfo:
    pack_info: _ZipPackInfo | None = None
    unpack_info: _ZipUnpackInfo | None = None
    substreams_info: _ZipSubStreamsInfo | None = None

    token = _zip_read_id(reader)
    if token == _ZIP_PACK_INFO:
        pack_info = _zip_read_pack_info(reader)
        token = _zip_read_id(reader)
    if token == _ZIP_UNPACK_INFO:
        unpack_info = _zip_read_unpack_info(reader)
        token = _zip_read_id(reader)
    if token == _ZIP_SUBSTREAMS_INFO:
        if unpack_info is None:
            raise _SevenZipParseError("alt akış bilgisi için klasör bilgisi eksik")
        substreams_info = _zip_read_substreams_info(reader, unpack_info)
        trailing = _zip_read_id(reader)
        if trailing != _ZIP_END:
            raise _SevenZipParseError("akış bilgisi beklenen şekilde sonlanmadı")
    elif token != _ZIP_END:
        raise _SevenZipParseError("bilinmeyen akış bilgisi bölümü")

    if unpack_info is not None and substreams_info is None:
        default_sizes: list[int] = []
        for idx in range(len(unpack_info.folders)):
            default_sizes.append(_zip_folder_unpack_size(unpack_info, idx))
        substreams_info = _ZipSubStreamsInfo(
            num_unpack_streams=[1] * len(unpack_info.folders),
            unpack_sizes=default_sizes,
            digests=list(unpack_info.digests),
        )

    return _ZipStreamsInfo(
        pack_info=pack_info,
        unpack_info=unpack_info,
        substreams_info=substreams_info,
    )


def _zip_read_archive_properties(reader: _ByteReader) -> None:
    while True:
        token = _zip_read_id(reader)
        if token == _ZIP_END:
            return
        _zip_skip_data(reader)


def _zip_extract_first_name(payload: bytes) -> str | None:
    if len(payload) < 2 or payload[0] != 0:
        return None
    body = payload[1:]
    chars: list[bytes] = []
    for i in range(0, len(body) - 1, 2):
        pair = body[i : i + 2]
        if pair == b"\x00\x00":
            break
        chars.append(pair)
    if not chars:
        return None
    name = b"".join(chars).decode("utf-16-le", errors="replace").strip()
    return name or None


def _zip_read_files_info(reader: _ByteReader) -> str | None:
    _zip_read_number(reader)  # NumFiles
    first_name: str | None = None
    while True:
        prop_type = _zip_read_id(reader)
        if prop_type == _ZIP_END:
            break
        size = _zip_read_number(reader)
        if prop_type == _ZIP_NAME and first_name is None:
            payload = reader.read(size)
            first_name = _zip_extract_first_name(payload)
        elif size:
            reader.read(size)
    return first_name


def _zip_read_header_body(reader: _ByteReader) -> tuple[_ZipStreamsInfo | None, str | None]:
    streams_info: _ZipStreamsInfo | None = None
    first_name: str | None = None

    token = _zip_read_id(reader)
    if token == _ZIP_ARCHIVE_PROPERTIES:
        _zip_read_archive_properties(reader)
        token = _zip_read_id(reader)
    if token == _ZIP_ADDITIONAL_STREAMS_INFO:
        _zip_read_streams_info(reader)
        token = _zip_read_id(reader)
    if token == _ZIP_MAIN_STREAMS_INFO:
        streams_info = _zip_read_streams_info(reader)
        token = _zip_read_id(reader)
    if token == _ZIP_FILES_INFO:
        first_name = _zip_read_files_info(reader)
        token = _zip_read_id(reader)
    if token not in (_ZIP_END,):
        raise _SevenZipParseError("başlık sonlandırıcısı bekleniyordu")
    return streams_info, first_name


def _zip_parse_header_bytes(
    header_bytes: bytes,
) -> tuple[str, _ZipStreamsInfo, str | None]:
    """Returns (kind, streams_info, first_name); kind is "raw" or "encoded"."""
    reader = _ByteReader(header_bytes)
    token = _zip_read_id(reader)
    if token == _ZIP_ENCODED_HEADER:
        streams_info = _zip_read_streams_info(reader)
        return "encoded", streams_info, None
    if token == _ZIP_HEADER:
        streams_info, first_name = _zip_read_header_body(reader)
        if streams_info is None:
            streams_info = _ZipStreamsInfo(None, None, None)
        return "raw", streams_info, first_name
    raise _SevenZipParseError("geçersiz 7z başlık türü")


def _zip_streams_info_has_aes(streams_info: _ZipStreamsInfo) -> bool:
    unpack_info = streams_info.unpack_info
    if unpack_info is None:
        return False
    for folder in unpack_info.folders:
        for coder in folder.coders:
            if coder.codec_id == _ZIP_CODEC_AES:
                return True
    return False


def _zip_lzma2_dict_size(prop: int) -> int:
    if prop >= 40:
        return 0xFFFFFFFF
    return (2 | (prop & 1)) << (prop // 2 + 11)


def _zip_decode_with_coder(coder: _ZipCoder, data: bytes, expected_size: int) -> bytes:
    codec = coder.codec_id
    try:
        if codec == _ZIP_CODEC_COPY:
            result = data
        elif codec == _ZIP_CODEC_LZMA1:
            attrs = coder.attributes or b""
            if len(attrs) != 5:
                raise _SevenZipParseError("LZMA1 özellik baytları geçersiz")
            dict_size = int.from_bytes(attrs[1:5], "little") or 0x800000
            try:
                header = attrs[:5] + expected_size.to_bytes(8, "little")
                result = lzma.decompress(header + data, format=lzma.FORMAT_ALONE)
            except lzma.LZMAError:
                fallback = attrs[:5] + (0x800000).to_bytes(4, "little") + (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
                try:
                    result = lzma.decompress(fallback + data, format=lzma.FORMAT_ALONE)
                except lzma.LZMAError:
                    prop = attrs[0]
                    lc = prop % 9
                    d = prop // 9
                    lp = d % 5
                    pb = d // 5
                    result = lzma.decompress(
                        data,
                        format=lzma.FORMAT_RAW,
                        filters=[
                            {
                                "id": lzma.FILTER_LZMA1,
                                "dict_size": max(dict_size, 4096),
                                "lc": lc,
                                "lp": lp,
                                "pb": pb,
                            }
                        ],
                    )
        elif codec == _ZIP_CODEC_LZMA2:
            attrs = coder.attributes or b"\x00"
            prop = attrs[0] if attrs else 0
            result = lzma.decompress(
                data,
                format=lzma.FORMAT_RAW,
                filters=[
                    {
                        "id": lzma.FILTER_LZMA2,
                        "dict_size": max(_zip_lzma2_dict_size(prop), 4096),
                    }
                ],
            )
        elif codec == _ZIP_CODEC_BZIP2:
            result = bz2.decompress(data)
        elif codec == _ZIP_CODEC_DEFLATE:
            try:
                result = zlib.decompress(data, -15)
            except zlib.error:
                result = zlib.decompress(data)
        else:
            codec_hex = codec.hex()
            raise HashExtractionError(
                f"Desteklenmeyen .7z başlık sıkıştırma yöntemi (codec: {codec_hex})."
            )
    except HashExtractionError:
        raise
    except Exception as exc:
        raise _SevenZipParseError("sıkıştırılmış başlık açılamadı") from exc

    if len(result) < expected_size:
        raise _SevenZipParseError("açılan başlık boyutu beklenenden küçük")
    return result[:expected_size]


def _zip_decode_folder(
    folder: _ZipFolder,
    packed_data: bytes,
    unpack_info: _ZipUnpackInfo,
) -> bytes:
    if folder.packed_count != 1:
        raise HashExtractionError(
            "Desteklenmeyen .7z başlık yapısı: çoklu paketlenmiş akış desteklenmiyor."
        )
    if any(c.codec_id == _ZIP_CODEC_AES for c in folder.coders):
        raise _SevenZipParseError("şifreli başlık beklenmedik biçimde çözülmeye çalışıldı")

    current_input = folder.packed_indices[0]
    data = packed_data
    max_steps = len(folder.coders) + 1

    for _ in range(max_steps):
        coder_idx = -1
        for idx, coder in enumerate(folder.coders):
            start = folder.coder_input_start(idx)
            if start <= current_input < start + coder.num_in:
                coder_idx = idx
                break
        if coder_idx < 0:
            raise _SevenZipParseError("klasör akış bağlantısı çözülemedi")
        coder = folder.coders[coder_idx]
        if coder.num_in != 1 or coder.num_out != 1:
            raise HashExtractionError(
                "Desteklenmeyen .7z başlık yapısı: çok girdili/çok çıktılı kodlayıcı desteklenmiyor."
            )

        out_local = folder.coder_output_start(coder_idx)
        unpack_idx = folder.out_base + out_local
        if unpack_idx >= len(unpack_info.unpack_sizes):
            raise _SevenZipParseError("kodlayıcı açılmış boyutu eksik")
        expected_size = unpack_info.unpack_sizes[unpack_idx]
        data = _zip_decode_with_coder(coder, data, expected_size)

        next_input: int | None = None
        for in_index, out_index in folder.bind_pairs:
            if out_index == out_local:
                next_input = in_index
                break
        if next_input is None:
            if out_local != folder.main_out_index:
                raise _SevenZipParseError("klasör ana çıkış bağlantısı bulunamadı")
            return data
        current_input = next_input

    raise _SevenZipParseError("klasör kodlayıcı zinciri çok uzun")


def _zip_decode_encoded_header(
    fp,
    streams_info: _ZipStreamsInfo,
    file_size: int,
) -> bytes:
    pack_info = streams_info.pack_info
    unpack_info = streams_info.unpack_info
    if pack_info is None or unpack_info is None or not unpack_info.folders:
        raise HashExtractionError("Bozuk .7z başlığı: sıkıştırılmış başlık bilgisi eksik.")

    if any(folder.packed_count != 1 for folder in unpack_info.folders):
        raise HashExtractionError(
            "Desteklenmeyen .7z başlık yapısı: çoklu paketlenmiş akış desteklenmiyor."
        )

    pack_offsets: list[int] = []
    cursor = _SEVEN_ZIP_SIGNATURE_HEADER_SIZE + pack_info.pack_pos
    for size in pack_info.pack_sizes:
        pack_offsets.append(cursor)
        cursor += size

    parts: list[bytes] = []
    for folder_idx, folder in enumerate(unpack_info.folders):
        if folder_idx >= len(pack_info.pack_sizes):
            raise _SevenZipParseError("başlık paket boyutu eksik")
        offset = pack_offsets[folder_idx]
        length = pack_info.pack_sizes[folder_idx]
        if offset < 0 or length < 0 or offset + length > file_size:
            raise _SevenZipParseError("başlık paket verisi dosya sınırlarının dışında")
        fp.seek(offset)
        packed = fp.read(length)
        if len(packed) != length:
            raise _SevenZipParseError("başlık paket verisi okunamadı")
        parts.append(_zip_decode_folder(folder, packed, unpack_info))

    return b"".join(parts)


def _zip_decode_aes_properties(
    attributes: bytes | None,
) -> tuple[int, int, bytes, int, bytes]:
    cycles = _ZIP_DEFAULT_CYCLES
    salt_len = 0
    salt = b""
    iv_len = 16
    iv = _ZIP_DEFAULT_IV
    if not attributes:
        return cycles, salt_len, salt, iv_len, iv

    first = attributes[0]
    cycles = first & 0x3F
    if (first & 0xC0) == 0:
        return cycles, salt_len, salt, iv_len, iv

    if len(attributes) < 2:
        raise _SevenZipParseError("AES özellik baytları eksik")
    second = attributes[1]
    salt_len = ((first >> 7) & 1) + (second >> 4)
    iv_len = ((first >> 6) & 1) + (second & 0x0F)
    offset = 2
    if offset + salt_len + iv_len > len(attributes):
        raise _SevenZipParseError("AES tuz/IV baytları eksik")
    salt = attributes[offset : offset + salt_len]
    offset += salt_len
    iv = attributes[offset : offset + iv_len]
    iv = (iv + b"\x00" * 16)[:16]
    return cycles, salt_len, salt, iv_len, iv


def _zip_format_hash(
    type_of_data: int,
    cycles: int,
    salt_len: int,
    salt: bytes,
    iv_len: int,
    iv: bytes,
    crc: int,
    data_len: int,
    unpack_size: int,
    data: bytes,
    crc_len: int,
    comp_attrs_hex: str,
) -> str:
    hash_str = (
        f"$7z${type_of_data}${cycles}${salt_len}${salt.hex()}"
        f"${iv_len}${iv.hex()}${crc}${data_len}${unpack_size}${data.hex()}"
    )
    if type_of_data not in (0, 128):
        hash_str += f"${crc_len}${comp_attrs_hex}"
    return hash_str


def _zip_build_hash_from_streams(
    fp,
    streams_info: _ZipStreamsInfo,
    has_encrypted_header: bool,
    file_size: int,
) -> str:
    pack_info = streams_info.pack_info
    unpack_info = streams_info.unpack_info
    sub_info = streams_info.substreams_info

    if pack_info is None or unpack_info is None or not unpack_info.folders:
        raise HashExtractionError(
            "Bu .7z arşivinde şifreli veri akışı bulunamadı; arşiv şifresiz olabilir."
        )

    pack_offsets: list[int] = []
    cursor = _SEVEN_ZIP_SIGNATURE_HEADER_SIZE + pack_info.pack_pos
    for size in pack_info.pack_sizes:
        pack_offsets.append(cursor)
        cursor += size

    candidates: list[str] = []
    pack_cursor = 0
    substream_cursor = 0

    for folder_idx, folder in enumerate(unpack_info.folders):
        folder_pack_count = folder.packed_count
        pack_base = pack_cursor
        pack_cursor += folder_pack_count

        if sub_info is not None and folder_idx < len(sub_info.num_unpack_streams):
            num_substreams = sub_info.num_unpack_streams[folder_idx]
        else:
            num_substreams = 1
        first_substream_idx = substream_cursor
        substream_cursor += num_substreams

        aes_idx = -1
        for coder_idx, coder in enumerate(folder.coders):
            if coder.codec_id == _ZIP_CODEC_AES:
                aes_idx = coder_idx
                break
        if aes_idx < 0:
            continue

        aes_coder = folder.coders[aes_idx]
        if aes_coder.num_in != 1 or aes_coder.num_out != 1:
            raise HashExtractionError(
                "Desteklenmeyen .7z şifreleme yapısı: karmaşık AES kodlayıcısı desteklenmiyor."
            )

        aes_input = folder.coder_input_start(aes_idx)
        if aes_input not in folder.packed_indices:
            raise HashExtractionError(
                "Desteklenmeyen .7z şifreleme yapısı: AES akışı paketlenmiş veriyle doğrudan başlamıyor."
            )
        packed_order = folder.packed_indices.index(aes_input)
        pack_idx = pack_base + packed_order
        if pack_idx >= len(pack_info.pack_sizes) or pack_idx >= len(pack_offsets):
            raise _SevenZipParseError("şifreli paket akışı boyutu eksik")

        data_offset = pack_offsets[pack_idx]
        data_len = pack_info.pack_sizes[pack_idx]
        aes_out_idx = folder.out_base + folder.coder_output_start(aes_idx)
        if aes_out_idx >= len(unpack_info.unpack_sizes):
            raise _SevenZipParseError("AES açılmış veri boyutu eksik")
        unpack_size = unpack_info.unpack_sizes[aes_out_idx]

        type_of_data = 0
        comp_attrs_hex = ""
        for coder in folder.coders[aes_idx + 1 :]:
            if coder.codec_id == _ZIP_CODEC_COPY:
                continue
            mapped = _ZIP_COMPRESSOR_TYPES.get(coder.codec_id)
            if mapped is None:
                raise HashExtractionError(
                    f"Desteklenmeyen .7z sıkıştırma yöntemi (codec: {coder.codec_id.hex()})."
                )
            type_of_data = mapped
            comp_attrs_hex = coder.attributes.hex() if coder.attributes else ""
            break

        crc: int | None = None
        if folder_idx < len(unpack_info.digests) and unpack_info.digests[folder_idx].defined:
            crc = unpack_info.digests[folder_idx].crc
        if crc is None and sub_info is not None and first_substream_idx < len(sub_info.digests):
            digest = sub_info.digests[first_substream_idx]
            if digest.defined:
                crc = digest.crc
        if crc is None:
            raise _SevenZipParseError("şifreli akış için CRC bilgisi bulunamadı")

        crc_len = 0
        if type_of_data not in (0, 128):
            if sub_info is not None and first_substream_idx < len(sub_info.unpack_sizes):
                crc_len = sub_info.unpack_sizes[first_substream_idx]
            else:
                crc_len = _zip_folder_unpack_size(unpack_info, folder_idx)

        if not has_encrypted_header and type_of_data not in (0, 128):
            shortened = int(32.5 + crc_len + 0.05 * crc_len)
            shortened = ((shortened + 15) // 16) * 16
            if shortened < data_len:
                data_len = shortened
                unpack_size = shortened

        if data_len < 0 or data_len > _ZIP_MAX_DATA_LIMIT // 2:
            raise HashExtractionError(
                "Bu .7z arşivindeki şifreli veri bloğu Hashcat için çok büyük."
            )
        if data_offset < 0 or data_offset + data_len > file_size:
            raise _SevenZipParseError("şifreli veri dosya sınırlarının dışında")
        fp.seek(data_offset)
        data = fp.read(data_len)
        if len(data) != data_len:
            raise _SevenZipParseError("şifreli veri okunamadı")

        cycles, salt_len, salt, iv_len, iv = _zip_decode_aes_properties(aes_coder.attributes)
        candidates.append(
            _zip_format_hash(
                type_of_data=type_of_data,
                cycles=cycles,
                salt_len=salt_len,
                salt=salt,
                iv_len=iv_len,
                iv=iv,
                crc=crc,
                data_len=data_len,
                unpack_size=unpack_size,
                data=data,
                crc_len=crc_len,
                comp_attrs_hex=comp_attrs_hex,
            )
        )

    if not candidates:
        raise HashExtractionError(
            "Bu .7z arşivi şifreli değil veya şifreli bir veri akışı içermiyor."
        )

    return min(candidates, key=len)


def _extract_seven_zip_target(archive: Path) -> HashTarget:
    try:
        with archive.open("rb") as fp:
            header = fp.read(_SEVEN_ZIP_SIGNATURE_HEADER_SIZE)
            if len(header) < _SEVEN_ZIP_SIGNATURE_HEADER_SIZE or not header.startswith(_SEVEN_ZIP_MAGIC):
                raise HashExtractionError(
                    "Geçersiz .7z dosyası: 7z imzası bulunamadı veya dosya çok kısa."
                )

            next_header_offset = int.from_bytes(header[12:20], "little")
            next_header_size = int.from_bytes(header[20:28], "little")
            fp.seek(0, 2)
            file_size = fp.tell()
            next_header_abs = _SEVEN_ZIP_SIGNATURE_HEADER_SIZE + next_header_offset
            if (
                next_header_size <= 0
                or next_header_abs < _SEVEN_ZIP_SIGNATURE_HEADER_SIZE
                or next_header_abs + next_header_size > file_size
            ):
                raise _SevenZipParseError("sonraki başlık konumu veya boyutu geçersiz")
            fp.seek(next_header_abs)
            header_bytes = fp.read(next_header_size)
            if len(header_bytes) != next_header_size:
                raise _SevenZipParseError("sonraki başlık okunamadı")

            kind, streams_info, first_name = _zip_parse_header_bytes(header_bytes)
            has_encrypted_header = False

            if kind == "encoded":
                if _zip_streams_info_has_aes(streams_info):
                    has_encrypted_header = True
                else:
                    decoded_header = _zip_decode_encoded_header(fp, streams_info, file_size)
                    inner_kind, inner_streams, inner_name = _zip_parse_header_bytes(decoded_header)
                    if inner_kind == "encoded":
                        raise HashExtractionError(
                            "Desteklenmeyen .7z başlık yapısı: iç içe kodlanmış başlık desteklenmiyor."
                        )
                    streams_info = inner_streams
                    if inner_name:
                        first_name = inner_name

            hash_str = _zip_build_hash_from_streams(
                fp=fp,
                streams_info=streams_info,
                has_encrypted_header=has_encrypted_header,
                file_size=file_size,
            )
            entry_name = first_name or archive.name
            return HashTarget(mode=HASH_MODE_MAP["$7z$"], hash_str=hash_str, format_tag="7z", entry_name=entry_name)
    except HashExtractionError:
        raise
    except _SevenZipParseError as exc:
        raise HashExtractionError(f"Bozuk .7z başlığı: {exc}.") from exc
    except OSError as exc:
        raise HashExtractionError(f".7z dosyası okunamadı: {exc}") from exc


class HashExtractor:
    """Extracts and normalizes archive hashes using zip2john.exe / rar2john.exe and pure-Python 7z parsing."""

    SUPPORTED_EXTENSIONS = {".zip", ".rar", ".7z"}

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
                f"Yalnızca .zip, .rar ve .7z arşivleri desteklenir (seçilen: {ext})."
            )

        if ext == ".7z":
            return [_extract_seven_zip_target(archive)]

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
