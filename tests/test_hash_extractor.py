from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from backend_bridge import BackendBridge
from hash_extractor import (
    HashExtractionError,
    HashExtractor,
    clean_hash_line,
    infer_pkzip_mode,
    parse_john_stdout,
)


def _seven_zip_number(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x80 | (value >> 8), value & 0xFF])
    raise ValueError("test helper only supports small numbers")


def _build_7z_archive(header: bytes, pack_data: bytes, next_header_offset: int | None = None) -> bytes:
    if next_header_offset is None:
        next_header_offset = len(pack_data)
    sig = bytearray(32)
    sig[0:6] = b"7z\xbc\xaf\x27\x1c"
    sig[6] = 0
    sig[7] = 4
    sig[12:20] = next_header_offset.to_bytes(8, "little")
    sig[20:28] = len(header).to_bytes(8, "little")
    sig[28:32] = b"\x00\x00\x00\x00"
    return bytes(sig) + pack_data + header


def _make_normal_7z_header() -> tuple[bytes, bytes]:
    pack_data = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    aes_attrs = bytes([0x53, 0x0F]) + iv
    aes_coder = (
        bytes([0x24])
        + bytes.fromhex("06f10701")
        + _seven_zip_number(len(aes_attrs))
        + aes_attrs
    )
    lzma2_coder = bytes([0x21, 0x21, 0x01, 0x00])
    folder = (
        b"\x02"  # NumCoders
        + aes_coder
        + lzma2_coder
        + b"\x01\x00"  # bind pair: LZMA2 input (1) <- AES output (0)
    )
    pack_info = b"\x06" + b"\x00" + b"\x01" + b"\x09" + _seven_zip_number(len(pack_data)) + b"\x00"
    unpack_info = (
        b"\x07\x0b\x01\x00"
        + folder
        + b"\x0c"
        + _seven_zip_number(11)
        + _seven_zip_number(7)
        + b"\x00"
    )
    crc = 0x12345678
    substreams = b"\x08\x0a\x01" + crc.to_bytes(4, "little") + b"\x00"
    streams = pack_info + unpack_info + substreams + b"\x00"
    name_payload = b"\x00" + "secret.txt".encode("utf-16-le") + b"\x00\x00"
    files_info = b"\x05\x01\x11" + _seven_zip_number(len(name_payload)) + name_payload + b"\x00"
    header = b"\x01\x04" + streams + files_info + b"\x00"
    return header, pack_data


def _make_mhe_7z_header() -> tuple[bytes, bytes]:
    pack_data = bytes(range(32))
    iv = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    aes_attrs = bytes([0x53, 0x0F]) + iv
    aes_coder = (
        bytes([0x24])
        + bytes.fromhex("06f10701")
        + _seven_zip_number(len(aes_attrs))
        + aes_attrs
    )
    unpack_size = 24
    crc = 0x9ABCDEF1
    pack_info = b"\x06\x00\x01\x09" + _seven_zip_number(len(pack_data)) + b"\x00"
    unpack_info = (
        b"\x07\x0b\x01\x00\x01"
        + aes_coder
        + b"\x0c"
        + _seven_zip_number(unpack_size)
        + b"\x0a\x01"
        + crc.to_bytes(4, "little")
        + b"\x00"
    )
    header = b"\x17" + pack_info + unpack_info + b"\x00"
    return header, pack_data


def _make_unencrypted_7z_header() -> tuple[bytes, bytes]:
    pack_data = b"hello7z"
    lzma2_coder = bytes([0x21, 0x21, 0x01, 0x00])
    folder = b"\x01" + lzma2_coder
    pack_info = b"\x06\x00\x01\x09" + _seven_zip_number(len(pack_data)) + b"\x00"
    unpack_info = (
        b"\x07\x0b\x01\x00"
        + folder
        + b"\x0c"
        + _seven_zip_number(7)
        + b"\x00"
    )
    substreams = b"\x08\x0a\x01" + (0x11223344).to_bytes(4, "little") + b"\x00"
    header = b"\x01\x04" + pack_info + unpack_info + substreams + b"\x00\x00"
    return header, pack_data


class TestHashExtractor(unittest.TestCase):
    def test_clean_hash_line_windows_drive_prefix_and_entry_name(self) -> None:
        raw = r"C:\Users\Test\archive.zip/secret/doc.txt:$zip2$*0*3*0*abcd*$/zip2$:doc.txt:archive.zip"
        target = clean_hash_line(raw)
        self.assertIsNotNone(target)
        assert target is not None
        self.assertEqual(target.mode, 13600)
        self.assertEqual(target.format_tag, "$zip2$")
        self.assertEqual(target.hash_str, "$zip2$*0*3*0*abcd*$/zip2$")
        self.assertEqual(target.entry_name, "doc.txt")

    def test_clean_hash_line_rar5_and_rar3(self) -> None:
        rar5 = clean_hash_line("test.rar:$rar5$16$abc$15$def$8$1234:extra")
        rar3 = clean_hash_line("test.rar:$RAR3$*0*deadbeef*cafebabe:extra")
        assert rar5 is not None and rar3 is not None
        self.assertEqual(rar5.mode, 13000)
        self.assertEqual(rar5.hash_str, "$rar5$16$abc$15$def$8$1234")
        self.assertEqual(rar3.mode, 12500)
        self.assertEqual(rar3.hash_str, "$RAR3$*0*deadbeef*cafebabe")

    def test_infer_pkzip_modes(self) -> None:
        self.assertEqual(infer_pkzip_mode("$pkzip2$1*1*2*0*e3*1c5*eda7*0*28*8*e3*$/pkzip2$"), 17200)
        self.assertEqual(infer_pkzip_mode("$pkzip2$1*1*2*0*1d1*1c5*eda7*0*28*0*1d1*$/pkzip2$"), 17210)
        self.assertEqual(infer_pkzip_mode("$pkzip2$3*1*1*0*8*24*a425*8827*abcd*$/pkzip2$"), 17220)
        self.assertEqual(infer_pkzip_mode("$pkzip2$3*1*1*0*0*24*3e2c*3ef8*abcd*0*24*$/pkzip2$"), 17225)

    def test_parse_john_stdout_priority_and_shortest(self) -> None:
        stdout = "\n".join([
            "file1.zip:$pkzip2$1*1*2*0*e3*1c5*eda7*0*28*8*longhashhere*$/pkzip2$",
            "file2.zip:$pkzip2$1*1*2*0*e3*1c5*eda7*0*28*8*short*$/pkzip2$",
            "file3.zip:$zip2$*0*3*0*shortzip*$/zip2$",
        ])
        targets = parse_john_stdout(stdout, deduplicate=True)
        self.assertEqual(len(targets), 2)
        self.assertEqual(targets[0].format_tag, "$zip2$")
        self.assertEqual(targets[1].format_tag, "$pkzip2$")
        self.assertIn("short", targets[1].hash_str)

        all_targets = parse_john_stdout(stdout, deduplicate=False)
        self.assertEqual(len(all_targets), 3)

    def test_extractor_rejects_missing_and_unsupported(self) -> None:
        extractor = HashExtractor(Path("zip2john.exe"), Path("rar2john.exe"))
        with self.assertRaises(HashExtractionError):
            extractor.extract(Path("non_existent_archive.zip"))

    def test_clean_hash_line_7z_mode_11600(self) -> None:
        raw = (
            "archive.7z:$7z$2$19$0$$16$abcd$862070249$16$11$deadbeef$7$00"
            ":secret.txt:archive.7z"
        )
        target = clean_hash_line(raw)
        assert target is not None
        self.assertEqual(target.mode, 11600)
        self.assertEqual(target.format_tag, "$7z$")
        self.assertEqual(
            target.hash_str,
            "$7z$2$19$0$$16$abcd$862070249$16$11$deadbeef$7$00",
        )
        self.assertEqual(target.entry_name, "archive.7z")

        # Also accepted through John stdout parser ordering.
        parsed = parse_john_stdout(raw)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].mode, 11600)

    def test_extract_synthetic_normal_7z(self) -> None:
        header, pack_data = _make_normal_7z_header()
        archive_bytes = _build_7z_archive(header, pack_data)
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "normal.7z"
            archive.write_bytes(archive_bytes)
            extractor = HashExtractor(Path("missing_zip2john.exe"), Path("missing_rar2john.exe"))
            targets = extractor.extract(archive)

        self.assertEqual(len(targets), 1)
        target = targets[0]
        expected = (
            "$7z$2$19$0$$16$0102030405060708090a0b0c0d0e0f10"
            "$305419896$16$11$00112233445566778899aabbccddeeff$7$00"
        )
        self.assertEqual(target.mode, 11600)
        self.assertEqual(target.format_tag, "7z")
        self.assertEqual(target.entry_name, "secret.txt")
        self.assertEqual(target.hash_str, expected)

    def test_extract_synthetic_mhe_7z(self) -> None:
        header, pack_data = _make_mhe_7z_header()
        archive_bytes = _build_7z_archive(header, pack_data)
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "mhe.7z"
            archive.write_bytes(archive_bytes)
            extractor = HashExtractor(Path("missing_zip2john.exe"), Path("missing_rar2john.exe"))
            targets = extractor.extract(archive)

        self.assertEqual(len(targets), 1)
        target = targets[0]
        expected = (
            "$7z$0$19$0$$16$a1b2c3d4e5f60718293a4b5c6d7e8f90"
            f"${0x9ABCDEF1}$32$24${bytes(range(32)).hex()}"
        )
        self.assertEqual(target.mode, 11600)
        self.assertEqual(target.format_tag, "7z")
        self.assertEqual(target.entry_name, "mhe.7z")
        self.assertEqual(target.hash_str, expected)

    def test_extract_7z_unencrypted_raises_user_friendly_error(self) -> None:
        header, pack_data = _make_unencrypted_7z_header()
        archive_bytes = _build_7z_archive(header, pack_data)
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "plain.7z"
            archive.write_bytes(archive_bytes)
            extractor = HashExtractor(Path("missing_zip2john.exe"), Path("missing_rar2john.exe"))
            with self.assertRaises(HashExtractionError) as ctx:
                extractor.extract(archive)
        self.assertIn("şifreli değil", str(ctx.exception))

    def test_extract_7z_corrupt_signature_and_unsupported_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            extractor = HashExtractor(Path("missing_zip2john.exe"), Path("missing_rar2john.exe"))

            bad_sig = tmp_dir / "bad.7z"
            bad_sig.write_bytes(b"this is definitely not a seven zip archive")
            with self.assertRaises(HashExtractionError) as ctx:
                extractor.extract(bad_sig)
            self.assertIn("7z imzası", str(ctx.exception))

            unsupported = tmp_dir / "archive.tar"
            unsupported.write_bytes(b"anything")
            with self.assertRaises(HashExtractionError) as ctx2:
                extractor.extract(unsupported)
            self.assertIn("Yalnızca .zip, .rar ve .7z", str(ctx2.exception))

    def test_backend_bridge_extracts_7z_without_john_engines(self) -> None:
        header, pack_data = _make_mhe_7z_header()
        archive_bytes = _build_7z_archive(header, pack_data)
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "bridge.7z"
            archive.write_bytes(archive_bytes)
            bridge = BackendBridge(base_dir=tmp)
            # No engine paths initialized: .7z must still work purely in Python.
            result = bridge._dispatch("extract_hash", {"archive_path": str(archive)})

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["mode"], 11600)
        self.assertEqual(result[0]["format_tag"], "7z")
        self.assertTrue(result[0]["hash_str"].startswith("$7z$0$19$0$$16$a1b2c3d4"))


if __name__ == "__main__":
    unittest.main()
