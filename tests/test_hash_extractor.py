from __future__ import annotations

import unittest
from pathlib import Path

from hash_extractor import (
    HashExtractionError,
    HashExtractor,
    clean_hash_line,
    infer_pkzip_mode,
    parse_john_stdout,
)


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


if __name__ == "__main__":
    unittest.main()
