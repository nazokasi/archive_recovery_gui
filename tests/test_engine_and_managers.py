from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from unittest.mock import patch

from backend_bridge import BackendBridge
from config_manager import AppSettings, ConfigManager
from engine_manager import EngineManager
from potfile_manager import PotfileManager


class TestManagers(unittest.TestCase):
    def test_zip_slip_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bad_zip = tmp_dir / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../../evil.txt", "pwned")
            target_dir = tmp_dir / "extract"
            with self.assertRaises(RuntimeError):
                EngineManager.extract_zip_safe(bad_zip, target_dir)

    def test_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_mgr = ConfigManager(Path(tmp) / "config.json")
            original = AppSettings(
                last_section="hybrid",
                workload_profile=3,
                temp_abort=85,
                force=True,
                sidebar_open=True,
            )
            cfg_mgr.save(original)
            loaded = cfg_mgr.load()
            self.assertEqual(loaded, original)

    def test_potfile_manager_crud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pot = Path(tmp) / "cracked.potfile"
            pot.write_text(
                "$rar5$16$abc:hello123\n"
                "$zip2$*0*3*0*xyz*$/zip2$:$HEX[706173733a31]\n",
                encoding="utf-8",
            )
            mgr = PotfileManager(pot)
            entries = mgr.list_entries()
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].password, "pass:1")
            self.assertEqual(entries[1].password, "hello123")

            filtered = mgr.list_entries(query="hello")
            self.assertEqual(len(filtered), 1)

            self.assertTrue(mgr.delete_entry(entries[0].raw_line))
            self.assertEqual(len(mgr.list_entries()), 1)

            mgr.clear_all()
            self.assertEqual(len(mgr.list_entries()), 0)

    def test_engine_clean_reinstall_and_update_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            em = EngineManager(base_dir=tmp)
            stale_file = em.hashcat_dir / "old_junk.txt"
            stale_file.write_text("old", encoding="utf-8")
            em._save_version("hashcat", "v7.0.0")
            em.clean_engines_folder()
            self.assertFalse(stale_file.exists())
            self.assertTrue(em.hashcat_dir.exists())

            def fake_release(url, timeout=15):
                if "princeprocessor" in url:
                    return {"tag_name": "v0.22"}
                return {"tag_name": "v8.1.0"}

            with patch.object(em, "_fetch_github_release", side_effect=fake_release):
                updates = em.check_for_updates()
                self.assertEqual(len(updates), 3)
                self.assertTrue(all(u.update_available for u in updates))

    def test_backend_bridge_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bridge = BackendBridge(base_dir=tmp)
            ping_res = bridge._dispatch("ping", {})
            self.assertEqual(ping_res["status"], "ok")

            saved = bridge._dispatch("save_settings", {"accent_theme": "indigo", "auto_check_updates": False})
            self.assertEqual(saved["accent_theme"], "indigo")
            self.assertFalse(saved["auto_check_updates"])

            ks = bridge._dispatch("compute_keyspace", {"min_len": 1, "max_len": 2, "charset": "?d"})
            self.assertEqual(ks["keyspace"], 110)


if __name__ == "__main__":
    unittest.main()
