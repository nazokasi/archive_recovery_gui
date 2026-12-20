from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from attack_runner import (
    AttackConfig,
    AttackRunner,
    build_hashcat_command,
    build_pp64_command,
    compute_mask_keyspace,
    decode_hashcat_plain,
    format_duration,
    format_speed,
    parse_telemetry_line,
)
from hash_extractor import HashTarget


class TestAttackRunnerHelpers(unittest.TestCase):
    def test_formatting_and_hex_decode(self) -> None:
        self.assertEqual(format_speed(500), "500 H/s")
        self.assertEqual(format_speed(2500), "2.50 kH/s")
        self.assertEqual(format_speed(3_500_000), "3.50 MH/s")
        self.assertEqual(format_speed(1_500_000_000), "1.50 GH/s")
        self.assertEqual(format_duration(45), "45 sn")
        self.assertEqual(format_duration(125), "2 dk 05 sn")
        self.assertEqual(decode_hashcat_plain("$HEX[706173733a3132]"), "pass:12")
        self.assertEqual(decode_hashcat_plain("plain123"), "plain123")

    def test_compute_mask_keyspace(self) -> None:
        cfg_range = AttackConfig(mode="mask", min_len=1, max_len=3, charset="?d")
        self.assertEqual(compute_mask_keyspace(cfg_range), 10 + 100 + 1000)

        cfg_pat = AttackConfig(mode="mask", custom_mask="Sirket?d?d?u")
        self.assertEqual(compute_mask_keyspace(cfg_pat), 10 * 10 * 26)

    def test_parse_telemetry_line(self) -> None:
        now = int(time.time())
        payload = json.dumps({
            "status": 3,
            "progress": [250, 1000],
            "time_start": now - 10,
            "time_running": 10,
            "estimated_stop": now + 30,
            "rejected": 2,
            "guess": {"guess_base": "?d?d?d?d", "guess_mod": None},
            "devices": [{"speed": 2_500_000, "temp": 64, "util": 98}],
        })
        t = parse_telemetry_line(payload, hash_mode=13000, format_tag="$rar5$")
        assert t is not None
        self.assertEqual(t.status, 3)
        self.assertAlmostEqual(t.progress_ratio or 0.0, 0.25)
        self.assertEqual(t.speed_formatted, "2.50 MH/s")
        self.assertEqual(t.gpu_temp, 64)
        self.assertEqual(t.gpu_util, 98)
        self.assertEqual(t.elapsed_sec, 10)
        self.assertIsNotNone(t.eta_sec)
        self.assertEqual(t.rejected, 2)

    def test_build_pp64_command(self) -> None:
        cfg = AttackConfig(
            mode="ram_pipe",
            keywords=["test"],
            pp_pw_min=4,
            pp_pw_max=10,
            pp_elem_min=1,
            pp_elem_max=3,
            pp_case_permute=True,
        )
        cmd = build_pp64_command(Path("pp64.exe"), cfg)
        self.assertIn("--save-pos-disable", cmd)
        self.assertIn("--pw-min=4", cmd)
        self.assertIn("--pw-max=10", cmd)
        self.assertIn("--elem-cnt-min=1", cmd)
        self.assertIn("--elem-cnt-max=3", cmd)
        self.assertIn("--case-permute", cmd)

    def test_build_hashcat_commands_all_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            wl = tmp_dir / "dict.txt"
            rule = tmp_dir / "best.rule"
            wl.write_text("1234\n", encoding="utf-8")
            rule.write_text(":\n", encoding="utf-8")
            target_file = tmp_dir / "target.hash"
            pot = tmp_dir / "cracked.potfile"
            out = tmp_dir / "cracked.out"

            cmd_dict = build_hashcat_command(
                Path("hashcat.exe"),
                target_file,
                pot,
                13000,
                AttackConfig(
                    mode="dictionary",
                    wordlist_path=wl,
                    rule_path=rule,
                    workload_profile=3,
                    backend_devices="1",
                    force=True,
                    ignore_previous_cracked=True,
                ),
                outfile_path=out,
            )
            self.assertIn("-r", cmd_dict)
            self.assertIn("--potfile-disable", cmd_dict)
            self.assertIn("--force", cmd_dict)
            self.assertIn("-w", cmd_dict)
            self.assertIn("-d", cmd_dict)
            self.assertIn("--outfile-format=2", cmd_dict)

            cmd_hyb = build_hashcat_command(
                Path("hashcat.exe"),
                target_file,
                pot,
                13000,
                AttackConfig(mode="hybrid_wl_mask", wordlist_path=wl, custom_mask="?d?d"),
            )
            self.assertIn("-a", cmd_hyb)
            self.assertIn("6", cmd_hyb)

            cmd_hyb7 = build_hashcat_command(
                Path("hashcat.exe"),
                target_file,
                pot,
                13000,
                AttackConfig(mode="hybrid_mask_wl", wordlist_path=wl, custom_mask="?d?d"),
            )
            self.assertIn("7", cmd_hyb7)

    def test_build_hashcat_commands_mode_11600_all_attack_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            wl = tmp_dir / "dict.txt"
            wl.write_text("1234\n", encoding="utf-8")
            rule = tmp_dir / "best.rule"
            rule.write_text(":\n", encoding="utf-8")
            target_file = tmp_dir / "target.hash"
            pot = tmp_dir / "cracked.potfile"

            configs = [
                AttackConfig(mode="mask", custom_mask="?d?d?d?d"),
                AttackConfig(mode="dictionary", wordlist_path=wl, rule_path=rule),
                AttackConfig(mode="hybrid_wl_mask", wordlist_path=wl, custom_mask="?d?d"),
                AttackConfig(mode="hybrid_mask_wl", wordlist_path=wl, custom_mask="?d?d"),
                AttackConfig(mode="ram_pipe", keywords=["alpha"]),
            ]
            for cfg in configs:
                cmd = build_hashcat_command(
                    Path("hashcat.exe"),
                    target_file,
                    pot,
                    11600,
                    cfg,
                )
                idx = cmd.index("-m")
                self.assertEqual(cmd[idx + 1], "11600", msg=f"mode={cfg.mode}")
                self.assertNotIn("11600", cmd[: idx - 1])

    def test_runner_reads_outfile_even_when_potfile_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pot = tmp_dir / "cracked.potfile"
            pot.touch()
            runner = AttackRunner(
                hashcat_exe=tmp_dir / "hashcat.exe",
                pp64_exe=tmp_dir / "pp64.exe",
                temp_dir=tmp_dir,
                potfile_path=pot,
            )
            target = HashTarget(mode=13000, hash_str="$rar5$16$a$15$b$8$c", format_tag="$rar5$")
            cfg = AttackConfig(
                mode="ram_pipe",
                keywords=["alpha", "beta"],
                ignore_previous_cracked=True,
            )

            pp_mock = MagicMock()
            pp_mock.poll.return_value = None
            pp_mock.stdin = MagicMock()
            pp_mock.stdout = MagicMock()

            hc_mock = MagicMock()
            hc_mock.poll.return_value = 0
            hc_mock.returncode = 0
            hc_mock.wait.return_value = 0
            status_line = json.dumps({"status": 6, "progress": [10, 10], "devices": []}) + "\n"
            hc_mock.stdout = iter([status_line])

            def fake_popen(cmd, **kwargs):
                if "pp64" in str(cmd[0]):
                    self.assertEqual(Path(kwargs["cwd"]), tmp_dir.resolve())
                    return pp_mock
                runner.outfile_path.write_text("secret_pw\n", encoding="utf-8")
                return hc_mock

            cracked_results: list[str] = []
            finished_results: list[tuple[bool, str]] = []

            with patch("attack_runner.subprocess.Popen", side_effect=fake_popen):
                runner.start(
                    targets=[target],
                    config=cfg,
                    on_telemetry=lambda _t: None,
                    on_cracked=lambda pw, _tgt: cracked_results.append(pw),
                    on_finished=lambda ok, msg: finished_results.append((ok, msg)),
                )
                assert runner._worker_thread is not None
                runner._worker_thread.join(timeout=5)

            self.assertEqual(cracked_results, ["secret_pw"])
            self.assertEqual(len(finished_results), 1)
            self.assertTrue(finished_results[0][0])


if __name__ == "__main__":
    unittest.main()
