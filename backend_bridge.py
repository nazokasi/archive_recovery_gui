from __future__ import annotations

import json
import sys
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Any

from attack_runner import (
    AttackConfig,
    AttackRunner,
    TelemetryData,
    compute_mask_keyspace,
    query_devices,
)
from config_manager import AppSettings, ConfigManager
from engine_manager import EngineManager, EnginePaths
from hash_extractor import HashExtractor, HashTarget
from potfile_manager import PotfileManager


class BackendBridge:
    """Line-delimited JSON RPC bridge exposing Python recovery engines to Tauri UI."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        self._out_lock = threading.Lock()
        self.engine_manager = EngineManager(base_dir=base_dir)
        self.config_manager = ConfigManager(self.engine_manager.data_dir / "config.json")
        self.potfile_manager = PotfileManager(self.engine_manager.potfile_path)
        self.engine_paths: EnginePaths | None = None
        self.attack_runner: AttackRunner | None = None

    def emit(self, event: str, payload: Any) -> None:
        msg = json.dumps({"type": "event", "event": event, "payload": payload}, ensure_ascii=False)
        with self._out_lock:
            sys.stdout.write(msg + "\n")
            sys.stdout.flush()

    def reply(self, req_id: str | int | None, ok: bool, data: Any = None, error: str | None = None) -> None:
        msg = json.dumps(
            {"type": "response", "id": req_id, "ok": ok, "data": data, "error": error},
            ensure_ascii=False,
        )
        with self._out_lock:
            sys.stdout.write(msg + "\n")
            sys.stdout.flush()

    def _ensure_runner(self) -> AttackRunner:
        if self.attack_runner is None:
            paths = self.engine_manager.scan_engines()
            if not paths.all_ready:
                raise RuntimeError("Motorlar henüz hazır değil.")
            self._init_runner_from_paths(paths)
        assert self.attack_runner is not None
        return self.attack_runner

    def _init_runner_from_paths(self, paths: EnginePaths) -> None:
        self.engine_paths = paths
        self.attack_runner = AttackRunner(
            hashcat_exe=paths.hashcat,  # type: ignore[arg-type]
            pp64_exe=paths.pp64,  # type: ignore[arg-type]
            temp_dir=self.engine_manager.temp_dir,
            potfile_path=self.engine_manager.potfile_path,
        )

    def handle_request(self, req: dict[str, Any]) -> None:
        req_id = req.get("id")
        cmd = str(req.get("cmd", ""))
        args = req.get("args") or {}

        try:
            result = self._dispatch(cmd, args)
            self.reply(req_id, True, data=result)
        except Exception as exc:
            self.reply(req_id, False, error=str(exc))

    def _dispatch(self, cmd: str, args: dict[str, Any]) -> Any:
        if cmd == "ping":
            return {"status": "ok", "base_dir": str(self.engine_manager.base_dir)}

        if cmd == "load_settings":
            settings = self.config_manager.load()
            return asdict(settings)

        if cmd == "save_settings":
            cur = asdict(self.config_manager.load())
            for k, v in args.items():
                if k in cur:
                    cur[k] = v
            self.config_manager.save(AppSettings(**cur))
            return cur

        if cmd == "get_versions":
            return self.engine_manager.get_installed_versions()

        if cmd == "init_engines":
            def _worker() -> None:
                try:
                    paths = self.engine_manager.ensure_all_engines(
                        progress_cb=lambda pct, msg: self.emit(
                            "engine_progress", {"pct": pct, "msg": msg, "state": "working"}
                        )
                    )
                    self._init_runner_from_paths(paths)
                    self.emit(
                        "engine_progress",
                        {
                            "pct": 1.0,
                            "msg": "Motorlar Hazır",
                            "state": "ready",
                            "versions": self.engine_manager.get_installed_versions(),
                            "rules": [str(p) for p in self.engine_manager.list_rule_files()],
                            "has_session": self.attack_runner.has_saved_session() if self.attack_runner else False,
                        },
                    )
                    settings = self.config_manager.load()
                    if settings.auto_check_updates:
                        try:
                            updates = [asdict(u) for u in self.engine_manager.check_for_updates()]
                            if any(u["update_available"] for u in updates):
                                self.emit("updates_checked", {"updates": updates, "silent": True})
                        except Exception:
                            pass
                except Exception as exc:
                    self.emit("engine_progress", {"pct": 0.0, "msg": str(exc), "state": "error"})

            threading.Thread(target=_worker, daemon=True).start()
            return {"started": True}

        if cmd == "reinstall_engines":
            if self.attack_runner and self.attack_runner.is_running:
                raise RuntimeError("Aktif saldırı varken motorlar yeniden yüklenemez.")

            def _worker() -> None:
                try:
                    paths = self.engine_manager.reinstall_engines(
                        progress_cb=lambda pct, msg: self.emit(
                            "engine_progress", {"pct": pct, "msg": msg, "state": "working"}
                        )
                    )
                    self._init_runner_from_paths(paths)
                    self.emit(
                        "engine_progress",
                        {
                            "pct": 1.0,
                            "msg": "Motorlar Sıfırdan Kuruldu",
                            "state": "ready",
                            "reinstalled": True,
                            "versions": self.engine_manager.get_installed_versions(),
                            "rules": [str(p) for p in self.engine_manager.list_rule_files()],
                        },
                    )
                except Exception as exc:
                    self.emit("engine_progress", {"pct": 0.0, "msg": str(exc), "state": "error"})

            threading.Thread(target=_worker, daemon=True).start()
            return {"started": True}

        if cmd == "check_updates":
            updates = [asdict(u) for u in self.engine_manager.check_for_updates()]
            return {"updates": updates}

        if cmd == "list_rules":
            return [{"name": p.name, "path": str(p)} for p in self.engine_manager.list_rule_files()]

        if cmd == "scan_devices":
            paths = self.engine_paths or self.engine_manager.scan_engines()
            if not paths.hashcat:
                raise RuntimeError("Hashcat bulunamadı.")
            return [asdict(d) for d in query_devices(paths.hashcat)]

        if cmd == "extract_hash":
            archive_path = Path(str(args.get("archive_path", "")))
            # .7z extraction is pure Python and does not require external John tools.
            if archive_path.suffix.lower() == ".7z":
                extractor = HashExtractor(
                    zip2john_path=Path("zip2john"),
                    rar2john_path=Path("rar2john"),
                )
                targets = extractor.extract(archive_path)
                return [asdict(t) for t in targets]
            paths = self.engine_paths or self.engine_manager.scan_engines()
            if not paths.zip2john or not paths.rar2john:
                raise RuntimeError("zip2john/rar2john motorları hazır değil.")
            extractor = HashExtractor(
                zip2john_path=paths.zip2john,
                rar2john_path=paths.rar2john,
                hashcat_path=paths.hashcat,
                temp_dir=self.engine_manager.temp_dir,
            )
            targets = extractor.extract(archive_path)
            return [asdict(t) for t in targets]

        if cmd == "compute_keyspace":
            cfg = AttackConfig(
                mode="mask",
                min_len=int(args.get("min_len", 1)),
                max_len=int(args.get("max_len", 6)),
                charset=str(args.get("charset", "?d")),
                custom_mask=str(args.get("custom_mask", "")),
            )
            return {"keyspace": compute_mask_keyspace(cfg)}

        if cmd == "start_attack":
            runner = self._ensure_runner()
            raw_targets = args.get("targets") or []
            targets = [
                HashTarget(
                    mode=int(t["mode"]),
                    hash_str=str(t["hash_str"]),
                    format_tag=str(t["format_tag"]),
                    entry_name=str(t.get("entry_name", "")),
                )
                for t in raw_targets
            ]
            wl_str = str(args.get("wordlist_path") or "").strip()
            rule_str = str(args.get("rule_path") or "").strip()
            config = AttackConfig(
                mode=args["mode"],
                ignore_previous_cracked=bool(args.get("ignore_previous_cracked", False)),
                min_len=int(args.get("min_len", 1)),
                max_len=int(args.get("max_len", 6)),
                charset=str(args.get("charset", "?d")),
                custom_mask=str(args.get("custom_mask", "")),
                wordlist_path=Path(wl_str) if wl_str else None,
                rule_path=Path(rule_str) if rule_str else None,
                keywords=list(args.get("keywords") or []) or None,
                pp_pw_min=int(args.get("pp_pw_min", 1)),
                pp_pw_max=int(args.get("pp_pw_max", 16)),
                pp_elem_min=int(args.get("pp_elem_min", 1)),
                pp_elem_max=int(args.get("pp_elem_max", 4)),
                pp_case_permute=bool(args.get("pp_case_permute", False)),
                workload_profile=int(args.get("workload_profile", 2)),
                backend_devices=str(args.get("backend_devices", "")),
                opencl_device_types=str(args.get("opencl_device_types", "")),
                temp_abort=int(args.get("temp_abort", 90)),
                force=bool(args.get("force", False)),
                optimized_kernel=bool(args.get("optimized_kernel", False)),
                use_session=bool(args.get("use_session", True)),
            )
            self._start_runner(runner, targets, config)
            return {"started": True}

        if cmd == "resume_attack":
            runner = self._ensure_runner()
            targets = runner.load_saved_session_targets()
            if not targets:
                raise RuntimeError("Devam ettirilecek oturum bulunamadı.")
            config = AttackConfig(mode="mask", use_session=True, resume_session=True)
            self._start_runner(runner, targets, config)
            return {"started": True}

        if cmd == "pause_attack":
            if self.attack_runner:
                self.attack_runner.pause()
            return {"paused": True}

        if cmd == "stop_attack":
            if self.attack_runner:
                self.attack_runner.stop(discard_session=bool(args.get("discard_session", True)))
            return {"stopped": True}

        if cmd == "has_session":
            runner = self.attack_runner
            if runner is None and self.engine_manager.scan_engines().all_ready:
                runner = self._ensure_runner()
            return {"has_session": runner.has_saved_session() if runner else False}

        if cmd == "list_potfile":
            query = str(args.get("query", ""))
            return [asdict(e) for e in self.potfile_manager.list_entries(query=query)]

        if cmd == "delete_potfile_entry":
            ok = self.potfile_manager.delete_entry(str(args.get("raw_line", "")))
            return {"deleted": ok}

        if cmd == "clear_potfile":
            self.potfile_manager.clear_all()
            return {"cleared": True}

        if cmd == "shutdown":
            if self.attack_runner and self.attack_runner.is_running:
                self.attack_runner.stop(discard_session=False)
            return {"bye": True}

        raise ValueError(f"Bilinmeyen komut: {cmd}")

    def _start_runner(self, runner: AttackRunner, targets: list[HashTarget], config: AttackConfig) -> None:
        runner.start(
            targets=targets,
            config=config,
            on_telemetry=lambda t: self.emit("telemetry", asdict(t)),
            on_cracked=lambda pw, tgt: self.emit(
                "cracked", {"password": pw, "target": asdict(tgt)}
            ),
            on_finished=lambda ok, msg: self.emit(
                "finished",
                {
                    "success": ok,
                    "message": msg,
                    "has_session": runner.has_saved_session(),
                },
            ),
            on_log=lambda line: self.emit("log", {"line": line}),
        )

    def serve_forever(self) -> None:
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                self.reply(None, False, error=f"Geçersiz JSON: {exc}")
                continue
            cmd = str(req.get("cmd", ""))
            self.handle_request(req)
            if cmd == "shutdown":
                break


if __name__ == "__main__":
    bridge = BackendBridge()
    bridge.serve_forever()
