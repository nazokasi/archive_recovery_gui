from __future__ import annotations

import json
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal

from hash_extractor import HashTarget

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

AttackMode = Literal["mask", "dictionary", "ram_pipe"]


@dataclass
class AttackConfig:
    mode: AttackMode
    ignore_previous_cracked: bool = False
    # Mask mode
    min_len: int = 1
    max_len: int = 6
    charset: str = "?d"
    # Dictionary mode
    wordlist_path: Path | None = None
    # RAM Pipe mode
    keywords: list[str] | None = None


@dataclass
class TelemetryData:
    status: int
    status_text: str
    progress_ratio: float | None  # None = indeterminate (e.g. RAM pipe)
    speed_hs: float
    speed_formatted: str
    gpu_temp: int | None
    gpu_util: int | None
    mode: int
    format_tag: str


def format_speed(speed_hs: float) -> str:
    if speed_hs >= 1_000_000_000:
        return f"{speed_hs / 1_000_000_000:.2f} GH/s"
    if speed_hs >= 1_000_000:
        return f"{speed_hs / 1_000_000:.2f} MH/s"
    if speed_hs >= 1_000:
        return f"{speed_hs / 1_000:.2f} kH/s"
    return f"{speed_hs:.0f} H/s"


def parse_telemetry_line(
    line: str,
    hash_mode: int,
    format_tag: str,
    indeterminate: bool = False,
) -> TelemetryData | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None

    status = int(data.get("status", 0))
    status_map = {
        2: "Başlatılıyor",
        3: "Çalışıyor",
        4: "Duraklatıldı",
        5: "Tamamlandı (Bulunamadı)",
        6: "Şifre Kırıldı!",
        7: "Kullanıcı Tarafından Durduruldu",
        8: "Otomatik Durduruldu",
    }
    status_text = status_map.get(status, f"Durum {status}")

    progress_ratio: float | None = None
    if not indeterminate:
        prog = data.get("progress")
        if isinstance(prog, list) and len(prog) >= 2 and prog[1]:
            progress_ratio = max(0.0, min(1.0, float(prog[0]) / float(prog[1])))

    devices = data.get("devices") or []
    total_speed = 0.0
    temps: list[int] = []
    utils: list[int] = []
    for dev in devices:
        if not isinstance(dev, dict):
            continue
        spd = dev.get("speed")
        if isinstance(spd, (int, float)):
            total_speed += float(spd)
        temp = dev.get("temp")
        if isinstance(temp, (int, float)) and temp >= 0:
            temps.append(int(temp))
        util = dev.get("util")
        if isinstance(util, (int, float)) and util >= 0:
            utils.append(int(util))

    return TelemetryData(
        status=status,
        status_text=status_text,
        progress_ratio=progress_ratio,
        speed_hs=total_speed,
        speed_formatted=format_speed(total_speed),
        gpu_temp=max(temps) if temps else None,
        gpu_util=max(utils) if utils else None,
        mode=hash_mode,
        format_tag=format_tag,
    )


def build_hashcat_command(
    hashcat_exe: Path,
    target_hash_file: Path,
    potfile_path: Path,
    hash_mode: int,
    config: AttackConfig,
) -> list[str]:
    cmd: list[str] = [
        str(hashcat_exe),
        "-m",
        str(hash_mode),
        "--restore-disable",
        f"--potfile-path={str(potfile_path.resolve())}",
        "--status",
        "--status-timer=1",
        "--status-json",
    ]

    if config.ignore_previous_cracked:
        cmd.append("--potfile-disable")

    if config.mode == "mask":
        if not config.charset:
            raise ValueError("En az bir karakter seti seçilmelidir.")
        if config.min_len < 1 or config.max_len < config.min_len:
            raise ValueError("Geçersiz şifre uzunluğu aralığı.")
        mask = "?1" * config.max_len
        cmd.extend(["-a", "3", "-1", config.charset])
        if config.min_len < config.max_len:
            cmd.extend([
                "--increment",
                f"--increment-min={config.min_len}",
                f"--increment-max={config.max_len}",
            ])
        cmd.extend([str(target_hash_file.resolve()), mask])

    elif config.mode == "dictionary":
        if not config.wordlist_path or not config.wordlist_path.exists():
            raise ValueError("Geçerli bir sözlük (.txt) dosyası seçilmelidir.")
        cmd.extend(["-a", "0", str(target_hash_file.resolve()), str(config.wordlist_path.resolve())])

    elif config.mode == "ram_pipe":
        if not config.keywords:
            raise ValueError("En az bir anahtar kelime girilmelidir.")
        cmd.extend(["-a", "0", str(target_hash_file.resolve())])

    else:
        raise ValueError(f"Desteklenmeyen saldırı modu: {config.mode}")

    return cmd


class AttackRunner:
    """Executes Hashcat (and optional pp64 RAM pipe) invisibly and streams JSON telemetry."""

    def __init__(
        self,
        hashcat_exe: Path,
        pp64_exe: Path,
        temp_dir: Path,
        potfile_path: Path,
    ) -> None:
        self.hashcat_exe = hashcat_exe
        self.pp64_exe = pp64_exe
        self.temp_dir = temp_dir
        self.potfile_path = potfile_path
        self.target_hash_file = self.temp_dir / "target.hash"

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._hc_proc: subprocess.Popen | None = None
        self._pp_proc: subprocess.Popen | None = None
        self._worker_thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._worker_thread is not None and self._worker_thread.is_alive()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            for proc in (self._hc_proc, self._pp_proc):
                if proc and proc.poll() is None:
                    try:
                        proc.terminate()
                    except OSError:
                        pass

    def start(
        self,
        targets: list[HashTarget],
        config: AttackConfig,
        on_telemetry: Callable[[TelemetryData], None],
        on_cracked: Callable[[str, HashTarget], None],
        on_finished: Callable[[bool, str], None],
    ) -> None:
        if self.is_running:
            raise RuntimeError("Zaten çalışan bir saldırı var.")
        if not targets:
            raise ValueError("Saldırı için en az bir hash hedefi gereklidir.")

        self._stop_event.clear()
        self._worker_thread = threading.Thread(
            target=self._run_sequence,
            args=(targets, config, on_telemetry, on_cracked, on_finished),
            daemon=True,
        )
        self._worker_thread.start()

    def _run_sequence(
        self,
        targets: list[HashTarget],
        config: AttackConfig,
        on_telemetry: Callable[[TelemetryData], None],
        on_cracked: Callable[[str, HashTarget], None],
        on_finished: Callable[[bool, str], None],
    ) -> None:
        try:
            for idx, target in enumerate(targets):
                if self._stop_event.is_set():
                    on_finished(False, "İşlem kullanıcı tarafından durduruldu.")
                    return

                self.temp_dir.mkdir(parents=True, exist_ok=True)
                self.target_hash_file.write_text(target.hash_str + "\n", encoding="utf-8")

                cracked_pw = self._run_single_target(target, config, on_telemetry)
                if cracked_pw is not None:
                    on_cracked(cracked_pw, target)
                    on_finished(True, f"Şifre bulundu ({target.format_tag}, -m {target.mode}).")
                    return

                if self._stop_event.is_set():
                    on_finished(False, "İşlem kullanıcı tarafından durduruldu.")
                    return

                if idx < len(targets) - 1:
                    next_target = targets[idx + 1]
                    on_telemetry(
                        TelemetryData(
                            status=3,
                            status_text=f"{target.format_tag} bulunamadı, {next_target.format_tag} (-m {next_target.mode}) moduna geçiliyor...",
                            progress_ratio=None if config.mode == "ram_pipe" else 0.0,
                            speed_hs=0.0,
                            speed_formatted="0 H/s",
                            gpu_temp=None,
                            gpu_util=None,
                            mode=next_target.mode,
                            format_tag=next_target.format_tag,
                        )
                    )

            on_finished(False, "Şifre bulunamadı.")
        except Exception as exc:
            on_finished(False, f"Saldırı hatası: {exc}")

    def _run_single_target(
        self,
        target: HashTarget,
        config: AttackConfig,
        on_telemetry: Callable[[TelemetryData], None],
    ) -> str | None:
        cmd = build_hashcat_command(
            hashcat_exe=self.hashcat_exe,
            target_hash_file=self.target_hash_file,
            potfile_path=self.potfile_path,
            hash_mode=target.mode,
            config=config,
        )

        indeterminate = config.mode == "ram_pipe"
        captured_password: str | None = None
        cracked_detected = False

        pp_proc: subprocess.Popen | None = None
        hc_proc: subprocess.Popen | None = None

        try:
            if config.mode == "ram_pipe":
                keywords_payload = ("\n".join(config.keywords or []) + "\n").encode("utf-8")
                pp_proc = subprocess.Popen(
                    [str(self.pp64_exe)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
                hc_proc = subprocess.Popen(
                    cmd,
                    stdin=pp_proc.stdout,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    cwd=str(self.temp_dir.resolve()),
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=CREATE_NO_WINDOW,
                )
                if pp_proc.stdout:
                    pp_proc.stdout.close()

                with self._lock:
                    self._pp_proc = pp_proc
                    self._hc_proc = hc_proc

                def _feed_keywords() -> None:
                    try:
                        if pp_proc.stdin:
                            pp_proc.stdin.write(keywords_payload)
                            pp_proc.stdin.flush()
                            pp_proc.stdin.close()
                    except OSError:
                        pass

                feeder = threading.Thread(target=_feed_keywords, daemon=True)
                feeder.start()
            else:
                hc_proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    cwd=str(self.temp_dir.resolve()),
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=CREATE_NO_WINDOW,
                )
                with self._lock:
                    self._pp_proc = None
                    self._hc_proc = hc_proc

            if hc_proc.stdout:
                for raw_line in hc_proc.stdout:
                    if self._stop_event.is_set():
                        break
                    line = raw_line.rstrip("\r\n")
                    if not line:
                        continue

                    telemetry = parse_telemetry_line(
                        line,
                        hash_mode=target.mode,
                        format_tag=target.format_tag,
                        indeterminate=indeterminate,
                    )
                    if telemetry is not None:
                        on_telemetry(telemetry)
                        if telemetry.status == 6:
                            cracked_detected = True
                            self._terminate_procs(hc_proc, pp_proc)
                            break
                    else:
                        # Hashcat prints "<hash>:<password>" in stdout when cracked
                        if line.startswith(target.format_tag) and ":" in line:
                            captured_password = line.split(":", 1)[1]

            hc_proc.wait(timeout=5)
            if pp_proc and pp_proc.poll() is None:
                pp_proc.terminate()
                pp_proc.wait(timeout=3)

        finally:
            self._terminate_procs(hc_proc, pp_proc)
            with self._lock:
                self._hc_proc = None
                self._pp_proc = None

        if cracked_detected:
            if captured_password is not None:
                return captured_password
            return self._lookup_cracked_password(target)

        # Also check if potfile already had it (when ignore_previous_cracked is False)
        if not config.ignore_previous_cracked and not self._stop_event.is_set():
            existing_pw = self._lookup_cracked_password(target)
            if existing_pw is not None:
                return existing_pw

        return None

    @staticmethod
    def _terminate_procs(
        hc_proc: subprocess.Popen | None,
        pp_proc: subprocess.Popen | None,
    ) -> None:
        for proc in (hc_proc, pp_proc):
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass

    def _lookup_cracked_password(self, target: HashTarget) -> str | None:
        """Queries hashcat --show or potfile as fallback to retrieve the cracked password."""
        try:
            show_proc = subprocess.run(
                [
                    str(self.hashcat_exe),
                    "-m",
                    str(target.mode),
                    "--show",
                    f"--potfile-path={str(self.potfile_path.resolve())}",
                    str(self.target_hash_file.resolve()),
                ],
                cwd=str(self.temp_dir.resolve()),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=10,
                check=False,
            )
            for line in (show_proc.stdout or "").splitlines():
                if ":" in line:
                    return line.split(":", 1)[1]
        except Exception:
            pass

        if self.potfile_path.exists():
            try:
                for line in self.potfile_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith(target.hash_str + ":"):
                        return line[len(target.hash_str) + 1 :]
            except OSError:
                pass
        return None
