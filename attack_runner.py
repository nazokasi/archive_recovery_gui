from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal

from hash_extractor import HashTarget

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

AttackMode = Literal[
    "mask",
    "dictionary",
    "ram_pipe",
    "hybrid_wl_mask",
    "hybrid_mask_wl",
]

MASK_CHARSET_SIZES: dict[str, int] = {
    "l": 26,
    "u": 26,
    "d": 10,
    "h": 16,
    "H": 16,
    "s": 33,
    "a": 95,
    "b": 256,
}


@dataclass
class DeviceInfo:
    device_id: int
    device_type: str
    vendor: str
    name: str


@dataclass
class AttackConfig:
    mode: AttackMode
    ignore_previous_cracked: bool = False
    # Mask mode
    min_len: int = 1
    max_len: int = 6
    charset: str = "?d"
    custom_mask: str = ""
    # Dictionary & Hybrid modes
    wordlist_path: Path | None = None
    rule_path: Path | None = None
    # RAM Pipe (pp64) mode
    keywords: list[str] | None = None
    pp_pw_min: int = 1
    pp_pw_max: int = 16
    pp_elem_min: int = 1
    pp_elem_max: int = 4
    pp_case_permute: bool = False
    # Hardware & Tuning
    workload_profile: int = 2
    backend_devices: str = ""
    opencl_device_types: str = ""
    temp_abort: int = 90
    force: bool = False
    optimized_kernel: bool = False
    # Session / Pause-Resume
    use_session: bool = False
    resume_session: bool = False
    session_name: str = "archive_recovery"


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
    done_count: int = 0
    total_count: int = 0
    elapsed_sec: int = 0
    eta_sec: int | None = None
    eta_formatted: str = "-"
    rejected: int = 0
    guess_text: str = ""


def format_speed(speed_hs: float) -> str:
    if speed_hs >= 1_000_000_000:
        return f"{speed_hs / 1_000_000_000:.2f} GH/s"
    if speed_hs >= 1_000_000:
        return f"{speed_hs / 1_000_000:.2f} MH/s"
    if speed_hs >= 1_000:
        return f"{speed_hs / 1_000:.2f} kH/s"
    return f"{speed_hs:.0f} H/s"


def format_duration(seconds: int | None) -> str:
    if seconds is None or seconds < 0:
        return "-"
    if seconds < 60:
        return f"{seconds} sn"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} dk {sec:02d} sn"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} sa {minutes:02d} dk"
    days, hours = divmod(hours, 24)
    if days < 365:
        return f"{days} gün {hours} sa"
    years = days // 365
    return f"{years}+ yıl"


def decode_hashcat_plain(text: str) -> str:
    """Decodes $HEX[...] plaintexts emitted by Hashcat when non-ASCII/special bytes occur."""
    stripped = text.rstrip("\r\n")
    if stripped.startswith("$HEX[") and stripped.endswith("]"):
        hex_body = stripped[5:-1]
        try:
            return bytes.fromhex(hex_body).decode("utf-8", errors="replace")
        except ValueError:
            return stripped
    return stripped


def _resolve_charset_size(charset: str) -> int:
    """Counts unique character cardinality for a Hashcat charset string like '?d?l' or 'abc?d'."""
    total = 0
    seen_tokens: set[str] = set()
    i = 0
    while i < len(charset):
        if charset[i] == "?" and i + 1 < len(charset):
            token = charset[i + 1]
            if token == "?":
                if "?" not in seen_tokens:
                    seen_tokens.add("?")
                    total += 1
            elif token in MASK_CHARSET_SIZES and token not in seen_tokens:
                seen_tokens.add(token)
                total += MASK_CHARSET_SIZES[token]
            i += 2
        else:
            ch = charset[i]
            if ch not in seen_tokens:
                seen_tokens.add(ch)
                total += 1
            i += 1
    return total


def _mask_pattern_keyspace(pattern: str, custom_cs1_size: int = 0) -> int:
    """Computes keyspace for a single Hashcat mask pattern."""
    total = 1
    i = 0
    while i < len(pattern):
        if pattern[i] == "?" and i + 1 < len(pattern):
            tok = pattern[i + 1]
            if tok == "1":
                mult = max(custom_cs1_size, 1)
            elif tok == "?":
                mult = 1
            else:
                mult = MASK_CHARSET_SIZES.get(tok, 1)
            total *= mult
            i += 2
        else:
            i += 1
    return total


def compute_mask_keyspace(config: AttackConfig) -> int:
    """Instantly computes analytical keyspace for mask mode without spawning Hashcat."""
    if config.custom_mask.strip():
        cs1_size = _resolve_charset_size(config.charset) if config.charset else 0
        return _mask_pattern_keyspace(config.custom_mask.strip(), cs1_size)

    cs_size = _resolve_charset_size(config.charset)
    if cs_size <= 0 or config.min_len < 1 or config.max_len < config.min_len:
        return 0
    return sum(cs_size ** length for length in range(config.min_len, config.max_len + 1))


def query_devices(hashcat_exe: Path) -> list[DeviceInfo]:
    """Queries OpenCL/CUDA devices using `hashcat.exe -I`."""
    if not hashcat_exe.exists():
        return []
    try:
        proc = subprocess.run(
            [str(hashcat_exe), "-I"],
            cwd=str(hashcat_exe.parent.resolve()),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=20,
            check=False,
        )
    except Exception:
        return []

    devices: list[DeviceInfo] = []
    seen_ids: set[int] = set()
    cur_id: int | None = None
    cur_type = ""
    cur_vendor = ""
    cur_name = ""

    def _flush() -> None:
        if cur_id is not None and cur_name and cur_id not in seen_ids:
            seen_ids.add(cur_id)
            devices.append(
                DeviceInfo(
                    device_id=cur_id,
                    device_type=cur_type or "GPU",
                    vendor=cur_vendor or "-",
                    name=cur_name,
                )
            )

    for raw in (proc.stdout or "").splitlines():
        line = raw.strip()
        if not line or "Platform ID #" in line:
            _flush()
            cur_id = None
            cur_type = ""
            cur_vendor = ""
            cur_name = ""
            continue
        m_id = re.match(r"Backend Device ID #0*(\d+)", line)
        if m_id:
            _flush()
            cur_id = int(m_id.group(1))
            cur_type = ""
            cur_vendor = ""
            cur_name = ""
            continue
        if cur_id is not None:
            if line.startswith("Type"):
                cur_type = line.split(":", 1)[-1].strip()
            elif line.startswith("Vendor.") and not line.startswith("Vendor.ID"):
                cur_vendor = line.split(":", 1)[-1].strip()
            elif line.startswith("Name") and not cur_name:
                cur_name = line.split(":", 1)[-1].strip()
    _flush()
    return devices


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
        9: "Süre Doldu",
        10: "Durduruldu (Checkpoint)",
    }
    status_text = status_map.get(status, f"Durum {status}")

    done_count = 0
    total_count = 0
    progress_ratio: float | None = None
    prog = data.get("progress")
    if isinstance(prog, list) and len(prog) >= 2:
        try:
            done_count = int(prog[0] or 0)
            total_count = int(prog[1] or 0)
        except (TypeError, ValueError):
            done_count, total_count = 0, 0
        if not indeterminate and total_count > 0:
            progress_ratio = max(0.0, min(1.0, float(done_count) / float(total_count)))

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

    time_start = int(data.get("time_start") or 0)
    time_running = int(data.get("time_running") or 0)
    estimated_stop = int(data.get("estimated_stop") or 0)
    now_ts = int(time.time())
    elapsed_sec = time_running if time_running > 0 else (max(0, now_ts - time_start) if time_start > 0 else 0)

    eta_sec: int | None = None
    if not indeterminate and estimated_stop > 0:
        eta_sec = max(0, estimated_stop - now_ts)

    guess = data.get("guess") or {}
    guess_base = str(guess.get("guess_base") or "") if isinstance(guess, dict) else ""
    guess_mod = str(guess.get("guess_mod") or "") if isinstance(guess, dict) and guess.get("guess_mod") else ""
    guess_text = f"{guess_base} + {guess_mod}" if guess_mod else guess_base

    rejected = int(data.get("rejected") or 0)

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
        done_count=done_count,
        total_count=total_count,
        elapsed_sec=elapsed_sec,
        eta_sec=eta_sec,
        eta_formatted=format_duration(eta_sec),
        rejected=rejected,
        guess_text=guess_text,
    )


def build_pp64_command(pp64_exe: Path, config: AttackConfig) -> list[str]:
    """Builds the Princeprocessor (pp64.exe) command with safe non-polluting flags."""
    if config.pp_pw_min < 1 or config.pp_pw_max < config.pp_pw_min:
        raise ValueError("Geçersiz pp64 şifre uzunluğu aralığı.")
    if config.pp_elem_min < 1 or config.pp_elem_max < config.pp_elem_min:
        raise ValueError("Geçersiz pp64 eleman sayısı aralığı.")

    cmd = [
        str(pp64_exe),
        "--save-pos-disable",
        f"--pw-min={config.pp_pw_min}",
        f"--pw-max={config.pp_pw_max}",
        f"--elem-cnt-min={config.pp_elem_min}",
        f"--elem-cnt-max={config.pp_elem_max}",
    ]
    if config.pp_case_permute:
        cmd.append("--case-permute")
    return cmd


def build_hashcat_command(
    hashcat_exe: Path,
    target_hash_file: Path,
    potfile_path: Path,
    hash_mode: int,
    config: AttackConfig,
    outfile_path: Path | None = None,
    restore_file_path: Path | None = None,
) -> list[str]:
    if config.resume_session:
        if not restore_file_path or not restore_file_path.exists():
            raise ValueError("Devam ettirilecek kayıtlı oturum bulunamadı.")
        return [
            str(hashcat_exe),
            "--restore",
            f"--session={config.session_name}",
            f"--restore-file-path={str(restore_file_path.resolve())}",
            "--status",
            "--status-timer=1",
            "--status-json",
        ]

    cmd: list[str] = [
        str(hashcat_exe),
        "-m",
        str(hash_mode),
        f"--potfile-path={str(potfile_path.resolve())}",
        "--status",
        "--status-timer=1",
        "--status-json",
    ]

    if config.use_session and config.mode != "ram_pipe" and restore_file_path is not None:
        cmd.extend([
            f"--session={config.session_name}",
            f"--restore-file-path={str(restore_file_path.resolve())}",
        ])
    else:
        cmd.append("--restore-disable")

    if outfile_path is not None:
        cmd.extend([
            "-o",
            str(outfile_path.resolve()),
            "--outfile-format=2",
        ])

    if config.ignore_previous_cracked:
        cmd.append("--potfile-disable")

    # Hardware & Tuning flags
    if 1 <= config.workload_profile <= 4:
        cmd.extend(["-w", str(config.workload_profile)])
    if config.backend_devices.strip():
        cmd.extend(["-d", config.backend_devices.strip()])
    if config.opencl_device_types.strip():
        cmd.extend(["-D", config.opencl_device_types.strip()])
    if config.temp_abort > 0:
        cmd.extend([f"--hwmon-temp-abort={config.temp_abort}"])
    else:
        cmd.append("--hwmon-disable")
    if config.force:
        cmd.append("--force")
    if config.optimized_kernel:
        cmd.append("-O")

    if config.mode == "mask":
        custom_pattern = config.custom_mask.strip()
        if custom_pattern:
            if "?1" in custom_pattern:
                if not config.charset:
                    raise ValueError("Özel maske '?1' içeriyorsa en az bir karakter seti seçilmelidir.")
                cmd.extend(["-a", "3", "-1", config.charset, str(target_hash_file.resolve()), custom_pattern])
            else:
                cmd.extend(["-a", "3", str(target_hash_file.resolve()), custom_pattern])
        else:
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
        if config.rule_path is not None:
            if not config.rule_path.exists():
                raise ValueError("Seçilen kural (.rule) dosyası bulunamadı.")
            cmd.extend(["-r", str(config.rule_path.resolve())])

    elif config.mode == "hybrid_wl_mask":
        if not config.wordlist_path or not config.wordlist_path.exists():
            raise ValueError("Geçerli bir sözlük (.txt) dosyası seçilmelidir.")
        mask_part = config.custom_mask.strip()
        if not mask_part:
            raise ValueError("Hibrit saldırı için bir maske şablonu (ör. ?d?d?d?d) girin.")
        if "?1" in mask_part and config.charset:
            cmd.extend(["-1", config.charset])
        cmd.extend(["-a", "6", str(target_hash_file.resolve()), str(config.wordlist_path.resolve()), mask_part])

    elif config.mode == "hybrid_mask_wl":
        if not config.wordlist_path or not config.wordlist_path.exists():
            raise ValueError("Geçerli bir sözlük (.txt) dosyası seçilmelidir.")
        mask_part = config.custom_mask.strip()
        if not mask_part:
            raise ValueError("Hibrit saldırı için bir maske şablonu (ör. ?d?d) girin.")
        if "?1" in mask_part and config.charset:
            cmd.extend(["-1", config.charset])
        cmd.extend(["-a", "7", str(target_hash_file.resolve()), mask_part, str(config.wordlist_path.resolve())])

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
        self.outfile_path = self.temp_dir / "cracked.out"
        self.restore_file_path = self.temp_dir / "session.restore"
        self.session_meta_path = self.temp_dir / "session_meta.json"

        self._stop_event = threading.Event()
        self._pause_requested = False
        self._lock = threading.Lock()
        self._hc_proc: subprocess.Popen | None = None
        self._pp_proc: subprocess.Popen | None = None
        self._worker_thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._worker_thread is not None and self._worker_thread.is_alive()

    def has_saved_session(self) -> bool:
        return self.restore_file_path.exists() and self.session_meta_path.exists()

    def clear_saved_session(self) -> None:
        for path in (self.restore_file_path, self.session_meta_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def load_saved_session_targets(self) -> list[HashTarget]:
        if not self.session_meta_path.exists():
            return []
        try:
            raw = json.loads(self.session_meta_path.read_text(encoding="utf-8"))
            return [
                HashTarget(
                    mode=int(item["mode"]),
                    hash_str=str(item["hash_str"]),
                    format_tag=str(item["format_tag"]),
                    entry_name=str(item.get("entry_name", "")),
                )
                for item in raw.get("targets", [])
            ]
        except Exception:
            return []

    def pause(self) -> None:
        """Requests Hashcat to checkpoint and pause cleanly while keeping the restore file."""
        self._pause_requested = True
        self._stop_event.set()
        with self._lock:
            hc = self._hc_proc
        if hc and hc.poll() is None and hc.stdin:
            try:
                hc.stdin.write("q\n")
                hc.stdin.flush()
            except OSError:
                pass

    def stop(self, discard_session: bool = True) -> None:
        self._pause_requested = False
        self._stop_event.set()
        with self._lock:
            hc = self._hc_proc
            pp = self._pp_proc
        if hc and hc.poll() is None and hc.stdin:
            try:
                hc.stdin.write("q\n")
                hc.stdin.flush()
            except OSError:
                pass
        for proc in (hc, pp):
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        if discard_session:
            self.clear_saved_session()

    def start(
        self,
        targets: list[HashTarget],
        config: AttackConfig,
        on_telemetry: Callable[[TelemetryData], None],
        on_cracked: Callable[[str, HashTarget], None],
        on_finished: Callable[[bool, str], None],
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        if self.is_running:
            raise RuntimeError("Zaten çalışan bir saldırı var.")
        if not targets:
            raise ValueError("Saldırı için en az bir hash hedefi gereklidir.")

        self._stop_event.clear()
        self._pause_requested = False
        self._worker_thread = threading.Thread(
            target=self._run_sequence,
            args=(targets, config, on_telemetry, on_cracked, on_finished, on_log),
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
        on_log: Callable[[str], None] | None,
    ) -> None:
        try:
            self.temp_dir.mkdir(parents=True, exist_ok=True)
            if config.use_session and not config.resume_session and config.mode != "ram_pipe":
                meta = {
                    "targets": [
                        {
                            "mode": t.mode,
                            "hash_str": t.hash_str,
                            "format_tag": t.format_tag,
                            "entry_name": t.entry_name,
                        }
                        for t in targets
                    ]
                }
                self.session_meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")

            last_error: str | None = None
            for idx, target in enumerate(targets):
                if self._stop_event.is_set():
                    msg = "Oturum duraklatıldı (kaldığı yerden devam edilebilir)." if self._pause_requested else "İşlem kullanıcı tarafından durduruldu."
                    on_finished(False, msg)
                    return

                if not config.resume_session:
                    self.target_hash_file.write_text(target.hash_str + "\n", encoding="utf-8")

                cracked_pw, err_msg = self._run_single_target(target, config, on_telemetry, on_log)
                if cracked_pw is not None:
                    self.clear_saved_session()
                    on_cracked(cracked_pw, target)
                    on_finished(True, f"Şifre bulundu ({target.format_tag}, -m {target.mode}).")
                    return

                if err_msg:
                    last_error = err_msg

                if self._stop_event.is_set():
                    msg = "Oturum duraklatıldı (kaldığı yerden devam edilebilir)." if self._pause_requested else "İşlem kullanıcı tarafından durduruldu."
                    on_finished(False, msg)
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

            if last_error:
                on_finished(False, f"Hashcat hatası: {last_error}")
            else:
                self.clear_saved_session()
                on_finished(False, "Şifre bulunamadı.")
        except Exception as exc:
            on_finished(False, f"Saldırı hatası: {exc}")

    def _run_single_target(
        self,
        target: HashTarget,
        config: AttackConfig,
        on_telemetry: Callable[[TelemetryData], None],
        on_log: Callable[[str], None] | None,
    ) -> tuple[str | None, str | None]:
        try:
            self.outfile_path.unlink(missing_ok=True)
        except OSError:
            pass

        # Clean up any stray pp.save inside temp_dir before starting
        try:
            (self.temp_dir / "pp.save").unlink(missing_ok=True)
        except OSError:
            pass

        cmd = build_hashcat_command(
            hashcat_exe=self.hashcat_exe,
            target_hash_file=self.target_hash_file,
            potfile_path=self.potfile_path,
            hash_mode=target.mode,
            config=config,
            outfile_path=self.outfile_path,
            restore_file_path=self.restore_file_path,
        )
        if on_log:
            on_log(f"[KOMUT] {' '.join(cmd)}")

        indeterminate = config.mode == "ram_pipe"
        captured_password: str | None = None
        cracked_detected = False
        recent_logs: deque[str] = deque(maxlen=150)

        pp_proc: subprocess.Popen | None = None
        hc_proc: subprocess.Popen | None = None

        try:
            if config.mode == "ram_pipe":
                pp_cmd = build_pp64_command(self.pp64_exe, config)
                keywords_payload = ("\n".join(config.keywords or []) + "\n").encode("utf-8")
                pp_proc = subprocess.Popen(
                    pp_cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    cwd=str(self.temp_dir.resolve()),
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

                threading.Thread(target=_feed_keywords, daemon=True).start()
            else:
                hc_proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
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
                    if self._stop_event.is_set() and not cracked_detected:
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
                            # Stop pp64 feeder if active, let Hashcat finish flushing outfile/stdout
                            if pp_proc and pp_proc.poll() is None:
                                try:
                                    pp_proc.terminate()
                                except OSError:
                                    pass
                    else:
                        recent_logs.append(line)
                        if on_log:
                            on_log(line)
                        if line.startswith(target.format_tag) and ":" in line:
                            captured_password = decode_hashcat_plain(line.split(":", 1)[1])

            try:
                hc_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self._terminate_procs(hc_proc, pp_proc, force_kill=True)

            if pp_proc and pp_proc.poll() is None:
                self._terminate_procs(None, pp_proc, force_kill=True)

        finally:
            if not self._pause_requested:
                self._terminate_procs(hc_proc, pp_proc)
            with self._lock:
                self._hc_proc = None
                self._pp_proc = None

        # Priority 1: Check --outfile (works even when --potfile-disable is active)
        outfile_pw = self._read_outfile_password()
        if outfile_pw is not None:
            return outfile_pw, None

        if cracked_detected:
            if captured_password is not None:
                return captured_password, None
            pot_pw = self._lookup_cracked_password(target)
            if pot_pw is not None:
                return pot_pw, None

        # Also check if potfile already had it (when ignore_previous_cracked is False)
        if not config.ignore_previous_cracked and not self._stop_event.is_set():
            existing_pw = self._lookup_cracked_password(target)
            if existing_pw is not None:
                return existing_pw, None

        # Check Hashcat exit code for real errors (0=cracked, 1=exhausted, 2=aborted)
        rc = hc_proc.returncode if hc_proc else 0
        if rc is not None and rc not in (0, 1, 2) and not self._stop_event.is_set():
            err_detail = self._extract_error_summary(list(recent_logs), rc)
            return None, err_detail

        return None, None

    @staticmethod
    def _extract_error_summary(log_lines: list[str], returncode: int) -> str:
        keywords = ("error:", "no devices found", "opencl", "cuda", "separator unmatched", "token length", "line-length", "cannot")
        for line in reversed(log_lines):
            low = line.lower()
            if any(k in low for k in keywords):
                return line
        for line in reversed(log_lines):
            if line.strip():
                return f"Çıkış kodu {returncode}: {line.strip()}"
        return f"Çıkış kodu {returncode}"

    @staticmethod
    def _terminate_procs(
        hc_proc: subprocess.Popen | None,
        pp_proc: subprocess.Popen | None,
        force_kill: bool = False,
    ) -> None:
        for proc in (hc_proc, pp_proc):
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    if force_kill:
                        proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                except OSError:
                    pass

    def _read_outfile_password(self) -> str | None:
        if not self.outfile_path.exists():
            return None
        try:
            content = self.outfile_path.read_text(encoding="utf-8", errors="replace")
            for line in content.splitlines():
                if line:
                    return decode_hashcat_plain(line)
        except OSError:
            pass
        return None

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
                    return decode_hashcat_plain(line.split(":", 1)[1])
        except Exception:
            pass

        if self.potfile_path.exists():
            try:
                for line in self.potfile_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith(target.hash_str + ":"):
                        return decode_hashcat_plain(line[len(target.hash_str) + 1 :])
            except OSError:
                pass
        return None
