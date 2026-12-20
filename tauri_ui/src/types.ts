export type SectionKey =
  | "mask"
  | "dictionary"
  | "ram_pipe"
  | "hybrid"
  | "potfile"
  | "logs"
  | "settings";

export interface HashTarget {
  mode: number;
  hash_str: string;
  format_tag: string;
  entry_name: string;
}

export interface TelemetryData {
  status: number;
  status_text: string;
  progress_ratio: number | null;
  speed_hs: number;
  speed_formatted: string;
  gpu_temp: number | null;
  gpu_util: number | null;
  mode: number;
  format_tag: string;
  done_count: number;
  total_count: number;
  elapsed_sec: number;
  eta_sec: number | null;
  eta_formatted: string;
  rejected: number;
  guess_text: string;
}

export interface DeviceInfo {
  device_id: number;
  device_type: string;
  vendor: string;
  name: string;
}

export interface EngineUpdateInfo {
  engine: string;
  display_name: string;
  installed_version: string;
  latest_version: string;
  update_available: boolean;
}

export interface PotfileEntry {
  index: number;
  format_tag: string;
  hash_preview: string;
  raw_hash: string;
  password: string;
  raw_line: string;
}

export interface AppSettings {
  last_section: string;
  last_wordlist: string;
  last_rule: string;
  workload_profile: number;
  backend_devices: string;
  opencl_device_types: string;
  temp_abort: number;
  force: boolean;
  optimized_kernel: boolean;
  use_session: boolean;
  ignore_previous_cracked: boolean;
  sidebar_open: boolean;
  auto_check_updates: boolean;
  accent_theme: string;
  colorful_buttons: boolean;
  animations_enabled: boolean;
  compact_mode: boolean;
}

export interface EngineProgressPayload {
  pct: number;
  msg: string;
  state: "working" | "ready" | "error";
  reinstalled?: boolean;
  versions?: Record<string, string>;
  rules?: string[];
  has_session?: boolean;
}
