import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type {
  AppSettings,
  DeviceInfo,
  EngineProgressPayload,
  EngineUpdateInfo,
  HashTarget,
  PotfileEntry,
  SectionKey,
  TelemetryData,
} from "./types";

const NAV_TITLES: Record<SectionKey, string> = {
  mask: "Maske Saldırısı (-a 3)",
  dictionary: "Sözlük Saldırısı (-a 0)",
  ram_pipe: "Akıllı Kombinasyon (RAM Pipe)",
  hybrid: "Hibrit Saldırı (-a 6 / -a 7)",
  potfile: "Kırılan Şifreler (Potfile)",
  logs: "Log & Tanılama",
  settings: "Ayarlar & Özelleştirme",
};

const ATTACK_SECTIONS = new Set<SectionKey>(["mask", "dictionary", "ram_pipe", "hybrid"]);

const THEMES = [
  { key: "apple_blue", label: "Apple Mavi", color: "#0a84ff" },
  { key: "indigo", label: "Kraliyet İndigo", color: "#5e5ce6" },
  { key: "emerald", label: "Zümrüt Yeşili", color: "#30d158" },
  { key: "amber", label: "Kehribar", color: "#ff9f0a" },
  { key: "rose", label: "Yakut Kırmızısı", color: "#ff375f" },
];

const DEFAULT_SETTINGS: AppSettings = {
  last_section: "mask",
  last_wordlist: "",
  last_rule: "",
  workload_profile: 2,
  backend_devices: "",
  opencl_device_types: "",
  temp_abort: 90,
  force: false,
  optimized_kernel: false,
  use_session: true,
  ignore_previous_cracked: false,
  sidebar_open: false,
  auto_check_updates: true,
  accent_theme: "apple_blue",
  colorful_buttons: false,
  animations_enabled: true,
  compact_mode: true,
};

function bridgeCall<T = unknown>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  return invoke<T>("bridge_call", { cmd, args });
}

function formatDuration(seconds: number | null): string {
  if (seconds === null || seconds < 0) return "-";
  if (seconds < 60) return `${seconds} sn`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  if (m < 60) return `${m} dk ${String(s).padStart(2, "0")} sn`;
  const h = Math.floor(m / 60);
  return `${h} sa ${String(m % 60).padStart(2, "0")} dk`;
}

function Switch({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (val: boolean) => void;
  label: string;
}) {
  return (
    <label className="switch-label" onClick={() => onChange(!checked)}>
      <span className={`switch-track ${checked ? "on" : ""}`}>
        <span className="switch-thumb" />
      </span>
      <span>{label}</span>
    </label>
  );
}

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<SectionKey>("mask");
  const lastAttackRef = useRef<SectionKey>("mask");

  // Engine state
  const [engineState, setEngineState] = useState<"working" | "ready" | "error">("working");
  const [enginePct, setEnginePct] = useState(0);
  const [engineMsg, setEngineMsg] = useState("Motorlar kontrol ediliyor...");
  const [versions, setVersions] = useState<Record<string, string>>({});
  const [updateList, setUpdateList] = useState<EngineUpdateInfo[]>([]);
  const [checkingUpdates, setCheckingUpdates] = useState(false);

  // Archive & hash state
  const [archivePath, setArchivePath] = useState("");
  const [targets, setTargets] = useState<HashTarget[]>([]);
  const [selectedTargetIdx, setSelectedTargetIdx] = useState<number>(-1);
  const [hashStatus, setHashStatus] = useState<{ text: string; kind: "idle" | "ok" | "err" }>({
    text: "Hash Durumu: Bekleniyor",
    kind: "idle",
  });

  // Mask options
  const [maskMode, setMaskMode] = useState<"range" | "pattern">("range");
  const [minLen, setMinLen] = useState("1");
  const [maxLen, setMaxLen] = useState("6");
  const [chkDigits, setChkDigits] = useState(true);
  const [chkLower, setChkLower] = useState(true);
  const [chkUpper, setChkUpper] = useState(false);
  const [chkSpecial, setChkSpecial] = useState(false);
  const [customMask, setCustomMask] = useState("?u?l?l?l?d?d");
  const [keyspace, setKeyspace] = useState<number | null>(null);

  // Dictionary & Hybrid options
  const [wordlistPath, setWordlistPath] = useState("");
  const [ruleFiles, setRuleFiles] = useState<{ name: string; path: string }[]>([]);
  const [selectedRulePath, setSelectedRulePath] = useState("");
  const [hybridDir, setHybridDir] = useState<"wl_mask" | "mask_wl">("wl_mask");
  const [hybridMask, setHybridMask] = useState("?d?d?d?d");

  // RAM Pipe options
  const [keywordsText, setKeywordsText] = useState("");
  const [ppPwMin, setPpPwMin] = useState("1");
  const [ppPwMax, setPpPwMax] = useState("16");
  const [ppElemMin, setPpElemMin] = useState("1");
  const [ppElemMax, setPpElemMax] = useState("4");
  const [ppCasePermute, setPpCasePermute] = useState(false);

  // Hardware, Potfile, Logs
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [deviceStatus, setDeviceStatus] = useState("Henüz taranmadı.");
  const [selectedDevices, setSelectedDevices] = useState<number[]>([]);
  const [potEntries, setPotEntries] = useState<PotfileEntry[]>([]);
  const [potQuery, setPotQuery] = useState("");
  const [logs, setLogs] = useState<string[]>([]);

  // Attack execution & telemetry
  const [isRunning, setIsRunning] = useState(false);
  const [isIndeterminate, setIsIndeterminate] = useState(false);
  const [hasSession, setHasSession] = useState(false);
  const [telemetry, setTelemetry] = useState<TelemetryData | null>(null);
  const [statusMessage, setStatusMessage] = useState("Hazır");
  const [crackedResult, setCrackedResult] = useState<{ password: string; tag: string } | null>(null);
  const [copiedFlag, setCopiedFlag] = useState(false);

  const charsetStr = useMemo(() => {
    let cs = "";
    if (chkDigits) cs += "?d";
    if (chkLower) cs += "?l";
    if (chkUpper) cs += "?u";
    if (chkSpecial) cs += "?s";
    return cs;
  }, [chkDigits, chkLower, chkUpper, chkSpecial]);

  const keywordList = useMemo(
    () => keywordsText.trim().split(/[\s,;]+/).filter(Boolean),
    [keywordsText]
  );

  const persistSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => {
      const next = { ...prev, ...patch };
      bridgeCall("save_settings", patch).catch(() => {});
      return next;
    });
  }, []);

  // Initial load & bridge event listeners
  useEffect(() => {
    let active = true;
    const unlisteners: (() => void)[] = [];

    (async () => {
      try {
        const loaded = await bridgeCall<AppSettings>("load_settings");
        if (!active) return;
        setSettings({ ...loaded, compact_mode: true });
        if (loaded.last_wordlist) setWordlistPath(loaded.last_wordlist);
        if (loaded.last_rule) setSelectedRulePath(loaded.last_rule);
        if (loaded.backend_devices) {
          setSelectedDevices(
            loaded.backend_devices
              .split(",")
              .map((s) => Number(s.trim()))
              .filter((n) => !Number.isNaN(n) && n > 0)
          );
        }
        // Always open on the Mask Attack screen at startup.
        setActiveSection("mask");
        lastAttackRef.current = "mask";
      } catch {
        // ignore startup load errors
      }

      unlisteners.push(
        await listen<EngineProgressPayload>("bridge://engine_progress", (ev) => {
          const p = ev.payload;
          setEngineState(p.state);
          setEnginePct(p.pct);
          setEngineMsg(p.msg);
          if (p.versions) setVersions(p.versions);
          if (typeof p.has_session === "boolean") setHasSession(p.has_session);
          if (p.state === "ready") {
            bridgeCall<{ name: string; path: string }[]>("list_rules")
              .then(setRuleFiles)
              .catch(() => {});
          }
        })
      );

      unlisteners.push(
        await listen<{ updates: EngineUpdateInfo[]; silent?: boolean }>(
          "bridge://updates_checked",
          (ev) => {
            setUpdateList(ev.payload.updates);
            if (ev.payload.updates.some((u) => u.update_available)) {
              setLogs((prev) => [
                ...prev.slice(-300),
                "[GÜNCELLEME] Yeni motor sürümü mevcut. Ayarlar bölümünden güncelleyebilirsiniz.",
              ]);
            }
          }
        )
      );

      unlisteners.push(
        await listen<TelemetryData>("bridge://telemetry", (ev) => {
          setTelemetry(ev.payload);
          setStatusMessage(`${ev.payload.status_text} (${ev.payload.format_tag})`);
        })
      );

      unlisteners.push(
        await listen<{ password: string; target: HashTarget }>("bridge://cracked", (ev) => {
          setCrackedResult({
            password: ev.payload.password,
            tag: ev.payload.target.format_tag,
          });
          setLogs((prev) => [
            ...prev.slice(-300),
            `[BAŞARILI] Şifre kırıldı (${ev.payload.target.format_tag}): ${ev.payload.password}`,
          ]);
        })
      );

      unlisteners.push(
        await listen<{ success: boolean; message: string; has_session?: boolean }>(
          "bridge://finished",
          (ev) => {
            setIsRunning(false);
            setIsIndeterminate(false);
            setStatusMessage(ev.payload.message);
            if (typeof ev.payload.has_session === "boolean") {
              setHasSession(ev.payload.has_session);
            }
          }
        )
      );

      unlisteners.push(
        await listen<{ line: string }>("bridge://log", (ev) => {
          setLogs((prev) => [...prev.slice(-350), ev.payload.line]);
        })
      );

      // Drag & Drop support
      unlisteners.push(
        await getCurrentWebview().onDragDropEvent((event) => {
          if (event.payload.type === "drop" && event.payload.paths.length > 0) {
            const p = event.payload.paths[0];
            const lower = p.toLowerCase();
            if (lower.endsWith(".zip") || lower.endsWith(".rar") || lower.endsWith(".7z")) {
              handleArchivePath(p);
            } else if (lower.endsWith(".txt")) {
              setWordlistPath(p);
              persistSettings({ last_wordlist: p });
            }
          }
        })
      );

      bridgeCall("init_engines").catch((err) => {
        setEngineState("error");
        setEngineMsg(String(err));
      });
    })();

    return () => {
      active = false;
      unlisteners.forEach((u) => u());
    };
  }, [persistSettings]);

  // Keyspace live calculation
  useEffect(() => {
    const minVal = Number(minLen);
    const maxVal = Number(maxLen);
    if (maskMode === "range" && (!charsetStr || minVal < 1 || maxVal < minVal)) {
      setKeyspace(null);
      return;
    }
    if (maskMode === "pattern" && !customMask.trim()) {
      setKeyspace(null);
      return;
    }
    bridgeCall<{ keyspace: number }>("compute_keyspace", {
      min_len: Number.isFinite(minVal) ? minVal : 1,
      max_len: Number.isFinite(maxVal) ? maxVal : 6,
      charset: charsetStr,
      custom_mask: maskMode === "pattern" ? customMask.trim() : "",
    })
      .then((res) => setKeyspace(res.keyspace))
      .catch(() => setKeyspace(null));
  }, [maskMode, minLen, maxLen, charsetStr, customMask]);

  const refreshPotfile = useCallback((q = potQuery) => {
    bridgeCall<PotfileEntry[]>("list_potfile", { query: q })
      .then(setPotEntries)
      .catch(() => {});
  }, [potQuery]);

  useEffect(() => {
    if (activeSection === "potfile") {
      refreshPotfile(potQuery);
    }
  }, [activeSection, potQuery, refreshPotfile]);

  const selectSection = (sec: SectionKey) => {
    setActiveSection(sec);
    if (ATTACK_SECTIONS.has(sec)) {
      lastAttackRef.current = sec;
    }
    persistSettings({ last_section: sec });
  };

  const handleArchivePath = async (pathStr: string) => {
    setArchivePath(pathStr);
    setCrackedResult(null);
    setHashStatus({ text: "Hash çıkarılıyor...", kind: "idle" });
    setTargets([]);
    try {
      const extracted = await bridgeCall<HashTarget[]>("extract_hash", { archive_path: pathStr });
      setTargets(extracted);
      setSelectedTargetIdx(-1);
      const summary = extracted.map((t) => `${t.format_tag} (-m ${t.mode})`).join(" -> ");
      setHashStatus({ text: `Tespit Edilen Mod: ${summary}`, kind: "ok" });
      setLogs((prev) => [...prev.slice(-300), `[HASH] ${pathStr}: ${summary}`]);
    } catch (err) {
      setHashStatus({ text: `Hata: ${err}`, kind: "err" });
      setLogs((prev) => [...prev.slice(-300), `[HASH HATA] ${err}`]);
    }
  };

  const onBrowseArchive = async () => {
    const picked = await openDialog({
      multiple: false,
      title: "Şifreli Arşiv Seç",
      filters: [{ name: "Desteklenen Arşivler", extensions: ["zip", "rar", "7z"] }],
    });
    if (typeof picked === "string") {
      await handleArchivePath(picked);
    }
  };

  const onBrowseWordlist = async () => {
    const picked = await openDialog({
      multiple: false,
      title: "Sözlük Dosyası Seç",
      filters: [{ name: "Metin Dosyaları", extensions: ["txt"] }],
    });
    if (typeof picked === "string") {
      setWordlistPath(picked);
      persistSettings({ last_wordlist: picked });
    }
  };

  const onBrowseRule = async () => {
    const picked = await openDialog({
      multiple: false,
      title: "Hashcat Kural Dosyası Seç",
      filters: [{ name: "Hashcat Rule", extensions: ["rule"] }],
    });
    if (typeof picked === "string") {
      setSelectedRulePath(picked);
      persistSettings({ last_rule: picked });
    }
  };

  const onScanDevices = async () => {
    setDeviceStatus("Cihazlar taranıyor...");
    try {
      const list = await bridgeCall<DeviceInfo[]>("scan_devices");
      setDevices(list);
      setDeviceStatus(list.length ? `${list.length} cihaz bulundu.` : "Cihaz bulunamadı.");
    } catch (err) {
      setDeviceStatus(`Hata: ${err}`);
    }
  };

  const toggleDevice = (id: number) => {
    setSelectedDevices((prev) => {
      const next = prev.includes(id) ? prev.filter((d) => d !== id) : [...prev, id];
      persistSettings({ backend_devices: next.join(",") });
      return next;
    });
  };

  const onReinstallEngines = async () => {
    if (isRunning) return;
    setEngineState("working");
    setEnginePct(0.02);
    setEngineMsg("Motor klasörü temizleniyor ve sıfırdan indiriliyor...");
    await bridgeCall("reinstall_engines");
  };

  const onCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      const res = await bridgeCall<{ updates: EngineUpdateInfo[] }>("check_updates");
      setUpdateList(res.updates);
      const anyNew = res.updates.some((u) => u.update_available);
      setStatusMessage(
        anyNew
          ? "Yeni motor güncellemesi mevcut!"
          : "Tüm motorlar zaten en son sürümde."
      );
    } catch (err) {
      setLogs((prev) => [...prev.slice(-300), `[GÜNCELLEME HATA] ${err}`]);
    } finally {
      setCheckingUpdates(false);
    }
  };

  const onStartAttack = async () => {
    if (engineState !== "ready" || targets.length === 0 || isRunning) return;
    const attackModeKey = ATTACK_SECTIONS.has(activeSection) ? activeSection : lastAttackRef.current;
    const chosenTargets =
      selectedTargetIdx >= 0 && targets[selectedTargetIdx] ? [targets[selectedTargetIdx]] : targets;

    let modeStr: string = attackModeKey;
    if (attackModeKey === "hybrid") {
      modeStr = hybridDir === "wl_mask" ? "hybrid_wl_mask" : "hybrid_mask_wl";
    }

    setCrackedResult(null);
    setTelemetry(null);
    setStatusMessage("Saldırı başlatılıyor...");
    setIsRunning(true);
    setIsIndeterminate(modeStr === "ram_pipe");

    try {
      await bridgeCall("start_attack", {
        mode: modeStr,
        targets: chosenTargets,
        ignore_previous_cracked: settings.ignore_previous_cracked,
        min_len: Number(minLen) || 1,
        max_len: Number(maxLen) || 6,
        charset: charsetStr,
        custom_mask:
          attackModeKey === "mask"
            ? maskMode === "pattern"
              ? customMask.trim()
              : ""
            : hybridMask.trim(),
        wordlist_path: wordlistPath || null,
        rule_path: selectedRulePath || null,
        keywords: keywordList,
        pp_pw_min: Number(ppPwMin) || 1,
        pp_pw_max: Number(ppPwMax) || 16,
        pp_elem_min: Number(ppElemMin) || 1,
        pp_elem_max: Number(ppElemMax) || 4,
        pp_case_permute: ppCasePermute,
        workload_profile: settings.workload_profile,
        backend_devices: selectedDevices.join(","),
        opencl_device_types: settings.opencl_device_types,
        temp_abort: settings.temp_abort,
        force: settings.force,
        optimized_kernel: settings.optimized_kernel,
        use_session: settings.use_session,
      });
    } catch (err) {
      setIsRunning(false);
      setIsIndeterminate(false);
      setStatusMessage(`Hata: ${err}`);
    }
  };

  const onResumeAttack = async () => {
    if (!hasSession || isRunning) return;
    setCrackedResult(null);
    setIsRunning(true);
    setIsIndeterminate(false);
    setStatusMessage("Oturum devam ettiriliyor...");
    try {
      await bridgeCall("resume_attack");
    } catch (err) {
      setIsRunning(false);
      setStatusMessage(`Hata: ${err}`);
    }
  };

  const onPauseAttack = async () => {
    setStatusMessage("Checkpoint alınıyor...");
    await bridgeCall("pause_attack");
  };

  const onStopAttack = async () => {
    setStatusMessage("Durduruluyor...");
    await bridgeCall("stop_attack", { discard_session: true });
  };

  const copyText = (txt: string) => {
    navigator.clipboard.writeText(txt);
    setCopiedFlag(true);
    setTimeout(() => setCopiedFlag(false), 1500);
  };

  const pctValue = telemetry?.progress_ratio != null ? telemetry.progress_ratio * 100 : 0;

  return (
    <div
      className={`app-shell ${settings.compact_mode ? "compact" : ""}`}
      data-theme={settings.accent_theme}
      data-colorful-buttons={settings.colorful_buttons ? "on" : "off"}
      data-animations={settings.animations_enabled ? "on" : "off"}
    >
      {/* Top Frosted Header */}
      <header className="top-header">
        <div className="header-left">
          <button
            className={`hamburger-btn ${sidebarOpen ? "open" : ""}`}
            onClick={() => setSidebarOpen((v) => !v)}
            title="Menüyü Aç / Kapat"
            aria-label="Menü"
          >
            <span className="hamburger-line" />
            <span className="hamburger-line" />
            <span className="hamburger-line" />
          </button>
          <span className="app-title">Arşiv Şifre Kurtarma</span>
          <span className="mode-pill">{NAV_TITLES[activeSection]}</span>
        </div>

        <div className="header-right">
          <div className="engine-status">
            <span className={`status-dot ${engineState}`} />
            <span>{engineMsg}</span>
          </div>
          <div className="mini-progress-track">
            <div className="mini-progress-fill" style={{ width: `${Math.round(enginePct * 100)}%` }} />
          </div>
        </div>
      </header>

      <div className="body-layout">
        {/* Collapsible Left Drawer (Apple Vibrancy + Spring Bounce) */}
        <aside className={`sidebar ${sidebarOpen ? "open" : ""}`}>
          <div className="sidebar-inner">
            <div className="sidebar-group-label">SALDIRI MODLARI</div>
            <div className="nav-list">
              {(
                [
                  ["mask", "Maske Saldırısı"],
                  ["dictionary", "Sözlük Saldırısı"],
                  ["ram_pipe", "Akıllı Kombinasyon"],
                  ["hybrid", "Hibrit Saldırı"],
                ] as [SectionKey, string][]
              ).map(([key, label]) => (
                <button
                  key={key}
                  className={`nav-item ${activeSection === key ? "active" : ""}`}
                  onClick={() => selectSection(key)}
                >
                  <span>{label}</span>
                </button>
              ))}
            </div>

            <div className="sidebar-divider" />
            <div className="sidebar-group-label">ARAÇLAR</div>
            <div className="nav-list">
              {(
                [
                  ["potfile", "Kırılan Şifreler"],
                  ["logs", "Log & Tanılama"],
                ] as [SectionKey, string][]
              ).map(([key, label]) => (
                <button
                  key={key}
                  className={`nav-item ${activeSection === key ? "active" : ""}`}
                  onClick={() => selectSection(key)}
                >
                  <span>{label}</span>
                </button>
              ))}
            </div>

            <div className="sidebar-spacer" />
            <div className="sidebar-divider" />

            {/* Pinned Settings at Bottom */}
            <button
              className={`nav-item ${activeSection === "settings" ? "active" : ""}`}
              onClick={() => selectSection("settings")}
            >
              <span>⚙ Ayarlar</span>
            </button>
          </div>
        </aside>

        {/* Main Content */}
        <main className="main-area">
          {/* Archive Selection Card */}
          {activeSection !== "settings" && (
            <section className="glass-card">
              <div className="archive-row">
                <button
                  className="btn btn-primary"
                  disabled={engineState !== "ready" || isRunning}
                  onClick={onBrowseArchive}
                >
                  Arşiv Seç (.zip / .rar / .7z)
                </button>
                <span className="archive-path" title={archivePath}>
                  {archivePath || "Arşiv dosyasını seçin veya pencereye sürükleyip bırakın."}
                </span>
                <select
                  className="select"
                  disabled={targets.length <= 1 || isRunning}
                  value={selectedTargetIdx}
                  onChange={(e) => setSelectedTargetIdx(Number(e.target.value))}
                >
                  <option value={-1}>Tümü (Otomatik Sıra)</option>
                  {targets.map((t, idx) => (
                    <option key={`${t.mode}-${idx}`} value={idx}>
                      #{idx + 1}: {t.format_tag} (-m {t.mode}){t.entry_name ? ` [${t.entry_name}]` : ""}
                    </option>
                  ))}
                </select>
              </div>
              <div className={`hash-badge ${hashStatus.kind}`}>{hashStatus.text}</div>
            </section>
          )}

          {/* Active Workspace View */}
          <section className="glass-card workspace-card">
            {activeSection === "mask" && (
              <div className="view-enter" key="mask">
                <h2 className="section-title">Maske Saldırısı (-a 3)</h2>
                <div className="segmented">
                  <button
                    className={`seg-btn ${maskMode === "range" ? "active" : ""}`}
                    onClick={() => setMaskMode("range")}
                  >
                    Aralık + Karakter Seti
                  </button>
                  <button
                    className={`seg-btn ${maskMode === "pattern" ? "active" : ""}`}
                    onClick={() => setMaskMode("pattern")}
                  >
                    Özel Maske Şablonu
                  </button>
                </div>

                {maskMode === "range" ? (
                  <>
                    <div className="field-row">
                      <span>Min Uzunluk:</span>
                      <input
                        className="input"
                        style={{ width: 76 }}
                        value={minLen}
                        onChange={(e) => setMinLen(e.target.value)}
                      />
                      <span>Max Uzunluk:</span>
                      <input
                        className="input"
                        style={{ width: 76 }}
                        value={maxLen}
                        onChange={(e) => setMaxLen(e.target.value)}
                      />
                    </div>
                    <div className="sub-panel checkbox-grid">
                      <label className="check-label">
                        <input type="checkbox" checked={chkDigits} onChange={(e) => setChkDigits(e.target.checked)} />
                        Rakam (?d)
                      </label>
                      <label className="check-label">
                        <input type="checkbox" checked={chkLower} onChange={(e) => setChkLower(e.target.checked)} />
                        Küçük Harf (?l)
                      </label>
                      <label className="check-label">
                        <input type="checkbox" checked={chkUpper} onChange={(e) => setChkUpper(e.target.checked)} />
                        Büyük Harf (?u)
                      </label>
                      <label className="check-label">
                        <input type="checkbox" checked={chkSpecial} onChange={(e) => setChkSpecial(e.target.checked)} />
                        Sembol (?s)
                      </label>
                    </div>
                  </>
                ) : (
                  <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                    <span className="section-subtitle">
                      Örnek: Sirket?d?d?d?d veya ?u?l?l?l?d?d
                    </span>
                    <input
                      className="input"
                      value={customMask}
                      onChange={(e) => setCustomMask(e.target.value)}
                    />
                    <div className="field-row">
                      {["?d?d?d?d", "?d?d?d?d?d?d", "?u?l?l?l?d?d", "202?d?l?l?l"].map((pat) => (
                        <button
                          key={pat}
                          className="btn btn-secondary btn-sm"
                          onClick={() => setCustomMask(pat)}
                        >
                          {pat}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <div className="hash-badge">
                  {keyspace !== null
                    ? `Tahmini Kombinasyon: ${keyspace.toLocaleString("tr-TR")}${
                        keyspace >= 10_000_000_000 ? " — Çok büyük alan, uzun sürebilir!" : ""
                      }`
                    : "Geçerli uzunluk ve karakter seti seçin."}
                </div>
              </div>
            )}

            {activeSection === "dictionary" && (
              <div className="view-enter" key="dictionary">
                <h2 className="section-title">Sözlük Saldırısı (-a 0)</h2>
                <div className="field-row">
                  <button className="btn btn-primary" onClick={onBrowseWordlist}>
                    Wordlist Seç (.txt)
                  </button>
                  <span className="archive-path">{wordlistPath || "Henüz sözlük seçilmedi."}</span>
                </div>
                <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <span className="section-subtitle">Hashcat Kural Dosyası (.rule — Opsiyonel):</span>
                  <div className="field-row">
                    <select
                      className="select"
                      style={{ flex: 1 }}
                      value={selectedRulePath}
                      onChange={(e) => {
                        setSelectedRulePath(e.target.value);
                        persistSettings({ last_rule: e.target.value });
                      }}
                    >
                      <option value="">Kural Yok (Saf Sözlük)</option>
                      {ruleFiles.map((r) => (
                        <option key={r.path} value={r.path}>
                          {r.name}
                        </option>
                      ))}
                      {selectedRulePath &&
                        !ruleFiles.some((r) => r.path === selectedRulePath) && (
                          <option value={selectedRulePath}>{selectedRulePath}</option>
                        )}
                    </select>
                    <button className="btn btn-secondary" onClick={onBrowseRule}>
                      Harici .rule Seç
                    </button>
                  </div>
                </div>
              </div>
            )}

            {activeSection === "ram_pipe" && (
              <div className="view-enter" key="ram_pipe">
                <div className="control-top">
                  <h2 className="section-title">Akıllı Kombinasyon (Princeprocessor RAM Pipe)</h2>
                  <div className="btn-group">
                    <span className="section-subtitle">{keywordList.length} kelime</span>
                    <button className="btn btn-secondary btn-sm" onClick={() => setKeywordsText("")}>
                      Temizle
                    </button>
                  </div>
                </div>
                <textarea
                  className="textarea"
                  placeholder="Anahtar kelimeleri satır, virgül veya boşlukla ayırarak girin (diske yazılmadan RAM üzerinden aktarılır)..."
                  value={keywordsText}
                  onChange={(e) => setKeywordsText(e.target.value)}
                />
                <div className="sub-panel field-row">
                  <span>Şifre Min:</span>
                  <input className="input" style={{ width: 62 }} value={ppPwMin} onChange={(e) => setPpPwMin(e.target.value)} />
                  <span>Şifre Max:</span>
                  <input className="input" style={{ width: 62 }} value={ppPwMax} onChange={(e) => setPpPwMax(e.target.value)} />
                  <span>Eleman Min:</span>
                  <input className="input" style={{ width: 62 }} value={ppElemMin} onChange={(e) => setPpElemMin(e.target.value)} />
                  <span>Eleman Max:</span>
                  <input className="input" style={{ width: 62 }} value={ppElemMax} onChange={(e) => setPpElemMax(e.target.value)} />
                  <label className="check-label">
                    <input
                      type="checkbox"
                      checked={ppCasePermute}
                      onChange={(e) => setPpCasePermute(e.target.checked)}
                    />
                    Harf Permütasyonu
                  </label>
                </div>
              </div>
            )}

            {activeSection === "hybrid" && (
              <div className="view-enter" key="hybrid">
                <h2 className="section-title">Hibrit Saldırı (-a 6 / -a 7)</h2>
                <div className="segmented">
                  <button
                    className={`seg-btn ${hybridDir === "wl_mask" ? "active" : ""}`}
                    onClick={() => setHybridDir("wl_mask")}
                  >
                    Sözlük + Maske (-a 6)
                  </button>
                  <button
                    className={`seg-btn ${hybridDir === "mask_wl" ? "active" : ""}`}
                    onClick={() => setHybridDir("mask_wl")}
                  >
                    Maske + Sözlük (-a 7)
                  </button>
                </div>
                <div className="field-row">
                  <button className="btn btn-primary" onClick={onBrowseWordlist}>
                    Wordlist Seç (.txt)
                  </button>
                  <span className="archive-path">{wordlistPath || "Henüz sözlük seçilmedi."}</span>
                </div>
                <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <span className="section-subtitle">Eklenecek Maske Şablonu:</span>
                  <input
                    className="input"
                    value={hybridMask}
                    onChange={(e) => setHybridMask(e.target.value)}
                  />
                  <div className="field-row">
                    {["?d?d", "?d?d?d?d", "202?d", "!?d?d", "?s?d?d"].map((pat) => (
                      <button
                        key={pat}
                        className="btn btn-secondary btn-sm"
                        onClick={() => setHybridMask(pat)}
                      >
                        {pat}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {activeSection === "potfile" && (
              <div className="view-enter" key="potfile">
                <div className="control-top">
                  <h2 className="section-title">Kırılan Şifreler (cracked.potfile)</h2>
                  <div className="btn-group">
                    <button className="btn btn-secondary btn-sm" onClick={() => refreshPotfile(potQuery)}>
                      Yenile
                    </button>
                    <button
                      className="btn btn-danger btn-sm"
                      onClick={async () => {
                        await bridgeCall("clear_potfile");
                        refreshPotfile("");
                      }}
                    >
                      Tümünü Temizle
                    </button>
                  </div>
                </div>
                <input
                  className="input"
                  placeholder="Şifre, format veya hash ara..."
                  value={potQuery}
                  onChange={(e) => setPotQuery(e.target.value)}
                />
                <div className="list-scroll">
                  {potEntries.length === 0 ? (
                    <span className="section-subtitle">Kayıtlı kırılmış şifre bulunamadı.</span>
                  ) : (
                    potEntries.map((entry) => (
                      <div className="list-row" key={`${entry.index}-${entry.raw_hash}`}>
                        <div>
                          <strong>{entry.format_tag}</strong> — Şifre: <strong>{entry.password}</strong>{" "}
                          <span className="section-subtitle">({entry.hash_preview})</span>
                        </div>
                        <div className="btn-group">
                          <button className="btn btn-primary btn-sm" onClick={() => copyText(entry.password)}>
                            Kopyala
                          </button>
                          <button
                            className="btn btn-danger btn-sm"
                            onClick={async () => {
                              await bridgeCall("delete_potfile_entry", { raw_line: entry.raw_line });
                              refreshPotfile(potQuery);
                            }}
                          >
                            Sil
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {activeSection === "logs" && (
              <div className="view-enter" key="logs">
                <div className="control-top">
                  <h2 className="section-title">Log & Tanılama Çıktısı</h2>
                  <div className="btn-group">
                    <button className="btn btn-secondary btn-sm" onClick={() => copyText(logs.join("\n"))}>
                      Kopyala
                    </button>
                    <button className="btn btn-secondary btn-sm" onClick={() => setLogs([])}>
                      Temizle
                    </button>
                  </div>
                </div>
                <div className="log-box">
                  {logs.length ? logs.join("\n") : "Henüz log kaydı yok."}
                </div>
              </div>
            )}

            {activeSection === "settings" && (
              <div className="view-enter settings-view" key="settings">
                <h2 className="section-title">Ayarlar & Özelleştirme</h2>

                {/* Theme & UI Customization */}
                <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <strong>Görünüm & Animasyon</strong>
                  <div className="theme-swatches">
                    {THEMES.map((t) => (
                      <button
                        key={t.key}
                        className={`swatch ${settings.accent_theme === t.key ? "active" : ""}`}
                        onClick={() => persistSettings({ accent_theme: t.key })}
                      >
                        <span className="swatch-dot" style={{ background: t.color }} />
                        <span>{t.label}</span>
                      </button>
                    ))}
                  </div>
                  <div className="theme-mode-row">
                    <Switch
                      checked={settings.colorful_buttons}
                      onChange={(val) => persistSettings({ colorful_buttons: val })}
                      label="Renkli Butonlar"
                    />
                  </div>
                  <div className="field-row">
                    <Switch
                      checked={settings.animations_enabled}
                      onChange={(val) => persistSettings({ animations_enabled: val })}
                      label="Yaylı Animasyonlar (Spring Physics)"
                    />
                    <Switch
                      checked={settings.auto_check_updates}
                      onChange={(val) => persistSettings({ auto_check_updates: val })}
                      label="Açılışta Güncellemeleri Otomatik Denetle"
                    />
                  </div>
                </div>

                {/* Hardware Settings */}
                <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div className="control-top">
                    <strong>Donanım & Performans</strong>
                    <button className="btn btn-primary btn-sm" onClick={onScanDevices}>
                      Cihazları Tara (hashcat -I)
                    </button>
                  </div>
                  <span className="section-subtitle">{deviceStatus}</span>
                  {devices.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      {devices.map((d) => (
                        <label className="check-label" key={d.device_id}>
                          <input
                            type="checkbox"
                            checked={selectedDevices.includes(d.device_id)}
                            onChange={() => toggleDevice(d.device_id)}
                          />
                          #{d.device_id} [{d.device_type}] {d.name} ({d.vendor})
                        </label>
                      ))}
                    </div>
                  )}
                  <div className="settings-grid">
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span className="section-subtitle">Cihaz Tipi (-D)</span>
                      <select
                        className="select"
                        value={settings.opencl_device_types}
                        onChange={(e) => persistSettings({ opencl_device_types: e.target.value })}
                      >
                        <option value="">Otomatik (Önerilen)</option>
                        <option value="2">Sadece GPU (-D 2)</option>
                        <option value="1">Sadece CPU (-D 1)</option>
                        <option value="1,2">GPU + CPU (-D 1,2)</option>
                      </select>
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span className="section-subtitle">İş Yükü Profili (-w)</span>
                      <select
                        className="select"
                        value={settings.workload_profile}
                        onChange={(e) => persistSettings({ workload_profile: Number(e.target.value) })}
                      >
                        <option value={1}>1 - Düşük (Arka Plan)</option>
                        <option value={2}>2 - Varsayılan (Dengeli)</option>
                        <option value={3}>3 - Yüksek (Performans)</option>
                        <option value={4}>4 - Maksimum (Nightmare)</option>
                      </select>
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span className="section-subtitle">Sıcaklık Limiti °C (0 = Kapalı)</span>
                      <input
                        className="input"
                        type="number"
                        value={settings.temp_abort}
                        onChange={(e) => persistSettings({ temp_abort: Number(e.target.value) || 0 })}
                      />
                    </label>
                  </div>
                  <div className="field-row">
                    <Switch
                      checked={settings.force}
                      onChange={(val) => persistSettings({ force: val })}
                      label="Uyarıları Yoksay (--force)"
                    />
                    <Switch
                      checked={settings.optimized_kernel}
                      onChange={(val) => persistSettings({ optimized_kernel: val })}
                      label="Optimize Çekirdek (-O)"
                    />
                  </div>
                </div>

                {/* Engine Clean Reinstall & Updates */}
                <div className="sub-panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <strong>Motor Yönetimi & Güncellemeler</strong>
                  <span className="section-subtitle">
                    Kurulu: Hashcat {versions.hashcat || "-"} | Prince {versions.prince || "-"} | John{" "}
                    {versions.john || "-"}
                  </span>
                  {updateList.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                      {updateList.map((u) => (
                        <div key={u.engine}>
                          • {u.display_name}: {u.installed_version} → {u.latest_version}{" "}
                          <strong>{u.update_available ? "[YENİ SÜRÜM]" : "[Güncel]"}</strong>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="btn-group">
                    <button
                      className="btn btn-primary"
                      disabled={checkingUpdates || isRunning}
                      onClick={onCheckUpdates}
                    >
                      {checkingUpdates ? "Denetleniyor..." : "Güncellemeleri Denetle"}
                    </button>
                    <button
                      className="btn btn-warning"
                      disabled={engineState === "working" || isRunning}
                      onClick={onReinstallEngines}
                    >
                      Motorları Temizle & En Yeni Sürümü Kur
                    </button>
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Controls & Live Telemetry */}
          {activeSection !== "settings" && (
          <section className="glass-card">
            <div className="control-top">
              <div className="field-row">
                <Switch
                  checked={settings.ignore_previous_cracked}
                  onChange={(val) => persistSettings({ ignore_previous_cracked: val })}
                  label="Önceki kırılanları yoksay"
                />
                <Switch
                  checked={settings.use_session}
                  onChange={(val) => persistSettings({ use_session: val })}
                  label="Duraklat/Devam Desteği"
                />
              </div>

              <div className="btn-group">
                <button
                  className="btn btn-warning"
                  disabled={!hasSession || isRunning || engineState !== "ready"}
                  onClick={onResumeAttack}
                >
                  Devam Et
                </button>
                <button
                  className="btn btn-warning"
                  disabled={!isRunning || !settings.use_session || isIndeterminate}
                  onClick={onPauseAttack}
                >
                  Duraklat
                </button>
                <button
                  className="btn btn-success"
                  disabled={engineState !== "ready" || targets.length === 0 || isRunning}
                  onClick={onStartAttack}
                >
                  Saldırıyı Başlat
                </button>
                <button className="btn btn-danger" disabled={!isRunning} onClick={onStopAttack}>
                  Durdur
                </button>
              </div>
            </div>

            <div className="progress-row">
              <div className="progress-track">
                <div
                  className={`progress-fill ${isIndeterminate ? "indeterminate" : ""}`}
                  style={{ width: `${pctValue.toFixed(1)}%` }}
                />
              </div>
              <strong style={{ minWidth: 64, textAlign: "right", fontSize: 13 }}>
                {isIndeterminate ? "RAM Pipe" : `%${pctValue.toFixed(1)}`}
              </strong>
            </div>

            <div className="metrics-grid">
              <div className="metric-cell">
                Durum: <strong>{statusMessage}</strong>
              </div>
              <div className="metric-cell">
                Hız: <strong>{telemetry?.speed_formatted || "-"}</strong>
              </div>
              <div className="metric-cell">
                Kalan: <strong>{telemetry?.eta_formatted || "-"}</strong>
              </div>
              <div className="metric-cell">
                Süre: <strong>{telemetry ? formatDuration(telemetry.elapsed_sec) : "-"}</strong>
              </div>
              <div className="metric-cell">
                GPU Sıcaklık:{" "}
                <strong>{telemetry?.gpu_temp != null ? `${telemetry.gpu_temp}°C` : "-"}</strong>
              </div>
              <div className="metric-cell">
                GPU Kullanım:{" "}
                <strong>{telemetry?.gpu_util != null ? `%${telemetry.gpu_util}` : "-"}</strong>
              </div>
            </div>
          </section>
          )}

          {/* Cracked Result Banner */}
          {crackedResult && (
            <section className="result-card">
              <strong style={{ color: "var(--success-text)" }}>Kırılan Şifre ({crackedResult.tag}):</strong>
              <input
                className="input"
                style={{ flex: 1, fontWeight: 700, fontSize: 15 }}
                readOnly
                value={crackedResult.password}
              />
              <button className="btn btn-success" onClick={() => copyText(crackedResult.password)}>
                {copiedFlag ? "Kopyalandı!" : "Kopyala"}
              </button>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
