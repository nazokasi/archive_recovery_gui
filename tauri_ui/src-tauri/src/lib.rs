use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

struct BridgeState {
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Option<Child>>,
    pending: Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>,
    next_id: AtomicU64,
}

impl BridgeState {
    fn new() -> Self {
        Self {
            stdin: Mutex::new(None),
            child: Mutex::new(None),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
        }
    }

    fn send_request(&self, cmd: &str, args: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        {
            let mut map = self.pending.lock().map_err(|e| e.to_string())?;
            map.insert(id, tx);
        }

        let payload = json!({
            "id": id,
            "cmd": cmd,
            "args": args,
        });
        let line = format!("{payload}\n");

        {
            let mut guard = self.stdin.lock().map_err(|e| e.to_string())?;
            let stdin = guard
                .as_mut()
                .ok_or_else(|| "Python arka plan köprüsü aktif değil.".to_string())?;
            if let Err(err) = stdin.write_all(line.as_bytes()).and_then(|_| stdin.flush()) {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                return Err(format!("Köprü yazma hatası: {err}"));
            }
        }

        rx.recv()
            .map_err(|_| "Arka plan köprüsünden yanıt alınamadı.".to_string())?
    }

    fn shutdown(&self) {
        if let Ok(mut guard) = self.stdin.lock() {
            if let Some(mut stdin) = guard.take() {
                let _ = stdin.write_all(b"{\"id\":0,\"cmd\":\"shutdown\",\"args\":{}}\n");
                let _ = stdin.flush();
            }
        }
        if let Ok(mut cguard) = self.child.lock() {
            if let Some(mut child) = cguard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start.to_path_buf());
    for _ in 0..6 {
        if let Some(dir) = cur {
            if dir.join("backend_bridge.py").is_file() {
                return Some(dir);
            }
            cur = dir.parent().map(|p| p.to_path_buf());
        } else {
            break;
        }
    }
    None
}

fn build_bridge_command(app: &AppHandle) -> Result<Command, String> {
    if let Ok(res_dir) = app.path().resource_dir() {
        let bundled = res_dir.join("bin").join("backend_bridge.exe");
        if bundled.is_file() {
            let mut cmd = Command::new(bundled);
            #[cfg(target_os = "windows")]
            cmd.creation_flags(CREATE_NO_WINDOW);
            return Ok(cmd);
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            for candidate in [
                exe_dir.join("backend_bridge.exe"),
                exe_dir.join("bin").join("backend_bridge.exe"),
            ] {
                if candidate.is_file() {
                    let mut cmd = Command::new(candidate);
                    #[cfg(target_os = "windows")]
                    cmd.creation_flags(CREATE_NO_WINDOW);
                    return Ok(cmd);
                }
            }
        }
    }

    let mut root = std::env::current_dir().ok().and_then(|p| find_repo_root(&p));
    if root.is_none() {
        if let Ok(exe_path) = std::env::current_exe() {
            root = find_repo_root(&exe_path);
        }
    }

    let repo_root = root.ok_or_else(|| {
        "backend_bridge.py veya paketlenmiş backend_bridge.exe bulunamadı.".to_string()
    })?;
    let bridge_py = repo_root.join("backend_bridge.py");

    let venv_py = repo_root.join(".venv").join("Scripts").join("python.exe");
    let python_exe = if venv_py.is_file() {
        venv_py
    } else {
        PathBuf::from("python")
    };

    let mut cmd = Command::new(python_exe);
    cmd.arg(bridge_py).current_dir(repo_root);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    Ok(cmd)
}

fn spawn_bridge(app: &AppHandle, state: &BridgeState) -> Result<(), String> {
    let mut cmd = build_bridge_command(app)?;
    cmd.env("PYTHONUTF8", "1")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Python arka plan köprüsü başlatılamadı: {e}"))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Bridge stdin alınamadı.".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Bridge stdout alınamadı.".to_string())?;
    let stderr = child.stderr.take();

    {
        let mut sguard = state.stdin.lock().map_err(|e| e.to_string())?;
        *sguard = Some(stdin);
    }
    {
        let mut cguard = state.child.lock().map_err(|e| e.to_string())?;
        *cguard = Some(child);
    }

    let pending = Arc::clone(&state.pending);
    let app_handle = app.clone();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if msg_type == "response" {
                let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                let ok = msg.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let sender = pending.lock().ok().and_then(|mut m| m.remove(&id));
                if let Some(tx) = sender {
                    if ok {
                        let data = msg.get("data").cloned().unwrap_or(Value::Null);
                        let _ = tx.send(Ok(data));
                    } else {
                        let err = msg
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Bilinmeyen hata")
                            .to_string();
                        let _ = tx.send(Err(err));
                    }
                }
            } else if msg_type == "event" {
                if let Some(ev_name) = msg.get("event").and_then(|v| v.as_str()) {
                    let payload = msg.get("payload").cloned().unwrap_or(Value::Null);
                    let _ = app_handle.emit(&format!("bridge://{ev_name}"), payload);
                }
            }
        }
    });

    if let Some(err_stream) = stderr {
        let app_err = app.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(err_stream);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let _ = app_err.emit(
                        "bridge://log",
                        json!({ "line": format!("[BRIDGE STDERR] {trimmed}") }),
                    );
                }
            }
        });
    }

    Ok(())
}

#[tauri::command]
async fn bridge_call(
    state: State<'_, Arc<BridgeState>>,
    cmd: String,
    args: Value,
) -> Result<Value, String> {
    let bridge = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || bridge.send_request(&cmd, args))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let bridge = Arc::new(BridgeState::new());
    let bridge_setup = Arc::clone(&bridge);
    let bridge_exit = Arc::clone(&bridge);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(bridge)
        .setup(move |app| {
            if let Err(err) = spawn_bridge(app.handle(), &bridge_setup) {
                eprintln!("{err}");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![bridge_call])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            bridge_exit.shutdown();
        }
    });
}
