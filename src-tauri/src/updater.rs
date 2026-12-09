//! Self-update from GitHub Releases: checks shortly after launch and every few
//! hours, installs a newer signed build and restarts into it.
//!
//! Checking and installing are separate steps. A discovered [`Update`] is kept
//! in [`UpdateStore`] so a later install can reuse it, and so the settings
//! dialog can show it without another request.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_updater::{Update, UpdaterExt};

const FIRST_CHECK: Duration = Duration::from_secs(30);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Written before installing when the guard was running, so the new build
/// turns it back on and stays in the tray instead of opening the window.
const RESUME_MARKER: &str = "resume-guard-after-update";
const PROGRESS_EVENT: &str = "update-progress";

/// Cached update plus a flag that an install is already in progress.
pub struct UpdateStore {
    pending: Mutex<Option<Update>>,
    installing: AtomicBool,
}

impl Default for UpdateStore {
    fn default() -> Self {
        Self { pending: Mutex::new(None), installing: AtomicBool::new(false) }
    }
}

#[derive(Clone, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: Option<String>,
    pub date: Option<String>,
}

#[derive(Serialize)]
pub struct CheckResult {
    pub current: String,
    pub available: Option<UpdateInfo>,
}

#[derive(Serialize)]
pub struct UpdateStatus {
    pub current: String,
    pub available: Option<UpdateInfo>,
    pub installing: bool,
}

#[derive(Clone, Serialize)]
struct UpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}

pub fn spawn_auto(app: AppHandle) {
    if cfg!(debug_assertions) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            let _ = run(&app).await;
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

/// Tray "检查更新": like the automatic check, but reports every outcome.
pub fn check_now(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let (title, body) = match run(&app).await {
            Ok(None) => ("NetDect：已是最新版本".to_string(), format!("当前版本 {}", app.package_info().version)),
            Ok(Some(_)) => return,
            Err(e) => ("NetDect：检查更新失败".to_string(), e),
        };
        let _ = app.notification().builder().title(title).body(body).show();
    });
}

/// Check only. Stores a hit in [`UpdateStore`] and clears it when nothing is available,
/// unless an install is already using the cached value.
pub async fn check(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    let update = app.updater().map_err(|e| e.to_string())?.check().await.map_err(|e| e.to_string())?;
    let store = app.state::<UpdateStore>();
    let installing = store.installing.load(Ordering::Acquire);
    let mut slot = store.pending.lock().unwrap();
    match update {
        Some(update) => {
            let info = info_of(&update);
            *slot = Some(update);
            Ok(Some(info))
        }
        None => {
            if !installing {
                *slot = None;
            }
            Ok(None)
        }
    }
}

/// Download, install, and restart. `on_progress` receives cumulative bytes and the
/// content length when the server sends one. A second call while one is running
/// returns 「正在更新」. With nothing cached, checks again first.
pub async fn install(app: &AppHandle, mut on_progress: impl FnMut(u64, Option<u64>)) -> Result<(), String> {
    let store = app.state::<UpdateStore>();
    if store.installing.swap(true, Ordering::AcqRel) {
        return Err("正在更新".into());
    }
    let result = install_pending(app, &mut on_progress).await;
    if result.is_err() {
        app.state::<UpdateStore>().installing.store(false, Ordering::Release);
    }
    result
}

async fn run(app: &AppHandle) -> Result<Option<String>, String> {
    match check(app).await? {
        None => Ok(None),
        Some(info) => {
            install(app, |downloaded, total| emit_progress(app, downloaded, total)).await?;
            Ok(Some(info.version))
        }
    }
}

async fn install_pending(app: &AppHandle, on_progress: &mut impl FnMut(u64, Option<u64>)) -> Result<(), String> {
    let update = match cached(app) {
        Some(update) => update,
        None => {
            if check(app).await?.is_none() {
                return Err("已是最新版本".into());
            }
            cached(app).ok_or_else(|| "已是最新版本".to_string())?
        }
    };
    let version = update.version.clone();
    let mut downloaded = 0u64;
    let mut known_total: Option<u64> = None;
    let mut last_pct: i64 = -1;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let bytes = update
        .download(
            |chunk, total| {
                downloaded += chunk as u64;
                known_total = total.or(known_total);
                let pct = match known_total {
                    Some(t) if t > 0 => (downloaded.saturating_mul(100) / t) as i64,
                    _ => -1,
                };
                let due = last_emit.elapsed() >= Duration::from_millis(200);
                if pct != last_pct || due {
                    last_pct = pct;
                    last_emit = Instant::now();
                    on_progress(downloaded, known_total);
                }
            },
            || {},
        )
        .await
        .map_err(|e| format!("下载 {version} 失败：{e}"))?;
    on_progress(downloaded, known_total.or(Some(downloaded)));

    let _ = app
        .notification()
        .builder()
        .title("NetDect：正在更新")
        .body(format!("{} → {version}，安装后自动重启", app.package_info().version))
        .show();
    let guard = crate::guard_of(app);
    if guard.is_running() {
        if let Some(p) = marker(app) {
            let _ = std::fs::write(p, b"1");
        }
        guard.stop();
    }
    // On Windows this hands over to the installer, which exits this process
    // and relaunches the new build when done.
    if let Err(e) = update.install(bytes) {
        if let Some(p) = marker(app) {
            let _ = std::fs::remove_file(p);
        }
        return Err(format!("安装 {version} 失败：{e}"));
    }
    app.restart();
}

fn cached(app: &AppHandle) -> Option<Update> {
    app.state::<UpdateStore>().pending.lock().unwrap().clone()
}

fn info_of(update: &Update) -> UpdateInfo {
    UpdateInfo {
        version: update.version.clone(),
        notes: update.body.clone(),
        date: update.date.map(|d| d.to_string()),
    }
}

fn current_version(app: &AppHandle) -> String {
    app.package_info().version.to_string()
}

fn emit_progress(app: &AppHandle, downloaded: u64, total: Option<u64>) {
    let _ = app.emit(PROGRESS_EVENT, UpdateProgress { downloaded, total });
}

fn status_of(app: &AppHandle) -> UpdateStatus {
    let store = app.state::<UpdateStore>();
    let available = store.pending.lock().unwrap().as_ref().map(info_of);
    UpdateStatus {
        current: current_version(app),
        available,
        installing: store.installing.load(Ordering::Acquire),
    }
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<CheckResult, String> {
    let available = check(&app).await?;
    Ok(CheckResult { current: current_version(&app), available })
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    let emit_to = app.clone();
    install(&app, move |downloaded, total| emit_progress(&emit_to, downloaded, total)).await
}

/// In-memory view only: no network. Used when the settings dialog opens.
#[tauri::command]
pub fn update_status(app: AppHandle) -> UpdateStatus {
    status_of(&app)
}

fn marker(app: &AppHandle) -> Option<PathBuf> {
    let dir = app.path().app_data_dir().ok()?;
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join(RESUME_MARKER))
}

/// True once after an update that interrupted a running guard.
pub fn take_resume_marker(app: &AppHandle) -> bool {
    marker(app).is_some_and(|p| std::fs::remove_file(p).is_ok())
}
