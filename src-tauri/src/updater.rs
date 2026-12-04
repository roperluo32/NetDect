//! Self-update from GitHub Releases: checks shortly after launch and every few
//! hours, installs a newer signed build and restarts into it.

use std::path::PathBuf;
use std::time::Duration;

use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_updater::UpdaterExt;

const FIRST_CHECK: Duration = Duration::from_secs(30);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Written before installing when the guard was running, so the new build
/// turns it back on and stays in the tray instead of opening the window.
const RESUME_MARKER: &str = "resume-guard-after-update";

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

/// Returns the version installed, or None when already up to date.
async fn run(app: &AppHandle) -> Result<Option<String>, String> {
    let update = app.updater().map_err(|e| e.to_string())?.check().await.map_err(|e| e.to_string())?;
    let Some(update) = update else { return Ok(None) };
    let version = update.version.clone();
    let bytes = update.download(|_, _| {}, || {}).await.map_err(|e| format!("下载 {version} 失败：{e}"))?;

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

fn marker(app: &AppHandle) -> Option<PathBuf> {
    let dir = app.path().app_data_dir().ok()?;
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join(RESUME_MARKER))
}

/// True once after an update that interrupted a running guard.
pub fn take_resume_marker(app: &AppHandle) -> bool {
    marker(app).is_some_and(|p| std::fs::remove_file(p).is_ok())
}
