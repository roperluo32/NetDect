//! Small always-on-top window that lists egress alerts until the user closes it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

use crate::kill::KillOutcome;

pub const LABEL: &str = "alert";
const MAX_ITEMS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertItem {
    pub id: u64,
    pub time: u64,
    /// Provider id. Empty for environment / engine / verify alerts.
    pub app: String,
    pub app_name: String,
    pub process: String,
    pub target: String,
    pub node: String,
    pub reason: String,
    pub kills: Vec<KillOutcome>,
    /// Check-path item: the user has to press the button. Guard alerts leave this false.
    pub manual_kill: bool,
    pub kill_note: String,
}

pub struct AlertLog {
    seq: AtomicU64,
    items: Mutex<VecDeque<AlertItem>>,
}

impl Default for AlertLog {
    fn default() -> Self {
        Self { seq: AtomicU64::new(0), items: Mutex::new(VecDeque::new()) }
    }
}

impl AlertLog {
    fn append(&self, mut item: AlertItem) -> AlertItem {
        item.id = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        if item.time == 0 {
            item.time = crate::config::now_secs();
        }
        let mut q = self.items.lock().unwrap();
        q.push_front(item.clone());
        while q.len() > MAX_ITEMS {
            q.pop_back();
        }
        item
    }

    fn replace(&self, item: AlertItem) {
        let mut q = self.items.lock().unwrap();
        if let Some(slot) = q.iter_mut().find(|x| x.id == item.id) {
            *slot = item;
        }
    }
}

pub fn list(app: &AppHandle) -> Vec<AlertItem> {
    app.state::<AlertLog>().items.lock().unwrap().iter().cloned().collect()
}

pub fn get(app: &AppHandle, id: u64) -> Option<AlertItem> {
    app.state::<AlertLog>().items.lock().unwrap().iter().find(|x| x.id == id).cloned()
}

/// Appends an item and shows the alert window, focusing it again if it is already open.
pub fn push(app: &AppHandle, item: AlertItem) -> AlertItem {
    let item = app.state::<AlertLog>().append(item);
    let _ = app.emit("alert-item", &item);
    reveal(app);
    item
}

pub fn update(app: &AppHandle, item: AlertItem) {
    app.state::<AlertLog>().replace(item.clone());
    let _ = app.emit("alert-item", &item);
    reveal(app);
}

fn reveal(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(LABEL) {
        focus(w);
        return;
    }
    match WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html".into()))
        .title("NetDect · 出口异常")
        .inner_size(640.0, 520.0)
        .min_inner_size(420.0, 320.0)
        .resizable(true)
        .always_on_top(true)
        .visible_on_all_workspaces(true)
        .focused(true)
        .center()
        .build()
    {
        Ok(w) => focus(w),
        Err(_) => {
            if let Some(w) = app.get_webview_window(LABEL) {
                focus(w);
            }
        }
    }
}

fn focus(w: tauri::WebviewWindow) {
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_always_on_top(true);
    let _ = w.set_visible_on_all_workspaces(true);
    let _ = w.set_focus();
}
