//! Force-stop matched app processes. Generic interpreter names only match by
//! install path, and NetDect never stops itself.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillOutcome {
    pub pid: u32,
    pub name: String,
    pub ok: bool,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct KillSpec {
    pub app: String,
    pub app_name: String,
    pub names: HashSet<String>,
    pub roots: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AppKill {
    pub app: String,
    pub app_name: String,
    pub outcomes: Vec<KillOutcome>,
}

struct ProcInfo {
    pid: u32,
    parent: Option<u32>,
    name: String,
    path: String,
}

/// Interpreter and helper binaries that are only "the app" when they live under its install root.
const GENERIC: &[&str] = &[
    "node", "nodejs", "python", "python2", "python3", "pythonw", "java", "javaw", "electron", "ruby", "perl", "php",
    "deno", "bun", "uv", "bash", "sh", "zsh", "fish", "pwsh", "powershell", "cmd", "conhost", "git", "rg", "tectonic",
    "chrome_proxy", "chrome_pwa_launcher", "elevation_service", "elevated_tracing_service", "notification_helper",
    "crashpad_handler", "chrome_crashpad_handler", "squirrel", "update", "createdump", "7z", "7za", "esbuild",
];

pub fn norm_path(p: &str) -> String {
    let p = p.trim_start_matches(r"\\?\");
    p.replace('/', std::path::MAIN_SEPARATOR_STR).to_lowercase()
}

fn stem(name: &str) -> String {
    let lower = name.to_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
    file.strip_suffix(".exe").unwrap_or(file).to_string()
}

pub fn is_generic_process(name: &str) -> bool {
    let s = stem(name);
    GENERIC.contains(&s.as_str()) || s.starts_with("uninstall")
}

fn is_protected(name: &str, path: &str, own_exe: &str) -> bool {
    let s = stem(name);
    if s == "netdect" || s == "netdect-probe" || s.contains("netdect-probe") {
        return true;
    }
    let path_n = norm_path(path);
    if path_n.contains("netdect-probe") {
        return true;
    }
    let own = norm_path(own_exe);
    !own.is_empty() && path_n == own
}

/// Process name is in `names`, or the executable path sits under one of `roots`.
/// Generic names match only by path. `own_exe` and `netdect-probe` never match.
pub fn kill_target(name: &str, path: &str, names: &HashSet<String>, roots: &[String], own_exe: &str) -> bool {
    if is_protected(name, path, own_exe) {
        return false;
    }
    let path_n = norm_path(path);
    let path_hit = !path_n.is_empty() && roots.iter().any(|r| path_n.starts_with(&norm_path(r)));
    if is_generic_process(name) {
        return path_hit;
    }
    let lname = name.to_lowercase();
    if names.contains(&lname) || names.contains(&stem(name)) {
        return true;
    }
    path_hit
}

/// Same pid is acted on once per lockdown stretch; the caller drops the set when the lock lifts.
pub fn unseen_pid(pid: u32, reported: &HashSet<u32>) -> bool {
    pid != 0 && !reported.contains(&pid)
}

fn snapshot() -> Vec<ProcInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    sys.processes()
        .values()
        .map(|p| ProcInfo {
            pid: p.pid().as_u32(),
            parent: p.parent().map(|x| x.as_u32()),
            name: p.name().to_string_lossy().to_string(),
            path: p.exe().map(|e| e.to_string_lossy().to_string()).unwrap_or_default(),
        })
        .collect()
}

fn tree_order(procs: &[ProcInfo], root: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if let Some(parent) = p.parent {
            children.entry(parent).or_default().push(p.pid);
        }
    }
    let mut out = Vec::new();
    fn walk(pid: u32, children: &HashMap<u32, Vec<u32>>, out: &mut Vec<u32>, depth: usize) {
        if depth > 32 {
            return;
        }
        if let Some(list) = children.get(&pid) {
            for c in list {
                walk(*c, children, out, depth + 1);
            }
        }
        out.push(pid);
    }
    walk(root, &children, &mut out, 0);
    out
}

/// Stops every matching process and its descendants. `skip` pids are left alone
/// (already reported during the current lockdown).
pub fn kill_apps(specs: &[KillSpec], own_exe: &str, skip: &HashSet<u32>) -> Vec<AppKill> {
    let procs = snapshot();
    let self_pid = std::process::id();
    let mut claimed: HashSet<u32> = HashSet::new();
    let mut out = Vec::new();
    for spec in specs {
        let hits: Vec<&ProcInfo> = procs
            .iter()
            .filter(|p| {
                p.pid != self_pid
                    && unseen_pid(p.pid, skip)
                    && !claimed.contains(&p.pid)
                    && kill_target(&p.name, &p.path, &spec.names, &spec.roots, own_exe)
            })
            .collect();
        if hits.is_empty() {
            continue;
        }
        let hit_pids: HashSet<u32> = hits.iter().map(|p| p.pid).collect();
        let tops: Vec<&ProcInfo> = hits
            .iter()
            .copied()
            .filter(|p| p.parent.map(|pp| !hit_pids.contains(&pp)).unwrap_or(true))
            .collect();
        let mut outcomes = Vec::new();
        for p in tops {
            for o in kill_tree(&procs, p.pid, &p.name) {
                claimed.insert(o.pid);
                outcomes.push(o);
            }
        }
        if !outcomes.is_empty() {
            out.push(AppKill { app: spec.app.clone(), app_name: spec.app_name.clone(), outcomes });
        }
    }
    out
}

fn kill_tree(procs: &[ProcInfo], root: u32, root_name: &str) -> Vec<KillOutcome> {
    if root == 0 || root == std::process::id() {
        return Vec::new();
    }
    #[cfg(unix)]
    if let Some(done) = kill_group_if_leader(root, root_name) {
        return vec![done];
    }
    let mut out = Vec::new();
    for pid in tree_order(procs, root) {
        if pid == 0 || pid == std::process::id() {
            continue;
        }
        let info = procs.iter().find(|p| p.pid == pid);
        if pid != root {
            if let Some(info) = info {
                if is_protected(&info.name, &info.path, "") {
                    continue;
                }
            }
        }
        let name = info.map(|p| p.name.clone()).unwrap_or_else(|| {
            if pid == root {
                root_name.to_string()
            } else {
                format!("pid {pid}")
            }
        });
        let outcome = kill_one(pid, &name);
        if pid != root && !outcome.ok && outcome.reason.contains("已退出") {
            continue;
        }
        out.push(outcome);
    }
    out
}

#[cfg(unix)]
fn kill_group_if_leader(pid: u32, name: &str) -> Option<KillOutcome> {
    // Only signal a group the target itself leads. A child inherits our group,
    // and killing that group would take NetDect down with it.
    let pgid = unsafe { getpgid(pid as i32) };
    if pgid <= 0 || pgid as u32 != pid {
        return None;
    }
    let mine = unsafe { getpgid(0) };
    if mine > 0 && pgid == mine {
        return None;
    }
    let rc = unsafe { kill(-(pgid as i32), 9) };
    if rc == 0 {
        Some(KillOutcome { pid, name: name.to_string(), ok: true, reason: String::new() })
    } else {
        None
    }
}

pub fn kill_one(pid: u32, name: &str) -> KillOutcome {
    if pid == 0 || pid == std::process::id() {
        return KillOutcome { pid, name: name.to_string(), ok: false, reason: "不能结束 NetDect 自己".into() };
    }
    #[cfg(windows)]
    {
        kill_one_windows(pid, name)
    }
    #[cfg(not(windows))]
    {
        kill_one_unix(pid, name)
    }
}

#[cfg(windows)]
fn kill_one_windows(pid: u32, name: &str) -> KillOutcome {
    const PROCESS_TERMINATE: u32 = 0x0001;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    unsafe {
        let mut session = 0u32;
        let session_known = ProcessIdToSessionId(pid, &mut session) != 0;
        let session0 = session_known && session == 0;
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return KillOutcome { pid, name: name.to_string(), ok: false, reason: failure_reason(err, session0, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER) };
        }
        let ok = TerminateProcess(handle, 1) != 0;
        let err = if ok { 0 } else { GetLastError() };
        CloseHandle(handle);
        if ok {
            KillOutcome { pid, name: name.to_string(), ok: true, reason: String::new() }
        } else {
            KillOutcome { pid, name: name.to_string(), ok: false, reason: failure_reason(err, session0, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER) }
        }
    }
}

#[cfg(windows)]
fn failure_reason(err: u32, session0: bool, access_denied: u32, invalid: u32) -> String {
    if err == invalid && !session0 {
        "进程已退出".into()
    } else if err == access_denied || session0 {
        "系统服务，需要管理员权限".into()
    } else if err == invalid {
        "进程已退出".into()
    } else {
        format!("结束失败（错误 {err}）")
    }
}

#[cfg(windows)]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    fn TerminateProcess(handle: *mut std::ffi::c_void, code: u32) -> i32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
}

#[cfg(not(windows))]
fn kill_one_unix(pid: u32, name: &str) -> KillOutcome {
    let rc = unsafe { kill(pid as i32, 9) };
    if rc == 0 {
        return KillOutcome { pid, name: name.to_string(), ok: true, reason: String::new() };
    }
    let err = std::io::Error::last_os_error();
    let reason = match err.raw_os_error() {
        Some(3) => "进程已退出".into(), // ESRCH
        Some(1) => "权限不足".into(),   // EPERM
        _ => format!("结束失败（{err}）"),
    };
    KillOutcome { pid, name: name.to_string(), ok: false, reason }
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn getpgid(pid: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn native(p: &str) -> String {
        p.replace('/', std::path::MAIN_SEPARATOR_STR)
    }

    fn root(p: &str) -> String {
        let mut s = norm_path(&native(p));
        if !s.ends_with(std::path::MAIN_SEPARATOR) {
            s.push(std::path::MAIN_SEPARATOR);
        }
        s
    }

    fn names() -> HashSet<String> {
        ["claude.exe".to_string(), "node.exe".to_string(), "cowork-svc.exe".to_string()].into_iter().collect()
    }

    #[test]
    fn generic_only_by_path_and_never_self() {
        let names = names();
        let roots = vec![root("/Apps/Claude")];
        let own = native("/Program Files/NetDect/netdect.exe");
        assert!(kill_target("claude.exe", "", &names, &roots, &own));
        assert!(kill_target("Claude.exe", &native("/elsewhere/Claude.exe"), &names, &roots, &own));
        assert!(!kill_target("node.exe", &native("/elsewhere/node.exe"), &names, &roots, &own));
        assert!(!kill_target("python.exe", &native("/usr/bin/python.exe"), &names, &roots, &own));
        assert!(!kill_target("electron", &native("/usr/local/bin/electron"), &names, &roots, &own));
        assert!(kill_target("node.exe", &native("/Apps/Claude/node.exe"), &names, &roots, &own));
        assert!(kill_target("python3", &native("/Apps/Claude/python3"), &names, &roots, &own));
        assert!(kill_target("java.exe", &native("/Apps/Claude/runtime/java.exe"), &names, &roots, &own));
        assert!(kill_target("helper.exe", &native("/Apps/Claude/helper.exe"), &names, &roots, &own));
        assert!(!kill_target("helper.exe", &native("/Apps/ClaudeExtra/helper.exe"), &names, &roots, &own));
        assert!(!kill_target("netdect.exe", &own, &names, &roots, &own));
        assert!(!kill_target("claude.exe", &own, &names, &roots, &own));
        assert!(!kill_target("netdect-probe.exe", &native("/tmp/netdect-probe.exe"), &names, &roots, &own));
        assert!(!kill_target("netdect-probe", &native("/tmp/netdect-probe"), &names, &roots, ""));
        assert!(is_generic_process("Node.EXE"));
        assert!(is_generic_process("python3"));
        assert!(!is_generic_process("claude.exe"));
        assert!(!is_generic_process("cowork-svc.exe"));
    }

    #[test]
    fn same_pid_reported_once() {
        let mut seen = HashSet::new();
        assert!(unseen_pid(7, &seen));
        seen.insert(7);
        assert!(!unseen_pid(7, &seen));
        assert!(unseen_pid(8, &seen));
        assert!(!unseen_pid(0, &seen));
    }

    #[cfg(windows)]
    #[test]
    fn service_hint_on_access_denied_or_session0() {
        assert_eq!(failure_reason(5, false, 5, 87), "系统服务，需要管理员权限");
        assert_eq!(failure_reason(5, true, 5, 87), "系统服务，需要管理员权限");
        assert_eq!(failure_reason(87, true, 5, 87), "系统服务，需要管理员权限");
        assert_eq!(failure_reason(87, false, 5, 87), "进程已退出");
    }

    #[test]
    fn kills_harmless_child() {
        let mut cmd = if cfg!(windows) {
            Command::new("ping")
        } else {
            Command::new("sleep")
        };
        if cfg!(windows) {
            cmd.args(["-n", "30", "127.0.0.1"]);
        } else {
            cmd.arg("30");
        }
        cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().expect("spawn harmless child");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let outcome = kill_one(pid, if cfg!(windows) { "ping.exe" } else { "sleep" });
        assert!(outcome.ok, "{outcome:?}");
        assert_eq!(outcome.pid, pid);
        let start = std::time::Instant::now();
        loop {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            if start.elapsed() > std::time::Duration::from_secs(3) {
                let _ = child.kill();
                panic!("child still running");
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
    }
}
