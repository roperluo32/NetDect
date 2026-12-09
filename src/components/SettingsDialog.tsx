import { useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { EngineCfg, GuardCfg, ProbeCfg, StateView, UpdateInfo, UpdateProgress } from "../types";

interface Props {
  state: StateView;
  onClose: () => void;
  onSave: (engine: EngineCfg, probe: ProbeCfg, guard: GuardCfg) => Promise<void>;
}

const ADDRESS_HINT: Record<EngineCfg["kind"], string> = {
  auto: "自动读取 Clash Verge 配置，并尝试 127.0.0.1:9090 / 9097",
  http: "例如 127.0.0.1:9090",
  pipe: "例如 \\\\.\\pipe\\verge-mihomo（Windows）",
  unix: "例如 /tmp/verge/verge-mihomo.sock（macOS）",
  none: "不连接代理软件，只做实测",
};

export default function SettingsDialog({ state, onClose, onSave }: Props) {
  const [engine, setEngine] = useState<EngineCfg>(state.engine);
  const [probe, setProbe] = useState<ProbeCfg>(state.probe);
  const [guard, setGuard] = useState<GuardCfg>(state.guard);
  const flag = (k: keyof GuardCfg, label: string, hint?: string) => (
    <label className="check-row" title={hint}>
      <input type="checkbox" checked={guard[k] as boolean} onChange={(e) => setGuard({ ...guard, [k]: e.target.checked })} />
      {label}
    </label>
  );
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [noticeHint, setNoticeHint] = useState<string | null>(null);
  const [noticing, setNoticing] = useState(false);

  const test = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      setTestResult({ ok: true, text: await api.testEngine(engine) });
    } catch (e) {
      setTestResult({ ok: false, text: errorText(e) });
    }
    setTesting(false);
  };

  return (
    <div className="modal-mask" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">设置</div>
        <div className="modal-body">
          <div className="field">
            <span>代理软件 API（用于查看每条连接命中的规则和节点）</span>
            <div className="row">
              <select
                style={{ flex: 1 }}
                value={engine.kind}
                onChange={(e) => setEngine({ ...engine, kind: e.target.value as EngineCfg["kind"] })}
              >
                <option value="auto">自动发现</option>
                <option value="http">HTTP 地址</option>
                <option value="pipe">命名管道</option>
                <option value="unix">Unix 套接字</option>
                <option value="none">不使用</option>
              </select>
              <input
                type="text"
                style={{ flex: 2 }}
                disabled={engine.kind === "none"}
                placeholder={engine.kind === "auto" ? "留空自动" : ""}
                value={engine.address}
                onChange={(e) => setEngine({ ...engine, address: e.target.value })}
              />
            </div>
            <span className="hint">{ADDRESS_HINT[engine.kind]}</span>
          </div>
          <label className="field">
            <span>API 密钥（secret）</span>
            <input
              type="password"
              value={engine.secret}
              placeholder={engine.kind === "auto" ? "留空则读取 Clash Verge 配置" : ""}
              disabled={engine.kind === "none"}
              onChange={(e) => setEngine({ ...engine, secret: e.target.value })}
            />
          </label>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <button className="btn small" disabled={testing || engine.kind === "none"} onClick={test}>
              {testing ? "连接中…" : "测试连接"}
            </button>
            {testResult && <span className={testResult.ok ? "ok-text" : "err-text"}>{testResult.text}</span>}
          </div>
          <label className="field">
            <span>探测方式</span>
            <select value={probe.mode} onChange={(e) => setProbe({ ...probe, mode: e.target.value as ProbeCfg["mode"] })}>
              <option value="auto">自动（TUN 优先，其次系统代理，再次环境变量）</option>
              <option value="tun">直连（依赖 TUN 接管）</option>
              <option value="system">经系统代理</option>
              <option value="env">经环境变量代理</option>
            </select>
          </label>
          <div className="row">
            <label className="field">
              <span>并发数</span>
              <input
                type="number"
                min={1}
                max={32}
                value={probe.concurrency}
                onChange={(e) => setProbe({ ...probe, concurrency: Math.max(1, Math.min(32, Number(e.target.value) || 1)) })}
              />
            </label>
            <label className="field">
              <span>单项超时（秒）</span>
              <input
                type="number"
                min={2}
                max={60}
                value={probe.timeout_secs}
                onChange={(e) => setProbe({ ...probe, timeout_secs: Math.max(2, Math.min(60, Number(e.target.value) || 10)) })}
              />
            </label>
          </div>
          <div className="settings-section">实时守护</div>
          <div className="row">
            <label className="field">
              <span>轮询间隔（毫秒）</span>
              <input
                type="number"
                min={300}
                max={10000}
                step={100}
                value={guard.poll_ms}
                onChange={(e) => setGuard({ ...guard, poll_ms: Math.max(300, Math.min(10000, Number(e.target.value) || 1000)) })}
              />
            </label>
            <label className="field">
              <span>出口复核间隔（分钟）</span>
              <input
                type="number"
                min={1}
                max={120}
                value={guard.verify_minutes}
                onChange={(e) => setGuard({ ...guard, verify_minutes: Math.max(1, Math.min(120, Number(e.target.value) || 5)) })}
              />
            </label>
          </div>
          <span className="hint">轮询越快越不容易漏掉短连接；复核每次会实际访问几个所选应用的域名。</span>
          {flag("notify", "发现泄漏或出口异常时发送系统通知")}
          <span className="hint">告警详情会在置顶小窗里列出，需要手动关闭。</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <button
              className="btn small"
              disabled={noticing}
              onClick={async () => {
                setNoticing(true);
                setNoticeHint(null);
                try {
                  await api.sendTestNotification();
                } catch (e) {
                  setNoticeHint(errorText(e));
                  setNoticing(false);
                  return;
                }
                const mac = state.platform === "macos";
                setNoticeHint(
                  mac
                    ? "没看到通知的话，检查系统设置→通知 中 NetDect 是否允许通知，以及专注模式。"
                    : "没看到通知的话，检查 Windows 设置→系统→通知 中 NetDect 是否开启，以及专注助手/勿扰。",
                );
                setNoticing(false);
              }}
            >
              {noticing ? "发送中…" : "发送测试通知"}
            </button>
            {noticeHint && <span className="hint">{noticeHint}</span>}
          </div>
          {flag("verify_on_app_start", "所选应用启动时立即复核出口并通知结果")}
          {flag("close_to_tray", "守护开启时，关闭窗口改为最小化到托盘")}
          {flag("start_on_launch", "打开 NetDect 时自动开启守护")}
          {flag("autostart", "开机自动启动 NetDect（后台运行并开启守护）")}
          <UpdateSection />
          <span className="hint">配置文件：{state.config_path}</span>
        </div>
        <div className="modal-foot">
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" onClick={() => onSave(engine, probe, guard)}>
            保存
          </button>
        </div>
      </div>
    </div>
  );
}

type UpdatePhase =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "latest" }
  | { kind: "error"; message: string }
  | { kind: "available"; info: UpdateInfo }
  | { kind: "downloading"; version: string; downloaded: number; total: number | null };

function previewNotes(notes: string): string {
  const lines = notes.replace(/\s+$/, "").split(/\r?\n/);
  if (lines.length <= 6) return lines.join("\n");
  return `${lines.slice(0, 6).join("\n")}\n…`;
}

function downloadLabel(downloaded: number, total: number | null): string {
  if (!total) return "正在下载…";
  const pct = Math.min(100, Math.floor((downloaded / total) * 100));
  return `正在下载…（${pct}%）`;
}

function UpdateSection() {
  const [current, setCurrent] = useState("");
  const [phase, setPhase] = useState<UpdatePhase>({ kind: "idle" });

  useEffect(() => {
    let cancel = false;
    let unlisten: (() => void) | undefined;
    api
      .updateStatus()
      .then((snap) => {
        if (cancel) return;
        setCurrent(snap.current);
        if (snap.installing) {
          setPhase({
            kind: "downloading",
            version: snap.available?.version ?? "",
            downloaded: 0,
            total: null,
          });
        } else if (snap.available) {
          setPhase({ kind: "available", info: snap.available });
        }
      })
      .catch((e) => {
        if (!cancel) setPhase({ kind: "error", message: errorText(e) });
      });
    api.onUpdateProgress((p: UpdateProgress) => {
      if (cancel) return;
      setPhase((prev) => {
        if (prev.kind === "error" || prev.kind === "latest") return prev;
        const version = prev.kind === "available" ? prev.info.version : prev.kind === "downloading" ? prev.version : "";
        return { kind: "downloading", version, downloaded: p.downloaded, total: p.total };
      });
    }).then((stop) => {
      if (cancel) stop();
      else unlisten = stop;
    });
    return () => {
      cancel = true;
      unlisten?.();
    };
  }, []);

  const check = async () => {
    setPhase({ kind: "checking" });
    try {
      const result = await api.checkUpdate();
      setCurrent(result.current);
      setPhase(result.available ? { kind: "available", info: result.available } : { kind: "latest" });
    } catch (e) {
      setPhase({ kind: "error", message: errorText(e) });
    }
  };

  const install = async () => {
    if (phase.kind !== "available") return;
    const info = phase.info;
    setPhase({ kind: "downloading", version: info.version, downloaded: 0, total: null });
    try {
      await api.installUpdate();
    } catch (e) {
      const message = errorText(e);
      if (message === "正在更新") {
        setPhase({ kind: "downloading", version: info.version, downloaded: 0, total: null });
        return;
      }
      if (message === "已是最新版本") {
        setPhase({ kind: "latest" });
        return;
      }
      setPhase({ kind: "error", message });
    }
  };

  const busy = phase.kind === "checking" || phase.kind === "downloading";
  const offering = phase.kind === "available" || phase.kind === "downloading";
  const notes = phase.kind === "available" ? phase.info.notes : null;

  return (
    <>
      <div className="settings-section">版本与更新</div>
      <span>当前版本 {current || "…"}</span>
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        {offering ? (
          <button className="btn small" disabled={phase.kind === "downloading"} onClick={install}>
            {phase.kind === "downloading" ? downloadLabel(phase.downloaded, phase.total) : "立即更新"}
          </button>
        ) : (
          <button className="btn small" disabled={busy} onClick={check}>
            {phase.kind === "checking" ? "正在检查…" : "检查更新"}
          </button>
        )}
        {phase.kind === "available" && <span>发现新版本 {phase.info.version}</span>}
        {phase.kind === "downloading" && phase.version && <span>发现新版本 {phase.version}</span>}
        {phase.kind === "latest" && <span className="ok-text">已是最新版本</span>}
        {phase.kind === "error" && <span className="err-text">{phase.message}</span>}
      </div>
      {notes && (
        <details>
          <summary className="update-notes-toggle">更新说明</summary>
          <pre className="update-notes">{previewNotes(notes)}</pre>
        </details>
      )}
    </>
  );
}
