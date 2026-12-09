import { useEffect, useState } from "react";
import { api, errorText, formatTime } from "../api";
import type { AlertItem, KillOutcome } from "../types";

function line(k: KillOutcome): string {
  const who = k.name ? `${k.name} PID ${k.pid}` : `PID ${k.pid}`;
  return k.ok ? who : `${who}：${k.reason}`;
}

export default function AlertWindow() {
  const [items, setItems] = useState<AlertItem[]>([]);
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    document.title = "NetDect · 出口异常";
    api.alertList().then(setItems).catch((e) => setError(errorText(e)));
    const un = api.onAlertItem((item) => {
      setItems((prev) => {
        const i = prev.findIndex((x) => x.id === item.id);
        if (i < 0) return [item, ...prev];
        const next = prev.slice();
        next[i] = item;
        return next;
      });
    });
    return () => {
      un.then((f) => f());
    };
  }, []);

  const kill = async (item: AlertItem) => {
    setBusy(item.id);
    setError(null);
    try {
      const next = await api.alertKill(item.id);
      setItems((prev) => prev.map((x) => (x.id === next.id ? next : x)));
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(null);
  };

  return (
    <div className="alert-win">
      <div className="alert-head">
        <strong>出口异常</strong>
        <span>请手动关闭此窗口</span>
      </div>
      {error && <div className="alert-error">{error}</div>}
      <div className="alert-list">
        {items.length === 0 && <div className="empty">没有告警</div>}
        {items.map((item) => {
          const killed = item.kills.filter((k) => k.ok);
          const failed = item.kills.filter((k) => !k.ok);
          return (
            <article key={item.id} className="alert-item">
              <div className="alert-time">{formatTime(item.time)}</div>
              <div className="alert-title">{item.app_name || "系统"}{item.process ? ` · ${item.process}` : ""}</div>
              {item.target && <div>目标地址 {item.target}</div>}
              {item.node && <div>节点 {item.node}</div>}
              {item.reason && <div className="alert-reason">{item.reason}</div>}
              {killed.length > 0 && <div>已结束 {killed.map(line).join("、")}</div>}
              {failed.length > 0 && <div className="err-text">未结束 {failed.map(line).join("、")}</div>}
              {item.kill_note && <div className="note">{item.kill_note}</div>}
              {item.manual_kill && (
                <button className="btn small danger" disabled={busy === item.id} onClick={() => kill(item)}>
                  {busy === item.id ? "正在结束…" : "结束进程"}
                </button>
              )}
            </article>
          );
        })}
      </div>
    </div>
  );
}
