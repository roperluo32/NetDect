---
name: release
description: NetDect 发版流程。每次把改动推送到 GitHub 时使用：升版本号、提交、推送 main、打 v* tag 触发 CI 打包并发布 GitHub Release，已安装的客户端随后自动更新。用户说"推送""push""发版""release""打包"时使用。
---

# NetDect 发版

本仓库约定：**每次推送到 GitHub 都发一个新 release**。CI（`.github/workflows/build.yml`）只在推送 `v*` tag 时打包，所以推送 `main` 时必须同时打 tag，单推 `main` 不会产生安装包。

已安装 0.1.1 及以上的客户端会通过 Tauri updater 从
`https://github.com/roperluo32/NetDect/releases/latest/download/latest.json`
拉取新版（启动 30 秒后检查一次，此后每 6 小时检查一次，托盘「检查更新」可以手动触发），所以 release 发出后就会自动推到用户机器上。

## 步骤

1. **确认可以发**：`git status` 干净（或者先把要发的改动提交），当前在 `main`。
   跑一遍检查，任何一项失败都停下来修：
   ```bash
   npx tsc --noEmit
   cargo test --manifest-path src-tauri/Cargo.toml
   ```

2. **定版本号**：看 `git describe --tags --abbrev=0` 拿到上一个版本。默认升 patch（0.1.1 → 0.1.2）；
   有新功能且用户要求时升 minor。版本号必须比线上的大，否则 updater 不会更新。

3. **改这 4 处版本号**，必须一致：
   - `src-tauri/tauri.conf.json` 的 `version`（updater 比较的是这个）
   - `package.json` 的 `version`
   - `package-lock.json` 根部的两处 `version`（第 3 行和 `packages[""]` 里那行）
   - `src-tauri/Cargo.toml` 的 `[package] version`，然后执行 `cargo check --manifest-path src-tauri/Cargo.toml` 刷新 `Cargo.lock`

4. **提交并推送**：
   ```bash
   git add -A
   git commit -m "发布 vX.Y.Z"      # 结尾带上 Co-Authored-By 署名
   git tag vX.Y.Z
   git push origin main
   git push origin vX.Y.Z
   ```

5. **跟踪 CI**：打开 https://github.com/roperluo32/NetDect/actions ，或者用
   `gh run watch`（装了 gh 的话）。Windows 和 macOS 两个 job 都要成功。成功后检查 Release 页面：
   - 有 `NetDect_X.Y.Z_x64-setup.exe`、`.dmg`，以及对应的 `.sig` 文件
   - 有 `latest.json`，而且其中的 `version` 是新版本
   缺 `.sig` 或 `latest.json` 说明签名密钥没生效，见下文。

6. 向用户报告：版本号、Release 链接，以及「已安装的客户端会在 6 小时内自动更新，也可以从托盘手动检查」。

## 签名密钥

- updater 只接受用同一把私钥签名的包。私钥在本机 `C:\Users\admin\.tauri\netdect.key`，密码在同目录的 `netdect.key.password`；公钥已经写进 `tauri.conf.json` 的 `plugins.updater.pubkey`。
- CI 从仓库 Secrets 读取 `TAURI_SIGNING_PRIVATE_KEY`（私钥文件全文）和 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。
- **不要重新生成密钥，也不要改 pubkey**：换了密钥，已安装的客户端会拒绝新包，只能让用户手动重装。私钥丢了也是同样的后果，要提醒用户备份。
- 私钥和密码绝不能提交进仓库，也不能输出到对话里。

## 不要做的事

- 不要只推 `main` 不打 tag（违反"每次推送都发版"的约定）。
- 不要复用或移动已经推送过的 tag。CI 失败时修好后升一个新的 patch 版本重发。
- 不要 force push `main`。
