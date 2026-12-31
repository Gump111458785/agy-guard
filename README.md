# Agy Guard — 面向 Google Antigravity 的安全自动审批集成应用

基于开源项目 [`onkarbadve/agy-auto`](https://github.com/onkarbadve/agy-auto)（MIT 协议）核心引擎改造，并吸收 [`jjyr/any-auto`](https://github.com/jjyr/any-auto) 的 `doctor` / 审计统计思路，针对 **macOS + 当前 Antigravity App / CLI / IDE** 做了深度适配与安全加固。

## 为什么不用“无脑选最大权限点 yes”？
无脑放行会绕过 Auto 模式的所有护栏，且永久缓存过宽权限。**Agy Guard** 走官方 `PreToolUse` Hook 接口，在不关闭 Antigravity **Auto 模式与 macOS `sandbox-exec` 沙盒** 的前提下，做到：
- **确定性高危硬拦截 (`deny`)**：`sudo`、`rm -rf`、磁盘/系统修改（`diskutil`、`csrutil`、`spctl`、`defaults write`、`osascript` 等）、凭据与钥匙串（`~/.ssh`、`~/Library/Keychains`、`security dump-keychain`）、启动项持久化（`~/Library/LaunchAgents`）、篡改 Hook/规则自身，全部 ~1ms 拦截。
- **确定性安全自动放行 (`auto_approve`)**：工作区读写、只读命令、测试/构建工具（`pytest`/`git status`/`npm test` 等）、白名单域名 GET 请求自动放行，大幅减少弹窗打扰。
- **`BypassSandbox: true` 专项防护**：突破 macOS 沙盒的命令默认转人工确认 (`ask`) 或硬拦截，除非你在规则里明确放行。
- **MCP 工具黑白名单**：支持 `call_mcp_tool` 及 eager `mcp_<server>_<tool>` 的 `server/*` / `server/tool` 控制。
- **灰区安全降级**：未配置 LLM 分类器时，灰区操作在 `auto_approve` 模式下自动交还原生 **`ask` 弹窗**让你决定；在 `strict-hook` 模式下使用 **48 位 CSPRNG 一次性令牌**（`> agy-approve <token>`）审批。
- **Fail-Closed 包装**：当前 Antigravity 用户 Hook 在崩溃/非零退出时会 fail-open，因此 `hook.sh` 与 `agy_guard/engine.py` 捕获所有异常并始终以 **exit `0` + 合法 JSON `{"decision":"deny",...}`** 返回。
- **零外部依赖**：纯 Python 标准库实现，兼容 macOS 自带 Python 3.9+（有 Python 3.11+ 会自动优先使用）。

## 目录结构
- `hook.sh` — PreToolUse Hook 入口（fail-closed exit 0）
- `agy-guard` — 命令行管理工具（`doctor` / `check` / `stats` / `logs` / `pause` / `resume` / `install` / `uninstall` / `ui`）
- `Start Agy Guard Console.command` — 双击启动本地 Web 控制台
- `policy/default.toml` — 上游默认安全策略
- `policy/macos.toml` — macOS 专用加固规则（系统目录、Keychain、LaunchAgents、Antigravity 配置保护）
- `agy_guard/` — 核心策略引擎、AST 解析器、审计存储、CLI、Web 控制台
- `tests/` — 156 条基准语料测试 + 对抗绕过测试 + macOS/新特性专项测试

## 快速使用（原生 macOS 独立应用，零浏览器/零命令行）

1. **双击打开 `Agy Guard.app`**（原生 Swift + AppKit + WKWebView 封装，自带独立窗口、Dock 图标、自定义盾牌图标、右上角菜单栏状态图标与内置引擎；首次使用源码可运行一次 `./build-app.sh` 生成）。
   - 关闭窗口会隐藏到右上角菜单栏盾牌图标，随时点击重新打开或暂停；按 `⌘Q` 彻底退出（不影响已接入的 Hook 防护）。
2. 在应用窗口顶部点击 **「一键接入 Antigravity」** —— 自动把运行时同步至 `~/.gemini/config/agy-guard/runtime/`，并备份合并 `~/.gemini/config/hooks.json`（默认 `auto_approve` 模式，保留 Auto 沙盒）。此后即使移动或删除 `Agy Guard.app`，防护依然稳定生效。

应用内可直接：**一键接入 / 卸载、暂停 / 恢复、切换模式、测试任意命令、查看审计日志、管理黑白名单、SSH 远端一键部署与反向隧道一键审批**。

### SSH 远端（极简反传模式 / 零引擎部署）
在应用内切换到 **「SSH 远端（隧道反串）」** 标签页：
- 自动读取 `~/.ssh/config` 主机列表（也可手动填写 `user@host`），复用本机现有 SSH 密钥（`BatchMode=yes`，不存密码）。
- 点击 **「一键开启极简反传（推荐）」**：远端**不安装**任何 Python 策略代码或规则文件，只写入 1 个极简 `curl` 转发脚本（`~/.gemini/config/agy-guard-forward.sh`）与 `hooks.json` 条目，并建立 `ssh -N -R 127.0.0.1:<远端端口>:127.0.0.1:<本机端口>` 仅回环加密隧道（Token 存 `0600` 文件并通过 `curl -K` 传入，不出现在进程参数中）。
- **全部策略判定、黑白名单、暂停开关、审计日志、一键批准/拒绝 100% 在你 Mac 上完成**（自动按远端 `X-Remote-OS` 区分 Linux/macOS 规则）：安全操作秒放行，高危操作直接拦截，灰区或 `BypassSandbox` 操作在应用内弹窗等待你点 **「批准一次」 / 「拒绝」**；隧道断开或超时自动按你选的 `ask` / `deny` 安全回退。

---

### 可选：命令行模式（给喜欢终端的用户）

```bash
./agy-guard doctor                       # 健康自检
./agy-guard install --mode auto_approve  # 一键接入（自动备份 hooks.json）
./agy-guard uninstall                    # 卸载接入（保留备份）
./agy-guard check "diskutil list"        # 沙盒试测命令
./agy-guard pause / resume               # 一键暂停 / 恢复
```

## 运行测试
```bash
python3 -m unittest -v tests/test_engine.py tests/test_bypasses.py tests/test_agy_guard.py
```

## 开源许可
MIT License — 详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。
