# Agy Guard — 面向 Google Antigravity 的安全自动审批集成应用

基于开源项目 [`onkarbadve/agy-auto`](https://github.com/onkarbadve/agy-auto)（MIT 协议）核心引擎改造，并吸收 [`jjyr/any-auto`](https://github.com/jjyr/any-auto) 的 `doctor` / 审计统计思路，针对 **macOS + 当前 Antigravity App / CLI / IDE** 做了深度适配与安全加固。

## 为什么不用“无脑选最大权限点 yes”？
无脑放行会绕过 Auto 模式的所有护栏，且永久缓存过宽权限。**Agy Guard** 走官方 `PreToolUse` Hook 接口，在不关闭 Antigravity **Auto 模式与 macOS `sandbox-exec` 沙盒** 的前提下，做到：
- **确定性高危硬拦截 (`deny`，宽松和严格两档都生效，暂停时也生效)**：`sudo`、`rm -rf`、磁盘/系统修改（`diskutil`、`csrutil`、`spctl`、`defaults write`、`osascript` 等）、凭据与钥匙串（`~/.ssh`、`~/Library/Keychains`、`security dump-keychain`）、启动项持久化（`~/Library/LaunchAgents`）、篡改 Hook/规则自身（包括让 AI 自己执行 `agy-guard pause` / `uninstall`、访问控制台端口、结束防护进程）。规则判定约 1–2 毫秒，整个 Hook 约 0.1–0.2 秒。
- **确定性安全自动放行 (`auto_approve`)**：工作区读写、只读命令、测试/构建工具（`pytest`/`git status`/`npm test` 等）、白名单域名 GET 请求自动放行，大幅减少弹窗打扰。
- **`BypassSandbox: true` 专项防护**：突破 macOS 沙盒的命令默认转人工确认或硬拦截，除非你在规则里明确放行。
- **该问的一定会问 (`force_ask`)**：Antigravity 的普通 `ask` 会被以前点过的 “Always Allow” 跳过，所以离开沙盒、往外发数据、整盘搜索、改 CI/Git 钩子、内容看不清的脚本等操作改用 `force_ask`。
- **看得见绕法**：通配符、花括号、变量、`env -C`、`~user`、大小写（macOS 默认不区分）、`/System/Volumes/Data`、内联 Python/Node/Perl 代码、即将运行的脚本文件、`uv run` / `tmux` / `watch` 等间接启动方式，都会展开后再判断。
- **MCP 工具黑白名单**：支持 `call_mcp_tool` 及 eager `mcp_<server>_<tool>` 的 `server/*` / `server/tool` 控制。
- **灰区安全降级**：未配置 LLM 分类器时，灰区操作在 `auto_approve` 模式下自动交还原生 **`ask` 弹窗**让你决定；在 `strict-hook` 模式下使用 **48 位 CSPRNG 一次性令牌**（`> agy-approve <token>`）审批。
- **Fail-Closed 包装**：Antigravity 的用户 Hook 在崩溃、超时、非零退出、输出非法 JSON 时都会 fail-open，因此 `hook.sh` 与 `agy_guard/engine.py` 捕获所有异常、校验输出、并在 Hook 超时之前主动返回 **exit `0` + `{"decision":"deny",...}`**。引擎以隔离模式 (`python -I`) 启动，工作区里的同名模块无法替换它。
- **零外部依赖**：纯 Python 标准库实现，兼容 macOS 自带 Python 3.9+（有 Python 3.11+ 会自动优先使用）。

## 目录结构
- `hook.sh` — PreToolUse Hook 入口（fail-closed exit 0）
- `agy-guard` — 命令行管理工具（`doctor` / `check` / `stats` / `logs` / `pause` / `resume` / `install` / `uninstall` / `ui`）
- `Start Agy Guard Console.command` — 双击启动本地 Web 控制台
- `policy/default.toml` — 上游默认安全策略
- `policy/macos.toml` — macOS 专用加固规则（系统目录、Keychain、LaunchAgents、Antigravity 配置保护）
- `agy_guard/` — 核心策略引擎、AST 解析器、审计存储、CLI、控制台服务
- `agy_guard/web/` — 控制台界面（HTML / CSS / JS，无外部依赖）
- `agy_guard/tunnel_server.py` — SSH 隧道专用监听端口，与控制台分开
- `tests/` — 上游 169 条基准语料 + 300 余条绕过/日常命令回归语料 + 控制台、隧道、Hook 入口专项测试
- `SECURITY.md` — 防护范围、已知边界与反馈方式

## 快速使用（原生 macOS 独立应用，零浏览器/零命令行）

1. **双击打开 `Agy Guard.app`**（原生 Swift + AppKit + WKWebView 封装，自带独立窗口、Dock 图标、自定义盾牌图标、右上角菜单栏状态图标与内置引擎；首次使用源码可运行一次 `./build-app.sh` 生成）。
   - 关闭窗口会隐藏到右上角菜单栏盾牌图标，随时点击重新打开或暂停；按 `⌘Q` 彻底退出（不影响已接入的 Hook 防护）。
2. 在「总览」页点击 **「接入 Antigravity」** —— 自动把运行时同步至 `~/.gemini/config/agy-guard/runtime/`，并备份合并 `~/.gemini/config/hooks.json`（默认 `auto_approve` 模式，保留 Auto 沙盒）。此后即使移动或删除 `Agy Guard.app`，防护依然稳定生效。

应用内有六页：**总览**（防护状态、最近每次操作的结果）、**记录**（可搜索，密码和令牌写入前已隐藏）、**规则**（宽松/严格、特殊情况、各类名单）、**试一试**（测试某个操作会怎么判）、**远端**（SSH 服务器）、**体检**。界面跟随系统深浅色，也可手动切换。

不用 App 时，运行 `./agy-guard ui --open` 或双击 `Start Agy Guard Console.command`。控制台需要一次性启动码才能登录，**直接在浏览器输入 `http://127.0.0.1:17891` 是打不开的**：否则 AI 也能打开它给自己批准。

### SSH 远端（极简反传模式 / 零引擎部署）
在应用内打开 **「远端」** 页：
- 自动读取 `~/.ssh/config` 主机列表（也可手动填写 `user@host`），复用本机现有 SSH 密钥（`BatchMode=yes`，不存密码）。
- 点击 **「连接服务器」**：远端**不安装**任何 Python 策略代码或规则文件，只写入 1 个极简 `curl` 转发脚本（`~/.gemini/config/agy-guard-forward.sh`）与 `hooks.json` 条目，并建立 `ssh -N -R 127.0.0.1:<远端端口>:127.0.0.1:<本机端口>` 仅回环加密隧道（Token 存 `0600` 文件并通过 `curl -K` 传入，不出现在进程参数中，也不经过服务器上的 `http_proxy`）。
- 隧道通向一个只认 `/tunnel/*` 的独立端口，服务器**碰不到控制台**；Mac 的回复带有验证码，隧道断开后别人占用同一端口也无法冒充你批准。
- **全部策略判定、黑白名单、暂停开关、审计日志、一键批准/拒绝 100% 在你 Mac 上完成**（自动按远端 `X-Remote-OS` 区分 Linux/macOS 规则）：安全操作秒放行，高危操作直接拦截，灰区或 `BypassSandbox` 操作出现在应用内每一页的顶部，等你点 **「批准这一次」 / 「拒绝」**；隧道断开或超时自动按你选的 `ask` / `deny` 安全回退。

---

### 可选：命令行模式（给喜欢终端的用户）

```bash
./agy-guard doctor                       # 健康自检
./agy-guard install --mode auto_approve  # 一键接入（自动备份 hooks.json）
./agy-guard uninstall                    # 卸载接入（保留备份）
./agy-guard check "diskutil list"        # 沙盒试测命令
./agy-guard pause / resume               # 一键暂停 / 恢复
```

### 项目内的规则文件

仓库可以自带 `.agents/agy-guard.json` 或 `.agents/agy-guard.toml`，但**只能加严**：`hard_deny` 各列表、`paths.credential` / `system_write` / `device`、`workspace.protected` / `sensitive`、`tools.denied_hosts`、`mcp_deny`。放宽类设置（白名单、例外、模式）会被忽略，请写到你自己的 `~/.gemini/config/agy-guard/rules.json`。

## 运行测试
```bash
python3 -m unittest discover -s tests
```

## 开源许可
MIT License — 详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。
