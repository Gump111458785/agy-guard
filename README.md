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

## 快速使用

### 1. 健康自检（不修改任何全局配置）
```bash
./agy-guard doctor
```

### 2. 沙盒试测命令
```bash
./agy-guard check "pytest -q" --ws /path/to/project
./agy-guard check "diskutil list" --ws /path/to/project
./agy-guard check "curl https://example.com" --ws /path/to/project --bypass-sandbox
```

### 3. 启动本地 Web 控制台
双击 `Start Agy Guard Console.command`，或运行：
```bash
./agy-guard ui --open
```
仅绑定 `127.0.0.1:17891`，内置随机 CSRF Token、`Host` 校验、`X-Frame-Options: DENY` 与 CSP。

### 4. 接入 Antigravity（先预览再安装）
```bash
./agy-guard install --dry-run
./agy-guard install --mode auto_approve
```
安装时会自动备份原有 `~/.gemini/config/hooks.json`，仅合并 `agy-guard` 键，不覆盖你已有的其他 Hook。卸载：`./agy-guard uninstall`。

### 5. 一键暂停 / 恢复
```bash
./agy-guard pause   # 暂停期间默认转 ask（或 deny），仍记录审计日志
./agy-guard resume
```

## 运行测试
```bash
python3 -m unittest -v tests/test_engine.py tests/test_bypasses.py tests/test_agy_guard.py
```

## 开源许可
MIT License — 详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。
