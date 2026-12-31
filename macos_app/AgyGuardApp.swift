import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusItem: NSStatusItem!
    private var backendProcess: Process?
    private var backendURL: URL?
    private var stdoutPipe: Pipe?
    private var stdoutBuffer = ""
    private var didLoadURL = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusItem()
        setupWindow()
        startBackend()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopBackend()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // Hide to menu bar instead of terminating so the app stays instantly accessible
        sender.orderOut(nil)
        return false
    }

    // MARK: - Main Menu (ensures Cmd+C/V/A/Q work inside WKWebView inputs)
    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开 Agy Guard", action: #selector(showMainWindow), keyEquivalent: "o")
        appMenu.addItem(withTitle: "暂停 / 恢复自动放行", action: #selector(togglePause), keyEquivalent: "p")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 Agy Guard", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Agy Guard", action: #selector(quitApp), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: "窗口")
        winMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Menu Bar Status Item
    private func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "Agy Guard") {
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "AG"
            }
            button.toolTip = "Agy Guard — Antigravity 安全审批网关"
        }

        let menu = NSMenu()
        menu.addItem(withTitle: "打开 Agy Guard 窗口", action: #selector(showMainWindow), keyEquivalent: "")
        menu.addItem(withTitle: "暂停 / 恢复自动放行", action: #selector(togglePause), keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 Agy Guard", action: #selector(quitApp), keyEquivalent: "")
        statusItem.menu = menu
    }

    // MARK: - Native Window + WKWebView
    private func setupWindow() {
        let rect = NSRect(x: 0, y: 0, width: 1140, height: 760)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Agy Guard"
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = NSColor(srgbRed: 0.043, green: 0.059, blue: 0.090, alpha: 1.0)
        window.titlebarAppearsTransparent = false
        window.minSize = NSSize(width: 820, height: 560)
        window.center()
        window.setFrameAutosaveName("AgyGuardMainWindow")
        window.delegate = self

        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")
        config.userContentController.add(self, name: "agyAttention")
        webView = WKWebView(frame: rect, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        webView.autoresizingMask = [.width, .height]

        // Loading splash
        let splash = """
        <!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#0b0f17;color:#8ea0bf;font-family:-apple-system,"PingFang SC",sans-serif}
        .box{text-align:center}.dot{width:42px;height:42px;border-radius:12px;margin:0 auto 14px;display:grid;place-items:center;
        background:linear-gradient(135deg,#0ea5e9,#22c55e);color:#06101b;font-weight:800;font-size:18px}
        </style></head><body><div class="box"><div class="dot">AG</div><div>正在启动 Agy Guard 本地安全引擎...</div></div></body></html>
        """
        webView.loadHTMLString(splash, baseURL: nil)

        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: - Embedded Backend Process
    private func runtimeDir() -> String {
        if let res = Bundle.main.resourceURL {
            let embedded = res.appendingPathComponent("runtime").path
            if FileManager.default.fileExists(atPath: embedded + "/agy-guard") {
                return embedded
            }
        }
        return FileManager.default.currentDirectoryPath
    }

    private func startBackend() {
        let dir = runtimeDir()
        let exe = dir + "/agy-guard"
        guard FileManager.default.isExecutableFile(atPath: exe) else {
            showError("找不到内置引擎: \(exe)")
            return
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: exe)
        proc.arguments = ["ui", "--port", "0", "--print-ready"]
        proc.currentDirectoryURL = URL(fileURLWithPath: dir)

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        self.stdoutPipe = outPipe

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }
            DispatchQueue.main.async {
                self?.handleBackendOutput(chunk)
            }
        }

        proc.terminationHandler = { [weak self] p in
            DispatchQueue.main.async {
                self?.stdoutPipe?.fileHandleForReading.readabilityHandler = nil
                if self?.didLoadURL == false {
                    self?.showError("本地引擎意外退出 (exit \(p.terminationStatus))")
                }
            }
        }

        do {
            try proc.run()
            self.backendProcess = proc
        } catch {
            showError("无法启动本地引擎: \(error.localizedDescription)")
        }
    }

    private func handleBackendOutput(_ chunk: String) {
        stdoutBuffer += chunk
        for line in stdoutBuffer.split(separator: "\n") {
            let s = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
            if s.hasPrefix("READY_URL="), !didLoadURL {
                let raw = String(s.dropFirst("READY_URL=".count))
                if let base = URL(string: raw),
                   let nativeURL = URL(string: raw + "?native=1") {
                    didLoadURL = true
                    backendURL = base
                    stdoutPipe?.fileHandleForReading.readabilityHandler = nil
                    webView.load(URLRequest(url: nativeURL))
                }
            }
        }
    }

    private func stopBackend() {
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        if let proc = backendProcess, proc.isRunning {
            proc.terminate()
        }
        backendProcess = nil
    }

    private func showError(_ msg: String) {
        let alert = NSAlert()
        alert.messageText = "Agy Guard 启动失败"
        alert.informativeText = msg
        alert.alertStyle = .warning
        alert.runModal()
    }

    // MARK: - Actions
    @objc private func showMainWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func togglePause() {
        webView.evaluateJavaScript("document.getElementById('toggle-pause-btn')?.click();", completionHandler: nil)
    }

    @objc private func quitApp() {
        stopBackend()
        NSApp.terminate(nil)
    }

    // MARK: - WKNavigationDelegate (keep localhost inside app, open external links in default browser)
    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
        let host = url.host ?? ""
        if url.scheme == "about" || host == "127.0.0.1" || host == "localhost" {
            decisionHandler(.allow)
        } else {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
        }
    }

    // MARK: - WKScriptMessageHandler (bounce Dock icon when remote SSH approval arrives)
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "agyAttention" {
            NSApp.requestUserAttention(.informationalRequest)
        }
    }

    // MARK: - WKUIDelegate (native macOS alerts & confirms)
    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "Agy Guard"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "确认操作"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn)
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
