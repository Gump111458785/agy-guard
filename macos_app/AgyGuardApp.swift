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
    private var quitting = false
    private var restarts = 0
    private var pauseItems: [NSMenuItem] = []
    private var activeTunnelCount = 0
    private var activity: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusItem()
        setupWindow()
        startBackend()
        // With the window closed, App Nap would pause the check for waiting remote approvals.
        activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Waiting for remote approvals")
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        stopBackend()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if activeTunnelCount <= 0 {
            quitApp()
            return true
        }
        let alert = NSAlert()
        alert.messageText = "仍有 \(activeTunnelCount) 条 SSH 远端隧道在运行"
        alert.informativeText = "隐藏到菜单栏会保持隧道不断；彻底退出会断开远端隧道。"
        alert.addButton(withTitle: "隐藏到菜单栏")
        alert.addButton(withTitle: "退出并断开")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: sender) { [weak self] resp in
            if resp == .alertFirstButtonReturn {
                sender.orderOut(nil)
            } else if resp == .alertSecondButtonReturn {
                self?.quitApp()
            }
        }
        return false
    }

    // MARK: - Main Menu (ensures Cmd+C/V/A/Q work inside WKWebView inputs)
    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开 Agy Guard", action: #selector(showMainWindow), keyEquivalent: "o")
        pauseItems.append(appMenu.addItem(withTitle: "暂停自动放行", action: #selector(togglePause), keyEquivalent: "p"))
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
            button.imagePosition = .imageLeading
            button.toolTip = "Agy Guard — Antigravity 安全审批网关"
        }

        let menu = NSMenu()
        menu.addItem(withTitle: "打开 Agy Guard 窗口", action: #selector(showMainWindow), keyEquivalent: "")
        pauseItems.append(menu.addItem(withTitle: "暂停自动放行", action: #selector(togglePause), keyEquivalent: ""))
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
        // Follow the system appearance; the title bar takes the page's background colour.
        window.backgroundColor = NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
                ? NSColor(srgbRed: 0.086, green: 0.110, blue: 0.173, alpha: 1.0)  // #161C2C
                : NSColor(srgbRed: 0.929, green: 0.941, blue: 0.961, alpha: 1.0)  // #EDF0F5
        }
        window.titlebarAppearsTransparent = true
        window.minSize = NSSize(width: 820, height: 560)
        window.center()
        window.setFrameAutosaveName("AgyGuardMainWindow")
        window.delegate = self

        let config = WKWebViewConfiguration()
        // No web inspector: it would expose the session token of the approval console.
        config.userContentController.add(self, name: "agyAttention")
        config.userContentController.add(self, name: "agyState")
        webView = WKWebView(frame: rect, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        webView.autoresizingMask = [.width, .height]

        // Loading splash
        let splash = """
        <!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#edf0f5;color:#515d79;font:14px -apple-system,"PingFang SC",sans-serif}
        @media(prefers-color-scheme:dark){body{background:#161c2c;color:#a0abc6}}
        </style></head><body><div>正在启动本地检查引擎</div></body></html>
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
        proc.standardOutput = outPipe
        // Nobody reads stderr; an unread pipe fills up and then blocks the engine.
        proc.standardError = FileHandle.nullDevice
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
                guard let self = self, !self.quitting, self.backendProcess === p else { return }
                self.stdoutPipe?.fileHandleForReading.readabilityHandler = nil
                // Remote hosts depend on this process for their approvals: bring it back, but not forever.
                if self.didLoadURL && self.restarts < 3 {
                    self.restarts += 1
                    self.restartBackend()
                } else {
                    self.showError("本地引擎意外退出 (exit \(p.terminationStatus))")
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
        // Only complete lines: a chunk may end in the middle of the address.
        while let end = stdoutBuffer.firstIndex(of: "\n") {
            let line = stdoutBuffer[..<end].trimmingCharacters(in: .whitespacesAndNewlines)
            stdoutBuffer = String(stdoutBuffer[stdoutBuffer.index(after: end)...])
            guard line.hasPrefix("READY_URL="), !didLoadURL,
                  // The one-time launch code sits in the fragment; URLComponents keeps it in place.
                  var parts = URLComponents(string: String(line.dropFirst("READY_URL=".count))),
                  parts.host == "127.0.0.1" else { continue }
            parts.queryItems = [URLQueryItem(name: "native", value: "1")]
            guard let url = parts.url else { continue }
            didLoadURL = true
            backendURL = url
            webView.load(URLRequest(url: url))
        }
    }

    private func restartBackend() {
        stopBackend()
        didLoadURL = false
        stdoutBuffer = ""
        startBackend()
    }

    private func stopBackend() {
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        let proc = backendProcess
        backendProcess = nil
        if let proc = proc, proc.isRunning {
            proc.terminate()  // the engine handles SIGTERM and closes its SSH tunnels first
            let deadline = Date().addingTimeInterval(2.5)
            while proc.isRunning && Date() < deadline {
                usleep(50_000)
            }
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
        }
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
        webView.evaluateJavaScript("window.agyTogglePause && window.agyTogglePause(); undefined;", completionHandler: nil)
    }

    @objc private func quitApp() {
        quitting = true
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
        // Only this app's own engine may load here. Another program on 127.0.0.1 is still a stranger.
        let isConsole = url.scheme == "http" && url.host == "127.0.0.1" && url.port != nil && url.port == backendURL?.port
        if isConsole || url.absoluteString == "about:blank" {
            decisionHandler(.allow)
            return
        }
        decisionHandler(.cancel)
        if navigationAction.navigationType == .linkActivated, url.scheme == "https" || url.scheme == "http" {
            NSWorkspace.shared.open(url)
        }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        restartBackend()  // the page lost its session; a fresh start issues a new one
    }

    // MARK: - WKScriptMessageHandler (Dock badge for waiting approvals, menu title for pause state)
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let body = message.body as? [String: Any] else { return }
        if message.name == "agyAttention" {
            let count = body["count"] as? Int ?? 0
            NSApp.dockTile.badgeLabel = count > 0 ? String(count) : nil
            statusItem.button?.title = count > 0 ? " \(count)" : ""
            statusItem.length = count > 0 ? NSStatusItem.variableLength : NSStatusItem.squareLength
            if body["more"] as? Bool == true {
                NSApp.requestUserAttention(.criticalRequest)  // a remote call is waiting, for 45 seconds
            }
        } else if message.name == "agyState" {
            if let tunnels = body["tunnels"] as? Int {
                activeTunnelCount = tunnels
            }
            if let paused = body["paused"] as? Bool {
                pauseItems.forEach { $0.title = paused ? "恢复自动放行" : "暂停自动放行" }
            }
            if let isProtected = body["protected"] as? Bool {
                statusItem.button?.appearsDisabled = !isProtected
            }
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
