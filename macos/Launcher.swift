import AppKit

let sourceRoot = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("claude-egress-guard").path
let stateRoot = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/Claude Egress Guard")

final class GuardApp: NSObject, NSApplicationDelegate {
    private var item: NSStatusItem!
    private var timer: Timer?
    private let status = NSMenuItem(title: "正在读取状态…", action: nil, keyEquivalent: "")
    private let payment = NSMenuItem(title: "正在读取支付线路…", action: nil, keyEquivalent: "")
    private let usage = UsagePanel()
    private let menu = NSMenu()
    private var busy = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "神盾局")

        menu.addItem(status)
        menu.addItem(payment)
        menu.addItem(NSMenuItem(title: "限制：无法保证握手阶段零泄漏", action: nil, keyEquivalent: ""))
        menu.addItem(.separator())
        for (title, selector) in [
            ("Claude 用量看板…", #selector(openUsage)),
            ("打开 Claude 专用网页", #selector(openBrowser)),
            ("打开 Claude 桌面端", #selector(openDesktop)),
            ("在项目中打开安全 CLI…", #selector(openCLI)),
            ("启动保护服务", #selector(startService)),
            ("停止代理（继续阻断 Claude）", #selector(stopService)),
            ("使用说明与保护边界", #selector(openHelp)),
            ("查看运行日志", #selector(openLog)),
        ] {
            let entry = NSMenuItem(title: title, action: selector, keyEquivalent: "")
            entry.target = self
            menu.addItem(entry)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "退出菜单栏（后台保护继续）", action: #selector(quitMenu), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
        item.button?.target = self
        item.button?.action = #selector(togglePanel)
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        usage.action = { [weak self] action in
            guard let self = self else { return }
            switch action {
            case .browser: self.usage.close(); self.openBrowser()
            case .desktop: self.usage.close(); self.openDesktop()
            case .cli: self.usage.close(); self.openCLI()
            case .start: self.startService()
            case .stop: self.stopService()
            case .log: self.usage.close(); self.openLog()
            case .help: self.usage.close(); self.openHelp()
            case .quit: self.quitMenu()
            }
        }
        refresh()
        if CommandLine.arguments.contains("--usage") {
            DispatchQueue.main.async { self.openUsage() }
        }
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.refresh() }
    }

    private func refresh() {
        guard !busy else { return }
        let path = stateRoot.appendingPathComponent("status.json")
        let value = (try? Data(contentsOf: path)).flatMap {
            try? JSONSerialization.jsonObject(with: $0) as? [String: Any]
        }
        let age = Date().timeIntervalSince1970 - (value?["updated_at"] as? Double ?? 0)
        let state = value?["state"] as? String
        let expected = value?["expected_ip"] as? String
        let ready = state == "ready" && age >= 0 && age < 25 && expected != nil
        if ready, let expected {
            status.title = "出口已验证：\(expected)"
        } else if state == "blocked", let retry = value?["retry_at"] as? Double {
            let reason = value?["reason"] as? String ?? "检查失败"
            let seconds = Int(ceil(retry - Date().timeIntervalSince1970))
            if seconds < -30 {
                status.title = "状态未更新 · 请检查保护服务"
            } else {
                let next = seconds > 0 ? "\(seconds) 秒后自动重试" : "正在重新验证"
                status.title = "已阻断：\(reason) · \(next)"
            }
        } else if state == "checking" && age < 25 {
            status.title = "正在验证出口 · 暂不放行"
        } else if state == "stopped" {
            status.title = "保护服务已停止 · 可手动启动"
        } else {
            status.title = "状态未更新 · 请勿视为已保护"
        }
        if ready, let ip = value?["payment_ip"] as? String {
            payment.title = "Stripe / Link 指定出口：\(ip)"
        } else {
            payment.title = "支付线路未就绪"
        }
        item.button?.title = ready ? " 神盾局 ✓" : " 神盾局 !"
        item.button?.toolTip = status.title
        usage.update(status.title, ready: ready, busy: false)
    }

    private func invoke(_ command: String, wait: Bool = true) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = [sourceRoot + "/guard.py", command]
        let logURL = stateRoot.appendingPathComponent("launcher.log")
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil,
                                          attributes: [.posixPermissions: 0o600])
        }
        let handle = try FileHandle(forWritingTo: logURL)
        try handle.seekToEnd()
        process.standardOutput = handle
        process.standardError = handle
        try process.run()
        if wait { process.waitUntilExit() }
        return wait ? process.terminationStatus : 0
    }

    private func perform(_ command: String?, start: Bool) {
        guard !busy else { return }
        busy = true
        status.title = "正在检查防火墙与固定出口…"
        usage.update(status.title, ready: false, busy: true)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var failed = false
            do {
                if start { failed = try invoke("start") != 0 }
                if !failed, let command { failed = try invoke(command, wait: command == "stop") != 0 }
            } catch { failed = true }
            DispatchQueue.main.async { [self] in
                busy = false
                refresh()
                if failed {
                    let alert = NSAlert()
                    alert.messageText = "保护尚未就绪，已拒绝继续"
                    alert.informativeText = "请查看运行日志。不要通过放宽防火墙规则恢复 Claude 联网。"
                    alert.runModal()
                }
            }
        }
    }

    private func showMenu() {
        guard let button = item.button else { return }
        // Attach only while tracking so AppKit handles the screen edge and the next left-click stays ours.
        item.menu = menu
        defer { item.menu = nil }
        button.performClick(nil)
    }

    @objc private func togglePanel() {
        if NSApp.currentEvent?.type == .rightMouseUp || NSApp.currentEvent?.modifierFlags.contains(.control) == true {
            usage.close()
            showMenu()
        } else if usage.visible {
            usage.close()
        } else { openUsage() }
    }

    @objc private func openUsage() {
        refresh()
        if let button = item.button { usage.show(button) }
    }
    @objc private func openBrowser() { perform("browser", start: true) }
    @objc private func openDesktop() { perform("desktop", start: true) }
    @objc private func startService() { perform(nil, start: true) }
    @objc private func stopService() { perform("stop", start: false) }
    @objc private func openHelp() { NSWorkspace.shared.open(URL(fileURLWithPath: sourceRoot + "/README.md")) }
    @objc private func openLog() { NSWorkspace.shared.open(stateRoot.appendingPathComponent("service.log")) }
    @objc private func quitMenu() { NSApp.terminate(nil) }
    @objc private func openCLI() {
        let panel = NSOpenPanel()
        panel.title = "选择 Claude Code 工作的项目目录"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let directory = panel.url else { return }
        let quote: (String) -> String = { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let script = "#!/bin/sh\ncd " + quote(directory.path) + " || exit 1\n"
            + "/usr/bin/python3 " + quote(sourceRoot + "/guard.py") + " start || exit 1\n"
            + "exec " + quote(sourceRoot + "/claude-safe") + "\n"
        let file = stateRoot.appendingPathComponent("Claude Safe CLI.command")
        do {
            try script.write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
            NSWorkspace.shared.open(file)
        } catch {
            let alert = NSAlert()
            alert.messageText = "无法创建命令行入口"
            alert.runModal()
        }
    }
}

@main
struct GuardMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = GuardApp()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}
