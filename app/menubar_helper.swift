import Cocoa

let args = CommandLine.arguments
let iconPath = args.count > 1 ? args[1] : ""
let signalPath = args.count > 2 ? args[2] : ""
let parentPid: pid_t = args.count > 3 ? (pid_t(args[3]) ?? 0) : 0

final class AppDelegate: NSObject, NSApplicationDelegate {
    var statusItem: NSStatusItem!
    var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            if !iconPath.isEmpty, let img = NSImage(contentsOfFile: iconPath) {
                img.size = NSSize(width: 22, height: 22)
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "◈"
                button.font = NSFont.systemFont(ofSize: 18, weight: .bold)
            }
            button.action = #selector(clicked)
            button.target = self
            button.toolTip = "ProtonVPNeasy — 点击显示主界面"
        }
        // 主程序退出后自动结束，避免菜单栏残留一个点不动的图标
        if parentPid > 0 {
            timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
                if kill(parentPid, 0) != 0 {
                    NSApp.terminate(nil)
                }
            }
        }
    }

    @objc func clicked() {
        if !signalPath.isEmpty {
            try? "show".write(toFile: signalPath, atomically: true, encoding: .utf8)
        }
        if parentPid > 0, let app = NSRunningApplication(processIdentifier: parentPid) {
            app.activate(options: [.activateAllWindows])
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
