import AppKit
import SwiftUI

private struct Report: Decodable {
    struct Day: Decodable, Identifiable {
        let date: String
        let count: Int
        let tokens: [Int]
        var id: String { date }
        var total: Int { tokens.reduce(0, +) }
    }
    let hourly: [Int]
    let days: [Day]
    let skipped: Int
    let updated: Double
}

private let coral = Color(red: 0.91, green: 0.48, blue: 0.32)
private let mint = Color(red: 0.14, green: 0.68, blue: 0.55)
private func number(_ n: Int) -> String { n.formatted(.number.locale(Locale(identifier: "en_US"))) }
private func stamp(_ value: Double) -> String {
    let fmt = DateFormatter()
    fmt.dateFormat = "HH:mm:ss"
    return fmt.string(from: Date(timeIntervalSince1970: value))
}

private final class UsageStore: ObservableObject {
    @Published var status = "正在读取状态…"
    @Published var ready = false
    @Published var busy = false
    @Published var report: Report?
    @Published var loading = false
    @Published var failed = false
    func refresh() {
        guard !loading else { return }
        loading = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let p = Process(), pipe = Pipe()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            p.arguments = ["-B", sourceRoot + "/usage.py"]
            p.standardOutput = pipe
            p.standardError = FileHandle.nullDevice
            var result: Report?
            do {
                try p.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                if p.terminationStatus == 0 {
                    let decoded = try JSONDecoder().decode(Report.self, from: data)
                    if decoded.hourly.count == 24 && decoded.days.count == 30 && decoded.days.allSatisfy({ $0.tokens.count == 4 }) { result = decoded }
                }
            } catch { result = nil }
            let snapshot = result
            DispatchQueue.main.async {
                self?.loading = false
                self?.failed = snapshot == nil
                self?.report = snapshot
            }
        }
    }
}

enum PanelAction { case browser, desktop, cli, start, stop, help, log, quit }

private struct UsageView: View {
    @ObservedObject var store: UsageStore
    let action: (PanelAction) -> Void
    @State private var period = 1
    @State private var hover: Int?
    @Environment(\.colorScheme) private var scheme
    private var accent: Color { scheme == .dark ? coral : Color(red: 0.75, green: 0.31, blue: 0.16) }
    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            HStack(spacing: 9) {
                Image(systemName: store.ready ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.title2).foregroundStyle(store.ready ? mint : accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("神盾局").font(.headline)
                    Text(store.status).font(.caption).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button(action: store.refresh) { Image(systemName: "arrow.clockwise").frame(width: 24, height: 26) }
                    .disabled(store.loading).help("刷新本机用量")
                Menu {
                    Button { action(.start) } label: { Label("启动保护服务", systemImage: "play.circle") }
                        .disabled(store.ready || store.busy)
                    Button { action(.stop) } label: { Label("停止代理（继续阻断 Claude）", systemImage: "stop.circle") }
                        .disabled(store.busy)
                    Divider()
                    Button { action(.log) } label: { Label("查看运行日志", systemImage: "doc.text") }
                    Button { action(.help) } label: { Label("使用说明与保护边界", systemImage: "questionmark.circle") }
                    Divider()
                    Button("退出菜单栏（后台保护继续）") { action(.quit) }
                } label: {
                    Image(systemName: "ellipsis.circle").frame(width: 26, height: 26).contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                .accessibilityLabel("更多操作").help("保护服务、日志与更多操作")
            }.buttonStyle(.plain).font(.system(size: 15))
            Divider()
            HStack(spacing: 3) {
                ForEach([1, 7, 30], id: \.self) { span in
                    Button {
                        hover = nil
                        period = span
                    } label: {
                        Text(span == 1 ? "今天" : "近 \(span) 天")
                            .font(.system(size: 12, weight: period == span ? .semibold : .regular))
                            .foregroundStyle(period == span ? Color.primary : Color.secondary)
                            .frame(maxWidth: .infinity).frame(height: 25)
                            .background(period == span ? Color(nsColor: .controlBackgroundColor) : .clear,
                                        in: RoundedRectangle(cornerRadius: 7))
                            .contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityAddTraits(period == span ? .isSelected : [])
                }
            }.padding(3).background(Color.secondary.opacity(0.13), in: RoundedRectangle(cornerRadius: 10))
            if let r = store.report {
                metrics(r)
                chart(r)
                breakdown(r)
                HStack {
                    Text(r.skipped == 0 ? "本机 Claude Code" : "未读取 \(r.skipped) 条记录或文件")
                        .help("仅含本机保留的 Claude Code 记录和子代理，不含网页和桌面聊天。")
                    Spacer()
                    Text("更新于 " + stamp(r.updated)).monospacedDigit()
                }.font(.caption).foregroundStyle(.secondary)
            } else {
                VStack {
                    if store.failed { Text("无法读取本机记录，请点击刷新重试。") }
                    else { ProgressView().controlSize(.small) }
                }.frame(maxWidth: .infinity).frame(height: 340)
            }
            Divider()
            HStack(spacing: 10) {
                shortcut("专用网页", "safari", .browser)
                shortcut("桌面端", "macwindow", .desktop)
                shortcut("CLI", "terminal", .cli)
            }.disabled(store.busy)
        }.padding(18).frame(width: 366)
    }

    private func shortcut(_ label: String, _ icon: String, _ command: PanelAction) -> some View {
        Button { action(command) } label: {
            Label(label, systemImage: icon).font(.system(size: 12, weight: .medium)).frame(maxWidth: .infinity).padding(.vertical, 4)
        }.buttonStyle(.bordered)
    }

    private func values(_ r: Report) -> [Int] {
        (0..<4).map { i in r.days.suffix(period).reduce(0) { $0 + $1.tokens[i] } }
    }

    private func metrics(_ r: Report) -> some View {
        let v = values(r), input = v[0]+v[2]+v[3]
        let ratio = Double(v[2]) / Double(max(1,input))
        let count = r.days.suffix(period).reduce(0) { $0+$1.count }
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Token 总量").fontWeight(.medium).foregroundStyle(.secondary)
                Text(count == 0 ? "暂无记录" : number(v.reduce(0,+)))
                    .font(.system(size: 30, weight: .semibold, design: .rounded)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.58).layoutPriority(1)
                Text("\(number(count)) 条回复 · 含缓存读写").font(.caption).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            ZStack {
                Circle().stroke(Color.secondary.opacity(0.13), lineWidth: 6)
                Circle().trim(from: 0, to: ratio).stroke(AngularGradient(colors: [mint.opacity(0.65), mint], center: .center), style: StrokeStyle(lineWidth: 6,lineCap: .round)).rotationEffect(.degrees(-90))
                VStack(spacing: 1) {
                    Text(input > 0 ? String(format: "%.1f%%",ratio*100) : "—").font(.system(size: 15, weight: .semibold, design: .rounded))
                    Text("缓存命中").font(.system(size: 9)).foregroundStyle(.secondary)
                }
            }.frame(width: 73,height: 73).fixedSize().padding(.trailing, 4).help("缓存读取 ÷（普通输入 + 缓存读取 + 缓存写入）")
        }
    }

    private func chart(_ report: Report) -> some View {
        let days = Array(report.days.suffix(period))
        let data = period == 1 ? report.hourly : days.map(\.total)
        let peak = max(1,data.max() ?? 0)
        let cursor = hover.flatMap { data.indices.contains($0) ? $0 : nil }
        let labels = period == 1 ? ["00:00", "06:00", "12:00", "18:00", "24:00"] : days.enumerated().compactMap { i,d in
            period == 7 || [0,7,14,21,29].contains(i) ? String(d.date.suffix(5)).replacingOccurrences(of:"-",with:"/") : nil
        }
        return VStack(spacing: 7) {
            HStack {
                Text(period == 1 ? "每小时用量" : "每日用量").fontWeight(.medium)
                Spacer()
                if let i = cursor {
                    let date = period == 1 ? String(format:"%02d:00",i) : String(days[i].date.suffix(5))
                    Text(date + "  ·  " + number(data[i])).monospacedDigit()
                } else { Text("峰值  " + number(data.max() ?? 0)).foregroundStyle(.secondary) }
            }.font(.caption)
            GeometryReader { geo in
                let step = geo.size.width / Double(data.count)
                ZStack(alignment: .bottomLeading) {
                    ForEach(0..<3, id: \.self) { n in
                        Rectangle().fill(Color.secondary.opacity(0.13)).frame(height: 1).offset(y: -CGFloat(n)*30)
                    }
                    HStack(alignment: .bottom, spacing: 0) {
                        ForEach(data.indices, id: \.self) { i in
                            let height = 60 * Double(data[i]) / Double(peak)
                            RoundedRectangle(cornerRadius: 3).fill(LinearGradient(colors: [coral,coral.opacity(0.62)],startPoint: .top,endPoint: .bottom))
                                .frame(width: step * 0.72, height: data[i] == 0 ? 0 : max(3,height))
                                .opacity(cursor == nil || cursor == i ? 1 : 0.36).frame(width: step)
                        }
                    }
                }.frame(width: geo.size.width,height: 62,alignment: .bottomLeading).contentShape(Rectangle())
                    .onContinuousHover { phase in
                        if case .active(let pt) = phase { hover = Int(pt.x/max(1,step)) } else { hover = nil }
                    }
            }.frame(height: 62)
            HStack(spacing: 0) {
                ForEach(labels.indices,id: \.self) { i in
                    if i > 0 { Spacer(minLength: 0) }
                    Text(labels[i]).font(.system(size: 10)).monospacedDigit().foregroundStyle(.secondary)
                }
            }
        }
    }

    private func breakdown(_ report: Report) -> some View {
        let v = values(report)
        return Grid(alignment: .leading,horizontalSpacing: 16,verticalSpacing: 10) {
            GridRow { entry("普通输入", "arrow.down.left", v[0], accent); entry("模型输出", "arrow.up.right", v[1], accent) }
            Divider().gridCellUnsizedAxes(.horizontal)
            GridRow { entry("缓存读取", "square.stack.3d.up", v[2], mint); entry("缓存写入", "square.and.pencil", v[3], mint) }
        }.padding(12).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12))
    }

    private func entry(_ name: String,_ icon: String,_ amount: Int,_ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) { Image(systemName:icon).foregroundStyle(color); Text(name).foregroundStyle(.secondary) }.font(.caption)
            Text(number(amount)).font(.system(size: 16,weight: .medium,design: .rounded)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.65)
        }.frame(maxWidth:.infinity, alignment:.leading)
    }
}

final class UsagePanel: NSObject, NSPopoverDelegate {
    private let store = UsageStore()
    private let popover = NSPopover()
    private var timer: Timer?
    var action: ((PanelAction) -> Void)?
    var visible: Bool { popover.isShown }
    override init() {
        super.init()
        popover.delegate = self
        popover.behavior = .transient
        let host = NSHostingController(rootView: UsageView(store: store) { [weak self] in self?.action?($0) })
        host.sizingOptions = [.preferredContentSize, .intrinsicContentSize]
        popover.contentViewController = host
    }
    func update(_ status: String, ready: Bool, busy: Bool) {
        store.status = status
        store.ready = ready
        store.busy = busy
    }
    func show(_ button: NSStatusBarButton) {
        store.refresh()
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in self?.store.refresh() }
    }
    func close() { popover.performClose(nil) }
    func popoverDidClose(_ notification: Notification) { timer?.invalidate(); timer = nil }
}
