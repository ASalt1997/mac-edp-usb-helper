import AppKit
import Foundation
import SwiftUI

// MARK: - Helper Daemon Launcher Mode (--helper)

func runAsRootHelper() -> Never {
    guard geteuid() == 0 else {
        fputs("EdpUsbApp --helper must run as root.\n", stderr)
        exit(1)
    }
    guard let resURL = Bundle.main.resourceURL else {
        fputs("Missing Resources directory.\n", stderr)
        exit(1)
    }
    let scriptPath = resURL.appendingPathComponent("backend/helper_daemon.py").path
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    proc.arguments = [scriptPath]
    var env = ProcessInfo.processInfo.environment
    env["PYTHONUNBUFFERED"] = "1"
    proc.environment = env

    let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
    signal(SIGTERM, SIG_IGN)
    termSource.setEventHandler {
        if proc.isRunning {
            proc.terminate()
        }
    }
    termSource.resume()

    do {
        try proc.run()
        proc.waitUntilExit()
        exit(proc.terminationStatus)
    } catch {
        fputs("Failed to start helper_daemon.py: \(error)\n", stderr)
        exit(1)
    }
}

// MARK: - Models

struct SessionInfo: Codable, Equatable {
    let identity: String
    let disk: String
    let label: String
    let size: Int64
    let total: Int64
    let filesystem: String
    let readonly: Bool
    let url: String?
    let ntfs_mount: String?
}

struct DiskEntry: Codable, Identifiable, Equatable {
    var id: String { identity }
    let identity: String
    let disk: String
    let label: String
    let total: Int64
    let exchange_size: Int64
    let version: String
    let cipher: String
    let unlocked: Bool
    let session: SessionInfo?
    let mount_path: String?
    let shadow_bytes: Int64?
}

struct UnsupportedEntry: Codable, Identifiable, Equatable {
    var id: String { disk + reason }
    let disk: String
    let label: String
    let reason: String
}

struct StatusResponse: Codable {
    let ok: Bool
    let error: String?
    let daemon_missing: Bool?
    let fda_missing: Bool?
    let external_count: Int?
    let disks: [DiskEntry]?
    let unsupported: [UnsupportedEntry]?
}

struct ActionResponse: Codable {
    let ok: Bool
    let error: String?
    let mount_path: String?
    let recovered: Bool?
    let repaired: Bool?
    let result: SaveResult?
    let ejected: Bool?
}

struct SaveResult: Codable {
    let changed: Int64
    let disk: String
    let ejected: Bool
}

// MARK: - Backend Bridge

enum BackendClient {
    static var clientScriptPath: String {
        Bundle.main.resourceURL!.appendingPathComponent("backend/client_ops.py").path
    }

    static func callRaw(_ payload: [String: Any]) -> Data {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = [clientScriptPath]

        let inPipe = Pipe()
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
            if let data = try? JSONSerialization.data(withJSONObject: payload) {
                inPipe.fileHandleForWriting.write(data)
            }
            inPipe.fileHandleForWriting.closeFile()
            let output = outPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            if output.isEmpty {
                let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "未知错误"
                let fallback = ["ok": false, "error": errText.trimmingCharacters(in: .whitespacesAndNewlines)] as [String: Any]
                return (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data()
            }
            return output
        } catch {
            let fallback = ["ok": false, "error": error.localizedDescription] as [String: Any]
            return (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data()
        }
    }

    static func status() async -> StatusResponse {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let data = callRaw(["cmd": "status"])
                let decoded = (try? JSONDecoder().decode(StatusResponse.self, from: data))
                    ?? StatusResponse(ok: false, error: "解析服务状态失败", daemon_missing: false, fda_missing: false, external_count: 0, disks: [], unsupported: [])
                cont.resume(returning: decoded)
            }
        }
    }

    static func action(_ payload: [String: Any]) async -> ActionResponse {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let data = callRaw(payload)
                let decoded = (try? JSONDecoder().decode(ActionResponse.self, from: data))
                    ?? ActionResponse(ok: false, error: "解析操作结果失败", mount_path: nil, recovered: nil, repaired: nil, result: nil, ejected: nil)
                cont.resume(returning: decoded)
            }
        }
    }
}

// MARK: - ViewModel

@MainActor
final class AppViewModel: ObservableObject {
    @Published var disks: [DiskEntry] = []
    @Published var unsupported: [UnsupportedEntry] = []
    @Published var selectedIdentity: String?
    @Published var externalCount: Int = 0
    @Published var daemonMissing: Bool = false
    @Published var fdaMissing: Bool = false

    @Published var password: String = ""
    @Published var readOnlyMode: Bool = false
    @Published var autoEject: Bool = true

    @Published var isBusy: Bool = false
    @Published var busyText: String = ""
    @Published var errorMessage: String?
    @Published var infoMessage: String?
    @Published var offerReadOnlyFallback: Bool = false
    @Published var offerNtfsRepair: Bool = false
    @Published var offerFuseSettings: Bool = false
    @Published var diagnosticPayload: String?
    @Published var showDiscardConfirm: Bool = false
    @Published var showNtfsRepairConfirm: Bool = false

    private var timer: Timer?

    var selectedDisk: DiskEntry? {
        if let id = selectedIdentity, let match = disks.first(where: { $0.identity == id }) {
            return match
        }
        return disks.first
    }

    func start() {
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 4.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, !self.isBusy else { return }
                await self.refreshSilent()
            }
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    func refresh() {
        errorMessage = nil
        offerReadOnlyFallback = false
        offerNtfsRepair = false
        offerFuseSettings = false
        diagnosticPayload = nil
        Task {
            await refreshSilent()
        }
    }

    func refreshSilent() async {
        let res = await BackendClient.status()
        if !res.ok {
            daemonMissing = res.daemon_missing ?? false
            fdaMissing = false
            if daemonMissing {
                disks = []
                unsupported = []
            } else if let err = res.error, !err.isEmpty {
                errorMessage = err
            }
            return
        }
        daemonMissing = false
        fdaMissing = res.fda_missing ?? false
        externalCount = res.external_count ?? 0
        disks = res.disks ?? []
        unsupported = res.unsupported ?? []
        if let sel = selectedIdentity, !disks.contains(where: { $0.identity == sel }) {
            selectedIdentity = disks.first?.identity
        } else if selectedIdentity == nil {
            selectedIdentity = disks.first?.identity
        }
    }

    func unlock(forceReadOnly: Bool? = nil) {
        guard let disk = selectedDisk else { return }
        let pw = password
        guard !pw.isEmpty else {
            errorMessage = "请输入 U 盘交换区密码。"
            return
        }
        let ro = forceReadOnly ?? readOnlyMode
        isBusy = true
        busyText = ro ? "正在以只读模式解锁交换区..." : "正在验证密码并挂载可读写交换区..."
        errorMessage = nil
        infoMessage = nil
        offerReadOnlyFallback = false
        offerNtfsRepair = false
        offerFuseSettings = false
        diagnosticPayload = nil

        Task {
            let res = await BackendClient.action([
                "cmd": "unlock",
                "identity": disk.identity,
                "password": pw,
                "readonly": ro,
            ])
            isBusy = false
            busyText = ""
            if res.ok {
                password = ""
                let mp = res.mount_path ?? "访达"
                var msg = ro
                    ? "已以只读模式打开交换区（\(mp)），可查看和复制文件到电脑。"
                    : "交换区已打开（\(mp)），可直接新增、修改和删除文件。完成后请点「保存并安全退出」。"
                if res.recovered == true {
                    msg = "已自动恢复上次未完成的保存记录。" + msg
                }
                infoMessage = msg
                await refreshSilent()
            } else {
                let rawErr = res.error ?? "解锁失败"
                if rawErr.hasPrefix("NTFS_DIRTY:") {
                    errorMessage = String(rawErr.dropFirst("NTFS_DIRTY:".count))
                    offerReadOnlyFallback = true
                    offerNtfsRepair = true
                } else if rawErr.hasPrefix("NTFS_FUSE_NEEDED:") {
                    errorMessage = String(rawErr.dropFirst("NTFS_FUSE_NEEDED:".count))
                    offerReadOnlyFallback = true
                    offerFuseSettings = true
                } else if rawErr.hasPrefix("DIAG:") {
                    let body = String(rawErr.dropFirst("DIAG:".count))
                    if let nl = body.firstIndex(of: "\n") {
                        diagnosticPayload = String(body[..<nl])
                        errorMessage = String(body[body.index(after: nl)...])
                    } else {
                        diagnosticPayload = body
                        errorMessage = "无法识别交换区文件系统，请复制诊断信息发给开发者。"
                    }
                } else {
                    errorMessage = rawErr
                }
            }
        }
    }

    func repairNtfs() {
        guard let disk = selectedDisk else { return }
        let pw = password
        guard !pw.isEmpty else {
            errorMessage = "请输入 U 盘交换区密码后再执行安全检测与修复。"
            return
        }
        isBusy = true
        busyText = "正在本地试修 NTFS 并进行全盘一致性校验，请勿拔出 U 盘..."
        errorMessage = nil
        infoMessage = nil
        offerNtfsRepair = false
        offerFuseSettings = false
        diagnosticPayload = nil

        Task {
            let res = await BackendClient.action([
                "cmd": "repair_ntfs",
                "identity": disk.identity,
                "password": pw,
                "open_after": true,
            ])
            isBusy = false
            busyText = ""
            if res.ok {
                let changed = res.result?.changed ?? 0
                let sizeStr: String
                if changed == 0 {
                    sizeStr = "0 KB（无需写回）"
                } else if Double(changed) / 1048576.0 >= 0.1 {
                    sizeStr = String(format: "%.2f MB", Double(changed) / 1048576.0)
                } else {
                    sizeStr = "\(max(1, (changed + 1023) / 1024)) KB"
                }
                offerReadOnlyFallback = false
                if let mp = res.mount_path, !mp.isEmpty {
                    password = ""
                    readOnlyMode = false
                    infoMessage = "NTFS 交换区已安全修复并通过全盘复检（写回 \(sizeStr)），现已以读写模式打开（\(mp)）。"
                } else {
                    infoMessage = "NTFS 交换区已安全修复并通过全盘复检（写回 \(sizeStr)）。"
                    if let rawErr = res.error, !rawErr.isEmpty {
                        if rawErr.hasPrefix("NTFS_FUSE_NEEDED:") {
                            errorMessage = String(rawErr.dropFirst("NTFS_FUSE_NEEDED:".count))
                            offerFuseSettings = true
                            offerReadOnlyFallback = true
                        } else {
                            errorMessage = rawErr
                        }
                    }
                }
                await refreshSilent()
            } else {
                errorMessage = res.error ?? "NTFS 检测与修复未完成，U 盘数据未被改动。"
                offerReadOnlyFallback = true
            }
        }
    }

    func saveAndClose() {
        guard let disk = selectedDisk else { return }
        isBusy = true
        busyText = "正在校验文件系统并加密写回 U 盘，请勿拔出..."
        errorMessage = nil
        infoMessage = nil

        Task {
            let res = await BackendClient.action([
                "cmd": "save",
                "identity": disk.identity,
                "eject": autoEject,
            ])
            isBusy = false
            busyText = ""
            if res.ok {
                if let r = res.result {
                    if r.changed == 0 {
                        infoMessage = r.ejected
                            ? "未检测到文件改动，已安全关闭并推出 U 盘，现在可以拔出。"
                            : "未检测到文件改动，已安全关闭交换区。"
                    } else {
                        let mb = Double(r.changed) / 1048576.0
                        let sizeStr = mb >= 0.1 ? String(format: "%.2f MB", mb) : "\(r.changed / 1024) KB"
                        infoMessage = r.ejected
                            ? "已将更改（\(sizeStr)）加密保存到 U 盘并安全推出，现在可以放心拔出 U 盘！"
                            : "已将更改（\(sizeStr)）加密保存到 U 盘并关闭交换区。"
                    }
                } else {
                    infoMessage = "已安全关闭并推出交换区。"
                }
                await refreshSilent()
            } else {
                errorMessage = res.error ?? "保存失败，请保持 U 盘连接并关闭正在使用的文档后重试。"
            }
        }
    }

    func closeWithoutSaving(eject: Bool) {
        guard let disk = selectedDisk else { return }
        isBusy = true
        busyText = "正在关闭交换区..."
        errorMessage = nil
        infoMessage = nil

        Task {
            let res = await BackendClient.action([
                "cmd": "close",
                "identity": disk.identity,
                "eject": eject,
            ])
            isBusy = false
            busyText = ""
            if res.ok {
                infoMessage = (res.ejected == true)
                    ? "交换区已安全关闭，U 盘已推出，现在可以拔出。"
                    : "交换区已安全关闭。"
                await refreshSilent()
            } else {
                errorMessage = res.error ?? "关闭失败，请确认访达中没有正在占用的文件。"
            }
        }
    }

    func openInFinder() {
        guard let mp = selectedDisk?.mount_path else { return }
        Task {
            _ = await BackendClient.action(["cmd": "open_finder", "path": mp])
        }
    }

    func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    func openLoginItemsSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    func repairDaemon() {
        let appPath = Bundle.main.bundlePath
        if appPath != "/Applications/打标U盘助手.app" {
            errorMessage = "请先将「打标U盘助手.app」拖入「应用程序（/Applications）」文件夹，再从应用程序中打开并点击安装后台服务。"
            return
        }
        isBusy = true
        busyText = "正在请求管理员权限安装并启动后台安全服务..."
        errorMessage = nil
        let uid = getuid()
        let gid = getgid()
        let home = NSHomeDirectory()
        let shadowsDir = "\(home)/Library/Application Support/EdpUsbApp/sessions"

        DispatchQueue.global(qos: .userInitiated).async {
            let installScript = """
            set -e
            APP='/Applications/打标U盘助手.app'
            STATE='/Library/Application Support/EdpUsbApp'
            PLIST='/Library/LaunchDaemons/com.edpusb.helper.plist'
            /bin/launchctl bootout system/com.edpusb.helper 2>/dev/null || true
            for _ in 1 2 3 4 5 6 7 8 9 10; do
                /bin/launchctl print system/com.edpusb.helper >/dev/null 2>&1 || break
                sleep 0.2
            done
            /usr/sbin/chown -R root:wheel "$APP"
            /bin/chmod -R go-w "$APP"
            /bin/chmod 755 "$APP/Contents/MacOS/EdpUsbApp" "$APP/Contents/Resources/ntfs-bin/"*
            /bin/mkdir -p "$STATE/journals"
            /bin/chmod 755 "$STATE"
            /bin/chmod 700 "$STATE/journals"
            /bin/cat > "$STATE/config.json" <<'JSON'
            {"uid": \(uid), "gid": \(gid), "shadows_dir": "\(shadowsDir)"}
            JSON
            /bin/chmod 644 "$STATE/config.json"
            /usr/sbin/chown -R root:wheel "$STATE"
            /bin/cat > "$PLIST" <<'EOF'
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>Label</key>
                <string>com.edpusb.helper</string>
                <key>ProgramArguments</key>
                <array>
                    <string>/Applications/打标U盘助手.app/Contents/MacOS/EdpUsbApp</string>
                    <string>--helper</string>
                </array>
                <key>RunAtLoad</key>
                <true/>
                <key>KeepAlive</key>
                <true/>
                <key>StandardOutPath</key>
                <string>/Library/Application Support/EdpUsbApp/helper.out.log</string>
                <key>StandardErrorPath</key>
                <string>/Library/Application Support/EdpUsbApp/helper.err.log</string>
            </dict>
            </plist>
            EOF
            /usr/sbin/chown root:wheel "$PLIST"
            /bin/chmod 644 "$PLIST"
            /bin/launchctl enable system/com.edpusb.helper 2>/dev/null || true
            /bin/launchctl bootstrap system "$PLIST" || { sleep 1; /bin/launchctl bootstrap system "$PLIST"; }
            /bin/launchctl kickstart -k system/com.edpusb.helper 2>/dev/null || true
            """
            let escaped = installScript
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let appleScript = "do shell script \"\(escaped)\" with administrator privileges with prompt \"需要输入您的 Mac 开机密码，完成「打标U盘助手」后台服务的一次性安装：\""
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", appleScript]
            let errPipe = Pipe()
            proc.standardError = errPipe
            try? proc.run()
            proc.waitUntilExit()
            let ok = proc.terminationStatus == 0
            let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            DispatchQueue.main.async {
                self.isBusy = false
                self.busyText = ""
                if ok {
                    self.infoMessage = "后台安全服务已安装并启动。"
                    self.refresh()
                } else {
                    self.errorMessage = "安装后台服务未完成：\(errStr.trimmingCharacters(in: .whitespacesAndNewlines))"
                }
            }
        }
    }
}

// MARK: - SwiftUI Views

struct ContentView: View {
    @StateObject private var vm = AppViewModel()

    var body: some View {
        VStack(spacing: 0) {
            headerView
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if vm.daemonMissing {
                        daemonBanner
                    }
                    if vm.fdaMissing {
                        fdaBanner
                    }
                    if let info = vm.infoMessage {
                        messageBanner(text: info, isError: false)
                    }
                    if let err = vm.errorMessage {
                        errorBanner(text: err)
                    }
                    if vm.disks.isEmpty && !vm.daemonMissing && !vm.fdaMissing {
                        emptyStateView
                    } else if !vm.disks.isEmpty {
                        diskListSection
                        if let disk = vm.selectedDisk {
                            actionCard(for: disk)
                        }
                    }
                    if !vm.unsupported.isEmpty {
                        unsupportedSection
                    }
                }
                .padding(18)
            }
            Divider()
            footerView
        }
        .frame(width: 580, height: 540)
        .onAppear { vm.start() }
        .onDisappear { vm.stop() }
        .alert("确认不保存直接关闭？", isPresented: $vm.showDiscardConfirm) {
            Button("取消", role: .cancel) {}
            Button("放弃更改并关闭", role: .destructive) {
                vm.closeWithoutSaving(eject: vm.autoEject)
            }
        } message: {
            Text("你在交换区中所做的新增、修改或删除将不会被写回 U 盘。如需保留修改，请点「保存并安全退出」。")
        }
        .alert("确认检测并安全修复 NTFS 标记？", isPresented: $vm.showNtfsRepairConfirm) {
            Button("取消", role: .cancel) {}
            Button("开始安全检测并修复") {
                vm.repairNtfs()
            }
        } message: {
            Text("应用会先在本地临时镜像层试跑 ntfsfix 清除脏标记，并对整盘文件表（MFT）和分配位图做全量一致性校验；若发现真实结构损坏会立即中止且绝不改写 U 盘，仅在 100% 通过校验后才会以断电保护日志写回变更扇区。")
        }
    }

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.2"
    }

    private var headerView: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 40, height: 40)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("打标U盘助手")
                        .font(.system(size: 17, weight: .semibold))
                    Text("v\(appVersion)")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14))
                        .cornerRadius(4)
                }
                Text("支持加密交换区打开、读写与校验保存 · 仅访问外置 USB 设备")
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
            }
            Spacer()
            Button {
                vm.refresh()
            } label: {
                Label("刷新", systemImage: "arrow.clockwise")
            }
            .disabled(vm.isBusy)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(Color(NSColor.windowBackgroundColor))
    }

    private var daemonBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("后台安全服务尚未运行", systemImage: "exclamationmark.triangle.fill")
                .font(.headline)
                .foregroundColor(.orange)
            Text("打标 U 盘需要后台服务以只读/安全校验方式访问外置 USB 原始块设备。点击下方按钮启动一次即可，重启电脑后会自动运行。")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("一键安装并启动后台服务") { vm.repairDaemon() }
                .buttonStyle(.borderedProminent)
                .disabled(vm.isBusy)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.10))
        .cornerRadius(10)
    }

    private var fdaBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("需要一次性开启「完全磁盘访问权限」", systemImage: "lock.shield.fill")
                .font(.headline)
                .foregroundColor(.orange)
            Text("macOS 安全机制要求授权后才能读取外置加密 U 盘的隐藏分区。\n请在弹出的系统设置中，找到并打开「打标U盘助手」右侧开关（若列表中没有，点左下角 + 号从「应用程序」中选择「打标U盘助手」），开启后点「我已开启」。")
                .font(.callout)
                .foregroundColor(.secondary)
            HStack(spacing: 10) {
                Button("打开系统设置") { vm.openFullDiskAccessSettings() }
                    .buttonStyle(.borderedProminent)
                Button("我已开启，重新检测") { vm.refresh() }
                    .buttonStyle(.bordered)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.10))
        .cornerRadius(10)
    }

    private func messageBanner(text: String, isError: Bool) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: isError ? "xmark.circle.fill" : "checkmark.circle.fill")
                .foregroundColor(isError ? .red : .green)
            Text(text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(12)
        .background((isError ? Color.red : Color.green).opacity(0.10))
        .cornerRadius(8)
    }

    private func errorBanner(text: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "xmark.circle.fill")
                    .foregroundColor(.red)
                Text(text)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            if vm.offerNtfsRepair || vm.offerReadOnlyFallback || vm.offerFuseSettings || vm.diagnosticPayload != nil {
                HStack(spacing: 10) {
                    if vm.offerNtfsRepair {
                        Button("检测并修复 NTFS") {
                            vm.showNtfsRepairConfirm = true
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(vm.isBusy)
                    }
                    if vm.offerReadOnlyFallback {
                        if vm.offerNtfsRepair {
                            Button("改用只读模式立即打开") {
                                vm.readOnlyMode = true
                                vm.unlock(forceReadOnly: true)
                            }
                            .buttonStyle(.bordered)
                            .disabled(vm.isBusy)
                        } else {
                            Button("改用只读模式立即打开") {
                                vm.readOnlyMode = true
                                vm.unlock(forceReadOnly: true)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(vm.isBusy)
                        }
                    }
                    if vm.offerFuseSettings {
                        Button("打开登录项与扩展设置") {
                            vm.openLoginItemsSettings()
                        }
                        .buttonStyle(.bordered)
                    }
                    if let diag = vm.diagnosticPayload {
                        Button("复制诊断信息") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(diag, forType: .string)
                            vm.infoMessage = "已复制安全诊断信息到剪贴板（不包含密码或任何文件内容），可直接粘贴发送。"
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
        .padding(12)
        .background(Color.red.opacity(0.10))
        .cornerRadius(8)
    }

    private var emptyStateView: some View {
        VStack(spacing: 10) {
            Image(systemName: "externaldrive.badge.questionmark")
                .font(.system(size: 36))
                .foregroundColor(.secondary)
            Text("未检测到已插入的打标 U 盘")
                .font(.headline)
            Text(vm.externalCount > 0
                 ? "当前检测到 \(vm.externalCount) 个外置 USB 设备，但未发现兼容的加密交换区标识。"
                 : "请将打标 U 盘插入电脑，等待几秒后自动识别或点击右上角「刷新」。")
                .font(.callout)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 40)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(10)
    }

    private var diskListSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("已识别的打标 U 盘")
                .font(.subheadline)
                .foregroundColor(.secondary)
            ForEach(vm.disks) { disk in
                let isSelected = vm.selectedDisk?.identity == disk.identity
                HStack(spacing: 12) {
                    Image(systemName: disk.unlocked ? "lock.open.fill" : "externaldrive.fill.badge.checkmark")
                        .font(.title2)
                        .foregroundColor(disk.unlocked ? .green : .accentColor)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(disk.label)
                            .font(.system(size: 14, weight: .semibold))
                        Text("交换区 \(formatBytes(disk.exchange_size)) · \(disk.version) \(disk.cipher)" + (disk.session != nil ? " · \(disk.session!.filesystem)" : ""))
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    statusPill(for: disk)
                }
                .padding(12)
                .background(isSelected ? Color.accentColor.opacity(0.12) : Color(NSColor.controlBackgroundColor))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(isSelected ? Color.accentColor : Color.gray.opacity(0.2), lineWidth: isSelected ? 1.5 : 1)
                )
                .cornerRadius(10)
                .contentShape(Rectangle())
                .onTapGesture {
                    vm.selectedIdentity = disk.identity
                    vm.errorMessage = nil
                }
            }
        }
    }

    private func statusPill(for disk: DiskEntry) -> some View {
        let text: String
        let color: Color
        if disk.unlocked {
            if disk.session?.readonly == true {
                text = "已打开 · 只读"
                color = .blue
            } else {
                text = "已打开 · 可读写"
                color = .green
            }
        } else {
            text = "未解锁"
            color = .secondary
        }
        return Text(text)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(color.opacity(0.15))
            .foregroundColor(color)
            .cornerRadius(6)
    }

    private func actionCard(for disk: DiskEntry) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if vm.isBusy {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text(vm.busyText)
                        .font(.callout)
                }
                .padding(.vertical, 8)
            } else if disk.unlocked, let session = disk.session {
                unlockedCard(disk: disk, session: session)
            } else {
                lockedCard(disk: disk)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(10)
    }

    private func lockedCard(disk: DiskEntry) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("输入 U 盘交换区密码")
                .font(.headline)

            SecureField("请输入这块 U 盘的交换区密码（非 Mac 开机密码）", text: $vm.password)
                .textFieldStyle(.roundedBorder)
                .onSubmit { vm.unlock() }

            HStack {
                Text("打开方式：")
                    .font(.callout)
                    .foregroundColor(.secondary)
                Picker("", selection: $vm.readOnlyMode) {
                    Text("读写模式（推荐）").tag(false)
                    Text("只读模式").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 240)
                Spacer()
            }

            HStack {
                Button {
                    vm.unlock()
                } label: {
                    Label("解锁并打开交换区", systemImage: "lock.open")
                        .frame(minWidth: 160)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(vm.password.isEmpty)
                Spacer()
            }
        }
    }

    private func unlockedCard(disk: DiskEntry, session: SessionInfo) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    session.readonly ? "交换区已以只读方式挂载" : "交换区已挂载（支持直接编辑）",
                    systemImage: "checkmark.seal.fill"
                )
                .font(.headline)
                .foregroundColor(session.readonly ? .blue : .green)
                Spacer()
                Text(session.filesystem)
                    .font(.caption.monospaced())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.gray.opacity(0.15))
                    .cornerRadius(4)
            }

            if let mp = disk.mount_path {
                Text("挂载路径：\(mp)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            if !session.readonly {
                let bytes = disk.shadow_bytes ?? 0
                Text(bytes > 0
                     ? "本地临时改动缓存：\(formatBytes(bytes))。请关闭正在编辑的文档后，点击「保存并安全退出」以加密写回 U 盘。"
                     : "请在访达中自由新增、修改或删除文件；完成后点击「保存并安全退出」再拔出 U 盘。")
                    .font(.callout)
                    .foregroundColor(.secondary)
            }

            Toggle("退出时自动安全推出 U 盘（便于直接拔盘）", isOn: $vm.autoEject)
                .font(.callout)

            HStack(spacing: 10) {
                Button {
                    vm.openInFinder()
                } label: {
                    Label("在访达中打开", systemImage: "folder")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .disabled(disk.mount_path == nil)

                if !session.readonly {
                    Button {
                        vm.saveAndClose()
                    } label: {
                        Label("保存并安全退出", systemImage: "arrow.down.doc.fill")
                            .frame(minWidth: 150)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)

                    Spacer()

                    Button("不保存关闭") {
                        vm.showDiscardConfirm = true
                    }
                    .buttonStyle(.borderless)
                    .foregroundColor(.secondary)
                } else {
                    Button {
                        vm.closeWithoutSaving(eject: vm.autoEject)
                    } label: {
                        Label("安全关闭并推出", systemImage: "eject.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    Spacer()
                }
            }
        }
    }

    private var unsupportedSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("检测到的不兼容设备")
                .font(.caption)
                .foregroundColor(.secondary)
            ForEach(vm.unsupported) { u in
                Text("• \(u.label)：\(u.reason)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.gray.opacity(0.08))
        .cornerRadius(8)
    }

    private var footerView: some View {
        HStack {
            Image(systemName: "checkmark.shield")
                .foregroundColor(.green)
            Text("硬件级安全隔离：仅读写外置 USB 移动磁盘，绝不改写本机电脑磁盘")
                .font(.caption)
                .foregroundColor(.secondary)
            Spacer()
            Text("by 黑芝麻的爹爹")
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(.secondary.opacity(0.65))
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(Color(NSColor.windowBackgroundColor))
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let fmt = ByteCountFormatter()
        fmt.countStyle = .file
        return fmt.string(fromByteCount: bytes)
    }
}

// MARK: - App Delegate & Main Entry Point

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!

    func applicationDidFinishLaunching(_ notification: Notification) {
        let hosting = NSHostingView(rootView: ContentView())
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 580, height: 540),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.2"
        window.title = "打标U盘助手 v\(ver)"
        window.center()
        window.contentView = hosting
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

if CommandLine.arguments.contains("--helper") {
    runAsRootHelper()
} else {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}
