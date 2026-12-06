import SwiftUI

/// What is waiting for connections on this Mac, and the Docker containers behind it.
struct PortsView: View {
    @ObservedObject var manager: PortsManager
    @EnvironmentObject var tunnelManager: TunnelManager

    private enum PortsTab: String, CaseIterable, Identifiable {
        case ports = "Ports", containers = "Containers"
        var id: String { rawValue }
    }

    private struct PendingTermination: Identifiable {
        let socket: ListeningSocket
        let force: Bool
        var id: String { socket.id }
    }

    private struct LogSheet: Identifiable {
        let container: DockerContainer
        let text: String
        var id: String { container.id }
    }

    @State private var tab: PortsTab = .ports
    @State private var search = ""
    @State private var onlyNetwork = false
    @State private var pending: PendingTermination?
    @State private var pendingStop: DockerContainer?
    @State private var logSheet: LogSheet?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Ports & Containers").font(.title2.bold())
                Text("Programs waiting for connections on this Mac. Listening is not the same as reachable: the macOS firewall or your router may still block a connection.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            banner
            TabStrip(tabs: PortsTab.allCases, selection: $tab)
            if let message = manager.errorMessage { Notice(tone: .bad, title: "That did not work", message: message) }
            if !manager.hasLoaded {
                ProgressView("Reading…").frame(maxWidth: .infinity, minHeight: 160)
            } else if tab == .ports {
                portsList
            } else {
                containersList
            }
        }
        .padding()
        .background(Color(nsColor: .windowBackgroundColor))
        .task(id: manager.includesEveryUser) {
            while !Task.isCancelled {
                await manager.refresh()
                if tab == .containers { await manager.refreshUsage() }
                try? await Task.sleep(for: .seconds(5))
            }
        }
        .confirmationDialog(pending.map { "\($0.force ? "Force quit" : "Quit") \($0.socket.command)?" } ?? "",
                            isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
                            presenting: pending) { item in
            Button(item.force ? "Force Quit" : "Quit Process", role: .destructive) {
                Task { await manager.terminate(item.socket, force: item.force) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            Text(terminationWarning(item))
        }
        .confirmationDialog(pendingStop.map { "Stop \($0.name)?" } ?? "",
                            isPresented: Binding(get: { pendingStop != nil }, set: { if !$0 { pendingStop = nil } }),
                            presenting: pendingStop) { container in
            Button("Stop Container", role: .destructive) { Task { await manager.perform(.stop, on: container) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Its ports close and whatever depends on it stops answering.")
        }
        .sheet(item: $logSheet) { sheet in
            VStack(alignment: .leading, spacing: 10) {
                Text("\(sheet.container.name): last 200 lines").font(.headline)
                ScrollView {
                    Text(sheet.text.isEmpty ? "Nothing printed." : sheet.text)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                HStack {
                    Spacer()
                    Button("Close") { logSheet = nil }.keyboardShortcut(.cancelAction)
                }
            }
            .padding(16)
            .sheetFrame(width: 720, height: 520)
        }
    }

    private func terminationWarning(_ item: PendingTermination) -> String {
        var text = "PID \(item.socket.pid), port \(item.socket.port). "
        text += item.force ? "It is stopped at once and loses anything it has not saved."
                           : "It is asked to quit; unsaved work in it may be lost."
        if ProcessTermination.isSystemService(item.socket.path) {
            text += " This is part of macOS: something may stop working, and macOS may start it again."
        }
        if !manager.isOwn(item.socket) { text += " macOS may ask for an administrator password." }
        return text
    }

    private var banner: some View {
        let reachable = Set(manager.sockets.filter { !$0.isLoopbackOnly }.map { "\($0.transport.rawValue) \($0.port)" }).count
        let everyone = manager.includesEveryUser && manager.everyUserError == nil
        let count = "\(reachable) port\(reachable == 1 ? "" : "s")"
        return SummaryBanner(tone: reachable == 0 && everyone ? .good : .info,
                             title: everyone
                                ? (reachable == 0 ? "No port is open to the network" : "\(count) open to the network")
                                : (reachable == 0 ? "None of your programs is open to the network" : "Your programs: \(count) open to the network"),
                             detail: (everyone ? "All processes of this Mac." : "macOS and other users are not counted.")
                                + (manager.firewallIsOn.map { " The macOS firewall is \($0 ? "on" : "off")." } ?? ""))
    }

    // MARK: Ports

    private var visibleSockets: [ListeningSocket] {
        manager.sockets.filter { socket in
            (!onlyNetwork || !socket.isLoopbackOnly)
                && (search.isEmpty || "\(socket.port) \(socket.pid) \(socket.command) \(socket.path ?? "")"
                    .localizedCaseInsensitiveContains(search))
        }
    }

    private var portsList: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 14) {
                TextField("Port, name or PID", text: $search).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                Toggle("Open to the network only", isOn: $onlyNetwork)
                if tunnelManager.currentUserIsAdministrator {
                    Toggle("Include macOS and other users", isOn: $manager.includesEveryUser)
                }
                Spacer()
            }
            if let message = manager.everyUserError {
                Notice(tone: .warn, title: "Only your processes are shown", message: message)
            }
            if visibleSockets.isEmpty {
                EmptyPane(icon: "network.slash", title: "Nothing to show",
                          message: search.isEmpty ? "No program is waiting for connections." : "No port matches the search.")
            } else {
                List(visibleSockets) { socket in portRow(socket) }
                    .scrollContentBackground(.hidden)
            }
        }
    }

    private func portRow(_ socket: ListeningSocket) -> some View {
        let container = DockerParser.container(publishing: socket.port, transport: socket.transport, in: manager.containers)
        let reason = manager.protectedReason(socket)
        // Only Docker's own proxy stands for a container; another program on the same port does not.
        let publishes = container != nil && reason?.contains("Docker") == true
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: "\(socket.port)").font(.system(.body, design: .monospaced).weight(.semibold))
                Text(socket.transport.rawValue).font(.caption2).foregroundStyle(.secondary)
            }
            .frame(width: 64, alignment: .leading)
            VStack(alignment: .leading, spacing: 1) {
                Text(publishes ? "Container \(container?.name ?? "")" : socket.command).lineLimit(1)
                Text(verbatim: "PID \(socket.pid)\(socket.path.map { " · \($0)" } ?? "")")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(socket.path ?? "")
            }
            Spacer(minLength: 8)
            if !manager.isOwn(socket) { StatusPill(text: socket.uid == 0 ? "System" : "Other user", showsIcon: false) }
            StatusPill(text: socket.isLoopbackOnly ? "This Mac only" : "Network",
                       tone: socket.isLoopbackOnly ? .good : .warn, showsIcon: false)
                .help(socket.address == "*" ? "Every address of this Mac" : socket.address)
            if publishes, let container {
                Button("Stop Container") { pendingStop = container }
                    .disabled(manager.busyContainers.contains(container.id))
            } else if let reason {
                Image(systemName: "lock").foregroundStyle(.secondary).help(reason).accessibilityLabel(reason)
            } else if manager.busyProcesses.contains(socket.pid) {
                ProgressView().controlSize(.small)
            } else if manager.stubborn.contains(socket.pid) {
                Button("Force Quit", role: .destructive) { pending = PendingTermination(socket: socket, force: true) }
            } else {
                Button("Quit") { pending = PendingTermination(socket: socket, force: false) }
            }
        }
        .padding(.vertical, 3)
    }

    // MARK: Containers

    @ViewBuilder
    private var containersList: some View {
        switch manager.docker {
        case .notInstalled:
            EmptyPane(icon: "shippingbox", title: "Docker was not found",
                      message: "Docker Desktop, OrbStack or another engine with the docker command would appear here.")
        case .unavailable(let said):
            EmptyPane(icon: "shippingbox", title: "Docker is not running", message: said)
        case .running(let containers) where containers.isEmpty:
            EmptyPane(icon: "shippingbox", title: "No containers", message: "Docker is running and has none.")
        case .running(let containers):
            List(containers) { container in containerRow(container) }
                .scrollContentBackground(.hidden)
                .task { await manager.refreshUsage() }
        }
    }

    private func containerRow(_ container: DockerContainer) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(container.name).font(.body.weight(.semibold))
                    StatusPill(text: container.state.capitalized, tone: container.isRunning ? .good : .neutral)
                    if let project = container.composeProject { StatusPill(text: project, showsIcon: false) }
                }
                Text("\(container.image) · \(container.status)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                if let usage = manager.usage[container.id], container.isRunning {
                    Text("CPU \(usage.cpu) · Memory \(usage.memory)").font(.caption).foregroundStyle(.secondary)
                }
                if !container.ports.isEmpty {
                    FlowLayout(spacing: 6) {
                        ForEach(container.ports, id: \.self) { port in
                            StatusPill(text: port.label, tone: port.isLoopbackOnly ? .good : .warn, showsIcon: false)
                                .help(port.isLoopbackOnly ? "This Mac only (\(port.address))" : "Open to the network (\(port.address))")
                        }
                    }
                }
            }
            Spacer(minLength: 8)
            if manager.busyContainers.contains(container.id) {
                ProgressView().controlSize(.small)
            } else if container.isRunning {
                Button("Restart") { Task { await manager.perform(.restart, on: container) } }
                Button("Stop") { pendingStop = container }
            } else {
                Button("Start") { Task { await manager.perform(.start, on: container) } }
            }
            Button("Logs") {
                Task { logSheet = LogSheet(container: container, text: await manager.logs(of: container)) }
            }
        }
        .padding(.vertical, 4)
    }
}
