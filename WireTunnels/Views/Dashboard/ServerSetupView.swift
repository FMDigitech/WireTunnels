import AppKit
import SwiftUI

/// The "Server" screen: puts wtd on this Mac (Docker Desktop) or on the user's own Linux machine over SSH and connects this Mac
/// to it, step by step, without a terminal. Each step says what happens and why before doing it.
struct ServerSetupView: View {
    @StateObject private var model: ServerSetupModel
    @EnvironmentObject var tunnelManager: TunnelManager

    init(model: ServerSetupModel? = nil) {
        _model = StateObject(wrappedValue: model ?? ServerSetupModel())
    }

    /// The assistant was opened on purpose while servers already exist.
    @State private var showsAssistant = false
    @State private var selectedServer: UUID?
    @State private var joining = false
    @ObservedObject private var inbox = ServerLinkInbox.shared

    /// The assistant shows when there is no server yet, when asked for, or while it is under way.
    private var assistantVisible: Bool { model.servers.isEmpty || showsAssistant || model.step != .place }

    var body: some View {
        Group {
            if assistantVisible { assistant } else { cards }
        }
        // An answer link clicked in a chat: the Join window opens with it filled in.
        .sheet(isPresented: Binding(get: { inbox.answer != nil }, set: { if !$0 { inbox.answer = nil } })) {
            JoinServerSheet(onMember: { model.addJoined($0) }, initialAnswer: inbox.answer).environmentObject(tunnelManager)
        }
        // A request link clicked: show the card of a server it can be accepted on. An assistant
        // already under way is left alone, and the request waits for it.
        .task(id: inbox.request) {
            guard inbox.request != nil, model.step == .place else { return }
            let current = model.servers.first { $0.id == selectedServer } ?? model.servers.first
            guard let admin = current?.isMember == false ? current : model.servers.first(where: { !$0.isMember }) else { return }
            selectedServer = admin.id
            showsAssistant = false
        }
        // A request link with no server to confirm it on: say so instead of dropping it.
        .alert("This is a request to join", isPresented: Binding(get: { inbox.request != nil && model.servers.allSatisfy(\.isMember) },
                                                             set: { if !$0 { inbox.request = nil } })) {
            Button("OK") { inbox.request = nil }
        } message: {
            Text("Only the server's administrator can accept it: if it is your own request, send them the link. If you administer the server, first add it on this Mac (Set up a server, then Add this server to WireTunnels), then paste the link in its card under Let someone in.")
        }
        // Once under way, the assistant stays until the user leaves it, even across "start over".
        .onChange(of: model.step) { _, step in if step != .place { showsAssistant = true } }
    }

    private var cards: some View {
        let current = model.servers.first { $0.id == selectedServer } ?? model.servers[0]
        return VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Server").font(.title2.bold())
                    Text("\(current.plan.networkName) on \(current.target.label)").font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
                if model.servers.count > 1 {
                    Picker("Server", selection: Binding(get: { current.id }, set: { selectedServer = $0 })) {
                        ForEach(model.servers) { Text("\($0.plan.networkName) · \($0.target.label)").tag($0.id) }
                    }
                    .labelsHidden().frame(maxWidth: 260)
                }
                Button("Join a server…") { joining = true }
                    .help("Ask to join a server someone else manages: this Mac's key never leaves it")
                Button("Set up a server") {
                    model.startOver()
                    showsAssistant = true
                }
            }
            FloatingPanel {
                ScrollView {
                    ServerCardView(record: current, onChange: { model.save($0) }, onRemove: { model.forget($0) })
                        .id(current.id)
                        .padding(24)
                        .frame(maxWidth: 820, alignment: .leading)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .padding()
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $joining) { JoinServerSheet(onMember: { model.addJoined($0) }).environmentObject(tunnelManager) }
    }

    private var assistant: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Server").font(.title2.bold())
                    Text("Puts a WireGuard server on a machine you own and connects this Mac to it. You choose what your devices can reach: only the server, your home network, or the internet.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                if !model.servers.isEmpty && model.step != .install {
                    Spacer()
                    Button("Back to your servers") { closeAssistant() }
                }
            }
            HStack(alignment: .top, spacing: 16) {
                StepRail(current: model.step, done: model.record != nil)
                    .frame(width: 184)
                FloatingPanel {
                    ScrollView {
                        content
                            .padding(24)
                            .frame(maxWidth: 720, alignment: .leading)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
        .padding()
        .background(Color(nsColor: .windowBackgroundColor))
        .disabled(model.busy && model.step != .install)
    }

    @ViewBuilder
    private var content: some View {
        switch model.step {
        case .place: PlaceStep(model: model)
        case .connect: ConnectStep(model: model)
        case .checks: ChecksStep(model: model)
        case .network: NetworkStep(model: model)
        case .review: ReviewStep(model: model)
        case .install: InstallStep(model: model) { closeAssistant() }
        case .done: DoneStep(model: model) { closeAssistant() }
        }
    }

    private func closeAssistant() {
        if let id = model.record?.id ?? model.savedServer?.id { selectedServer = id }
        model.startOver()
        showsAssistant = false
    }
}

// MARK: - Shared pieces

/// A link light, the small dot used for every state on this screen.
private struct LinkLight: View {
    enum State { case off, waiting, current, on, warn, fail }
    let state: State

    var color: Color {
        switch state {
        case .off: return Color.secondary.opacity(0.35)
        case .waiting: return Color.secondary.opacity(0.6)
        case .current: return .accentColor
        case .on: return .green
        case .warn: return .orange
        case .fail: return .red
        }
    }

    var body: some View {
        Circle().fill(color).frame(width: 8, height: 8).accessibilityHidden(true)
    }
}

private struct StepRail: View {
    let current: ServerSetupModel.Step
    let done: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(ServerSetupModel.Step.allCases, id: \.self) { step in
                HStack(spacing: 10) {
                    LinkLight(state: step < current || (done && step == current) ? .on : step == current ? .current : .off)
                    Text(step.title)
                        .font(.callout.weight(step == current ? .semibold : .regular))
                        .foregroundStyle(step == current ? Color.primary : step < current ? Color.secondary : Color.secondary.opacity(0.6))
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .frame(height: 32)
                .background(step == current ? Color.primary.opacity(0.06) : .clear, in: RoundedRectangle(cornerRadius: 8))
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(step == current ? .isSelected : [])
            }
            Spacer(minLength: 0)
        }
        .padding(8)
        .frame(maxHeight: .infinity, alignment: .top)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08)))
    }
}

/// Title and one sentence for a step.
private struct StepHeader: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.title3.weight(.semibold))
            Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Primary action on the right, secondary on the left, the same on every step.
private struct StepActions: View {
    var back: (() -> Void)?
    var secondary: (title: String, action: () -> Void)?
    let primary: String
    var primaryEnabled = true
    var busy = false
    let action: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            if let back { Button("Back", action: back) }
            Spacer()
            if busy { ProgressView().controlSize(.small) }
            if let secondary { Button(secondary.title, action: secondary.action) }
            Button(primary, action: action)
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(!primaryEnabled || busy)
        }
        .padding(.top, 8)
    }
}

private struct ErrorNotice: View {
    let message: String?
    var body: some View {
        if let message { Notice(tone: .bad, title: "This did not work", message: message) }
    }
}

/// A labelled field in the step forms, label above, hint below.
private struct Field<Content: View>: View {
    let label: String
    var hint: String?
    /// An "i" after the label with a longer explanation and the guide's page.
    var info: (text: String, guide: ServerGuide)?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Text(label).font(.callout.weight(.medium))
                if let info { InfoButton(title: label, text: info.text, guide: info.guide.url) }
            }
            content
            if let hint { Text(hint).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
    }
}

// MARK: - The moment: what devices can reach

/// This Mac → the server → home network / internet / other devices. Allowed paths are lit, the
/// others are dashed and grey, so the access choices read at a glance.
private struct ReachDiagram: View {
    let plan: ServerPlan
    let serverName: String

    var body: some View {
        HStack(alignment: .center, spacing: 0) {
            node(icon: "laptopcomputer", title: plan.deviceName, detail: "this Mac", lit: true)
            link(lit: true, label: "WireGuard")
            node(icon: "server.rack", title: serverName.isEmpty ? "Your server" : serverName, detail: plan.subnet, lit: true)
            VStack(alignment: .leading, spacing: 10) {
                branch(lit: plan.access.homeNetwork && !plan.access.homePrefixes.isEmpty, icon: "house",
                       title: "Home network", detail: plan.access.homePrefixes.first ?? "not shared")
                branch(lit: plan.access.internet, icon: "globe", title: "Internet",
                       detail: plan.access.internet ? "through the server" : "from each device's own connection")
                branch(lit: plan.access.peerToPeer, icon: "iphone", title: "Other devices",
                       detail: plan.access.peerToPeer ? "can reach each other" : "cannot see each other")
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08)))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilitySummary)
    }

    private var accessibilitySummary: String {
        var reach = ["the server"]
        if plan.access.homeNetwork && !plan.access.homePrefixes.isEmpty { reach.append("the home network") }
        if plan.access.internet { reach.append("the internet") }
        if plan.access.peerToPeer { reach.append("each other") }
        return "Devices of this network reach " + reach.joined(separator: ", ")
    }

    private func node(icon: String, title: String, detail: String, lit: Bool) -> some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 20))
                .foregroundStyle(lit ? Color.primary : Color.secondary)
                .frame(width: 44, height: 44)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(lit ? Color.accentColor.opacity(0.6) : Color.primary.opacity(0.1)))
            Text(title).font(.caption.weight(.medium)).lineLimit(1)
            Text(detail).font(.caption2.monospaced()).foregroundStyle(.secondary).lineLimit(1)
        }
        .frame(width: 112)
    }

    private func link(lit: Bool, label: String) -> some View {
        VStack(spacing: 4) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            line(lit: lit).frame(height: 2)
        }
        .frame(minWidth: 40, maxWidth: 88)
        .offset(y: -12)
    }

    private func line(lit: Bool) -> some View {
        GeometryReader { geo in
            Path { p in
                p.move(to: CGPoint(x: 0, y: 1))
                p.addLine(to: CGPoint(x: geo.size.width, y: 1))
            }
            .stroke(lit ? Color.accentColor : Color.secondary.opacity(0.35),
                    style: StrokeStyle(lineWidth: lit ? 2 : 1.5, dash: lit ? [] : [3, 4]))
        }
    }

    private func branch(lit: Bool, icon: String, title: String, detail: String) -> some View {
        HStack(spacing: 8) {
            line(lit: lit).frame(width: 28, height: 2)
            Image(systemName: icon).font(.system(size: 13)).foregroundStyle(lit ? Color.primary : Color.secondary.opacity(0.6))
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 0) {
                Text(title).font(.caption.weight(.medium)).foregroundStyle(lit ? Color.primary : Color.secondary)
                Text(detail).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }
}

// MARK: - Steps

private struct PlaceStep: View {
    @State private var joining = false
    @State private var choice = "linux"
    @EnvironmentObject private var tunnelManager: TunnelManager
    @ObservedObject var model: ServerSetupModel

    private struct Place: Identifiable {
        let id: String, icon: String, title: String, detail: String, available: Bool
    }

    private let places = [
        Place(id: "linux", icon: "server.rack", title: "A Linux server over SSH",
              detail: "A VPS or a computer at home with Docker. WireTunnels connects with your SSH keys", available: true),
        Place(id: "mac", icon: "laptopcomputer", title: "This Mac",
              detail: "In Docker Desktop. Devices connect while this Mac is on and awake", available: true),
        Place(id: "spare", icon: "macmini", title: "Another Mac at home",
              detail: "Needs the macOS version of the server, which is not ready yet", available: false),
        Place(id: "windows", icon: "pc", title: "A Windows PC",
              detail: "Not supported as a server yet", available: false),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: "Where should the server run?",
                       detail: "It needs to be on whenever your devices connect. A small VPS or an always-on computer at home works well")
            VStack(spacing: 8) {
                ForEach(places) { place in
                    let selected = place.id == choice
                    HStack(spacing: 12) {
                        Image(systemName: place.icon).font(.system(size: 18)).frame(width: 28)
                            .foregroundStyle(place.available ? Color.primary : Color.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(place.title).font(.callout.weight(.medium))
                            Text(place.detail).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if selected {
                            Image(systemName: "checkmark").foregroundStyle(Color.accentColor).accessibilityLabel("Selected")
                        } else if !place.available {
                            Text("Later").font(.caption).foregroundStyle(.tertiary)
                        }
                    }
                    .padding(12)
                    .background(selected ? Color.accentColor.opacity(0.08) : Color.clear, in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10)
                        .stroke(selected ? Color.accentColor.opacity(0.5) : Color.primary.opacity(0.08)))
                    .opacity(place.available ? 1 : 0.7)
                    .contentShape(Rectangle())
                    .onTapGesture { if place.available { choice = place.id } }
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(place.available ? .isButton : [])
                }
            }
            HStack(spacing: 10) {
                Image(systemName: "person.badge.key").foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Someone else manages the server?").font(.callout.weight(.medium))
                    Text("Only to connect: Join a server, and this Mac's key never leaves it").font(.caption).foregroundStyle(.secondary)
                    Text("To administer it: join the same way, and the administrator makes you one when accepting").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Join a server…") { joining = true }
            }
            .padding(12)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10))
            .sheet(isPresented: $joining) { JoinServerSheet(onMember: { model.addJoined($0) }).environmentObject(tunnelManager) }
            if !model.servers.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    PaneSectionHeader(title: "Your servers")
                    ForEach(model.servers) { server in
                        HStack(spacing: 10) {
                            LinkLight(state: .on)
                            Text(server.plan.networkName).font(.callout.weight(.medium))
                            Text(server.hasSSH && !server.isLocal ? "\(server.target.user)@\(server.target.host)" : server.hostLabel).font(.caption.monospaced()).foregroundStyle(.secondary)
                            Spacer()
                            Text(server.installedAt.formatted(date: .abbreviated, time: .omitted)).font(.caption).foregroundStyle(.tertiary)
                        }
                    }
                }
            }
            ErrorNotice(message: model.error)
            StepActions(primary: "Continue", busy: model.busy) {
                if choice == "mac" { Task { await model.useThisMac() } } else { model.step = .connect }
            }
        }
    }
}

private struct ConnectStep: View {
    @ObservedObject var model: ServerSetupModel

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: "Connect to the server",
                       detail: "WireTunnels uses your SSH keys, like Terminal does. This step only looks at the server: nothing is installed until you confirm")
            HStack(alignment: .top, spacing: 12) {
                Field(label: "Address", hint: "Host name or IP, such as vpn.example.org") {
                    TextField("vpn.example.org", text: $model.target.host).textFieldStyle(.roundedBorder)
                }
                Field(label: "User") {
                    TextField("root", text: $model.target.user).textFieldStyle(.roundedBorder).frame(width: 120)
                }
                Field(label: "Port") {
                    TextField("22", value: $model.target.port, format: .number.grouping(.never))
                        .textFieldStyle(.roundedBorder).frame(width: 72)
                }
            }
            MacKeyRow(model: model)
            if !model.hostKeys.isEmpty {
                HostKeyCard(model: model)
            } else if model.serverNeedsKey {
                AddKeyCard(model: model)
            } else {
                if let problem = model.target.problem, !model.target.host.isEmpty {
                    Text(problem).font(.caption).foregroundStyle(.orange)
                }
                if model.target.user != DedicatedUser.name { DedicatedUserTip(model: model) }
                ErrorNotice(message: model.showsDedicatedSheet ? nil : model.error)
                StepActions(back: { model.step = .place }, primary: "Look at the server",
                            primaryEnabled: model.target.problem == nil && model.macKey != nil, busy: model.busy) {
                    Task { await model.connect() }
                }
            }
        }
        .task { if !model.macKeyLoaded { await model.loadMacKey() } }
        .sheet(isPresented: $model.showsDedicatedSheet) { DedicatedUserSheet(model: model) }
    }
}

private func copyToPasteboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}

/// Which key this Mac logs in with, or the offer to make one.
private struct MacKeyRow: View {
    @ObservedObject var model: ServerSetupModel
    @State private var copied = false

    var body: some View {
        if !model.macKeyLoaded {
            HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Looking for this Mac's SSH key").font(.caption).foregroundStyle(.secondary) }
        } else if let key = model.macKey {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                LinkLight(state: .on)
                VStack(alignment: .leading, spacing: 2) {
                    Text("This Mac's key").font(.callout.weight(.medium))
                    Text("\(key.type) \(key.fingerprint)").font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    Text(key.source == "SSH agent" ? "From the SSH agent" : "~/.ssh/\(key.source)").font(.caption).foregroundStyle(.tertiary)
                }
                Spacer()
                Button(copied ? "Copied" : "Copy public key") {
                    copyToPasteboard(key.line)
                    copied = true
                }
                .controlSize(.small)
            }
        } else {
            VStack(alignment: .leading, spacing: 8) {
                Notice(tone: .info, title: "This Mac has no SSH key yet",
                       message: "SSH keys are how WireTunnels logs in to the server without storing a password. WireTunnels can make one: it is saved as ~/.ssh/wiretunnels_ed25519 and works from Terminal too")
                HStack {
                    Spacer()
                    Button("Create a key") { Task { await model.createMacKey() } }.disabled(model.busy)
                }
            }
        }
    }
}

/// The server refused the key: add it once with the server password, or through the provider.
private struct AddKeyCard: View {
    @ObservedObject var model: ServerSetupModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Notice(tone: .warn, title: "The server does not know this Mac yet",
                   message: "Add this Mac's key once. Log in with the server password below, or paste the key in your provider's console under SSH keys and look again")
            Field(label: "Password for \(model.target.user) on the server",
                  hint: "Used once to add the key, then forgotten. It is never saved or written anywhere") {
                SecureField("Password", text: $model.loginPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 280)
            }
            ErrorNotice(message: model.error)
            StepActions(back: { model.serverNeedsKey = false }, secondary: (title: "Look again", action: { Task { await model.connect() } }),
                        primary: "Add the key", primaryEnabled: !model.loginPassword.isEmpty, busy: model.busy) {
                Task { await model.installMacKey() }
            }
        }
    }
}

private struct HostKeyCard: View {
    @ObservedObject var model: ServerSetupModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Notice(tone: .warn, title: "Is this really your server?",
                   message: "This Mac has not connected to \(model.target.host) before. Compare the fingerprint below with the one in your provider's console, or ask whoever manages the server. If they differ, do not continue")
            VStack(alignment: .leading, spacing: 6) {
                ForEach(model.hostKeys) { key in
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text(key.type).font(.caption.weight(.medium)).foregroundStyle(.secondary).frame(width: 64, alignment: .leading)
                        Text(key.fingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            ErrorNotice(message: model.error)
            StepActions(secondary: (title: "Cancel", action: { model.hostKeys = [] }), primary: "They match, continue",
                        busy: model.busy) {
                Task { await model.trustHostKeys() }
            }
        }
    }
}

private struct ChecksStep: View {
    @ObservedObject var model: ServerSetupModel
    @EnvironmentObject private var tunnelManager: TunnelManager

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: model.target.isLocal ? "What this Mac has" : "What the server has",
                       detail: "Read only: nothing was changed on \(model.target.label)")
            VStack(spacing: 0) {
                ForEach(Array(model.checks.enumerated()), id: \.element.id) { index, check in
                    if index > 0 { Divider() }
                    CheckRow(check: check, openFirewall: $model.openFirewall,
                             addExisting: { Task { await model.findExisting(tunnels: tunnelManager) } },
                             removeExisting: { Task { await model.removeExisting() } },
                             installDocker: { Task { await model.installDocker() } },
                             busy: model.busy)
                }
            }
            .padding(.horizontal, 12)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.08)))
            if model.needsSudoPassword {
                Field(label: "Password for sudo",
                      hint: "Your password for \(model.target.user) on the server. Kept in memory for this installation only, never saved or sent anywhere else") {
                    SecureField("Password", text: $model.sudoPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 280)
                }
            }
            if model.existingNetworks.count > 1 {
                VStack(alignment: .leading, spacing: 8) {
                    PaneSectionHeader(title: "Which network do you want to join?",
                                      note: "This server has \(model.existingNetworks.count) networks. This Mac gets its own device in the one you choose")
                    ForEach(model.existingNetworks) { network in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(network.name).font(.callout.weight(.medium))
                                Text("\(network.subnet) · \(network.endpointHost):\(network.listenPort)").font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Join") { Task { await model.addExisting(network, tunnels: tunnelManager) } }
                        }
                    }
                }
            }
            ErrorNotice(message: model.error)
            if !model.blockers.isEmpty && model.probe?.alreadyInstalled != true {
                Text("Fix what is marked in red, then check again").font(.caption).foregroundStyle(.secondary)
            }
            StepActions(back: { model.step = model.target.isLocal ? .place : .connect }, secondary: (title: "Check again", action: { Task { await model.recheck() } }),
                        primary: "Continue", primaryEnabled: model.blockers.isEmpty && (!model.needsSudoPassword || !model.sudoPassword.isEmpty),
                        busy: model.busy) {
                model.step = .network
            }
        }
    }
}

private struct CheckRow: View {
    let check: ServerCheck
    @Binding var openFirewall: Bool
    let addExisting: () -> Void
    let removeExisting: () -> Void
    let installDocker: () -> Void
    var busy = false
    @State private var confirmsRemoval = false
    @State private var confirmsDocker = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            LinkLight(state: check.level == .ok ? .on : check.level == .warn ? .warn : .fail)
                .alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 4 }
            VStack(alignment: .leading, spacing: 2) {
                Text(check.title).font(.callout.weight(.medium))
                Text(check.detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                switch check.fix {
                case .openFirewall?:
                    Toggle("Open the ports during installation", isOn: $openFirewall).toggleStyle(.checkbox).font(.caption)
                case .removeExisting?:
                    HStack(spacing: 8) {
                        Button("Add this server to WireTunnels", action: addExisting)
                            .buttonStyle(.borderedProminent)
                            .help("Keeps everything on the server and gives this Mac its own access and device")
                        Button("Remove it…", role: .destructive) { confirmsRemoval = true }
                    }
                    .controlSize(.small)
                    .padding(.top, 4)
                        .confirmationDialog("Remove the existing installation?", isPresented: $confirmsRemoval) {
                            Button("Remove", role: .destructive, action: removeExisting)
                        } message: {
                            Text("This stops wtd and deletes \(ServerSetup.directory) and wtd's data volume: devices, networks, tokens, backups and the encryption key. Docker and the rest of the machine stay as they are.")
                        }
                case .installDocker?:
                    HStack(spacing: 8) {
                        Button("Install Docker", action: { confirmsDocker = true })
                            .buttonStyle(.borderedProminent)
                            .disabled(busy)
                        if busy { Text("Installing, this can take a few minutes…").font(.caption).foregroundStyle(.secondary) }
                    }
                    .controlSize(.small)
                    .padding(.top, 4)
                    .confirmationDialog("Install Docker on the server?", isPresented: $confirmsDocker) {
                        Button("Install", action: installDocker)
                    } message: {
                        Text("WireTunnels adds Docker's own package repository, after checking its signing key against Docker's published fingerprint, then installs Docker Engine and the Compose plugin and starts the Docker service. Nothing else on the server changes.")
                    }
                case nil:
                    EmptyView()
                }
            }
            Spacer(minLength: 0)
            Text(check.level == .ok ? "Ready" : check.level == .warn ? "Check" : "Needs a fix")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }
}

private struct NetworkStep: View {
    @ObservedObject var model: ServerSetupModel
    @State private var dnsText = ""
    @State private var endpointRoute: EndpointRoute?

    private var routeWarnings: [String] { model.plan.routeWarnings(endpointRoute) }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: "Your network",
                       detail: "The defaults work for most homes. Devices get addresses from the range below")
            ReachDiagram(plan: model.plan, serverName: model.target.label)
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    PaneSectionHeader(title: "What devices can reach", note: "You can change this later for the whole network or for one device")
                    InfoButton(title: "What devices can reach",
                               text: "With every option off, devices only reach the server and the VPN range. Each option opens one more path through the server; the diagram above lights the paths you allow. The server's firewall blocks everything else",
                               guide: ServerGuide.access.url)
                }
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Toggle(isOn: $model.plan.access.homeNetwork) {
                        toggleLabel("Home network behind the server", "Printers, NAS and other computers on the server's network")
                    }
                    InfoButton(title: "Home network behind the server",
                               text: "For devices away from home: they reach the server's local network through the tunnel. A device already on that network does not need it, and it must not contain the address devices use to reach the server, or the tunnel would go into itself",
                               guide: ServerGuide.access.url)
                }
                if model.plan.access.homeNetwork {
                    TextField("192.168.1.0/24", text: Binding(
                        get: { model.plan.access.homePrefixes.joined(separator: ", ") },
                        set: { model.plan.access.homePrefixes = $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }))
                        .textFieldStyle(.roundedBorder).frame(maxWidth: 280).padding(.leading, 20)
                }
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Toggle(isOn: $model.plan.access.internet) {
                        toggleLabel("Internet through the server", "Browsing leaves from the server's connection, as on a public Wi-Fi with a VPN")
                    }
                    InfoButton(title: "Internet through the server",
                               text: "All of the device's traffic goes into the tunnel and leaves from the server. Only the tunnel's own packets go straight to the server, through your router: if you reach the server through another VPN, they cannot get there",
                               guide: ServerGuide.access.url)
                }
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Toggle(isOn: $model.plan.access.peerToPeer) {
                        toggleLabel("Devices see each other", "For example, to reach this Mac from your phone")
                    }
                    InfoButton(title: "Devices see each other",
                               text: "Devices on this VPN can open connections to each other through the server. Off, each device only talks to the server and to what you allow above",
                               guide: ServerGuide.access.url)
                }
            }
            .toggleStyle(.checkbox)
            VStack(alignment: .leading, spacing: 12) {
                PaneSectionHeader(title: "Names and addresses")
                HStack(alignment: .top, spacing: 12) {
                    Field(label: "Network name") { TextField("Home", text: $model.plan.networkName).textFieldStyle(.roundedBorder) }
                    Field(label: "This Mac's name") { TextField("MacBook", text: $model.plan.deviceName).textFieldStyle(.roundedBorder) }
                }
                HStack(alignment: .top, spacing: 12) {
                    Field(label: "Address range", hint: "Private, not used by your home network",
                          info: ("Each device on the VPN gets an address from this range; the server takes the first. Pick one that no network you connect from uses, or those addresses become unreachable while the tunnel is on", .addressRange)) {
                        TextField("10.66.0.0/24", text: $model.plan.subnet).textFieldStyle(.roundedBorder)
                    }
                    Field(label: "UDP port", hint: "Ten ports from here are reserved",
                          info: ("WireGuard listens on this UDP port. The next nine are kept for more networks on the same server. To connect from outside the server's network, this port must be open on its router or firewall", .udpPort)) {
                        TextField("51820", value: $model.plan.listenPort, format: .number.grouping(.never))
                            .textFieldStyle(.roundedBorder).frame(width: 96)
                    }
                }
                Field(label: "Address devices use", hint: "The server's address or name, as devices will reach it",
                      info: ("Devices send WireGuard traffic to this address. A private address (such as 10.x or 192.168.x) works from the server's network, or through a VPN you already have there. To connect from anywhere, use the public IP or a DNS name, and open UDP \(model.plan.listenPort) on the router or firewall in front of the server", .reachFromOutside)) {
                    TextField("vpn.example.org", text: $model.plan.endpointHost).textFieldStyle(.roundedBorder)
                }
                if IPv4Prefix(model.plan.endpointHost + "/32")?.isPrivate == true {
                    Notice(tone: .info, title: "Works from the server's network",
                           message: "\(model.plan.endpointHost) is a private address: devices on that network, or connected to it through another VPN, can use it. To connect from outside, use the public IP or a DNS name and open UDP \(model.plan.listenPort) on the router or firewall towards the server. You can change this later")
                    Link("How to reach the server from outside", destination: ServerGuide.reachFromOutside.url).font(.callout)
                }
                ForEach(routeWarnings, id: \.self) { warning in
                    Notice(tone: .warn, title: "This Mac will not reach the server", message: warning)
                }
                Field(label: "DNS servers", hint: model.plan.access.internet ? "Recommended with internet access, such as 1.1.1.1" : "Optional") {
                    TextField("1.1.1.1", text: $dnsText).textFieldStyle(.roundedBorder).frame(maxWidth: 280)
                        .onChange(of: dnsText) { _, text in
                            model.plan.dns = text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                        }
                }
            }
            if let problem = model.plan.problem { Text(problem).font(.caption).foregroundStyle(.orange) }
            StepActions(back: { model.step = .checks }, primary: "Review", primaryEnabled: model.plan.problem == nil) {
                model.step = .review
            }
        }
        .onAppear { dnsText = model.plan.dns.joined(separator: ", ") }
        .task(id: model.plan.endpointHost) {
            // Wait for the typing to settle, then ask macOS how it reaches that address now.
            let host = model.plan.endpointHost
            try? await Task.sleep(nanoseconds: 400_000_000)
            guard !Task.isCancelled, ServerSetup.isHost(host) else { endpointRoute = nil; return }
            let route = await Task.detached { ServerSetup.endpointRoute(host: host) }.value
            if !Task.isCancelled { endpointRoute = route }
        }
    }

    private func toggleLabel(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.callout)
            Text(detail).font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct ReviewStep: View {
    @ObservedObject var model: ServerSetupModel
    @State private var showsFile = false

    var body: some View {
        let commands = ServerSetup.installCommands(plan: model.plan, image: ServerSetup.image,
                                                   updateScript: ServerSetup.updateScript, openFirewall: model.firewallToOpen)
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: "What will happen on \(model.target.label)",
                       detail: "Only these steps, in this order. Everything stays in \(model.target.isLocal ? LocalServer.directory : ServerSetup.directory) and in wtd's Docker volume")
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Array(commands.enumerated()), id: \.offset) { index, command in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text("\(index + 1)").font(.caption.monospacedDigit()).foregroundStyle(.tertiary).frame(width: 16, alignment: .trailing)
                        Text(model.target.isLocal ? LocalServer.localize(command.summary) : command.summary).font(.callout)
                    }
                }
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("\(commands.count + 1)").font(.caption.monospacedDigit()).foregroundStyle(.tertiary).frame(width: 16, alignment: .trailing)
                    Text("Create the network \(model.plan.networkName), this Mac's device and its access token").font(.callout)
                }
            }
            MetricGrid(minimum: 150) {
                Metric(label: "Network", value: model.plan.networkName, note: model.plan.subnet)
                Metric(label: "Reached at", value: "\(model.plan.endpointHost)", note: "UDP \(model.plan.listenPort)")
                Metric(label: "This Mac", value: model.plan.deviceName, note: "key made on this Mac")
            }
            VStack(alignment: .leading, spacing: 6) {
                InfoRow(label: "Image", value: ServerSetup.image, monospaced: true)
                InfoRow(label: "Access token", value: "Kept in this Mac's Keychain")
                InfoRow(label: "Private key", value: "Made on this Mac, never sent to the server")
            }
            RestoreKitRow(model: model)
            DisclosureGroup("compose.yaml", isExpanded: $showsFile) {
                Text(ServerSetup.composeYAML).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
            .font(.callout)
            StepActions(back: { model.step = .network }, primary: "Install") {
                Task { await model.install(tunnels: tunnelManager) }
            }
        }
    }

    @EnvironmentObject private var tunnelManager: TunnelManager
}

private struct InstallStep: View {
    @ObservedObject var model: ServerSetupModel
    let openServer: () -> Void
    @EnvironmentObject private var tunnelManager: TunnelManager

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StepHeader(title: model.error == nil ? "Installing on \(model.target.label)" : "The installation stopped",
                       detail: model.error == nil ? "Downloading wtd can take a minute on a slow connection" :
                        "Nothing else was changed after the step marked in red")
            VStack(alignment: .leading, spacing: 0) {
                ForEach(model.progress) { item in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        indicator(item.state).frame(width: 12)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.summary).font(.callout).foregroundStyle(item.state == .waiting ? .secondary : .primary)
                            if case .failed(let message) = item.state {
                                Text(message).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
            if model.error != nil {
                if let saved = model.savedServer {
                    Notice(tone: .info, title: "The server is installed",
                           message: "wtd runs on \(saved.hostLabel) and is saved in WireTunnels, but this Mac is not connected to it yet. Open the server to check it and fix the connection, or try again")
                    Button("Open the server") { openServer() }
                }
                Link("What to check when the installation stops", destination: ServerGuide.connectionProblems.url).font(.callout)
                StepActions(back: { model.step = .review }, secondary: undoAction, primary: "Try again", busy: model.busy) {
                    Task { await model.install(tunnels: tunnelManager) }
                }
            }
        }
    }

    private var undoAction: (title: String, action: () -> Void)? {
        guard model.canUndo else { return nil }
        let model = model
        let tunnels = tunnelManager
        return (title: "Remove what was installed", action: { Task { await model.undo(tunnels: tunnels) } })
    }

    @ViewBuilder
    private func indicator(_ state: ServerSetupModel.Progress.State) -> some View {
        switch state {
        case .running: ProgressView().controlSize(.mini).frame(width: 8, height: 8)
        case .done: LinkLight(state: .on)
        case .failed: LinkLight(state: .fail)
        case .waiting: LinkLight(state: .off)
        }
    }
}

private struct DoneStep: View {
    @ObservedObject var model: ServerSetupModel
    let openServer: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            if let record = model.record {
                SummaryBanner(tone: .good, title: "\(record.plan.deviceName) is connected to \(record.plan.networkName)",
                              detail: "Through the server on \(record.hostLabel)")
                ReachDiagram(plan: record.plan, serverName: record.hostLabel)
                VStack(alignment: .leading, spacing: 6) {
                    InfoRow(label: "Tunnel", value: record.tunnelName)
                    InfoRow(label: "Server address", value: "\(record.serverAddress) in \(record.plan.subnet)", monospaced: true)
                    InfoRow(label: "Reached at", value: "\(record.plan.endpointHost):\(record.plan.listenPort)", monospaced: true)
                    InfoRow(label: "Files on the server", value: ServerSetup.directory, monospaced: true)
                }
                Notice(tone: .info, title: "Keep the server's encryption key safe",
                       message: "wtd encrypts its data with a key that stays on the server. Without a copy, a lost server cannot be restored. Saving a copy from WireTunnels arrives in a later version")
                StepActions(secondary: (title: "Set up another server", action: { model.startOver() }), primary: "Open the server") {
                    openServer()
                }
            }
        }
    }
}

// MARK: - The dedicated user

/// The tip under the connection fields: a user only for WireTunnels, made for you.
private struct DedicatedUserTip: View {
    @ObservedObject var model: ServerSetupModel

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "lightbulb").foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    Text("Tip: use a dedicated user").font(.callout.weight(.semibold))
                    InfoButton(title: "A dedicated user",
                               text: "WireTunnels creates a user named \(DedicatedUser.name) that logs in only with this Mac's key and may run, as root, only WireTunnels' own wtctl: install, state, log, restart, update and removal of wtd. Your root and personal accounts stay out of it, and you can remove the user at any time",
                               guide: ServerGuide.dedicatedUser.url)
                }
                Text("Instead of root or your own account: safer, and nothing to remember. You type an administrator's password once; WireTunnels does the rest.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button("Create it for me…") {
                    model.dedicated.adminUser = model.target.user.isEmpty ? "root" : model.target.user
                    model.error = nil
                    model.showsDedicatedSheet = true
                }
                .disabled(model.target.problem != nil)
            }
        }
        .padding(12)
        .background(Color.accentColor.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Administrator login, then sudo's or root's password, then the user is made and the assistant
/// goes on as that user with this Mac's key.
private struct DedicatedUserSheet: View {
    @ObservedObject var model: ServerSetupModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            StepHeader(title: "Create the \(DedicatedUser.name) user on \(model.target.host)",
                       detail: "Log in once as an administrator. The passwords are used for this step only and are never saved")
            Field(label: "Administrator", hint: "root, or an account that may use sudo") {
                TextField("root", text: $model.dedicated.adminUser).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                    .disabled(model.dedicated.elevation != nil)
            }
            Field(label: "Password of \(model.dedicated.adminUser)") {
                SecureField("Password", text: $model.dedicated.loginPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                    .disabled(model.dedicated.elevation != nil)
            }
            switch model.dedicated.elevation {
            case .sudo?:
                Field(label: "Password for sudo", hint: "Asked by sudo to make changes as root. Usually the same as the login password") {
                    SecureField("Password", text: $model.dedicated.elevationPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                }
            case .su?:
                Field(label: "Password of root", hint: "This server has no sudo: WireTunnels uses su once and installs sudo, whose only rule is the one for \(DedicatedUser.name)") {
                    SecureField("Password", text: $model.dedicated.elevationPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                }
            case .root?:
                Notice(tone: .good, title: "Logged in as root", message: "Nothing else is needed")
            case nil:
                EmptyView()
            }
            if let elevation = model.dedicated.elevation {
                VStack(alignment: .leading, spacing: 4) {
                    Text("WireTunnels will:").font(.callout.weight(.medium))
                    ForEach(Self.steps(elevation), id: \.self) { Text("• " + $0).font(.callout).foregroundStyle(.secondary) }
                }
            }
            if let error = model.error { Notice(tone: .bad, title: "This did not work", message: error) }
            HStack {
                Button("Cancel") { model.cancelDedicatedUser() }
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                if model.dedicated.elevation == nil {
                    Button("Log in") { Task { await model.dedicatedCheck() } }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                        .disabled(model.dedicated.adminUser.isEmpty || model.dedicated.loginPassword.isEmpty || model.busy)
                } else {
                    Button("Create the user") { Task { await model.createDedicatedUser() } }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                        .disabled(model.busy || (model.dedicated.elevation != .root && model.dedicated.elevationPassword.isEmpty))
                }
            }
        }
        .padding(24)
        .frame(width: 480)
    }

    static func steps(_ elevation: DedicatedUser.Elevation) -> [String] {
        var steps = elevation == .su ? ["install sudo if the system has none"] : []
        steps += ["create the user \(DedicatedUser.name), with no password: it logs in only with this Mac's key",
                  "install wtctl in \(DedicatedUser.libDirectory), the only command it may run as root",
                  "add one sudo rule for that command, checked with visudo",
                  "connect again as \(DedicatedUser.name) and continue the setup"]
        return steps
    }
}

// MARK: - Restore from a recovery kit

/// In the review: rebuild a lost server from its recovery kit instead of starting empty.
private struct RestoreKitRow: View {
    @ObservedObject var model: ServerSetupModel
    @State private var file: URL?
    @State private var passphrase = ""
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let label = model.restoreLabel {
                Notice(tone: .info, title: "Restoring \(label.network) from a recovery kit",
                       message: "Made on \(label.created.formatted(date: .abbreviated, time: .shortened)) for \(label.server). Its networks, devices and settings replace the new, empty ones; devices revoked after that date come back. This Mac joins with a new device")
                Button("Do not restore") { model.restoreKit = nil; model.restoreLabel = nil }.controlSize(.small)
            } else {
                HStack(spacing: 4) {
                    Button("Restore from a recovery kit…") { choose() }.controlSize(.small)
                    InfoButton(title: "Restore from a recovery kit",
                               text: "If this replaces a server you lost, open the recovery kit you saved from it: the new server starts with its networks and devices instead of empty ones",
                               guide: ServerGuide.recoveryKit.url)
                }
            }
        }
        .sheet(isPresented: Binding(get: { file != nil }, set: { if !$0 { file = nil } })) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Open the recovery kit").font(.title3.weight(.semibold))
                Text(file?.lastPathComponent ?? "").font(.callout).foregroundStyle(.secondary)
                SecureField("Passphrase", text: $passphrase).textFieldStyle(.roundedBorder)
                if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Button("Cancel") { file = nil; passphrase = "" }
                    Spacer()
                    Button("Open") { open() }.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent).disabled(passphrase.isEmpty)
                }
            }
            .padding(24)
            .frame(width: 400)
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = []
        panel.allowsOtherFileTypes = true
        panel.message = "Choose a WireTunnels recovery kit (.\(RecoveryKit.fileExtension))"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        problem = nil
        passphrase = ""
        file = url
    }

    private func open() {
        guard let file else { return }
        do {
            let data = try Data(contentsOf: file)
            let (contents, label) = try RecoveryKit.open(data, passphrase: passphrase)
            model.restoreKit = contents
            model.restoreLabel = label
            passphrase = ""
            self.file = nil
        } catch {
            problem = error.localizedDescription
        }
    }
}

// MARK: - Join someone else's server

/// The joining side of an access request: this Mac makes its key pair (the private key stays in
/// its Keychain), shows a request code and the fingerprint to read to the administrator, then
/// takes the answer code and connects.
struct JoinServerSheet: View {
    /// Saves the server when the answer made this Mac a person's device (T8).
    var onMember: (ServerRecord) -> Void = { _ in }
    /// An answer code that arrived as a link.
    var initialAnswer: String? = nil
    @EnvironmentObject private var tunnelManager: TunnelManager
    @Environment(\.dismiss) private var dismiss
    @State private var name = ServerSetup.suggestedName(Host.current().localizedName ?? "")
    @State private var pending: PendingJoinStore.Pending?
    @State private var answer = ""
    @State private var problem: String?
    @State private var done: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Join someone else's server").font(.title3.weight(.semibold))
            if let done {
                Notice(tone: .good, title: "Connected to \(done)", message: "The tunnel is in your list. Your private key never left this Mac")
                HStack { Spacer(); Button("Done") { dismiss() }.buttonStyle(.borderedProminent) }
            } else if let pending {
                waiting(pending)
            } else {
                Text("For a server someone else manages. WireTunnels makes this Mac's key, which never leaves it, and a request link you send to the administrator.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text("When they accept, the administrator chooses what you get: your own devices only, or administrator.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("This Mac's name", text: $name).textFieldStyle(.roundedBorder)
                if initialAnswer != nil {
                    Text("The answer link you opened is for a request made on another Mac, or one that was cancelled.")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Button("Cancel") { dismiss() }
                    Spacer()
                    Button("Make the request") { start() }.buttonStyle(.borderedProminent).disabled(!ServerSetup.isName(name))
                }
            }
        }
        .padding(24)
        .frame(width: 480)
        .onAppear {
            if let initialAnswer { answer = initialAnswer }
            pending = PendingJoinStore.current()
        }
    }

    /// The request already made: the same link and fingerprint every time the window opens.
    @ViewBuilder
    private func waiting(_ pending: PendingJoinStore.Pending) -> some View {
        let code = JoinRequestCode(v: 1, name: pending.name, key: pending.publicKey).link
        Text("Request of \(pending.name), made \(pending.created.formatted(date: .abbreviated, time: .shortened)). It stays the same until it is answered or you cancel it: you can close this window.")
            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        Text("1. Send this request link to the server's administrator, by message or mail. It holds no secret. They paste it in the server's card, under Let someone in.")
            .font(.callout).fixedSize(horizontal: false, vertical: true)
        Text(code).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
        Button("Copy the request link") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(code, forType: .string)
        }
        .buttonStyle(.borderedProminent)
        Text("2. When they ask, read them this fingerprint, by voice or in person:").font(.callout)
        Text(KeyFingerprint.of(publicKey: pending.publicKey) ?? "").font(.title2.monospaced().weight(.semibold))
            .textSelection(.enabled).frame(maxWidth: .infinity)
        Text("3. They send back an answer link. Click it, or paste it here:").font(.callout)
        TextField("wiretunnels://access/…", text: $answer).textFieldStyle(.roundedBorder)
        AnswerPreview(text: answer, ownKey: pending.publicKey)
        if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
        HStack {
            Button("Cancel the request", role: .destructive) {
                PendingJoinStore.deleteAll()
                dismiss()
            }
            Spacer()
            Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Connect") { Task { await finish() } }.buttonStyle(.borderedProminent).disabled(JoinAnswerCode.parse(answer) == nil)
        }
    }

    private func start() {
        let keys = DeviceKeys.generate()
        let p = PendingJoinStore.Pending(name: name, publicKey: keys.publicKey, privateKey: keys.privateKey, created: Date())
        do { try PendingJoinStore.save(p); pending = p; problem = nil } catch { problem = error.localizedDescription }
    }

    /// The answer names the key it belongs to; the private key waits in this Mac's Keychain
    /// (also after this window was closed).
    private func finish() async {
        guard let code = JoinAnswerCode.parse(answer) else { problem = "This is not a WireTunnels answer link"; return }
        guard let stored = PendingJoinStore.load(publicKey: code.key) else {
            problem = "This answer is for a request made on another Mac, or one that was cancelled"
            return
        }
        do {
            done = try await ServerSetupModel.join(code, pending: stored, tunnels: tunnelManager, onMember: onMember)
        } catch {
            problem = error.localizedDescription
        }
    }
}

/// What an answer code will do, before Connect: the server's address and the network, with a
/// warning for a private address.
private struct AnswerPreview: View {
    let text: String
    let ownKey: String

    var body: some View {
        if let code = JoinAnswerCode.parse(text) {
            let host = String(code.endpoint.split(separator: ":").dropLast().joined(separator: ":"))
            VStack(alignment: .leading, spacing: 4) {
                Text("Connects to \(code.endpoint) · network \(code.network)" + (code.role.map { " · \($0)" } ?? ""))
                    .font(.caption.weight(.medium))
                Text(code.routeSummary).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if isPrivateHost(host) {
                    Text("\(host) is a private address: this works only if this Mac is on the server's network, or reaches it through another VPN. Otherwise ask the administrator for an answer with the server's public address.")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }
        } else if let hint = CodeHint.answerField(text, ownKey: ownKey) {
            Text(hint).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
    }
}
