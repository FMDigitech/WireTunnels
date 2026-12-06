import AppKit
import LocalAuthentication
import SwiftUI

// Adding a device from the Server card (T7, ROADMAP-PIATTAFORMA.md 1.1 and 1.3). The one place
// where a private key leaves the device it belongs to: phones with the official WireGuard apps
// get their configuration, key included, as a QR code. The rules, also checked by
// Tests/ServerSetupTests.swift on this file's source:
// - the key pair is made on this Mac; wtd receives only the public key;
// - the owner of this Mac confirms with Touch ID or the Mac's password before the QR or the file;
// - the QR is shown once: closing the window drops the configuration, it cannot be shown again;
// - the window is excluded from screenshots, recordings and screen sharing while it shows the key;
// - the configuration is never copied to the pasteboard, never logged, never stored by the app;
// - a computer's .conf is written only where the user chooses, readable only by the user.

struct AddDeviceSheet: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    /// Replace: a new configuration under the same name, then the old device is revoked.
    var replacing: ServerCardModel.Device? = nil
    /// A request code that arrived as a link: opens straight on "Mac with WireTunnels".
    var initialCode: String? = nil
    @Environment(\.dismiss) private var dismiss
    /// The address this device will use; the network's, or the server's public one.
    @State private var host = ""

    enum Kind: String, CaseIterable, Identifiable {
        case phone = "Phone or tablet", computer = "Computer", mac = "Mac with WireTunnels"
        var id: String { rawValue }
    }

    @State private var name = ""
    @State private var kind: Kind = .phone
    @State private var working = false
    @State private var problem: String?
    /// The configuration with the private key: only in this view's memory, only until it closes.
    @State private var config: String?
    @State private var saved = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let config {
                result(config)
            } else {
                form
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(ScreenCaptureShield(active: config != nil))
        .onDisappear { config = nil }
        .onAppear {
            if let replacing { name = replacing.peer.name }
            if initialCode != nil { kind = .mac }
            host = DeviceAddressSuggestion.suggested(network: model.record.plan.endpointHost, publicAddress: model.publicAddress)
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(replacing.map { "Replace \($0.peer.name)" } ?? "Add a device to \(model.record.plan.networkName)").font(.title3.weight(.semibold))
            if let replacing {
                Text("\(replacing.peer.name) gets a new key and the network's current settings. Its old configuration is revoked once the new one exists.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Picker("Device", selection: $kind) {
                ForEach(replacing == nil ? Kind.allCases : [.phone, .computer]) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            if kind == .mac {
                DeviceAddressField(host: $host, model: model)
                MacJoinSteps(model: model, tunnelActive: tunnelActive, host: host, initialCode: initialCode ?? "") { dismiss() }
            } else {
            TextField(kind == .phone ? "Anna's iPhone" : "Office PC", text: $name).textFieldStyle(.roundedBorder)
            DeviceAddressField(host: $host, model: model)
            Text(kind == .phone
                 ? "For the official WireGuard app on iPhone, iPad or Android: it reads the configuration from a QR code."
                 : "For a computer without WireTunnels: a .conf file to import in the WireGuard app.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Notice(tone: .warn, title: "The configuration contains the device's private key",
                   message: "Whoever sees the QR code or gets the file can connect as this device until you revoke it. WireTunnels asks for Touch ID or your password first, shows it once, and hides it from screenshots and screen sharing")
            if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button(kind == .phone ? "Show the QR code" : "Save the file…") { Task { await create() } }
                    .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                    .disabled(working || !ServerSetup.isName(name) || !ServerSetup.isHost(host))
            }
            }
        }
    }

    @ViewBuilder
    private func result(_ config: String) -> some View {
        Text(kind == .phone ? "Scan with the WireGuard app" : "\(name) is ready").font(.title3.weight(.semibold))
        if kind == .phone {
            if let image = QRCodeService.generate(from: config) {
                Image(nsImage: image).interpolation(.none).resizable().scaledToFit()
                    .frame(width: 280, height: 280).frame(maxWidth: .infinity)
                    .accessibilityLabel("QR code with \(name)'s configuration")
            }
            Text("In the WireGuard app: Add a tunnel, Create from QR code. This code is shown once: after you close this window it cannot be shown again. If you need it later, revoke \(name) and add it again.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else {
            Text(saved ? "The file is saved. Import it in the WireGuard app on that computer, then delete it." : "The file was not saved.")
                .font(.callout).foregroundStyle(.secondary)
        }
        HStack {
            Spacer()
            Button("Done") { self.config = nil; dismiss() }.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
        }
    }

    private func create() async {
        problem = nil
        working = true
        defer { working = false }
        guard await confirmOwner() else {
            problem = "The device was not added: the Mac's owner did not confirm"
            return
        }
        guard let made = await model.addDevice(named: name, tunnelActive: tunnelActive) else {
            problem = model.error ?? "The device was not added"
            return
        }
        if let replacing {
            await model.changeDevice(replacing, action: "revoke", tunnelActive: tunnelActive)
        }
        let routed = host == model.record.plan.endpointHost ? made : ClientConfigUpdate.withEndpointHost(made, host: host)
        if kind == .computer { saved = save(routed) }
        config = routed
    }

    /// Touch ID, or the Mac's password where there is none.
    private func confirmOwner() async -> Bool {
        let context = LAContext()
        var reason: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &reason) else { return false }
        return (try? await context.evaluatePolicy(.deviceOwnerAuthentication,
                                                   localizedReason: "show the private key of a new device")) ?? false
    }

    private func save(_ config: String) -> Bool {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(name).conf"
        panel.message = "This file contains \(name)'s private key: keep it only until it is imported"
        guard panel.runModal() == .OK, let url = panel.url else { return false }
        do {
            try Data(config.utf8).write(to: url, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            return true
        } catch {
            problem = "The file could not be saved: \(error.localizedDescription)"
            return false
        }
    }
}

/// Keeps the hosting window out of screenshots, recordings and screen sharing while `active`.
private struct ScreenCaptureShield: NSViewRepresentable {
    let active: Bool

    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ view: NSView, context: Context) {
        DispatchQueue.main.async { view.window?.sharingType = active ? .none : .readOnly }
    }

    static func dismantleNSView(_ view: NSView, coordinator: ()) {
        view.window?.sharingType = .readOnly
    }
}



/// "Address this device will use", with the warning for private addresses.
struct DeviceAddressField: View {
    @Binding var host: String
    @ObservedObject var model: ServerCardModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Server address for this device").font(.callout)
                TextField("203.0.113.7", text: $host).textFieldStyle(.roundedBorder).frame(maxWidth: 200)
                Text(":\(model.record.plan.listenPort)").font(.callout.monospaced()).foregroundStyle(.secondary)
                if let ip = model.publicAddress, ip != host { Button("Use \(ip)") { host = ip }.controlSize(.small) }
            }
            if isPrivateHost(host) {
                Text("Private address: this device connects only from the server's network. To connect from anywhere use the public address and forward UDP \(model.record.plan.listenPort) on the router.")
                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
