import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Writes an encrypted-DNS configuration profile for the user to install in System Settings.
struct EncryptedDNSSheet: View {
    private static let custom = "custom"

    let currentSSID: String?
    @Environment(\.dismiss) private var dismiss
    @State private var provider = "quad9"
    @State private var transport = EncryptedDNSProfile.Transport.https
    @State private var server = ""
    @State private var addresses = ""
    @State private var excluded = ""
    @State private var error: String?
    @State private var saved: URL?

    private var profile: EncryptedDNSProfile {
        var profile = EncryptedDNSProfile.preset(provider, transport: transport)
            ?? EncryptedDNSProfile(name: "Custom", transport: transport,
                                   server: server.trimmingCharacters(in: .whitespaces),
                                   addresses: addresses.split { $0 == "," || $0.isWhitespace }.map(String.init))
        profile.excludedSSIDs = excluded.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return profile
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    Text("Encrypted DNS is set by macOS, through a configuration profile. WireTunnels writes the file; you install it in System Settings, and remove it there to turn it off. WireTunnels cannot switch it on or off.")
                        .font(.callout)
                }
                Section("Server") {
                    Picker("Provider", selection: $provider) {
                        ForEach(DNSPreset.all) { Text($0.name).tag($0.id) }
                        Text("Custom").tag(Self.custom)
                    }
                    Picker("Protocol", selection: $transport) {
                        ForEach(EncryptedDNSProfile.Transport.allCases) { Text($0.displayName).tag($0) }
                    }
                    if provider == Self.custom {
                        TextField(transport == .https ? "https://dns.example.com/dns-query" : "dns.example.com", text: $server)
                        TextField("Server IP addresses (optional)", text: $addresses)
                        if !server.isEmpty, let problem = profile.problem {
                            Text(problem).font(.caption).foregroundStyle(.red)
                        }
                    }
                }
                Section("Keep the usual DNS on these Wi-Fi networks") {
                    TextEditor(text: $excluded).frame(height: 56).font(.body)
                        .accessibilityLabel("Wi-Fi networks to exclude, one per line")
                    if let currentSSID {
                        Button("Add current network (\(currentSSID))") {
                            excluded += (excluded.isEmpty || excluded.hasSuffix("\n") ? "" : "\n") + currentSSID
                        }
                        .disabled(profile.excludedSSIDs.contains(currentSSID))
                    }
                }
                Section {
                    Text("It covers the whole Mac, and can stop some sign-in pages from opening. A connected tunnel may use a different DNS. Apple marks this kind of profile deprecated from macOS 27.")
                        .font(.caption).foregroundStyle(.secondary)
                    if let error { Text(error).font(.callout).foregroundStyle(.red) }
                    if let saved {
                        Text("Saved. Approve it in System Settings › General › Device Management.")
                            .font(.callout)
                        Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([saved]) }
                    }
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(saved == nil ? "Cancel" : "Done") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save and Open…") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(profile.problem != nil)
            }
            .padding()
        }
        .frame(width: 480, height: 520)
    }

    private func save() {
        error = nil
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Encrypted DNS.mobileconfig"
        panel.allowedContentTypes = UTType(filenameExtension: "mobileconfig").map { [$0] } ?? []
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try profile.data().write(to: url, options: .atomic)
            saved = url
            if !NSWorkspace.shared.open(url) { error = "The profile was saved but could not be opened." }
        } catch {
            self.error = error.localizedDescription
        }
    }
}
