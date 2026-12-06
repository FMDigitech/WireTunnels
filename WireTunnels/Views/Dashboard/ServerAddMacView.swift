import AppKit
import SwiftUI

// The "Mac with WireTunnels" choice of Add a device: an assisted access request. Kept out of
// ServerAddDeviceView.swift on purpose: that file shows private keys and must never touch the
// pasteboard (checked by the tests); the answer code here holds no private key.
/// Adding a Mac that has WireTunnels (access request, 6.4): its key never leaves it. The other
/// person opens Server, Join a server, and sends their request link; here the administrator
/// pastes it, types the fingerprint read aloud, chooses what the device gets (one of their own,
/// a person, or, from an owner, another administrator), and gets the answer link to send back.
struct MacJoinSteps: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    /// The address the answer code will carry.
    let host: String
    var initialCode: String = ""
    let close: () -> Void
    @State private var code = ""
    @State private var request: WTDAccessRequest?
    @State private var fingerprint = ""
    @State private var owner = ""
    @State private var newPerson = ""
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Only the answer of this request: an earlier one stays on the server's card.
            if let request, let answer = model.answerCode, JoinAnswerCode.parse(answer)?.key == request.publicKey {
                Notice(tone: .good, title: "\(request.name) is added: send this answer link back",
                       message: JoinAnswerCode.parse(answer)?.member == nil
                        ? "It holds no secret. They click it, or paste it in Join a server, and press Connect"
                        : "It holds \(JoinAnswerCode.parse(answer)?.member?.administrator == true ? "administrator access" : "their own access"), which works only from their Mac: send it privately. They click it, or paste it in Join a server, and press Connect")
                if let parsed = JoinAnswerCode.parse(answer) {
                    Text("It connects to \(parsed.endpoint)" + (parsed.role.map { " \($0)" } ?? "")).font(.caption).foregroundStyle(.secondary)
                    Text(parsed.link).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
                }
                HStack {
                    Button("Copy the answer link") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(JoinAnswerCode.parse(answer)?.link ?? answer, forType: .string)
                    }
                    .buttonStyle(.borderedProminent)
                    Spacer()
                    Button("Done") { model.answerCode = nil; close() }
                }
            } else if let request {
                Text("2. Ask \(request.name) to read you the fingerprint shown on their Mac, by voice or in person, and type it here:")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                TextField("7KQ2-M9XD-3HNP", text: $fingerprint).textFieldStyle(.roundedBorder).font(.title3.monospaced())
                Text("This proves the code was not changed on the way. After three wrong tries the request is refused.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("3. What do they get?").font(.callout)
                Picker("What do they get?", selection: $owner) {
                    Text("One of my devices").tag("")
                    Text("A new person…").tag("new")
                    ForEach(model.persons.filter { $0.state == "active" }) { Text($0.name).tag($0.id) }
                    if model.record.isOwner {
                        Divider()
                        Text("Another administrator").tag("admin")
                    }
                }
                .labelsHidden()
                if owner == "new" {
                    TextField("Their name, such as Anna", text: $newPerson).textFieldStyle(.roundedBorder)
                }
                if owner == "admin" {
                    Notice(tone: .warn, title: "They manage devices and people",
                           message: "They add devices and people, and suspend or change devices other than yours and other administrators'. They cannot revoke, disable people, invite administrators or change the network. You can remove them later under Administrators")
                } else {
                    Text(owner.isEmpty
                         ? "It connects, and you manage it from here. It does not make that Mac an administrator"
                         : "They connect, and see and manage only their own devices. It does not make them an administrator")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if let error = model.error { Text(error).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Button("Reject the request", role: .destructive) { Task { await model.rejectRequest(request); close() } }
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button(owner == "admin" ? "Make administrator" : "Confirm") { Task { await confirm(request) } }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                        .disabled(working || fingerprint.filter { $0.isLetter || $0.isNumber }.count != 12
                                  || (owner == "new" && !ServerSetup.isName(newPerson)))
                }
            } else {
                Text("For a Mac where WireTunnels is installed. Its private key never leaves it, so nothing secret travels.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text("1. On that Mac: Server, Join a server. It shows a request link: ask them to send it to you, then paste it here.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                TextField("wiretunnels://join/…", text: $code).textFieldStyle(.roundedBorder)
                if let hint = CodeHint.requestField(code) {
                    Text(hint).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                if !tunnelActive { Text("Connect the tunnel to this server first.").font(.caption).foregroundStyle(.orange) }
                if let error = model.error { Text(error).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Button("Cancel") { close() }
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button("Continue") { Task { await start() } }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                        .disabled(working || !tunnelActive || JoinRequestCode.parse(code) == nil)
                }
            }
        }
        .task {
            model.error = nil
            if !initialCode.isEmpty && code.isEmpty { code = initialCode }
            await model.loadPersons()
            await model.loadRequests()
            // Already registered: straight to the fingerprint, nothing new is sent.
            if request == nil, let parsed = JoinRequestCode.parse(code) {
                request = model.requests.first { $0.publicKey == parsed.key }
            }
        }
    }

    private func start() async {
        working = true
        defer { working = false }
        model.error = nil
        request = await model.requestFor(code: code)
    }

    private func confirm(_ request: WTDAccessRequest) async {
        working = true
        defer { working = false }
        model.error = nil
        let choice: ServerCardModel.Owner
        switch owner {
        case "": choice = .myDevice
        case "admin": choice = .coAdministrator
        case "new": choice = .newPerson(newPerson.trimmingCharacters(in: .whitespaces))
        default: choice = model.persons.first { $0.id == owner }.map { .person($0) } ?? .myDevice
        }
        await model.confirmRequest(request, fingerprint: fingerprint, owner: choice, tunnelActive: tunnelActive)
        // The answer carries the address chosen for this device (the public one, say).
        if let text = model.answerCode, let answer = JoinAnswerCode.parse(text), !host.isEmpty,
           !answer.endpoint.hasPrefix(host + ":") {
            model.answerCode = answer.withEndpointHost(host).text
        }
    }
}
