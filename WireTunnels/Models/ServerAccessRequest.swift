import CryptoKit
import Foundation
import Security

// Assisted access requests (PROGETTO-WTD.md 6.4, stage T3): a Mac with WireTunnels joins someone
// else's server without its private key ever leaving it. The joining Mac makes its key pair and
// shows a request code (name and public key) and a fingerprint; the administrator pastes the code
// in the Server card, types the fingerprint the other person reads aloud, and wtd creates the
// device only if it matches. The administrator sends back an answer code (the network's public
// parameters, no key); the joining Mac adds its own private key and connects.

/// The fingerprint wtd computes (internal/fingerprint): SHA-256 of a domain label, a zero byte and
/// the public key; the first 60 bits as 12 Crockford base32 symbols, XXXX-XXXX-XXXX.
nonisolated enum KeyFingerprint {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func of(publicKey base64: String) -> String? {
        guard let key = Data(base64Encoded: base64), key.count == 32 else { return nil }
        var input = Data("wiretunnels-fingerprint-v1".utf8)
        input.append(0)
        input.append(key)
        let sum = Array(SHA256.hash(data: input))
        var v: UInt64 = 0
        for b in sum[0..<8] { v = v << 8 | UInt64(b) }
        v >>= 4
        var out = [Character](repeating: "0", count: 12)
        for i in stride(from: 11, through: 0, by: -1) {
            out[i] = alphabet[Int(v & 31)]
            v >>= 5
        }
        let s = String(out)
        return "\(s.prefix(4))-\(s.dropFirst(4).prefix(4))-\(s.suffix(4))"
    }
}

/// What a joining Mac sends to the administrator: its name and public key, no secret.
nonisolated struct JoinRequestCode: Codable, Equatable {
    let v: Int
    let name: String
    let key: String

    static let prefix = "wiretunnels-join:"
    static let linkPrefix = "wiretunnels://join/"

    var text: String { Self.prefix + CodeLink.base64(self) }
    /// The same code as a link: clicked in a chat, it opens WireTunnels on the right window.
    var link: String { Self.linkPrefix + CodeLink.urlSafe(String(text.dropFirst(Self.prefix.count))) }

    static func parse(_ text: String) -> JoinRequestCode? {
        let t = CodeLink.normalize(text, link: linkPrefix, prefix: prefix)
        guard t.hasPrefix(prefix), let data = Data(base64Encoded: String(t.dropFirst(prefix.count))),
              let code = try? JSONDecoder().decode(JoinRequestCode.self, from: data), code.v == 1,
              ServerSetup.isName(code.name), KeyFingerprint.of(publicKey: code.key) != nil else { return nil }
        return code
    }
}

/// What the administrator sends back once wtd created the device: the network's public
/// parameters and the joining Mac's own public key, to match its waiting private key. No secret.
nonisolated struct JoinAnswerCode: Codable, Equatable {
    let v: Int
    let network: String
    let key: String
    var config: Config
    /// The token for the joining Mac (a person's, or an administrator's) and where to use it. It
    /// works only from the device whose key is `key`, so a copy of this code is useless without
    /// that Mac.
    var member: Member?

    struct Member: Codable, Equatable {
        let person: String
        let token: String
        let tokenID: String
        let networkID: String
        let serverAddress: String
        let peerID: String
        /// An administrator's token; `person` is then only the name shown for this Mac.
        var administrator: Bool?
    }

    struct Config: Codable, Equatable {
        let address: String
        let dns: [String]
        let serverPublicKey: String
        let endpoint: String
        let allowedIPs: [String]
        let persistentKeepalive: Int
    }

    static let prefix = "wiretunnels-access:"
    static let linkPrefix = "wiretunnels://access/"

    var link: String { Self.linkPrefix + CodeLink.urlSafe(String(text.dropFirst(Self.prefix.count))) }

    /// What the access in the code makes of the joining Mac, if it carries one.
    var role: String? {
        member.map { $0.administrator == true ? "as administrator" : "as \($0.person)" }
    }

    /// What the code connects to, shown before connecting: "203.0.113.7:51820".
    var endpoint: String { config.endpoint }

    /// The same answer with another address for the server (the public one, say): the network,
    /// keys and routes stay as they are.
    func withEndpointHost(_ host: String) -> JoinAnswerCode {
        var copy = self
        let port = config.endpoint.split(separator: ":").last.map(String.init) ?? "51820"
        copy.config = Config(address: config.address, dns: config.dns, serverPublicKey: config.serverPublicKey,
                             endpoint: "\(host):\(port)", allowedIPs: config.allowedIPs, persistentKeepalive: config.persistentKeepalive)
        return copy
    }

    init(network: String, key: String, config: WTDClientConfig, member: Member? = nil) {
        v = 1
        self.member = member
        self.network = network
        self.key = key
        self.config = Config(address: config.address, dns: config.dns, serverPublicKey: config.serverPublicKey,
                             endpoint: config.endpoint, allowedIPs: config.allowedIPs, persistentKeepalive: config.persistentKeepalive)
    }

    var text: String { Self.prefix + CodeLink.base64(self) }

    static func parse(_ text: String) -> JoinAnswerCode? {
        let t = CodeLink.normalize(text, link: linkPrefix, prefix: prefix)
        guard t.hasPrefix(prefix), let data = Data(base64Encoded: String(t.dropFirst(prefix.count))),
              let code = try? JSONDecoder().decode(JoinAnswerCode.self, from: data), code.v == 1,
              ServerSetup.isName(code.network), code.clientConfig.isWellFormed,
              // The member's token is sent to this address in HTTP, inside the tunnel.
              code.member.map({ isPrivateHost($0.serverAddress) }) ?? true else { return nil }
        return code
    }

    /// What the code routes and which DNS it sets, shown before Connect.
    var routeSummary: String {
        let all = config.allowedIPs.contains { $0.hasSuffix("/0") }
        let routes = all ? "All traffic goes through it" : "Routes \(config.allowedIPs.joined(separator: ", ")) through it"
        return config.dns.isEmpty ? routes : routes + " · DNS \(config.dns.joined(separator: ", "))"
    }

    var clientConfig: WTDClientConfig {
        WTDClientConfig(address: config.address, dns: config.dns, serverPublicKey: config.serverPublicKey,
                        endpoint: config.endpoint, allowedIPs: config.allowedIPs, persistentKeepalive: config.persistentKeepalive)
    }
}

/// wtd's access request, as /v1/networks/{id}/access-requests lists it.
nonisolated struct WTDAccessRequest: Decodable, Equatable, Identifiable {
    let id: String
    let name: String
    let publicKey: String
    let state: String
    let attempts: Int
    let createdAt: Date
    let expiresAt: Date
    enum CodingKeys: String, CodingKey {
        case id, name, state, attempts
        case publicKey = "public_key", createdAt = "created_at", expiresAt = "expires_at"
    }
}

nonisolated struct WTDAccessRequestsBody: Decodable {
    let accessRequests: [WTDAccessRequest]
    enum CodingKeys: String, CodingKey { case accessRequests = "access_requests" }
}

/// The joining Mac's key pair while it waits for the answer: in the Keychain, this device only.
nonisolated enum PendingJoinStore {
    private static let service = "WireTunnels pending join"

    struct Pending: Codable, Equatable {
        let name: String
        let publicKey: String
        let privateKey: String
        let created: Date
    }

    static func save(_ p: Pending) throws {
        delete(publicKey: p.publicKey)
        let data = try JSONEncoder().encode(p)
        let item: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                   kSecAttrAccount as String: p.publicKey, kSecValueData as String: data,
                                   kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw ServerSetupError.invalid("The Keychain refused the new key (\(status))") }
    }

    static func load(publicKey: String) -> Pending? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: publicKey, kSecReturnData as String: true]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(Pending.self, from: data)
    }

    static func delete(publicKey: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: publicKey]
        SecItemDelete(query as CFDictionary)
    }

    /// The request still waiting for its answer, if any (the newest one). Its link and
    /// fingerprint are shown again until it is answered or cancelled.
    static func current() -> Pending? { all().max { $0.created < $1.created } }

    static func deleteAll() {
        for pending in all() { delete(publicKey: pending.publicKey) }
    }

    /// The Keychain lists the accounts first: it does not return several secrets in one query.
    private static func all() -> [Pending] {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecMatchLimit as String: kSecMatchLimitAll, kSecReturnAttributes as String: true]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { ($0[kSecAttrAccount as String] as? String).flatMap { load(publicKey: $0) } }
    }
}

nonisolated struct WTDPerson: Decodable, Equatable, Identifiable {
    let id: String
    let name: String
    let state: String
}

nonisolated struct WTDPersonsBody: Decodable { let persons: [WTDPerson] }

/// The confirm answer's member part (T8).
nonisolated struct WTDConfirmBody: Decodable {
    struct Member: Decodable {
        struct Person: Decodable { let id: String; let name: String }
        struct Token: Decodable { let id: String }
        let person: Person
        let token: Token
        let secret: String
    }
    struct Peer: Decodable { let id: String }
    struct Admin: Decodable {
        struct Token: Decodable { let id: String }
        let token: Token
        let secret: String
    }
    let peer: Peer
    let clientConfig: WTDClientConfig
    let member: Member?
    let admin: Admin?
    enum CodingKeys: String, CodingKey { case peer, member, admin, clientConfig = "client_config" }
}

/// One of wtd's API tokens, as GET /v1/tokens lists it (never the secret).
nonisolated struct WTDToken: Decodable, Equatable, Identifiable {
    let id: String
    let name: String
    let owner: Bool
    let grants: [String: String]
    let expiresAt: Date
    let revokedAt: Date?
    /// The only device the token works through; nil for the owners made over SSH.
    let peerID: String?
    enum CodingKeys: String, CodingKey {
        case id, name, owner, grants
        case expiresAt = "expires_at", revokedAt = "revoked_at", peerID = "peer_id"
    }

    /// Who administers `network` now: owners, and administrators of it.
    static func administrators(_ tokens: [WTDToken], network: String, now: Date = Date()) -> [WTDToken] {
        tokens.filter { $0.revokedAt == nil && $0.expiresAt > now && ($0.owner || $0.grants[network] == "admin") }
    }
}

nonisolated struct WTDTokensBody: Decodable { let tokens: [WTDToken] }

/// Codes travel as links (wiretunnels://join/…, wiretunnels://access/…) or as text; both read the same.
nonisolated enum CodeLink {
    /// Sorted keys: the same request or answer is always written as the same code.
    static func base64<T: Encodable>(_ value: T) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return (try? encoder.encode(value))?.base64EncodedString() ?? ""
    }

    static func urlSafe(_ base64: String) -> String {
        base64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// A link becomes the text form; text stays as it is.
    static func normalize(_ text: String, link: String, prefix: String) -> String {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix(link) else { return t }
        var b = String(t.dropFirst(link.count)).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return prefix + b
    }
}

/// What to say under a field when its text is not the code it expects: the request link goes to
/// the administrator, the answer link goes back to the Mac that asked.
nonisolated enum CodeHint {
    /// Under the administrator's field, which takes a request.
    static func requestField(_ text: String) -> String? {
        if text.isEmpty || JoinRequestCode.parse(text) != nil { return nil }
        if JoinAnswerCode.parse(text) != nil {
            return "This is an answer link (wiretunnels://access/…): it goes to the Mac that asked. Here you need their request link (wiretunnels://join/…)"
        }
        return "This is not a request link. It starts with wiretunnels://join/… and their Mac shows it under Join a server"
    }

    /// Under the joining Mac's field, which takes an answer. `ownKey`: the waiting request's key.
    static func answerField(_ text: String, ownKey: String?) -> String? {
        if text.isEmpty || JoinAnswerCode.parse(text) != nil { return nil }
        if let request = JoinRequestCode.parse(text) {
            return request.key == ownKey
                ? "This is your own request link: send it to the administrator. Here goes what they send back (wiretunnels://access/…)"
                : "This is a request to join, not an answer. The server's administrator pastes it in the server's card, under Let someone in"
        }
        return "This is not an answer link. The administrator's answer starts with wiretunnels://access/…"
    }
}

/// Whether a host is a private address (10/8, 172.16/12, 192.168/16, 100.64/10): devices outside
/// that network cannot reach it.
nonisolated func isPrivateHost(_ host: String) -> Bool {
    guard let p = IPv4Prefix(host + "/32") else { return false }
    return p.isPrivate || IPv4Prefix("100.64.0.0/10")!.contains(host: host)
}

/// Which address a new device should get: the network's, unless it is private and the server
/// has a public one.
nonisolated enum DeviceAddressSuggestion {
    static func suggested(network: String, publicAddress: String?) -> String {
        if isPrivateHost(network), let publicAddress { return publicAddress }
        return network
    }
}
