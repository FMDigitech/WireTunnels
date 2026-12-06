import Foundation

/// The production methods of NetworkProfileManager run against a command service that can fail.
@MainActor
final class Fixture {
    struct Failure: Error {}
    struct Profile {
        var enableFirewall = true
        var dnsServers = ["9.9.9.9"]
        var proxy: ProxySettings? = ProxySettings()
    }
    final class CommandService {
        var releaseFails = false
        var releases = 0
        func applyProfileFirewall() async throws {}
        func releaseProfileFirewall() async throws {
            releases += 1
            if releaseFails { throw Failure() }
        }
        var dnsReleases = 0
        var proxyReleases = 0
        func applyProfileDNS(_ servers: [String]) async throws {}
        func releaseProfileDNS() async throws {
            dnsReleases += 1
            if releaseFails { throw Failure() }
        }
        func applyProfileProxy(_ settings: ProxySettings) async throws {}
        func releaseProfileProxy() async throws {
            proxyReleases += 1
            if releaseFails { throw Failure() }
        }
    }
    struct Log {
        func info(_ message: String) {}
        func warning(_ message: String) {}
    }

    let commandService = CommandService()
    let log = Log()
    var profiles = [Profile()]
    var errorMessage: String?
    var appliedDNS: [String]? = []
    var appliedProxy: ProxySettings?? = .some(nil)
    var appliedFirewall: Bool?
    var flushes = 0

    func flushAfterDNSChange() async { flushes += 1 }
    func releaseIfBlocked(_ servers: [String]) async {}

    // PRODUCTION_SYNC_PROXY_AND_DNS

    // PRODUCTION_RELEASE_ON_QUIT

    // PRODUCTION_SYNC_FIREWALL
}

@main
struct ProfileFirewallSyncTests {
    @MainActor
    static func main() async {
        func expect(_ condition: Bool, _ message: String) {
            guard condition else { print("FAIL: \(message)"); exit(1) }
        }

        let manager = Fixture()
        await manager.syncFirewall(true)
        manager.commandService.releaseFails = true
        await manager.syncFirewall(false)
        manager.commandService.releaseFails = false
        await manager.syncFirewall(false)
        expect(manager.commandService.releases == 2, "a failed release is retried at the next network change")
        await manager.syncFirewall(false)
        expect(manager.commandService.releases == 2, "a release that worked is not repeated")

        let quitting = Fixture()
        await quitting.syncFirewall(true)
        quitting.commandService.releaseFails = true
        await quitting.releaseOnQuit()
        quitting.commandService.releaseFails = false
        // A cancelled quit leaves the app running.
        await quitting.syncFirewall(false)
        expect(quitting.commandService.releases == 2, "a release that failed on quit is retried")

        let network = Fixture()
        await network.syncDNS(["9.9.9.9"])
        await network.syncProxy(ProxySettings())
        network.commandService.releaseFails = true
        await network.syncDNS([])
        await network.syncProxy(nil)
        expect(network.flushes == 1, "a DNS that was not given back needs no cache flush")
        network.commandService.releaseFails = false
        await network.syncDNS([])
        await network.syncProxy(nil)
        expect(network.commandService.dnsReleases == 2, "a failed DNS release is retried")
        expect(network.commandService.proxyReleases == 2, "a failed proxy release is retried")
        await network.syncDNS([])
        await network.syncProxy(nil)
        expect(network.commandService.dnsReleases == 2 && network.commandService.proxyReleases == 2,
               "releases that worked are not repeated")

        let leaving = Fixture()
        await leaving.syncDNS(["9.9.9.9"])
        await leaving.syncProxy(ProxySettings())
        leaving.commandService.releaseFails = true
        await leaving.releaseOnQuit()
        leaving.commandService.releaseFails = false
        await leaving.syncDNS([])
        await leaving.syncProxy(nil)
        expect(leaving.commandService.dnsReleases == 2, "a DNS release that failed on quit is retried")
        expect(leaving.commandService.proxyReleases == 2, "a proxy release that failed on quit is retried")

        // Standard users cannot release: without profiles that use them, the helper is not asked.
        let unused = Fixture()
        unused.profiles = []
        unused.appliedDNS = nil
        unused.appliedProxy = nil
        unused.commandService.releaseFails = true
        for _ in 1...2 {
            await unused.syncDNS([])
            await unused.syncProxy(nil)
        }
        expect(unused.commandService.dnsReleases == 0 && unused.commandService.proxyReleases == 0,
               "nothing to release when no profile uses DNS or a proxy")
        expect(unused.errorMessage == nil, "no error is shown")
        print("PASS: profile firewall, DNS and proxy are retried until they are really released")
    }
}
