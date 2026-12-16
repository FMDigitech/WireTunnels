import Foundation

@main
struct LinkQualityTests {
    static func main() {
        let t0 = Date(timeIntervalSince1970: 0)
        func samples(_ values: [Double?]) -> [ProbeSample] {
            values.enumerated().map { ProbeSample(time: t0.addingTimeInterval(Double($0.offset)), latencyMs: $0.element) }
        }
        let thresholds = QualityThresholds.standard

        let calm = LinkQualityStats(samples: samples([20, 22, 25, 30, 41]))
        precondition(calm.medianMs == 25 && calm.p95Ms == 41 && calm.lost == 0, "median and 95% come from sorted replies")
        precondition(thresholds.level(for: calm) == .good, "low latency, no loss is good")

        let slow = LinkQualityStats(samples: samples([70, 80, 90]))
        precondition(thresholds.level(for: slow) == .fair, "60 ms or more is fair")
        precondition(thresholds.level(for: LinkQualityStats(samples: samples([200, 210]))) == .poor, "150 ms or more is poor")

        let lossy = LinkQualityStats(samples: samples([20, nil, 20, 20, 20]))
        precondition(lossy.lossPercent == 20, "1 of 5 lost is 20%")
        precondition(thresholds.level(for: lossy) == .poor, "loss over 3% is poor")

        let allLost = LinkQualityStats(samples: samples([nil, nil]))
        precondition(thresholds.level(for: allLost) == .poor, "no reply at all is poor, not unmeasured")
        precondition(thresholds.level(for: LinkQualityStats(samples: [])) == .unmeasured, "no probes means not measured")

        precondition(QualityThresholds(fairPingMs: 100, poorPingMs: 50).isValid == false, "fair above poor is invalid")
        let plan = ProbePlan(intervalSeconds: 5, retentionHours: 24)
        precondition(plan.probesPerDay == 17_280, "one probe every 5 s is 17,280 a day")
        precondition(RateFormat.text(mbps: 92.46) == "92.5 Mbps" && RateFormat.text(mbps: 250) == "250 Mbps", "busy rates read in Mbps")
        precondition(RateFormat.text(mbps: 0.024) == "24.0 kbps", "3 KB/s must not read 0.0 Mbps")
        precondition(RateFormat.text(mbps: 0.35) == "350 kbps" && RateFormat.text(mbps: 0.0004) == "<1 kbps", "quiet rates read in kbps")
        precondition(RateFormat.text(mbps: 0) == "0 kbps", "only an exact zero reads zero")
        let tunnelID = UUID()
        var settings = MonitoringSettings(destination: "1.1.1.1")
        precondition(settings.destination(for: tunnelID) == "1.1.1.1", "without its own host a tunnel uses the global one")
        settings.tunnelDestinations[tunnelID.uuidString] = " 10.8.0.1 "
        precondition(settings.destination(for: tunnelID) == "10.8.0.1" && settings.destination(for: UUID()) == "1.1.1.1",
                     "a tunnel's own host replaces the global one only for that tunnel")
        settings.tunnelDestinations[tunnelID.uuidString] = "10.8.0.1; rm"
        precondition(settings.validationMessage != nil, "a per-tunnel host is validated like the global one")
        let old = #"{"enabled":true,"destination":"9.9.9.9","intervalSeconds":30,"retentionHours":6,"thresholds":{"fairPingMs":60,"poorPingMs":150,"fairLossPercent":1,"poorLossPercent":3}}"#
        let decoded = try? JSONDecoder().decode(MonitoringSettings.self, from: Data(old.utf8))
        precondition(decoded?.enabled == true && decoded?.destination == "9.9.9.9" && decoded?.intervalSeconds == 30
                     && decoded?.tunnelDestinations.isEmpty == true, "settings saved before per-tunnel hosts still load")
        let roundTrip = try? JSONDecoder().decode(MonitoringSettings.self, from: JSONEncoder().encode(MonitoringSettings(tunnelDestinations: ["a": "10.0.0.1"])))
        precondition(roundTrip?.tunnelDestinations == ["a": "10.0.0.1"], "per-tunnel hosts survive saving")
        let split = ["10.8.0.0/24", "10.10.0.0/24"]
        precondition(MonitoringSettings.isOutside(["1.1.1.1"], allowedIPs: split), "a public IP is not carried by a split tunnel")
        precondition(!MonitoringSettings.isOutside(["10.8.0.1"], allowedIPs: split), "the server's tunnel address is carried")
        precondition(!MonitoringSettings.isOutside(["1.1.1.1"], allowedIPs: ["0.0.0.0/0"]), "a full tunnel carries every IPv4 host")
        precondition(!MonitoringSettings.isOutside(["10.8.0.1"], allowedIPs: ["10.8.0.1"]), "a bare AllowedIPs address counts as /32")
        precondition(MonitoringSettings.isOutside(["2606:4700::1111"], allowedIPs: ["0.0.0.0/0"]), "IPv4-only tunnel does not carry IPv6")
        precondition(!MonitoringSettings.isOutside(["example.com"], allowedIPs: split), "an unresolved name is not judged")
        precondition(!MonitoringSettings.isOutside([], allowedIPs: split), "a name that resolves to nothing is not judged")
        precondition(!MonitoringSettings.isOutside(["1.1.1.1", "10.8.0.5"], allowedIPs: split), "one carried address is enough")

        precondition(PingService.ipv4Addresses(of: "10.8.0.1") == ["10.8.0.1"], "an IP literal resolves to itself")
        precondition(PingService.ipv4Addresses(of: "localhost").contains("127.0.0.1"), "a host name resolves to its IPv4 addresses")
        precondition(PingService.ipv4Addresses(of: "no-such-host.invalid").isEmpty, "an unknown name resolves to nothing")

        precondition(MonitoringSettings.suggestedHost(tunnelAddresses: ["10.8.0.25/32"], allowedIPs: split) == "10.8.0.1",
                     "a /32 client address takes its network from AllowedIPs")
        precondition(MonitoringSettings.suggestedHost(tunnelAddresses: ["10.7.0.4/24"], allowedIPs: ["0.0.0.0/0"]) == "10.7.0.1",
                     "a full tunnel takes its network from the tunnel address")
        precondition(MonitoringSettings.suggestedHost(tunnelAddresses: ["10.8.0.25/32"], allowedIPs: ["10.0.0.0/8"]) == nil,
                     "a /8 route is too broad to guess the server from")
        precondition(MonitoringSettings.suggestedHost(tunnelAddresses: ["10.8.0.1/24"], allowedIPs: split) == nil,
                     "no guess when the tunnel's own address is the first one")
        precondition(MonitoringSettings.suggestedHost(tunnelAddresses: ["fd00::2/64"], allowedIPs: ["::/0"]) == nil, "IPv6 is not guessed")

        let silent = LinkQualityStats(samples: samples([nil, nil, nil]))
        let now = t0.addingTimeInterval(10)
        precondition(silent.hostIsSilent(lastHandshake: now.addingTimeInterval(-60), now: now), "all lost with a fresh handshake: host ignores pings")
        precondition(!silent.hostIsSilent(lastHandshake: now.addingTimeInterval(-400), now: now), "all lost with a stale handshake: really poor")
        precondition(!silent.hostIsSilent(lastHandshake: nil, now: now), "no handshake at all: really poor")
        precondition(!LinkQualityStats(samples: samples([nil, nil])).hostIsSilent(lastHandshake: now, now: now), "two probes are too few to judge")
        precondition(!LinkQualityStats(samples: samples([nil, 20, nil])).hostIsSilent(lastHandshake: now, now: now), "a host that replies is not silent")
        print("PASS: link quality verdicts, percentiles, thresholds, probe cost and rate formatting, per-tunnel monitoring hosts, hosts outside the tunnel, host suggestion, silent hosts, name resolution")
    }
}
