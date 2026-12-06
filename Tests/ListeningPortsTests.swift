import Foundation

@main
struct ListeningPortsTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func socket(_ pid: Int32, port: Int = 3000, uid: UInt32 = 501, path: String? = "/usr/local/bin/node",
                       start: UInt64 = 77, address: String = "*") -> ListeningSocket {
        ListeningSocket(transport: .tcp, address: address, port: port, pid: pid, uid: uid,
                        command: "node", path: path, startTime: start)
    }

    static func main() {
        // `lsof -F pcuPn`: IPv4 and IPv6 duplicates, unbound and connected UDP.
        let output = """
        p410
        cControl Center
        u501
        f9
        PTCP
        n*:7000
        f10
        PTCP
        n*:7000
        p900
        cnode
        u501
        f20
        PTCP
        n127.0.0.1:3000
        f21
        PTCP
        n[::1]:3000
        f22
        PUDP
        n*:*
        f23
        PUDP
        n192.168.1.5:62247->17.1.2.3:443
        f24
        PUDP
        n*:5353
        """
        let parsed = ListeningPortParser.parse(output)
        expect(parsed.map(\.port) == [3000, 3000, 5353, 7000], "ports sorted, duplicates and connections dropped: \(parsed.map(\.port))")
        expect(parsed.filter { $0.port == 7000 }.count == 1, "IPv4 and IPv6 on the same address are one row")
        expect(parsed.first { $0.port == 3000 && $0.address == "::1" } != nil, "IPv6 addresses lose the brackets")
        expect(parsed.first { $0.port == 3000 }?.isLoopbackOnly == true, "127.0.0.1 and ::1 are this Mac only")
        expect(parsed.first { $0.port == 7000 }?.isLoopbackOnly == false, "* is reachable from the network")
        expect(parsed.first { $0.port == 5353 }?.transport == .udp, "UDP keeps its transport")
        expect(parsed.first { $0.port == 3000 }?.pid == 900 && parsed.first { $0.port == 3000 }?.command == "node",
               "each socket belongs to the process listed before it")

        // `socketfilterfw --getglobalstate`
        expect(ListeningPortParser.firewallIsOn("Firewall is enabled. (State = 1)") == true, "firewall on")
        expect(ListeningPortParser.firewallIsOn("Firewall is blocking all non-essential incoming connections. (State = 2)") == true,
               "block all counts as on")
        expect(ListeningPortParser.firewallIsOn("Firewall is disabled. (State = 0)") == false, "firewall off")
        expect(ListeningPortParser.firewallIsOn("something else") == nil, "unknown is not reported as off")

        // What may never be terminated from the app.
        func reason(_ socket: ListeningSocket, own: Set<Int32> = []) -> String? {
            ProcessTermination.protectedReason(socket, ownPIDs: own)
        }
        expect(reason(socket(900)) == nil, "an ordinary program can be terminated")
        expect(reason(socket(1, path: "/sbin/launchd")) != nil, "launchd never")
        expect(reason(socket(88, uid: 0, path: "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer")) != nil,
               "WindowServer would log the user out")
        expect(reason(socket(900), own: [900]) != nil, "not our own processes")
        expect(reason(socket(900, path: "/Applications/WireTunnels.app/Contents/MacOS/WireTunnels")) != nil, "not the app")
        expect(reason(socket(900, path: "/Library/Application Support/WireTunnels/bin/wireguard-go"))?.contains("Disconnect") == true,
               "a tunnel is stopped by disconnecting it, so its routes are removed")
        expect(reason(socket(900, path: "/Applications/Docker.app/Contents/MacOS/com.docker.backend"))?.contains("container") == true,
               "terminating Docker's proxy would stop all of Docker")
        expect(reason(socket(900, path: nil)) != nil, "a process that cannot be identified is not terminated")
        expect(reason(socket(900, start: 0)) != nil, "without a start time a reused PID cannot be told apart")
        expect(ProcessTermination.isSystemService("/usr/libexec/rapportd"), "macOS services are marked")
        expect(!ProcessTermination.isSystemService("/usr/local/bin/node"), "user installed tools are not")

        // The request is checked against a fresh list before any signal is sent.
        let live = [socket(900)]
        func refusal(_ request: TerminationRequest) -> String? {
            ProcessTermination.refusal(for: request, in: live, ownPIDs: [])
        }
        let good = TerminationRequest(pid: 900, startTime: 77, port: 3000, transport: .tcp, force: false)
        expect(refusal(good) == nil, "same process, same port")
        expect(refusal(TerminationRequest(pid: 900, startTime: 78, port: 3000, transport: .tcp, force: false)) != nil,
               "the PID now belongs to a newer process")
        expect(refusal(TerminationRequest(pid: 900, startTime: 77, port: 3001, transport: .tcp, force: false)) != nil,
               "it no longer listens on that port")
        expect(refusal(TerminationRequest(pid: 901, startTime: 77, port: 3000, transport: .tcp, force: false)) != nil,
               "an arbitrary PID is refused")
        expect(refusal(TerminationRequest(pid: 900, startTime: 77, port: 3000, transport: .udp, force: false)) != nil,
               "the transport must match")

        // The real process information of this test process.
        let me = ProcessInspector.info(getpid())
        expect(me != nil && me!.startTime > 0 && me!.uid == getuid() && me!.path?.isEmpty == false,
               "start time, owner and path are read from the system")
        print("PASS: listening ports are parsed, protected processes are refused and reused PIDs are caught")
    }
}
