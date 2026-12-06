import Foundation

@main
struct DockerContainersTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func main() {
        let web = String(repeating: "a", count: 64)
        let db = String(repeating: "b", count: 64)
        // Shapes of `docker ps --format '{{json .}}'`, with a warning line in between.
        let output = """
        {"ID":"\(db)","Names":"db","Image":"postgres:16","State":"exited","Status":"Exited (0) 2 days ago","Ports":"","Labels":""}
        WARNING: something unrelated
        {"ID":"\(web)","Names":"shop-web-1","Image":"nginx","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:9000->9000/tcp, 0.0.0.0:51820-51829->51820-51829/udp, 5432/tcp","Labels":"a=1,com.docker.compose.project=shop"}
        {"ID":"; rm -rf","Names":"bad","Image":"x","State":"running","Status":"","Ports":"","Labels":""}
        """
        let containers = DockerParser.containers(output)
        expect(containers.map(\.name) == ["shop-web-1", "db"], "running first, invalid ids dropped: \(containers.map(\.name))")
        let first = containers[0]
        expect(first.composeProject == "shop" && containers[1].composeProject == nil, "compose project from the labels")
        expect(first.ports.count == 4, "published ports only, one per address: \(first.ports)")
        expect(first.ports.contains { $0.address == "::" && $0.hostPorts == 8080...8080 }, "IPv6 loses the brackets")
        expect(first.ports.first { $0.hostPorts.lowerBound == 9000 }?.isLoopbackOnly == true, "127.0.0.1 is this Mac only")
        expect(first.ports.first { $0.transport == "udp" }?.label == "51820-51829 → 51820-51829/udp", "ranges are kept")

        expect(DockerParser.container(publishing: 8080, transport: .tcp, in: containers)?.id == web, "port to container")
        expect(DockerParser.container(publishing: 51825, transport: .udp, in: containers)?.id == web, "inside a range")
        expect(DockerParser.container(publishing: 8080, transport: .udp, in: containers) == nil, "transport matters")
        expect(DockerParser.container(publishing: 5432, transport: .tcp, in: containers) == nil, "not published")

        let usage = DockerParser.usage("{\"ID\":\"\(web)\",\"CPUPerc\":\"1.25%\",\"MemUsage\":\"20MiB / 8GiB\"}")
        expect(usage[web] == DockerUsage(cpu: "1.25%", memory: "20MiB / 8GiB"), "CPU and memory per container")
        expect(DockerParser.isContainerID(web) && !DockerParser.isContainerID("--all"), "only ids reach the command line")
        print("PASS: docker containers, published ports and usage are parsed and matched to the Mac's ports")
    }
}
