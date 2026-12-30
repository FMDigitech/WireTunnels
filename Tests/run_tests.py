#!/usr/bin/env python3
"""Compile and run disconnect regression suites without Xcode test targets."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def run_suite(directory, name, sources, args=(), flags=()):
    executable = directory / (name + '-tests')
    subprocess.run([
        'swiftc', '-module-cache-path', str(directory / 'module-cache'), *flags,
        *[str(ROOT / source) for source in sources], '-o', str(executable)
    ], check=True)
    subprocess.run([str(executable), *map(str, args)], check=True)


def main():
    with tempfile.TemporaryDirectory(prefix='wiretunnels-tests-') as temporary:
        directory = Path(temporary)
        status_model = 'WireTunnels/Models/TunnelStatus.swift'
        run_suite(directory, 'dns-recovery', ['WireTunnelsHelper/DNSRecoveryService.swift', 'WireTunnelsHelper/RuntimeConfigLocator.swift',
                                           'Shared/EngineMarker.swift',
                                           'Tests/DNSRecoveryTests.swift'])
        run_suite(directory, 'wireguard-dns', ['WireTunnels/Services/WireGuardConfigParser.swift', 'Tests/WireGuardDNSTests.swift'])
        run_suite(directory, 'ip-family-routing', ['WireTunnels/Services/WireGuardConfigParser.swift', 'Tests/IPFamilyRoutingTests.swift'])
        run_suite(directory, 'ip-family-leak', ['WireTunnels/Services/WireGuardConfigParser.swift',
                  'WireTunnels/Models/IPFamilyLeak.swift', 'Tests/IPFamilyLeakDetectorTests.swift'])
        run_suite(directory, 'ip-family-leak-fix', ['WireTunnels/Services/WireGuardConfigParser.swift',
                  'WireTunnels/Models/IPFamilyLeak.swift', 'WireTunnels/Services/IPFamilyLeakFix.swift',
                  'Tests/IPFamilyLeakFixTests.swift'])
        run_suite(directory, 'route-lookup', ['WireTunnels/Services/WireGuardConfigParser.swift',
                  'WireTunnels/Services/RouteLookupService.swift', 'Tests/RouteLookupTests.swift'])
        run_suite(directory, 'network-conflict', ['WireTunnels/Services/WireGuardConfigParser.swift',
                  'WireTunnels/Models/NetworkConflict.swift', 'Tests/NetworkConflictTests.swift'])
        run_suite(directory, 'dns-probe', ['WireTunnels/Models/DNSProbe.swift', 'Tests/DNSProbeTests.swift'])
        run_suite(directory, 'dev-tools', ['WireTunnels/Models/DevTools.swift', 'Tests/DevToolsTests.swift'])
        run_suite(directory, 'handshake-health', ['WireTunnels/Models/HandshakeHealth.swift', 'Tests/HandshakeHealthTests.swift'])
        run_suite(directory, 'proxy-settings', ['Shared/ProxySettings.swift', 'Tests/ProxySettingsTests.swift'])
        run_suite(directory, 'app-split', ['Shared/AppSplit.swift', 'Tests/AppSplitTests.swift'])
        run_suite(directory, 'split-sockets', ['WireTunnelsSplitProxy/SocketIO.swift', 'Tests/SplitSocketTests.swift'],
                  flags=('-parse-as-library',))
        run_suite(directory, 'mesh-vpn', ['WireTunnels/Models/MeshVPN.swift', 'Tests/MeshVPNTests.swift'])
        server_models = sorted(str(p.relative_to(ROOT)) for p in (ROOT / 'WireTunnels/Models').glob('Server*.swift'))
        run_suite(directory, 'server-setup', [*server_models, 'WireTunnels/Services/ServerSSH.swift',
                  'Tests/ServerSetupTests.swift'], args=[ROOT])
        subprocess.run(['python3', str(ROOT / 'Tests/test_server_scripts.py')], check=True)
        runner = (ROOT / 'WireTunnels/Services/MeshVPNService.swift').read_text()
        runner_fixture = directory / 'MeshVPNRunnerFixture.swift'
        runner_fixture.write_text('import Foundation\n' + runner[:runner.index('@MainActor')])
        run_suite(directory, 'mesh-vpn-runner', ['WireTunnels/Models/MeshVPN.swift', str(runner_fixture),
                  'Tests/MeshVPNRunnerTests.swift'])
        service = (ROOT / 'WireTunnels/Services/WireGuardCommandService.swift').read_text()
        operation = service[service.index('    private func getHelper()'):service.index('    func helperVersion()')]
        stop_call = service[service.index('    func stopTunnel('):]
        assert 'ownConnection: true' in stop_call[:stop_call.index('helper.stopTunnel')]
        connection_fixture = directory / 'HelperConnectionFixture.swift'
        connection_fixture.write_text('''import Foundation
@MainActor final class Service {
    nonisolated private static let operationTimeoutNanoseconds: UInt64 = 700_000_000
    private var connection: NSXPCConnection?
    private let injectedHelper: WireguardHelperProtocol? = nil
    private let endpoint: NSXPCListenerEndpoint
    init(endpoint: NSXPCListenerEndpoint) { self.endpoint = endpoint }
    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(listenerEndpoint: endpoint)
        conn.remoteObjectInterface = NSXPCInterface(with: WireguardHelperProtocol.self)
        conn.resume()
        return conn
    }
    func invalidateConnection() { connection?.invalidate(); connection = nil }
    func poll() async throws {
        try await performHelperOperation(timeoutDescription: "poll") { helper, complete in helper.status { _ in complete(.success(())) } }
    }
    func stop() async throws {
        try await performHelperOperation(timeoutDescription: "stop", timeoutNanoseconds: 5_000_000_000, ownConnection: true) { helper, complete in
            helper.stop { _ in complete(.success(())) }
        }
    }
''' + operation + '}\n')
        run_suite(directory, 'helper-connection', ['WireTunnels/Services/AwakeTimeout.swift', str(connection_fixture),
                  'Tests/HelperConnectionTests.swift'], flags=('-parse-as-library',))
        run_suite(directory, 'ipv6-service',['WireTunnelsHelper/IPv6ServiceRegistrar.swift',
                  'Tests/IPv6ServiceRegistrarTests.swift'])
        run_suite(directory, 'kill-switch-rules', ['Shared/KillSwitchEntry.swift', 'Tests/KillSwitchRulesTests.swift'])
        run_suite(directory, 'kill-switch-store', ['Shared/KillSwitchEntry.swift',
                  'WireTunnelsHelper/KillSwitchStore.swift', 'Tests/KillSwitchStoreTests.swift'])
        subprocess.run(['bash', str(ROOT / 'Tests/test_inventory_routing.sh')], check=True)
        subprocess.run(['python3', '-m', 'unittest', 'discover', '-s', 'Tests', '-p', 'test_server_ips.py'],
                       cwd=ROOT, env={**os.environ, 'PYTHONPATH': str(ROOT)}, check=True)
        run_suite(directory, 'ethernet-subnets', ['WireTunnels/Models/AutoConnectRule.swift',
                  'WireTunnels/Models/IPSubnet.swift', 'WireTunnels/Services/AutoConnectNetworkMatcher.swift',
                  'Tests/EthernetSubnetTests.swift'])
        run_suite(directory, 'network-profiles', ['WireTunnels/Models/AutoConnectRule.swift',
                  'WireTunnels/Models/IPSubnet.swift', 'WireTunnels/Services/AutoConnectNetworkMatcher.swift',
                  'WireTunnels/Models/NetworkProfile.swift', 'Shared/ProxySettings.swift', 'Tests/NetworkProfileTests.swift'])
        run_suite(directory, 'interface-addresses', ['WireTunnels/Services/InterfaceAddressCollector.swift',
                  'Tests/InterfaceAddressCollectorTests.swift'])
        helper = (ROOT / 'WireTunnelsHelper/HelperTool.swift').read_text()
        start = helper.index('private enum ManagedAutoConnectInterface:')
        end = helper.index('private struct SystemSettings:', start)
        managed_fixture = directory / 'ManagedOnDemandFixture.swift'
        managed_fixture.write_text('import Foundation\n' + helper[start:end] + '\n'
                                   + (ROOT / 'Tests/ManagedOnDemandPersistenceTests.swift').read_text())
        run_suite(directory, 'managed-on-demand', ['WireTunnels/Models/AutoConnectRule.swift', managed_fixture])
        run_suite(directory, 'shutdown', ['WireTunnels/Services/TunnelShutdownCoordinator.swift', 'Tests/TunnelShutdownTests.swift'])
        run_suite(directory, 'network-changes', ['WireTunnels/Services/NetworkChangeScheduler.swift',
                  'Tests/NetworkChangeSchedulerTests.swift'])
        manager = (ROOT / 'WireTunnels/Services/TunnelManager.swift').read_text()
        stop_start = manager.index('    @discardableResult\n    func disconnectTunnel(')
        stop_end = manager.index('    // MARK: - Config Management', stop_start)
        reconnect_start = manager.index('    private func reconnectAfterWake(')
        reconnect_end = manager.index('    @discardableResult\n    func updateAutoConnectRule(', reconnect_start)
        policy_fixture = directory / 'NetworkPolicyStopFixture.swift'
        policy_fixture.write_text((ROOT / 'Tests/NetworkPolicyStopTests.swift').read_text()
            .replace('    // PRODUCTION_STOP_METHODS', manager[stop_start:stop_end])
            .replace('    // PRODUCTION_RECONNECT_METHOD', manager[reconnect_start:reconnect_end]))
        run_suite(directory, 'network-policy-stop', ['Shared/InventoryRouting.swift',
                  'WireTunnels/Models/AutoConnectRule.swift', 'WireTunnels/Models/Tunnel.swift', str(policy_fixture)])
        run_suite(directory, 'readiness', ['WireTunnels/Models/WireGuardRuntimeStatus.swift',
                  'WireTunnels/Models/WireGuardEnvironment.swift', 'WireTunnels/Models/TunnelConnectionReadiness.swift',
                  'Tests/TunnelConnectionReadinessTests.swift'])
        run_suite(directory, 'tunnel-recovery', ['WireTunnels/Models/HandshakeHealth.swift', 'WireTunnels/Models/TunnelRecovery.swift',
                  'Tests/TunnelRecoveryTests.swift'])
        run_suite(directory, 'hop-chain', ['WireTunnels/Models/HopChain.swift',
                  'WireTunnels/Services/WireGuardConfigParser.swift', 'Tests/HopChainTests.swift'])
        run_suite(directory, 'network-checkup', ['WireTunnels/Models/NetworkCheckup.swift', 'Tests/NetworkCheckupTests.swift'])
        run_suite(directory, 'machines', ['WireTunnels/Models/Machines.swift', 'Tests/MachinesTests.swift'])
        run_suite(directory, 'profile-firewall', ['WireTunnelsHelper/CommandRunner.swift',
                  'WireTunnelsHelper/FirewallProfileService.swift', 'Tests/FirewallProfileTests.swift'])
        profiles = (ROOT / 'WireTunnels/Services/NetworkProfileManager.swift').read_text()
        quit_start = profiles.index('    func releaseOnQuit()')
        sync_start = profiles.index('    /// The helper turns the firewall on only')
        sync_end = profiles.index('    /// Empties the system DNS cache, for the Flush button.')
        network_start = profiles.index('    private func syncProxy(')
        network_end = profiles.index('    /// Measures the servers a profile just applied.')
        release_fixture = directory / 'ProfileReleaseSyncFixture.swift'
        release_fixture.write_text((ROOT / 'Tests/ProfileReleaseSyncTests.swift').read_text()
            .replace('    // PRODUCTION_SYNC_PROXY_AND_DNS', profiles[network_start:network_end].replace('private func', 'func'))
            .replace('    // PRODUCTION_RELEASE_ON_QUIT', profiles[quit_start:sync_start])
            .replace('    // PRODUCTION_SYNC_FIREWALL', profiles[sync_start:sync_end].replace('private func', 'func')))
        run_suite(directory, 'profile-release-sync', ['Shared/ProxySettings.swift', str(release_fixture)],
                  flags=['-parse-as-library'])
        run_suite(directory, 'encrypted-dns', ['WireTunnels/Models/AutoConnectRule.swift',
                  'WireTunnels/Models/IPSubnet.swift', 'WireTunnels/Services/AutoConnectNetworkMatcher.swift',
                  'WireTunnels/Models/NetworkProfile.swift', 'Shared/ProxySettings.swift',
                  'WireTunnels/Models/EncryptedDNSProfile.swift', 'Tests/EncryptedDNSProfileTests.swift'])
        run_suite(directory, 'network-facts', ['WireTunnels/Models/NetworkFacts.swift', 'Tests/NetworkFactsTests.swift'])
        run_suite(directory, 'listening-ports', ['Shared/ListeningPorts.swift', 'Tests/ListeningPortsTests.swift'])
        run_suite(directory, 'docker-containers', ['Shared/ListeningPorts.swift', 'WireTunnels/Models/DockerContainers.swift',
                  'Tests/DockerContainersTests.swift'])
        run_suite(directory, 'connection-feedback', ['WireTunnels/Models/TunnelConnectionFeedback.swift', 'Tests/TunnelConnectionFeedbackTests.swift'])
        run_suite(directory, 'managed-kill-switch', ['WireTunnels/Models/ManagedKillSwitchPlan.swift', 'Tests/ManagedKillSwitchPlanTests.swift'])
        run_suite(directory, 'awake-timeout', ['WireTunnels/Services/AwakeTimeout.swift', 'Tests/AwakeTimeoutTests.swift'])
        run_suite(directory, 'menu-dismissal', ['WireTunnels/Services/MenuBarDismissalController.swift', 'Tests/MenuBarDismissalTests.swift'])
        run_suite(directory, 'matching', [status_model, 'Tests/TunnelMatchingTests.swift'])
        run_suite(directory, 'commands', ['WireTunnelsHelper/CommandRunner.swift', 'Tests/CommandRunnerTests.swift'])
        run_suite(directory, 'tool-installer', ['WireTunnelsHelper/ToolInstaller.swift', 'Tests/ToolInstallerTests.swift'])
        run_suite(directory, 'logging', ['WireTunnels/Services/AppPaths.swift', 'WireTunnels/Services/LogService.swift', 'Tests/LogServiceTests.swift'])
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_cleanup.py')], check=True)
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_dns.py')], check=True)
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_dns_recovery.py')], check=True)
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_loop_guard.py')], check=True)
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_event_burst.py')], check=True)
        subprocess.run(['python3', str(ROOT / 'Tests/test_wg_quick_hung_daemon.py')], check=True)
        run_suite(directory, 'status', [status_model,
                  'WireTunnels/Services/StatusMonitorService.swift', 'Tests/StatusMonitorTests.swift'])
        run_suite(directory, 'duplication', [
            'Shared/InventoryRouting.swift', 'WireTunnels/Models/AutoConnectRule.swift', 'WireTunnels/Models/Tunnel.swift',
            'WireTunnels/Services/AppPaths.swift', 'WireTunnels/Services/ConfigStorageService.swift',
            'WireTunnels/Services/WireGuardConfigParser.swift',
            'WireTunnels/Services/TunnelDuplicationService.swift', 'Tests/TunnelDuplicationTests.swift'
        ])
        run_suite(directory, 'shared-endpoint', [status_model,
            'WireTunnels/Services/WireGuardConfigParser.swift',
            'WireTunnels/Services/StatusMonitorService.swift', 'Tests/SharedEndpointLifecycleTests.swift'
        ])
        fixtures = directory / 'runtime'
        fixtures.mkdir()
        sockets = []
        try:
            for name, interface, mode in [
                ('full', 'utun7', 'valid'), ('stale', 'utun8', 'stale'),
                ('gone', 'utun9', 'gone'), ('unsafe', '../bad', 'unsafe'),
                ('regular', 'utun10', 'regular'), ('missing-config', 'utun11', 'missing'),
                ('linked', 'utun12', 'linked')
            ]:
                alias = fixtures / (name + '.name')
                alias.write_text(interface + '\n')
                if mode != 'missing':
                    (fixtures / (name + '.conf')).write_text('[Interface]\n')
                if mode in ('unsafe', 'gone'):
                    continue
                socket_path = fixtures / (interface + '.sock')
                if mode == 'regular':
                    socket_path.write_text('not a socket')
                    continue
                local_socket = socket.socket(socket.AF_UNIX)
                local_socket.bind(str(socket_path))
                sockets.append(local_socket)
                if mode == 'stale':
                    os.utime(alias, (1, 1))
                if mode == 'linked':
                    alias.unlink()
                    alias.symlink_to(fixtures / 'full.name')
            run_suite(directory, 'runtime', ['WireTunnelsHelper/RuntimeConfigLocator.swift', 'Shared/EngineMarker.swift',
                      'Tests/RuntimeConfigLocatorTests.swift'], [fixtures])
        finally:
            for local_socket in sockets:
                local_socket.close()


if __name__ == '__main__':
    main()
