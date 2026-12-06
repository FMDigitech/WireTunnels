import Foundation

/// The screens of the dashboard sidebar. Plain Swift (no SwiftUI) so services such as
/// `DashboardNavigation` can name a screen and the test scripts can compile them.
enum SidebarItem: String, CaseIterable, Hashable {
    case all = "All Tunnels"
    case active = "Active"
    case shared = "Shared"
    case favorites = "Favorites"
    case multiHop = "Multi-Hop"
    case profiles = "Network Profiles"
    case doctor = "Network Doctor"
    case server = "Server"
    case mesh = "Mesh VPNs"
    case devTools = "Developer Tools"
    case ports = "Ports & Containers"
    case thisNetwork = "This Network"
    case machines = "My Machines"
    case warnings = "Warnings"
    case settings = "Settings"
    case log = "Log"

    var systemImage: String {
        switch self {
        case .all:       return "list.bullet"
        case .active:    return "bolt.fill"
        case .shared:    return "person.2.fill"
        case .favorites: return "star.fill"
        case .multiHop:  return "arrow.triangle.branch"
        case .profiles:  return "wifi"
        case .doctor:    return "stethoscope"
        case .server:    return "server.rack"
        case .mesh:      return "point.3.connected.trianglepath.dotted"
        case .devTools:  return "terminal"
        case .ports:     return "powerplug"
        case .thisNetwork: return "wifi"
        case .machines:  return "desktopcomputer"
        case .warnings:  return "exclamationmark.triangle.fill"
        case .settings:  return "gear"
        case .log:       return "doc.text"
        }
    }

    var group: SidebarGroup {
        switch self {
        case .all, .active, .favorites, .shared:      return .tunnels
        case .multiHop, .profiles, .mesh, .server, .machines:    return .network
        case .doctor, .warnings, .log, .devTools, .ports, .thisNetwork: return .troubleshooting
        case .settings:                               return .footer
        }
    }

    var usesTunnelDetail: Bool {
        switch self {
        case .all, .active, .shared, .favorites:
            return true
        case .multiHop, .profiles, .doctor, .server, .mesh, .devTools, .ports, .thisNetwork, .machines, .warnings, .settings, .log:
            return false
        }
    }
}

/// The labelled groups of the sidebar, top to bottom. `footer` is not a list section:
/// its items (Settings) sit pinned at the bottom of the sidebar.
enum SidebarGroup: String, CaseIterable {
    case tunnels = "Tunnels"
    case network = "Network"
    case troubleshooting = "Troubleshooting"
    case footer = ""

    /// Items of this group in display order.
    var items: [SidebarItem] {
        let order: [SidebarItem] = [
            .all, .active, .favorites, .shared,
            .server, .mesh, .machines, .multiHop, .profiles,
            .thisNetwork, .doctor, .ports, .warnings, .log, .devTools,
            .settings,
        ]
        return order.filter { $0.group == self }
    }

    static var listGroups: [SidebarGroup] { allCases.filter { $0 != .footer } }
}
