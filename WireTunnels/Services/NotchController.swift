import AppKit
import Combine
import DynamicNotchKit
import SwiftUI

/// Shows tunnel status and live speeds in the MacBook notch while a tunnel is connected. Off by
/// default: Settings turns the notch, its statistics and hover-only mode on and off separately.
/// Does nothing on a Mac without a notch.
@MainActor
final class NotchController: ObservableObject {
    private enum Mode { case hidden, compact, expanded }

    private let tunnelManager: TunnelManager
    private var notch: DynamicNotch<NotchExpandedView, NotchLeadingView, NotchTrailingView>?
    private var cancellables = Set<AnyCancellable>()
    private var mouseMonitors: [Any] = []
    private var collapseTimer: Timer?
    private var current = Mode.hidden
    private var desired = Mode.hidden
    private var isSyncing = false
    private var needsReset = false

    init(tunnelManager: TunnelManager) {
        self.tunnelManager = tunnelManager
        // Tunnel state publishes every second: wait for it to settle before looking at it.
        tunnelManager.objectWillChange.map { _ in () }
            .merge(with: NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification).map { _ in () })
            .debounce(for: .milliseconds(300), scheduler: RunLoop.main)
            .sink { [weak self] in self?.refresh() }
            .store(in: &cancellables)
        // DynamicNotchKit rebuilds its window on `NSScreen.screens.first` at every screen change, hidden or not and
        // notch or not: on an external monitor that leaves a black tab. Wait for it, then clean up after it.
        NotificationCenter.default.publisher(for: NSApplication.didChangeScreenParametersNotification)
            .debounce(for: .milliseconds(600), scheduler: RunLoop.main)
            .sink { [weak self] _ in
                guard let self, notch != nil else { return }
                needsReset = true
                refresh()
            }
            .store(in: &cancellables)
    }

    /// Only a real notch counts: DynamicNotchKit draws a made-up 300 pt one on any other screen.
    private var notchScreen: NSScreen? {
        NSScreen.screens.first { $0.auxiliaryTopLeftArea != nil && $0.auxiliaryTopRightArea != nil }
    }

    private var isWanted: Bool {
        UserDefaults.standard.bool(forKey: "notchEnabled") && tunnelManager.hasActiveTunnels && notchScreen != nil
    }

    private var restingMode: Mode { UserDefaults.standard.bool(forKey: "notchHoverOnly") ? .hidden : .compact }

    private func refresh() {
        guard isWanted else {
            collapseTimer?.invalidate()
            stopMouseMonitoring()
            desired = .hidden
            sync()
            return
        }
        if notch == nil {
            let manager = tunnelManager
            notch = DynamicNotch(style: .notch) {
                NotchExpandedView(tunnelManager: manager)
            } compactLeading: {
                NotchLeadingView(tunnelManager: manager)
            } compactTrailing: {
                NotchTrailingView(tunnelManager: manager)
            }
            // Expanded to compact in one step instead of hiding first: closes about 0.25 s sooner.
            notch?.transitionConfiguration.skipIntermediateHides = true
        }
        startMouseMonitoring()
        if desired != .expanded { desired = restingMode }
        sync()
    }

    /// Moves the notch to `desired`, one animation at a time.
    private func sync() {
        guard !isSyncing else { return }
        isSyncing = true
        Task { @MainActor in
            defer { isSyncing = false }
            while current != desired || needsReset {
                if needsReset {
                    needsReset = false
                    await notch?.hide()
                    // A hidden notch has no window of its own: this one is the stray one.
                    notch?.windowController?.close()
                    notch?.windowController = nil
                    current = .hidden
                    continue
                }
                let target = desired
                switch target {
                case .hidden: await notch?.hide()
                case .compact: if let screen = notchScreen { await notch?.compact(on: screen) }
                case .expanded: if let screen = notchScreen { await notch?.expand(on: screen) }
                }
                current = target
            }
        }
    }

    // MARK: - Hover

    /// The notch as drawn, where the pointer opens the expanded view: the compact status sits beside the real
    /// notch, so leave room for it on each side, and none when nothing is drawn (menu bar icons stay clickable).
    private func triggerRect(on screen: NSScreen) -> NSRect {
        let notchWidth = screen.frame.width - (screen.auxiliaryTopLeftArea?.width ?? 0) - (screen.auxiliaryTopRightArea?.width ?? 0)
        let width = notchWidth + (restingMode == .compact ? 120 : 8)
        return NSRect(x: screen.frame.midX - width / 2, y: screen.frame.maxY - screen.safeAreaInsets.top - 2,
                      width: width, height: screen.safeAreaInsets.top + 2)
    }

    private func startMouseMonitoring() {
        guard mouseMonitors.isEmpty else { return }
        let handler: (NSEvent) -> Void = { [weak self] _ in MainActor.assumeIsolated { self?.pointerMoved() } }
        if let global = NSEvent.addGlobalMonitorForEvents(matching: .mouseMoved, handler: handler) { mouseMonitors.append(global) }
        if let local = NSEvent.addLocalMonitorForEvents(matching: .mouseMoved, handler: { event in handler(event); return event }) {
            mouseMonitors.append(local)
        }
    }

    private func stopMouseMonitoring() {
        mouseMonitors.forEach(NSEvent.removeMonitor)
        mouseMonitors = []
    }

    private func pointerMoved() {
        // Leaving is noticed on the move itself, not on the next timer tick.
        if desired == .expanded { collapseIfPointerAway(); return }
        guard let screen = notchScreen, triggerRect(on: screen).contains(NSEvent.mouseLocation) else { return }
        desired = .expanded
        sync()
        collapseTimer?.invalidate()
        collapseTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.collapseIfPointerAway() }
        }
    }

    private func collapseIfPointerAway() {
        guard let screen = notchScreen else { return }
        if notch?.isHovering == true || triggerRect(on: screen).contains(NSEvent.mouseLocation) { return }
        collapseTimer?.invalidate()
        desired = restingMode
        sync()
    }
}
