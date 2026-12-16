import AppKit
import MadDroidDomain
import MadDroidLocalization
import SwiftUI

@MainActor
public final class DevicePlayerWindowHost: NSObject, NSWindowDelegate {
    private var windowsByVMID: [UUID: NSWindow] = [:]
    private var viewModelsByWindowNumber: [Int: (vmID: UUID, viewModel: DeviceWindowViewModel)] = [:]

    public override init() {
        super.init()
    }

    public func openWindow(
        for instance: VirtualMachineInstance,
        profile: DeviceProfile,
        viewModel: DeviceWindowViewModel,
        localization: LocalizationService
    ) {
        if let existing = windowsByVMID[instance.id] {
            existing.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 570, height: 780),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "\(instance.config.name) — \(profile.marketingName) (\(instance.adbSerial))"
        window.isReleasedWhenClosed = false
        window.center()
        window.delegate = self

        let rootView = DevicePlayerWindowView(
            viewModel: viewModel,
            localization: localization,
            onClose: { [weak window] in
                window?.close()
            }
        )
        window.contentView = NSHostingView(rootView: rootView)

        windowsByVMID[instance.id] = window
        viewModelsByWindowNumber[window.windowNumber] = (instance.id, viewModel)

        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    public func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow,
              let entry = viewModelsByWindowNumber.removeValue(forKey: window.windowNumber) else {
            return
        }
        windowsByVMID.removeValue(forKey: entry.vmID)
        Task {
            await entry.viewModel.stopStream()
        }
    }
}
