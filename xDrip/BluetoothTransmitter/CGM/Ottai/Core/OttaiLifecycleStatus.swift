//
//  OttaiLifecycleStatus.swift
//  xDrip
//
//  WS-6 (б): maps live Ottai sensor state onto the donor SyaiSensorLifecycle
//  (vendored from SyaiKit, MIT, Nightscout Foundation: SyaiKit/Sensor/
//  SyaiSensorLifecycle.swift) and then onto the xDrip sensor-management status.
//
//  The device-state semantics match the target's own bootstrap policy
//  (OttaiV3BootstrapPolicy: commandStatus >= 4 = ended, 0...2 = needs
//  activation) and the WS-4 plausibility-guard feed (attention == implausible).
//

import Foundation

enum OttaiLifecycleStatus {
    /// Everything `SyaiSensorLifecycle.compute` needs, assembled from live state.
    struct Input {
        var paired: Bool
        var activatedAt: Date?
        var latestReadingAt: Date?
        var hasLiveMonitor: Bool
        var activeDuration: TimeInterval?
        var preheatDuration: TimeInterval?
        /// The sensor's own cmd-characteristic state; nil when never received (-1).
        var commandStatus: Int?
        /// Client-side plausibility-guard attention (WS-4 feed).
        var guardAttention: Bool

        init(paired: Bool = false, activatedAt: Date? = nil, latestReadingAt: Date? = nil,
             hasLiveMonitor: Bool = false, activeDuration: TimeInterval? = nil,
             preheatDuration: TimeInterval? = nil, commandStatus: Int? = nil,
             guardAttention: Bool = false) {
            self.paired = paired
            self.activatedAt = activatedAt
            self.latestReadingAt = latestReadingAt
            self.hasLiveMonitor = hasLiveMonitor
            self.activeDuration = activeDuration
            self.preheatDuration = preheatDuration
            self.commandStatus = commandStatus
            self.guardAttention = guardAttention
        }
    }

    /// Sensor-reported device state wins over the client-side guard verdict:
    /// the cmd characteristic is ground truth, the guard is an inference.
    static func lifecycle(_ i: Input, now: Date = Date()) -> SyaiSensorLifecycle {
        var fault: SyaiSensorFault.Kind?
        if let cs = i.commandStatus, cs >= 0 {
            if cs >= 4 {
                fault = .deviceStateObsolete(state: cs)
            } else if cs <= 2 && i.paired {
                fault = .deviceStateUnactivated(state: cs)
            }
        }
        if fault == nil && i.guardAttention {
            fault = .signalImplausible
        }
        return SyaiSensorLifecycle.compute(
            sensorPaired: i.paired,
            activatedAt: i.activatedAt,
            latestReadingAt: i.latestReadingAt,
            hasLiveMonitor: i.hasLiveMonitor,
            reportedFault: fault,
            activeDuration: i.activeDuration,
            preheatDuration: i.preheatDuration,
            now: now
        )
    }

    /// Title for the lifecycle states the generic xDrip status chain does not
    /// cover (it handles notStarted/warmingUp/expired/active). nil = generic.
    static func statusTitle(for lifecycle: SyaiSensorLifecycle) -> String? {
        switch lifecycle {
        case .signalLost: return Texts_HomeView.sensorManagementStatusSignalLost
        case .failed: return Texts_HomeView.sensorManagementStatusSensorFailed
        case .unactivated: return Texts_HomeView.sensorManagementStatusUnactivated
        default: return nil
        }
    }
}
