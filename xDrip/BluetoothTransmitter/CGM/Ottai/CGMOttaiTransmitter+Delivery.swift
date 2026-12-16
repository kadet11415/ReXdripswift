//
//  CGMOttaiTransmitter+Delivery.swift
//  xdrip
//
//  WS-5 mechanical split of CGMOttaiTransmitter.swift (no behavior change).
//  Stored properties, overrides, nested types and init stay in the main file;
//  moved members are internal (extensions cannot declare stored properties).
//
//  Giving readings to xDrip section.
//

import CoreBluetooth
import Foundation
import os

extension CGMOttaiTransmitter {
    // MARK: - giving readings to xDrip (see the file header)
    func deliverOrBuffer(_ emitted: [(dataNo: Int, glucose: GlucoseData)]) {
        if !initialFlushDone {
            for p in emitted { initialBuffer[p.dataNo] = p.glucose }
            flushGeneration += 1
            let gen = flushGeneration
            workQueue.asyncAfter(deadline: .now() + 5.0) { [weak self] in self?.flushInitialBufferIfIdle(gen) }
        } else {
            deliver(emitted.map { $0.glucose }.sorted { $0.timeStamp > $1.timeStamp }, upTo: emitted.map { $0.dataNo }.max() ?? 0)
        }
    }

    func flushInitialBufferIfIdle(_ generation: Int) {
        guard !initialFlushDone, flushGeneration == generation else { return }
        initialFlushDone = true
        let arr = Array(initialBuffer.values).sorted { $0.timeStamp > $1.timeStamp }
        let newestDataNo = initialBuffer.keys.max() ?? 0
        initialBuffer.removeAll()
        guard !arr.isEmpty else { return }
        trace("flushing initial backfill count=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, arr.count)
        deliver(arr, upTo: newestDataNo)
    }

    /// Gives the readings to xDrip on the main queue. `newestDataNo` is the highest
    /// dataNo in the batch. Once xDrip has stored the batch, it can become the saved
    /// "delivered" mark (see `noteDelivered(upTo:)`).
    func deliver(_ readings: [GlucoseData], upTo newestDataNo: Int) {
        guard !readings.isEmpty, let token = delivery.token() else { return }
        let sensorAge = Self.sensorAge(for: readings, activeTimeMs: effectiveActiveTimeMs())
        DispatchQueue.main.async { [weak self] in
            guard let self = self, self.delivery.allows(token) else { return }
            var arr = readings
            self.cgmTransmitterDelegate?.cgmTransmitterInfoReceived(glucoseData: &arr, transmitterBatteryInfo: nil, sensorAge: sensorAge)
            self.workQueue.async { [weak self] in
                guard let self, self.delivery.allows(token) else { return }
                self.noteDelivered(upTo: newestDataNo)
            }
        }
    }

    /// Moves the saved "delivered" mark forward. Not while older records are still on
    /// the way (a gap fill is planned or history blocks are still coming): the next
    /// start would then not see the hole.
    func noteDelivered(upTo dataNo: Int) {
        guard dataNo > deliveredDataNo else { return }
        guard !historyGapPending, activeHistoryEndExclusive <= 0, pendingHistoryReason == nil else { return }
        deliveredDataNo = dataNo
        OttaiRegistry.saveDeliveredDataNo(sensorId, dataNo)
    }
}
