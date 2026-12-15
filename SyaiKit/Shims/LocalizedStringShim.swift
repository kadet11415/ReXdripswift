//
//  LocalizedStringShim.swift
//  SyaiKit (ported into ReXdripswift)
//
//  Port shim: the donor SyaiKit defines this global in Sensor/SyaiSensorLifecycle.swift,
//  which is LoopKit-bound and NOT vendored here. Signature kept identical so vendored
//  call sites (SyaiRegion.swift) compile unchanged. Resolves against Bundle.main;
//  with no Localizable entry the key itself is returned (matches donor test expectations).
//
//  Copyright (c) 2026 Nightscout Foundation.
//  Licensed under the MIT License. See LICENSE in the project root.
//

import Foundation

func LocalizedString(_ key: String, tableName: String? = nil, value: String? = nil, comment: String) -> String {
    let bundle = Bundle.main
    if let value {
        return NSLocalizedString(key, tableName: tableName, bundle: bundle, value: value, comment: comment)
    }
    return NSLocalizedString(key, tableName: tableName, bundle: bundle, comment: comment)
}
