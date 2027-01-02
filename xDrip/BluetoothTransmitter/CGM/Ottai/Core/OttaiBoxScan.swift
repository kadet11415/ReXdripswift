//
//  OttaiBoxScan.swift
//  xDrip
//
//  Reads the sensor Cloud ID from the codes printed on an Ottai sensor box.
//  The box carries a GS1 element string: AI (01) is the product GTIN, AI (21)
//  is the individual sensor serial — the 12-hex Cloud ID. Scanners return the
//  whole string, sometimes with a symbology prefix (]d2 / ]Q3) and GS (0x1D)
//  separators, and a box may show the same serial in several formats.
//

import Foundation

enum OttaiBoxScan: Equatable {
    case searching
    case unrecognized
    case multiple
    case sensor(String)

    init(labels: [String]) {
        let ids = Set(labels.compactMap(OttaiConstants.sensorIdFromBox))
        if ids.count > 1 { self = .multiple }
        else if let id = ids.first { self = .sensor(id) }
        else { self = labels.isEmpty ? .searching : .unrecognized }
    }
}
