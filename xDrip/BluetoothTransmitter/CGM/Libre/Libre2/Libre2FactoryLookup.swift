// Libre2FactoryLookup.swift
//
// Port of Juggluco libre2_imp/processing/factory_lookup.hpp — the per-sensor
// factory sensitivity table. 124 compressed "runs" expand to exactly 1023
// entries (index 1..1023). Within a run the bias increments by the position
// (bias = run.bias + i); sensitivity is constant per run.
//
// Hex-float literals are copied verbatim from the C++ (exact 32-bit values).
// `index` is the FRAM field `(fram[2] >> 3) & 1023`; factory_lookup[index-1]
// gives the (sensitivity, bias) for that sensor.
import Foundation

/// One expanded factory entry: sensitivity + bias.
struct FactoryLookup {
    var sensitivity: Float
    var bias: UInt8
}

/// A compressed run: constant sensitivity, `count` entries, bias base.
struct FactoryLookupRun {
    var sensitivity: Float
    var count: UInt8
    var bias: UInt8
}

/// The 124 compressed runs, verbatim from factory_lookup.hpp.
let factory_lookup_runs: [FactoryLookupRun] = [
    FactoryLookupRun(sensitivity: 0x1.3533540000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.384b000000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3b6a700000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3e91d60000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.41c16c0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.44f92e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4839200000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4b813e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4ed1f60000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.522b100000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.558cc40000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.58f7120000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.5c6a2e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.5fe6500000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.636b0a0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.66f8fe0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.6a8ff60000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.6e302a0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.71d9960000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.758c3e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.79488c0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.7d0e7e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.80dde00000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.84b71e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.889a6e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.8c87620000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.907e680000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.947fb40000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.988b460000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.9ca1200000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.a0c1760000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.a4ec7e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.a922020000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.ad62380000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.b1ad8c0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.b603c80000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.ba65200000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.bed1980000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.c349600000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.c7ccb20000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.cc5b8e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.d0f6280000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.d59c800000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.da4e960000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.df0cd60000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.e3d7400000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.e8add40000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.ed90c80000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.f280500000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.f77c6e0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.fc858c0000000p-5, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.00cda00000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.035f160000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.05f70a0000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.0895b60000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.0b3afc0000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.0de7140000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.109a160000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.1353ea0000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.1614c40000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.18dca60000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.1baba80000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.1e81e60000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.215f460000000p-4, count: 8, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.2444180000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.27305c0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.2a23f60000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.2d1f380000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3022220000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.332cb20000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.363f060000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3959520000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3c7b7c0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.3fa59c0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.42d7ec0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4612680000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.49552e0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4ca03c0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.4ff3c80000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.534fd40000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.56b4780000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.5a21d00000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.5d97dc0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.6116d00000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.649ecc0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.682fb00000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.6bc9ce0000000p-4, count: 9, bias: 3),
    FactoryLookupRun(sensitivity: 0x1.6f6d0a0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.7319b80000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.76cfba0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.7a8f2e0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.7e58600000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.822b1e0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.8607b60000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.89ee2a0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.8ddeb00000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.91d92c0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.95ddee0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.99ecf60000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.9e06600000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.a22a460000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.a658c40000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.aa91f40000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.aed60c0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.b324f00000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.b77ef20000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.bbe4120000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.c0546a0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.c4d0140000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.c957480000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.cdea1e0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.d288980000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.d732ec0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.dbe9340000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.e0ab8c0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.e57a0e0000000p-4, count: 8, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.ea54ee0000000p-4, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.ef3c2e0000000p-4, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.f42fe80000000p-4, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.f9306e0000000p-4, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.fe3dbe0000000p-4, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.01abfa0000000p-3, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.043f960000000p-3, count: 9, bias: 4),
    FactoryLookupRun(sensitivity: 0x1.06d9da0000000p-3, count: 9, bias: 4),]
let factory_lookup: [FactoryLookup] = factory_lookup_expand()

/// Expand the 124 runs into the 1023-entry table (bias increments within a run).
func factory_lookup_expand() -> [FactoryLookup] {
    var result: [FactoryLookup] = []
    result.reserveCapacity(1023)
    for run in factory_lookup_runs {
        for i in 0..<Int(run.count) {
            result.append(FactoryLookup(sensitivity: run.sensitivity, bias: run.bias + UInt8(i)))
        }
    }
    assert(result.count == 1023, "factory_lookup expansion must be 1023, got \(result.count)")
    return result
}
