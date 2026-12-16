//
//  OttaiRegion.swift
//  xdrip
//
//  WS-2: the single source of truth for the Ottai / Syai cloud regions — which
//  server an account lives on, and the Syai wire identity sent with every
//  request. This model used to live as a private enum inside the SwiftUI detail
//  view; it is promoted here so the clients, the registry and the UI share one
//  definition. Values are byte-identical to the literals they replace
//  (readability refactor, not a protocol change).
//
//  The donor SyaiKit has a separate concept, SyaiRegion (global/russia/china
//  Syai tenants); it stays vendored under SyaiKit/ for the ported tests. The
//  target talks to three product bases (china/global/syai) — that is the model
//  here. The legacy ru.syai.com base is normalized to api.syai.com by the
//  registry, so no Russia tenant exists on the wire today.
//

import Foundation

enum OttaiRegion: String, CaseIterable {
    case china = "China"
    case global = "Global"
    case syai = "Syai"

    /// API base for this cloud. The path prefix is not region-specific.
    var apiBase: String {
        switch self {
        case .china: return OttaiConstants.apiBase
        case .global: return OttaiConstants.apiBaseGlobal
        case .syai: return OttaiConstants.apiBaseSyai
        }
    }

    /// Website API used for email sign-in; China has none (SMS login).
    var webBase: String? {
        switch self {
        case .china: return nil
        case .global: return OttaiConstants.webBaseOttai
        case .syai: return OttaiConstants.webBaseSyai
        }
    }

    /// China signs in with a phone number + SMS code.
    var usesSms: Bool { self == .china }

    /// The region an api base belongs to. Unknown bases fall back to Syai —
    /// the same default the picker used before this model was promoted.
    static func from(apiBase: String) -> OttaiRegion {
        OttaiRegion.allCases.first { $0.apiBase == apiBase } ?? .syai
    }

    // MARK: - Syai wire identity (single source of truth)

    /// App name the Syai tenant expects before a JWT provides `app_name`.
    static let syaiFallbackAppName = "Syai Tag"
    /// Bundle id the Syai tenant expects.
    static let syaiPackageName = "com.syai.tag"
    /// App version string reported to api.syai.com.
    static let syaiVersionName = "1.35.0"
    /// Build number reported to api.syai.com.
    static let syaiVersionCode = "263931"
}