//
//  OttaiRegion.swift
//  xDrip
//
//  Cloud family + server-region model for the Ottai/Syai transmitter.
//  Onboarding is two-step: the user first picks a family (Ottai or Syai),
//  then the server region inside that family.
//
//  Syai tenant wire identities for Russia/China are ported from SyaiKit
//  (MIT, Nightscout Foundation, SyaiRegion.swift). The Syai *global* tenant
//  keeps the app's own historically pinned identity so existing accounts do
//  not regress.
//

enum OttaiFamily: String, CaseIterable {
    case ottai
    case syai

    var displayName: String {
        switch self {
        case .ottai: return "Ottai"
        case .syai: return "Syai"
        }
    }
}

/// Per-tenant wire identity sent in OttaiSyaiClient request headers.
struct OttaiSyaiWireIdentity: Equatable {
    let packageName: String
    let versionName: String
    let versionCode: String
    /// Overrides the device locale for the `country`/`region` request headers
    /// when non-nil (SyaiKit: the RU tenant sends RU, the CN tenant sends CN).
    let countryOverride: String?
}

enum OttaiRegion: String, CaseIterable {
    case ottaiChina = "ottai-china"
    case ottaiGlobal = "ottai-global"
    case syaiGlobal = "syai-global"
    case syaiRussia = "syai-russia"
    case syaiChina = "syai-china"

    var family: OttaiFamily {
        switch self {
        case .ottaiChina, .ottaiGlobal: return .ottai
        case .syaiGlobal, .syaiRussia, .syaiChina: return .syai
        }
    }

    /// Picker label for the second onboarding step and the region detail row.
    var displayName: String {
        switch self {
        case .ottaiChina, .syaiChina: return "China"
        case .ottaiGlobal, .syaiGlobal: return "Global"
        case .syaiRussia: return "Russia"
        }
    }

    /// Unambiguous label when region names collide between families.
    var qualifiedDisplayName: String {
        "\(family.displayName) · \(displayName)"
    }

    var apiBase: String {
        switch self {
        case .ottaiChina: return OttaiConstants.apiBase
        case .ottaiGlobal: return OttaiConstants.apiBaseGlobal
        case .syaiGlobal: return OttaiConstants.apiBaseSyai
        case .syaiRussia: return OttaiConstants.apiBaseSyaiRussia
        case .syaiChina: return OttaiConstants.apiBaseSyaiChina
        }
    }

    /// Web-login base used by the e-mail sign-in flow; nil means SMS/phone
    /// sign-in instead. All Syai tenants share one web base — the actual login
    /// goes through the tenant API base via OttaiSyaiClient.
    var webBase: String? {
        switch self {
        case .ottaiChina: return nil
        case .ottaiGlobal: return OttaiConstants.webBaseOttai
        case .syaiGlobal, .syaiRussia, .syaiChina: return OttaiConstants.webBaseSyai
        }
    }

    var usesSms: Bool { self == .ottaiChina }

    /// Wire identity of a Syai-family tenant; nil for the Ottai family.
    var syaiIdentity: OttaiSyaiWireIdentity? {
        switch self {
        case .syaiGlobal:
            return OttaiSyaiWireIdentity(packageName: OttaiRegion.syaiPackageName,
                                         versionName: OttaiRegion.syaiVersionName,
                                         versionCode: OttaiRegion.syaiVersionCode,
                                         countryOverride: nil)
        case .syaiRussia:
            // SyaiKit (MIT, Nightscout Foundation) — SyaiRegion.russia.
            return OttaiSyaiWireIdentity(packageName: "com.syai.tag.ru",
                                         versionName: "1.38.0",
                                         versionCode: "264631",
                                         countryOverride: "RU")
        case .syaiChina:
            // SyaiKit (MIT, Nightscout Foundation) — SyaiRegion.china.
            return OttaiSyaiWireIdentity(packageName: "com.syai.tag",
                                         versionName: "1.39.0",
                                         versionCode: "264831",
                                         countryOverride: "CN")
        case .ottaiChina, .ottaiGlobal:
            return nil
        }
    }

    /// Regions offered inside one family, in picker order.
    static func regions(in family: OttaiFamily) -> [OttaiRegion] {
        allCases.filter { $0.family == family }
    }

    /// Exact match; nil for unknown bases.
    static func region(forApiBase apiBase: String) -> OttaiRegion? {
        allCases.first { $0.apiBase == apiBase }
    }

    /// Display mapping with a fallback: unknown bases are treated as the Syai
    /// family (same semantics as the old `.syai` fallback).
    static func from(apiBase: String) -> OttaiRegion {
        region(forApiBase: apiBase) ?? .syaiGlobal
    }

    /// True when the stored base belongs to the Syai family (any tenant).
    static func isSyaiFamily(_ apiBase: String?) -> Bool {
        guard let apiBase else { return false }
        return region(forApiBase: apiBase)?.family == .syai
    }

    /// The Syai tenant the registry currently points at. Falls back to the
    /// global tenant when the stored base is an Ottai base or unknown.
    static func currentSyaiTenant() -> OttaiRegion {
        let region = from(apiBase: OttaiRegistry.loadApiBase())
        return region.family == .syai ? region : .syaiGlobal
    }

    // MARK: Syai global wire identity (historically pinned by the app).

    static let syaiFallbackAppName = "Syai Tag"
    static let syaiPackageName = "com.syai.tag"
    static let syaiVersionName = "1.35.0"
    static let syaiVersionCode = "263931"
}