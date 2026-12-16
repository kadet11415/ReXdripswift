//
//  OttaiRegionTests.swift
//  xdripTests
//
//  WS-2: the region model is the single source of truth for the three cloud
//  bases. Values are pinned byte-identical to the literals they replace, and
//  the Syai login-error mapping is pinned for the donor code set.
//

import XCTest
@testable import xdrip

final class OttaiRegionTests: XCTestCase {

    func testRegionApiBasesAreByteIdentical() {
        XCTAssertEqual(OttaiRegion.china.apiBase, "https://api.ottai.com")
        XCTAssertEqual(OttaiRegion.global.apiBase, "https://seas.ottai.com")
        XCTAssertEqual(OttaiRegion.syai.apiBase, "https://api.syai.com")
        XCTAssertEqual(OttaiRegion.china.apiBase, OttaiConstants.apiBase)
        XCTAssertEqual(OttaiRegion.global.apiBase, OttaiConstants.apiBaseGlobal)
        XCTAssertEqual(OttaiRegion.syai.apiBase, OttaiConstants.apiBaseSyai)
    }

    func testFromApiBaseRoundTripsAndUnknownFallsBackToSyai() {
        for region in OttaiRegion.allCases {
            XCTAssertEqual(OttaiRegion.from(apiBase: region.apiBase), region)
        }
        // The legacy RU base is normalized to api.syai.com by the registry;
        // from(apiBase:) sends anything unknown to the Syai region.
        XCTAssertEqual(OttaiRegion.from(apiBase: OttaiConstants.apiBaseSyaiLegacy), .syai)
        XCTAssertEqual(OttaiRegion.from(apiBase: "https://example.invalid"), .syai)
        XCTAssertEqual(OttaiRegion.from(apiBase: ""), .syai)
    }

    func testWebBaseAndSmsFlags() {
        XCTAssertNil(OttaiRegion.china.webBase)
        XCTAssertEqual(OttaiRegion.global.webBase, OttaiConstants.webBaseOttai)
        XCTAssertEqual(OttaiRegion.syai.webBase, OttaiConstants.webBaseSyai)
        XCTAssertTrue(OttaiRegion.china.usesSms)
        XCTAssertFalse(OttaiRegion.global.usesSms)
        XCTAssertFalse(OttaiRegion.syai.usesSms)
    }

    func testRawValuesDriveTheRegionPicker() {
        XCTAssertEqual(OttaiRegion.allCases.map(\.rawValue), ["China", "Global", "Syai"])
    }

    func testSyaiWireIdentityPinned() {
        XCTAssertEqual(OttaiRegion.syaiFallbackAppName, "Syai Tag")
        XCTAssertEqual(OttaiRegion.syaiPackageName, "com.syai.tag")
        XCTAssertEqual(OttaiRegion.syaiVersionName, "1.35.0")
        XCTAssertEqual(OttaiRegion.syaiVersionCode, "263931")
    }

    func testLoginErrorTextMapsKnownSyaiCodes() {
        // Credential errors share one message; the wrong-tenant hint rides along.
        let invalid = OttaiSyaiClient.loginErrorText("User_InvalidParams")
        XCTAssertNotNil(invalid)
        XCTAssertTrue(invalid!.contains("incorrect username or password"))
        XCTAssertTrue(invalid!.contains(SyaiLoginErrorCode.regionMismatchHint))
        // An unknown user is reported exactly like a bad password.
        XCTAssertEqual(OttaiSyaiClient.loginErrorText("User_NotExist"), invalid)
        // Other shapes keep their own distinct message, without the hint.
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_NotExist_ByPhone")!.contains("phone number"))
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_TimestampExpired")!.contains("date & time"))
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_FAILED_RETRY_TIMES")!.contains("1 hour"))
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_IpPhoneLimitExceeded")!.contains("too many attempts"))
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_Deleted")!.contains("deleted"))
        XCTAssertTrue(OttaiSyaiClient.loginErrorText("User_Disabled")!.contains("disabled"))
    }

    func testLoginErrorTextLeavesUnknownCodesUnmapped() {
        XCTAssertNil(OttaiSyaiClient.loginErrorText(""))
        XCTAssertNil(OttaiSyaiClient.loginErrorText("200"))
        XCTAssertNil(OttaiSyaiClient.loginErrorText("AuthFailed_TokenInvalid"))
        XCTAssertNil(OttaiSyaiClient.loginErrorText("user_invalidparams"))
    }

    func testOnlyCredentialShapesSuggestARegionMismatch() {
        let suggesting = Set(SyaiLoginErrorCode.allCases.filter(\.suggestsRegionMismatch).map(\.rawValue))
        XCTAssertEqual(suggesting, ["User_InvalidParams", "User_NotExist"])
        for code in SyaiLoginErrorCode.allCases {
            let text = OttaiSyaiClient.loginErrorText(code.rawValue)
            XCTAssertNotNil(text, "\(code)")
            if code.suggestsRegionMismatch {
                XCTAssertTrue(text!.hasPrefix(code.description))
                XCTAssertTrue(text!.contains(SyaiLoginErrorCode.regionMismatchHint))
            } else {
                XCTAssertEqual(text, code.description)
            }
        }
    }
}