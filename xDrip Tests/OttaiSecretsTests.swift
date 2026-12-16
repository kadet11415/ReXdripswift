//
//  OttaiSecretsTests.swift
//  xdripTests
//
//  WS-3 (P14 = dual write, P15 = 3 secrets + accountLogin/userId): pins the
//  Keychain bridge contract — dual write, UserDefaults-first reads (legacy
//  behaviour unchanged), lazy backfill for pre-WS-3 installs, deletion on both
//  sides, and the accountLogin retention across logout.
//

import XCTest
@testable import xdrip

final class OttaiSecretsTests: XCTestCase {
    private let keys = ["ottai_access_token", "ottai_refresh_token", "ottai_glucose_secret_key", "ottai_user_id", "ottai_account_login"]

    override func tearDown() {
        for key in keys {
            UserDefaults.standard.removeObject(forKey: key)
            OttaiSecrets.deleteKeychain(accounts: [key])
        }
        super.tearDown()
    }

    func testSaveDualWritesUserDefaultsAndKeychain() {
        OttaiSecrets.save(udKey: keys[0], value: "tok-123")
        XCTAssertEqual(UserDefaults.standard.string(forKey: keys[0]), "tok-123")
        XCTAssertEqual(OttaiSecrets.keychainValue(account: keys[0]), "tok-123")
    }

    func testSaveNilAndEmptyRemoveBothCopies() {
        OttaiSecrets.save(udKey: keys[0], value: "tok-123")
        OttaiSecrets.save(udKey: keys[0], value: nil)
        XCTAssertNil(UserDefaults.standard.string(forKey: keys[0]))
        XCTAssertNil(OttaiSecrets.keychainValue(account: keys[0]))
        OttaiSecrets.save(udKey: keys[0], value: "tok-456")
        OttaiSecrets.save(udKey: keys[0], value: "")
        XCTAssertNil(UserDefaults.standard.string(forKey: keys[0]))
        XCTAssertNil(OttaiSecrets.keychainValue(account: keys[0]))
    }

    func testLoadPrefersUserDefaultsOverKeychain() {
        // Legacy parity: reads behave exactly like the plain UserDefaults
        // accessor did before WS-3, even when both copies disagree.
        OttaiSecrets.save(udKey: keys[0], value: "kc-copy")
        UserDefaults.standard.set("ud-wins", forKey: keys[0])
        XCTAssertEqual(OttaiSecrets.load(udKey: keys[0]), "ud-wins")
    }

    func testLoadLazilyBackfillsKeychainForLegacyInstall() {
        // Simulate a pre-WS-3 install: the value exists only in UserDefaults.
        UserDefaults.standard.set("legacy-secret", forKey: keys[1])
        XCTAssertNil(OttaiSecrets.keychainValue(account: keys[1]))
        XCTAssertEqual(OttaiSecrets.load(udKey: keys[1]), "legacy-secret")
        XCTAssertEqual(OttaiSecrets.keychainValue(account: keys[1]), "legacy-secret")
    }

    func testClearAccountSessionRemovesBothCopies() {
        for key in keys { OttaiSecrets.save(udKey: key, value: "v-\(key)") }
        OttaiRegistry.clearAccountSession()
        for key in keys where key != "ottai_account_login" {
            XCTAssertNil(UserDefaults.standard.string(forKey: key), key)
            XCTAssertNil(OttaiSecrets.keychainValue(account: key), key)
        }
        // accountLogin is intentionally retained across logout (legacy parity:
        // clearAccountSession never removed it from UserDefaults either).
        XCTAssertEqual(UserDefaults.standard.string(forKey: "ottai_account_login"), "v-ottai_account_login")
    }

    func testRegistryAccessorsRouteThroughTheBridge() {
        OttaiRegistry.saveAccessToken("acc-tok")
        OttaiRegistry.saveUserId("user-9")
        OttaiRegistry.saveAccountLogin("someone@example.invalid")
        XCTAssertEqual(OttaiRegistry.loadAccessToken(), "acc-tok")
        XCTAssertEqual(OttaiRegistry.loadUserId(), "user-9")
        XCTAssertEqual(OttaiRegistry.loadAccountLogin(), "someone@example.invalid")
        XCTAssertEqual(OttaiSecrets.keychainValue(account: "ottai_access_token"), "acc-tok")
        XCTAssertEqual(OttaiSecrets.keychainValue(account: "ottai_user_id"), "user-9")
        XCTAssertEqual(OttaiSecrets.keychainValue(account: "ottai_account_login"), "someone@example.invalid")
    }
}