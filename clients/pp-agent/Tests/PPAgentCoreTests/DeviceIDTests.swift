// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import XCTest

final class DeviceIDTests: XCTestCase {
    func test_every_valid_device_id_json_vector_gives_its_deviceId_and_fingerprint() throws {
        let root = try Vectors.json("device-id.json")
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let valid = cases.filter { ($0["refused"] as? Bool) != true }
        XCTAssertEqual(valid.count, 4)
        for c in valid {
            let point = try Vectors.hex(try XCTUnwrap(c["publicKey"] as? String))
            XCTAssertEqual(DeviceID.deviceID(of: point), c["deviceId"] as? String, "\(c["name"] ?? "")")
            XCTAssertEqual(DeviceID.fingerprint(of: point), c["fingerprint"] as? String, "\(c["name"] ?? "")")
        }
    }
}
