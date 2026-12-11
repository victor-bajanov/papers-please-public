// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation

/// The three XPC calls over a `KeyStore` (plan §2.3, §2.4). Every call runs under one lock (D33), so two
/// concurrent `createKey` calls make one key. `sign` reaches the store only after the base validates (K3).
public final class AgentService {
    let store: KeyStore
    let identity: AgentIdentity
    let now: () -> Int64
    let log: SignLog
    let lock = NSLock()

    public init(store: KeyStore, identity: AgentIdentity, now: @escaping () -> Int64, log: SignLog) {
        self.store = store
        self.identity = identity
        self.now = now
        self.log = log
    }

    /// `ok` with the point, `noKey`, or `failed` for a store error or a point that is not a P-256 point.
    public func publicKey() -> AgentReply {
        locked {
            switch storedKey() {
            case .absent: return AgentReply(data: nil, code: .noKey)
            case .unusable: return AgentReply(data: nil, code: .failed)
            case let .point(point): return AgentReply(data: point, code: .ok)
            }
        }
    }

    /// `ok` with the new point, `keyExists` if a key is present, `failed` otherwise.
    public func createKey() -> AgentReply {
        locked {
            switch storedKey() {
            case .absent: break
            case .unusable: return AgentReply(data: nil, code: .failed)
            case .point: return AgentReply(data: nil, code: .keyExists)
            }
            do {
                let point = try store.createKey()
                guard Self.isValidPoint(point) else { return AgentReply(data: nil, code: .failed) }
                return AgentReply(data: point, code: .ok)
            } catch KeyStoreError.exists {
                return AgentReply(data: nil, code: .keyExists)
            } catch {
                return AgentReply(data: nil, code: .failed)
            }
        }
    }

    /// `ok` with 64 low-S bytes that verify under the stored key, `noKey`, `refused` (§2.4) or `failed`.
    public func sign(base: Data) -> AgentReply {
        locked {
            let point: Data
            switch storedKey() {
            case .absent: return AgentReply(data: nil, code: .noKey)
            case .unusable: return fail(.keyStore)
            case let .point(p): point = p
            }
            let summary: BaseSummary
            switch SignatureBase.validate(base, ownDeviceID: DeviceID.deviceID(of: point), now: now()) {
            case let .failure(reason):
                log.refused(reason)
                return AgentReply(data: nil, code: .refused)
            case let .success(s): summary = s
            }
            guard let der = try? store.signDER(base) else { return fail(.keyStore) }
            guard let raw = try? ECDSA.rawLowS(der: der) else { return fail(.der) }
            guard ECDSA.isLowS(raw) else { return fail(.lowS) }
            guard ECDSA.verify(raw: raw, message: base, publicKey: point) else { return fail(.verify) }
            log.signed(path: summary.path, authority: summary.authority)
            return AgentReply(data: raw, code: .ok)
        }
    }

    // MARK: -

    func fail(_ stage: SignFailureStage) -> AgentReply {
        log.failed(stage)
        return AgentReply(data: nil, code: .failed)
    }

    enum StoredKey {
        case absent
        /// A store error (ambiguous lookup, keychain status) or a point that is not on P-256.
        case unusable
        case point(Data)
    }

    /// Call only inside `locked`.
    func storedKey() -> StoredKey {
        Self.storedKey(in: store)
    }

    /// Takes no lock, so `Status` never takes the service lock.
    static func storedKey(in store: KeyStore) -> StoredKey {
        let point: Data?
        do { point = try store.publicKey() } catch { return .unusable }
        guard let point else { return .absent }
        return Self.isValidPoint(point) ? .point(point) : .unusable
    }

    func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// 65 bytes, `0x04` first, and a point on P-256.
    static func isValidPoint(_ point: Data) -> Bool {
        point.count == 65 && point.first == 0x04
            && (try? P256.Signing.PublicKey(x963Representation: point)) != nil
    }
}
