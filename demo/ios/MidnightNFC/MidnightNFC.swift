import CoreNFC
import Foundation
import os

private let nfcLogger = Logger(subsystem: "io.nighthsm.midnight-nfc", category: "nfc")

struct DeviceInfo: Sendable {
    let protocolVersion: UInt8
    let slotCount: UInt8
    let usedSlots: UInt8
    let maxDataLen: UInt32

    func isSlotUsed(_ slot: UInt8) -> Bool {
        slot < 8 && (usedSlots & (1 << slot)) != 0
    }

    init(bytes: Data) throws {
        guard bytes.count == 7 else {
            throw NFCWalletError.protocolError("expected 7-byte Info reply, got \(bytes.count)")
        }
        protocolVersion = bytes[0]
        slotCount = bytes[1]
        usedSlots = bytes[2]
        maxDataLen = (UInt32(bytes[3]) << 24)
            | (UInt32(bytes[4]) << 16)
            | (UInt32(bytes[5]) << 8)
            | UInt32(bytes[6])
    }
}

struct SeedInfo: Sendable {
    let present: Bool
    let fingerprintHex: String

    init(bytes: Data) throws {
        guard bytes.count == 5 else {
            throw NFCWalletError.protocolError("expected 5-byte SeedInfo reply, got \(bytes.count)")
        }
        present = bytes[0] == 1
        fingerprintHex = bytes[1..<5].hexString
    }
}

enum KeySource: Codable, Equatable, Sendable {
    case hd(account: UInt32, role: UInt8, index: UInt32, fingerprint: String)
    case slot(UInt8)

    var badgeLabel: String {
        switch self {
        case let .hd(account, role, index, _):
            return "HD m/44'/2400'/\(account)'/\(role)/\(index)"
        case let .slot(s):
            return "Nitrokey Slot \(s)"
        }
    }

    var shortLabel: String {
        switch self {
        case let .hd(_, _, _, fp):
            return "HD Seed (\(fp))"
        case let .slot(s):
            return "Slot \(s)"
        }
    }
}

struct WalletSetupResult: Sendable {
    let source: KeySource
    let verifyingKeyHex: String
    let wasCreated: Bool
}

enum NFCWalletError: LocalizedError {
    case unsupported
    case busy
    case cancelled
    case cardStatus(sw1: UInt8, sw2: UInt8)
    case protocolError(String)

    var errorDescription: String? {
        switch self {
        case .unsupported:
            return "This iPhone does not support NFC tag reading."
        case .busy:
            return "An NFC session is already active."
        case .cancelled:
            return "NFC scan cancelled."
        case let .cardStatus(sw1, sw2):
            switch (sw1, sw2) {
            case (0x6A, 0x82): return "No key found on Nitrokey."
            case (0x6A, 0x80): return "Invalid key slot or HD derivation path."
            case (0x69, 0x85): return "Conditions not satisfied (key exists, PIN locked, or no signing session)."
            case (0x69, 0x82): return "PIN required or user presence not satisfied."
            case (0x63, 0x00): return "Wrong Nitrokey PIN."
            case (0x67, 0x00): return "Invalid length or data too large."
            case (0x6D, 0x00): return "Unsupported Midnight command."
            default:
                return String(format: "Nitrokey returned status %02X%02X.", sw1, sw2)
            }
        case let .protocolError(msg):
            return "Protocol error: \(msg)"
        }
    }
}

/// CoreNFC ISO 7816-4 client for the Nitrokey Midnight app (AID F04D49444E49474854).
///
/// Supports both Lace-compatible BIP-39 HD keys (`m/44'/2400'/0'/0/0`) and raw on-device slots.
final class MidnightNFCClient: NSObject, NFCTagReaderSessionDelegate {
    private static let cla: UInt8 = 0x80
    private static let aid = Data([0xF0, 0x4D, 0x49, 0x44, 0x4E, 0x49, 0x47, 0x48, 0x54])
    private static let aidHex = "F04D49444E49474854"
    private static let maxTransientRetries = 3
    // Longer than the firmware's 20 ms WTX timer so any uncancelled WTX timer from the
    // previous APDU expires cleanly while idle (and passive NFC VDD recharges) before heavy ops.
    private static let settleDelayNs: UInt64 = 30_000_000
    // Keep each SignUpdate APDU frame <= 32 bytes so it fits inside the FM11NT082C 32-byte RX FIFO
    // (5-byte APDU header + <=22-byte payload + 1-byte PCB + 2-byte CRC = <= 30 bytes).
    private static let chunkLen = 22

    private enum Op: UInt8 {
        case info = 0x00
        case generate = 0x01
        case publicKey = 0x02
        case signInit = 0x03
        case signUpdate = 0x04
        case signFinish = 0x05
        case delete = 0x06
        case seedInfo = 0x12
        case hdPublicKey = 0x13
        case hdSignInit = 0x14
        case pinStatus = 0x20
        case pinVerify = 0x21
    }

    private var session: NFCTagReaderSession?
    private var work: ((NFCTagReaderSession, NFCISO7816Tag) async throws -> Void)?
    private var onError: ((Error) -> Void)?
    private var retriesRemaining = 0

    private let traceLock = NSLock()
    private var traceEntries: [String] = []
    private var sessionStart = Date()

    var lastTraceSummary: String {
        traceLock.lock()
        defer { traceLock.unlock() }
        return traceEntries.joined(separator: " | ")
    }

    var onTraceUpdate: ((String) -> Void)?

    private func notifyTraceUpdate(_ snapshot: String) {
        DispatchQueue.main.async { [weak self] in
            self?.onTraceUpdate?(snapshot)
        }
    }

    private func resetTrace() {
        traceLock.lock()
        traceEntries.removeAll(keepingCapacity: true)
        sessionStart = Date()
        traceLock.unlock()
        notifyTraceUpdate("")
    }

    private func logStep(_ msg: String) {
        let ms = Int(Date().timeIntervalSince(sessionStart) * 1000)
        let entry = "[\(ms)ms] \(msg)"
        traceLock.lock()
        traceEntries.append(entry)
        let snapshot = traceEntries.joined(separator: "\n")
        traceLock.unlock()
        print("[NFC] \(entry)")
        notifyTraceUpdate(snapshot)
    }

    /// Sets up or restores a Midnight wallet in a single NFC tap:
    /// 1. If the Nitrokey holds a BIP-39 HD seed, restores `m/44'/2400'/0'/0/0` (Lace-compatible).
    /// 2. Otherwise restores Slot 0 if present, or creates a brand new on-device key in Slot 0.
    func setupOrRestoreWallet() async throws -> WalletSetupResult {
        try await runSession(prompt: "Hold the top of your iPhone against your Nitrokey 3.") { session, tag in
            try await self.ensureMidnightSelected(tag: tag)
            try await Task.sleep(nanoseconds: Self.settleDelayNs)

            // Prefer Lace-compatible HD seed if firmware supports it and a seed is loaded.
            let seedInfo: SeedInfo?
            do {
                let seedData = try await self.transceive(tag: tag, op: .seedInfo)
                seedInfo = try SeedInfo(bytes: seedData)
            } catch let err as NFCReaderError {
                throw err
            } catch {
                seedInfo = nil
            }
            if let seed = seedInfo, seed.present {
                session.alertMessage = "Restoring Midnight HD wallet…"
                let args = Self.hdPathBytes(account: 0, role: 0, index: 0)
                let pubkey = try await self.transceive(tag: tag, op: .hdPublicKey, data: args)
                guard pubkey.count == 32 else {
                    throw NFCWalletError.protocolError("expected 32-byte verifying key, got \(pubkey.count)")
                }
                session.alertMessage = "Midnight HD wallet restored!"
                return WalletSetupResult(
                    source: .hd(account: 0, role: 0, index: 0, fingerprint: seed.fingerprintHex),
                    verifyingKeyHex: pubkey.hexString,
                    wasCreated: false
                )
            }

            // Fall back to on-device Slot 0: restore if present, otherwise generate a new key.
            let infoData = try await self.transceive(tag: tag, op: .info)
            let info = try DeviceInfo(bytes: infoData)
            let slot: UInt8 = 0
            if info.isSlotUsed(slot) {
                session.alertMessage = "Restoring Nitrokey Slot 0…"
                let pubkey = try await self.transceive(tag: tag, op: .publicKey, data: Data([slot]))
                guard pubkey.count == 32 else {
                    throw NFCWalletError.protocolError("expected 32-byte verifying key, got \(pubkey.count)")
                }
                session.alertMessage = "Midnight wallet restored!"
                return WalletSetupResult(
                    source: .slot(slot),
                    verifyingKeyHex: pubkey.hexString,
                    wasCreated: false
                )
            } else {
                session.alertMessage = "Creating new key on Nitrokey…"
                let pubkey = try await self.transceive(tag: tag, op: .generate, data: Data([slot]))
                guard pubkey.count == 32 else {
                    throw NFCWalletError.protocolError("expected 32-byte verifying key, got \(pubkey.count)")
                }
                session.alertMessage = "New Midnight wallet created!"
                return WalletSetupResult(
                    source: .slot(slot),
                    verifyingKeyHex: pubkey.hexString,
                    wasCreated: true
                )
            }
        }
    }

    /// Signs all segments of a transaction in a single NFC tap using either the HD key or a slot.
    /// If `pin` is non-empty, verifies the PIN on-chip before signing.
    func signSegments(
        source: KeySource,
        pin: String,
        firstSegment: Data,
        onSigned: @escaping (String) async throws -> Data?
    ) async throws {
        var current: Data? = firstSegment
        var index = 1
        try await runSession(prompt: "Hold your iPhone against your Nitrokey 3 to sign.") { session, tag in
            try await self.ensureMidnightSelected(tag: tag)
            try await Task.sleep(nanoseconds: Self.settleDelayNs)
            if !pin.isEmpty {
                session.alertMessage = "Verifying Nitrokey PIN…"
                _ = try await self.transceive(tag: tag, op: .pinVerify, data: Data(pin.utf8), expectedResponseLength: -1)
                try await Task.sleep(nanoseconds: Self.settleDelayNs)
            }
            while let segment = current {
                let signature = try await self.signOne(
                    tag: tag,
                    source: source,
                    data: segment,
                    session: session,
                    segmentIndex: index
                )
                session.alertMessage = "Verifying & submitting…"
                current = try await onSigned(signature.hexString)
                index += 1
            }
            session.alertMessage = "Transaction signed & sent!"
        }
    }

    private func runSession<T>(
        prompt: String,
        body: @escaping (NFCTagReaderSession, NFCISO7816Tag) async throws -> T
    ) async throws -> T {
        guard NFCTagReaderSession.readingAvailable else {
            throw NFCWalletError.unsupported
        }
        guard session == nil else {
            throw NFCWalletError.busy
        }
        resetTrace()
        self.retriesRemaining = Self.maxTransientRetries
        return try await withCheckedThrowingContinuation { continuation in
            var resumed = false
            let finish: (Result<T, Error>) -> Void = { result in
                guard !resumed else { return }
                resumed = true
                self.work = nil
                self.onError = nil
                self.session = nil
                continuation.resume(with: result)
            }

            self.onError = { error in finish(.failure(error)) }
            self.work = { session, tag in
                let value = try await body(session, tag)
                session.invalidate()
                finish(.success(value))
            }

            let reader = NFCTagReaderSession(pollingOption: .iso14443, delegate: self)
            reader?.alertMessage = prompt
            self.session = reader
            reader?.begin()
        }
    }

    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        logStep("active")
        nfcLogger.info("NFC reader session became active")
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        guard session === self.session else { return }
        let nfcError = error as? NFCReaderError
        logStep("inval(\(nfcError?.code.rawValue ?? -1)): \(error.localizedDescription)")
        nfcLogger.error("NFC session invalidated (code=\(nfcError?.code.rawValue ?? -1)): \(error.localizedDescription, privacy: .public)")
        if nfcError?.code == .readerSessionInvalidationErrorUserCanceled {
            onError?(NFCWalletError.cancelled)
        } else {
            onError?(error)
        }
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        nfcLogger.info("NFC detected \(tags.count) tag(s)")
        guard let first = tags.first else {
            session.restartPolling()
            return
        }
        guard case let .iso7816(tag) = first else {
            logStep("detect non-7816")
            nfcLogger.warning("Non-ISO7816 tag detected: \(String(describing: first), privacy: .public)")
            session.alertMessage = "Detected tag, retrying ISO-7816 connection… keep holding steady."
            session.restartPolling()
            return
        }
        logStep("detect AID=\(tag.initialSelectedAID)")
        nfcLogger.info("ISO7816 tag detected, initialSelectedAID=\(tag.initialSelectedAID, privacy: .public)")
        session.alertMessage = "Nitrokey detected! Keep holding steady…"
        Task {
            do {
                try await session.connect(to: first)
                self.logStep("connected")
                nfcLogger.info("Connected to ISO7816 tag")
                try await self.work?(session, tag)
            } catch {
                if Self.isTransientTagError(error) && self.retriesRemaining > 0 {
                    self.retriesRemaining -= 1
                    self.logStep("transient RF err, retrying (\(self.retriesRemaining) left)")
                    nfcLogger.warning("Transient NFC error, restarting polling (\(self.retriesRemaining) left): \(error.localizedDescription, privacy: .public)")
                    session.alertMessage = "Weak NFC signal — lift Nitrokey away briefly, then tap again…"
                    session.restartPolling()
                    return
                }
                self.logStep("work err: \(error.localizedDescription)")
                nfcLogger.error("NFC session work failed: \(error.localizedDescription, privacy: .public)")
                session.invalidate(errorMessage: error.localizedDescription)
                self.onError?(error)
            }
        }
    }

    private static func isTransientTagError(_ error: Error) -> Bool {
        guard let nfcError = error as? NFCReaderError else { return false }
        switch nfcError.code {
        case .readerTransceiveErrorTagResponseError,
             .readerTransceiveErrorTagConnectionLost,
             .readerTransceiveErrorRetryExceeded:
            return true
        default:
            return false
        }
    }

    private func ensureMidnightSelected(tag: NFCISO7816Tag) async throws {
        if tag.initialSelectedAID.uppercased() == Self.aidHex {
            logStep("AID already selected")
            return
        }
        _ = try await select(tag: tag, expectedResponseLength: -1)
    }

    private func select(tag: NFCISO7816Tag, expectedResponseLength: Int = -1) async throws -> Data {
        nfcLogger.debug("Sending SELECT Midnight AID")
        let apdu = NFCISO7816APDU(
            instructionClass: 0x00,
            instructionCode: 0xA4,
            p1Parameter: 0x04,
            p2Parameter: 0x00,
            data: Self.aid,
            expectedResponseLength: expectedResponseLength
        )
        return try await send(tag: tag, label: "SELECT", apdu: apdu)
    }

    private func transceive(
        tag: NFCISO7816Tag,
        op: Op,
        data: Data = Data(),
        expectedResponseLength: Int = 256
    ) async throws -> Data {
        nfcLogger.debug("Sending op=0x\(String(op.rawValue, radix: 16), privacy: .public) len=\(data.count)")
        let apdu = NFCISO7816APDU(
            instructionClass: Self.cla,
            instructionCode: op.rawValue,
            p1Parameter: 0x00,
            p2Parameter: 0x00,
            data: data,
            expectedResponseLength: expectedResponseLength
        )
        return try await send(tag: tag, label: String(format: "op 0x%02x", op.rawValue), apdu: apdu)
    }

    private func send(tag: NFCISO7816Tag, label: String, apdu: NFCISO7816APDU) async throws -> Data {
        logStep("tx \(label)(\(apdu.data?.count ?? 0)B)")
        do {
            let (response, sw1, sw2) = try await tag.sendCommand(apdu: apdu)
            logStep("rx \(label) \(String(format: "%02X%02X", sw1, sw2))(\(response.count)B)")
            nfcLogger.debug("APDU \(label, privacy: .public) -> SW=\(String(format: "%02X%02X", sw1, sw2), privacy: .public) rxLen=\(response.count)")
            guard sw1 == 0x90 && sw2 == 0x00 else {
                throw NFCWalletError.cardStatus(sw1: sw1, sw2: sw2)
            }
            return response
        } catch {
            logStep("err \(label): \(error.localizedDescription)")
            throw error
        }
    }

    private static func hdPathBytes(account: UInt32, role: UInt8, index: UInt32) -> Data {
        var out = Data(capacity: 9)
        var accBE = account.bigEndian
        var idxBE = index.bigEndian
        withUnsafeBytes(of: &accBE) { out.append(contentsOf: $0) }
        out.append(role)
        withUnsafeBytes(of: &idxBE) { out.append(contentsOf: $0) }
        return out
    }

    private func signOne(
        tag: NFCISO7816Tag,
        source: KeySource,
        data: Data,
        session: NFCTagReaderSession,
        segmentIndex: Int
    ) async throws -> Data {
        session.alertMessage = "Initializing segment \(segmentIndex)…"
        var lenBE = UInt32(data.count).bigEndian
        switch source {
        case let .slot(slot):
            var initArgs = Data([slot])
            withUnsafeBytes(of: &lenBE) { initArgs.append(contentsOf: $0) }
            _ = try await transceive(tag: tag, op: .signInit, data: initArgs, expectedResponseLength: -1)
        case let .hd(account, role, index, _):
            var initArgs = Self.hdPathBytes(account: account, role: role, index: index)
            withUnsafeBytes(of: &lenBE) { initArgs.append(contentsOf: $0) }
            _ = try await transceive(tag: tag, op: .hdSignInit, data: initArgs, expectedResponseLength: -1)
        }

        var offset = 0
        while offset < data.count {
            let end = min(offset + Self.chunkLen, data.count)
            session.alertMessage = "Sending segment \(segmentIndex) (\(end)/\(data.count) bytes)…"
            _ = try await transceive(
                tag: tag,
                op: .signUpdate,
                data: data[offset..<end],
                expectedResponseLength: -1
            )
            offset = end
        }

        try await Task.sleep(nanoseconds: Self.settleDelayNs)
        session.alertMessage = "Computing signature \(segmentIndex)…"
        let signature = try await transceive(tag: tag, op: .signFinish)
        guard signature.count == 64 else {
            throw NFCWalletError.protocolError("expected 64-byte signature, got \(signature.count)")
        }
        return signature
    }
}

extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(hexString: String) {
        let chars = Array(hexString.trimmingCharacters(in: .whitespacesAndNewlines))
        guard chars.count % 2 == 0 else { return nil }
        var bytes = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let byte = UInt8(String(chars[i...i + 1]), radix: 16) else { return nil }
            bytes.append(byte)
            i += 2
        }
        self = bytes
    }
}
