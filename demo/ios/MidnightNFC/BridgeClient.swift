import Foundation

struct WalletStatusResponse: Decodable {
    let verifyingKeyHex: String
    let address: String
    let synced: Bool
    let syncError: String?
    let balanceStar: String?
    let utxos: [UtxoSummary]
    let dustBalance: String?

    struct UtxoSummary: Decodable {
        let valueStar: String
        let registeredForDust: Bool
    }
}

struct TransferStartResponse: Decodable {
    let sessionId: String
    let segmentIndex: Int
    let dataHex: String
}

struct TransferSignatureResponse: Decodable {
    let done: Bool
    let segmentIndex: Int?
    let dataHex: String?
    let txId: String?
    let signaturesUsed: Int?
}

struct BridgeErrorResponse: Decodable {
    let error: String
}

enum BridgeError: LocalizedError {
    case invalidURL
    case server(String)
    case unexpectedStatus(Int)

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid bridge server URL."
        case let .server(msg): return msg
        case let .unexpectedStatus(code): return "Bridge returned HTTP \(code)."
        }
    }
}

struct BridgeClient {
    let baseURLString: String

    private func endpoint(_ path: String) throws -> URL {
        let trimmed = baseURLString.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: trimmed + path) else {
            throw BridgeError.invalidURL
        }
        return url
    }

    private func post<Req: Encodable, Res: Decodable>(_ path: String, body: Req) async throws -> Res {
        var request = URLRequest(url: try endpoint(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 180
        request.httpBody = try JSONEncoder().encode(body)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw BridgeError.unexpectedStatus(0)
        }
        guard (200...299).contains(http.statusCode) else {
            if let err = try? JSONDecoder().decode(BridgeErrorResponse.self, from: data) {
                throw BridgeError.server(err.error)
            }
            throw BridgeError.unexpectedStatus(http.statusCode)
        }
        return try JSONDecoder().decode(Res.self, from: data)
    }

    func walletStatus(verifyingKeyHex: String) async throws -> WalletStatusResponse {
        struct Body: Encodable { let verifyingKeyHex: String }
        return try await post("/api/wallet/status", body: Body(verifyingKeyHex: verifyingKeyHex))
    }

    func startTransfer(verifyingKeyHex: String, toAddress: String, amountNight: String) async throws -> TransferStartResponse {
        struct Body: Encodable {
            let verifyingKeyHex: String
            let toAddress: String
            let amountNight: String
        }
        return try await post(
            "/api/transfer/start",
            body: Body(verifyingKeyHex: verifyingKeyHex, toAddress: toAddress, amountNight: amountNight)
        )
    }

    func submitSignature(sessionId: String, signatureHex: String) async throws -> TransferSignatureResponse {
        struct Body: Encodable {
            let sessionId: String
            let signatureHex: String
        }
        return try await post(
            "/api/transfer/signature",
            body: Body(sessionId: sessionId, signatureHex: signatureHex)
        )
    }
}
