import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

// MARK: - Theme Palette

private enum MidnightTheme {
    static let bgTop = Color(red: 0.03, green: 0.05, blue: 0.13)
    static let bgBottom = Color(red: 0.07, green: 0.09, blue: 0.22)
    static let card = Color.white.opacity(0.06)
    static let cardBorder = Color.white.opacity(0.12)
    static let accent = Color(red: 0.44, green: 0.42, blue: 1.00)
    static let cyan = Color(red: 0.25, green: 0.78, blue: 0.98)

    static let background = LinearGradient(
        colors: [bgTop, bgBottom],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static let primaryGradient = LinearGradient(
        colors: [accent, cyan],
        startPoint: .leading,
        endPoint: .trailing
    )
}

// MARK: - Root View

struct ContentView: View {
    @AppStorage("bridgeURL") private var bridgeURL = "http://192.168.0.102:8000"
    @AppStorage("savedVerifyingKeyHex") private var savedVerifyingKeyHex = ""
    @AppStorage("savedKeySourceJSON") private var savedKeySourceJSON = ""

    @State private var nfc = MidnightNFCClient()
    @State private var status: WalletStatusResponse?
    @State private var busyMessage: String?
    @State private var errorMessage: String?
    @State private var liveTrace = ""
    @State private var bannerMessage: String?
    @State private var lastTxId: String?

    @State private var showReceiveSheet = false
    @State private var showSendSheet = false
    @State private var showSettingsSheet = false

    private var pairedKeySource: KeySource? {
        guard !savedVerifyingKeyHex.isEmpty,
              let data = savedKeySourceJSON.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(KeySource.self, from: data)
        else { return nil }
        return decoded
    }

    var body: some View {
        ZStack {
            MidnightTheme.background.ignoresSafeArea()

            if let source = pairedKeySource {
                WalletDashboardView(
                    source: source,
                    verifyingKeyHex: savedVerifyingKeyHex,
                    status: status,
                    busyMessage: busyMessage,
                    bannerMessage: bannerMessage,
                    errorMessage: errorMessage,
                    lastTxId: lastTxId,
                    onRefresh: { Task { await refreshStatus() } },
                    onReceive: { showReceiveSheet = true },
                    onSend: { showSendSheet = true },
                    onSettings: { showSettingsSheet = true }
                )
                .task(id: savedVerifyingKeyHex) {
                    await pollUntilSynced()
                }
            } else {
                OnboardingView(
                    busyMessage: busyMessage,
                    errorMessage: errorMessage,
                    liveTrace: liveTrace,
                    onSetupTap: { Task { await setupOrRestore() } },
                    onSimulatorDemo: {
                        #if targetEnvironment(simulator)
                        loadSimulatorDemoWallet()
                        #endif
                    },
                    onSettings: { showSettingsSheet = true }
                )
            }
        }
        .onOpenURL { _ in
            // Launched via Universal Link (https://nighthsm.io/nfc) or midnight-nfc://
            if pairedKeySource == nil && busyMessage == nil {
                bannerMessage = "Ready — tap Nitrokey to setup or restore your wallet."
            }
        }
        .sheet(isPresented: $showReceiveSheet) {
            if let address = status?.address {
                ReceiveSheetView(address: address, source: pairedKeySource)
            }
        }
        .sheet(isPresented: $showSendSheet) {
            if let source = pairedKeySource {
                SendSheetView(
                    source: source,
                    verifyingKeyHex: savedVerifyingKeyHex,
                    balanceStar: status?.balanceStar,
                    bridgeURL: bridgeURL,
                    nfc: nfc
                ) { txId in
                    lastTxId = txId
                    bannerMessage = "Transaction submitted!"
                    Task { await refreshStatus() }
                }
            }
        }
        .sheet(isPresented: $showSettingsSheet) {
            SettingsSheetView(
                bridgeURL: $bridgeURL,
                source: pairedKeySource,
                verifyingKeyHex: savedVerifyingKeyHex,
                onForgetWallet: {
                    savedVerifyingKeyHex = ""
                    savedKeySourceJSON = ""
                    status = nil
                    lastTxId = nil
                    bannerMessage = nil
                    errorMessage = nil
                    liveTrace = ""
                    showSettingsSheet = false
                }
            )
        }
    }

    private func setupOrRestore() async {
        errorMessage = nil
        bannerMessage = nil
        liveTrace = ""
        nfc.onTraceUpdate = { trace in
            liveTrace = trace
        }
        busyMessage = "Hold your Nitrokey 3 to the top of your iPhone…"
        defer { busyMessage = nil }

        do {
            let result = try await nfc.setupOrRestoreWallet()
            if let encoded = try? JSONEncoder().encode(result.source),
               let json = String(data: encoded, encoding: .utf8) {
                savedKeySourceJSON = json
                savedVerifyingKeyHex = result.verifyingKeyHex
            }
            bannerMessage = result.wasCreated
                ? "New Midnight hardware wallet created!"
                : "Midnight hardware wallet restored!"
            busyMessage = "Connecting to Midnight Preview…"
            status = try await BridgeClient(baseURLString: bridgeURL)
                .walletStatus(verifyingKeyHex: result.verifyingKeyHex)
        } catch {
            if liveTrace.isEmpty {
                liveTrace = nfc.lastTraceSummary
            }
            errorMessage = error.localizedDescription
        }
    }

    private func refreshStatus() async {
        guard !savedVerifyingKeyHex.isEmpty else { return }
        errorMessage = nil
        do {
            status = try await BridgeClient(baseURLString: bridgeURL)
                .walletStatus(verifyingKeyHex: savedVerifyingKeyHex)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func pollUntilSynced() async {
        while !Task.isCancelled && !savedVerifyingKeyHex.isEmpty {
            if status?.synced == true { break }
            await refreshStatus()
            if status?.synced == true { break }
            try? await Task.sleep(for: .seconds(5))
        }
    }

    #if targetEnvironment(simulator)
    private func loadSimulatorDemoWallet() {
        let source = KeySource.hd(account: 0, role: 0, index: 0, fingerprint: "2028300f")
        if let encoded = try? JSONEncoder().encode(source),
           let json = String(data: encoded, encoding: .utf8) {
            savedKeySourceJSON = json
            savedVerifyingKeyHex = "fa285f5f7538a47dd253bca44265a0de1228d921ad509363c7fffe03dfb27452"
        }
        bannerMessage = "Simulator Preview Mode (demo wallet)"
        status = WalletStatusResponse(
            verifyingKeyHex: "fa285f5f7538a47dd253bca44265a0de1228d921ad509363c7fffe03dfb27452",
            address: "mn_addr_preview1zqhz2jsdq578404qx3mzrnkw8hqdj8r65380vzj8zhl74wz2gkcssmlknw",
            synced: true,
            syncError: nil,
            balanceStar: "4999000000",
            utxos: [WalletStatusResponse.UtxoSummary(valueStar: "4999000000", registeredForDust: false)],
            dustBalance: "4470897673263000000"
        )
    }
    #endif
}

// MARK: - Onboarding View with Animated NFC Tap Illustration

private struct OnboardingView: View {
    let busyMessage: String?
    let errorMessage: String?
    let liveTrace: String
    let onSetupTap: () -> Void
    let onSimulatorDemo: () -> Void
    let onSettings: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                HStack(spacing: 8) {
                    MidnightLogoMark()
                        .frame(width: 24, height: 24)
                    Text("Midnight NFC Wallet")
                        .font(.headline)
                        .foregroundStyle(.white)
                }
                Spacer()
                Button(action: onSettings) {
                    Image(systemName: "gearshape.fill")
                        .font(.title3)
                        .foregroundStyle(.white.opacity(0.75))
                        .padding(8)
                        .background(MidnightTheme.card, in: Circle())
                }
                .accessibilityLabel("Bridge Settings")
            }
            .padding(.horizontal, 24)
            .padding(.top, 16)

            Spacer()

            TapNitrokeyAnimationView()
                .scaleEffect(liveTrace.isEmpty ? 1.0 : 0.62)
                .frame(height: liveTrace.isEmpty ? 260 : 140)
                .padding(.bottom, 16)

            VStack(spacing: 12) {
                Text("Hardware Wallet,\nOne Tap Away")
                    .font(.system(size: 30, weight: .bold, design: .rounded))
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.white)

                Text("Hold your Nitrokey 3 against the top edge of your iPhone to create or restore your Midnight wallet. Your private key never leaves the chip.")
                    .font(.subheadline)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.white.opacity(0.72))
                    .padding(.horizontal, 28)
            }

            Spacer()

            if let errorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 12)
            }

            if !liveTrace.isEmpty {
                NFCTraceBoxView(trace: liveTrace)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 12)
            }

            Button(action: onSetupTap) {
                HStack(spacing: 10) {
                    if busyMessage != nil {
                        ProgressView()
                            .tint(.white)
                    } else {
                        Image(systemName: "wave.3.right")
                            .font(.headline)
                    }
                    Text(busyMessage ?? "Scan Nitrokey to Setup Wallet")
                        .font(.headline)
                }
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 17)
                .background(MidnightTheme.primaryGradient, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .shadow(color: MidnightTheme.accent.opacity(0.45), radius: 16, y: 6)
            }
            .disabled(busyMessage != nil)
            .padding(.horizontal, 24)
            .padding(.bottom, 12)

            #if targetEnvironment(simulator)
            Button("Preview Wallet UI (Simulator Demo)", action: onSimulatorDemo)
                .font(.footnote.weight(.medium))
                .foregroundStyle(MidnightTheme.cyan)
                .padding(.bottom, 24)
            #else
            Spacer().frame(height: 20)
            #endif
        }
    }
}

/// Custom Midnight crescent-eclipse vector emblem.
private struct MidnightLogoMark: View {
    var body: some View {
        ZStack {
            Circle()
                .fill(MidnightTheme.primaryGradient)
            Circle()
                .fill(MidnightTheme.bgTop)
                .scaleEffect(0.76)
                .offset(x: 4, y: -2)
            Circle()
                .fill(MidnightTheme.cyan.opacity(0.85))
                .scaleEffect(0.18)
                .offset(x: 6, y: -5)
        }
    }
}

/// Smooth looping animation showing an iPhone tapping a Nitrokey 3 with pulsing NFC waves.
private struct TapNitrokeyAnimationView: View {
    @State private var pulse = false
    @State private var tapDown = false

    var body: some View {
        ZStack {
            // Soft Midnight ambient glow
            Circle()
                .fill(
                    RadialGradient(
                        colors: [MidnightTheme.accent.opacity(0.32), .clear],
                        center: .center,
                        startRadius: 10,
                        endRadius: 130
                    )
                )
                .frame(width: 260, height: 260)

            // Concentric pulsing NFC radio rings
            ForEach(0..<3, id: \.self) { ring in
                Circle()
                    .stroke(
                        MidnightTheme.cyan.opacity(pulse ? 0.0 : 0.55),
                        lineWidth: 2
                    )
                    .frame(width: 84, height: 84)
                    .scaleEffect(pulse ? 2.5 : 0.75)
                    .animation(
                        .easeOut(duration: 2.1)
                            .repeatForever(autoreverses: false)
                            .delay(Double(ring) * 0.65),
                        value: pulse
                    )
            }

            // Stylized Nitrokey 3 hardware token with Midnight logo
            VStack(spacing: 0) {
                // USB-A metal plug
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color.gray.opacity(0.85), Color.gray.opacity(0.45)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    .frame(width: 32, height: 22)
                    .overlay(
                        HStack(spacing: 6) {
                            RoundedRectangle(cornerRadius: 1).fill(Color.black.opacity(0.45)).frame(width: 6, height: 6)
                            RoundedRectangle(cornerRadius: 1).fill(Color.black.opacity(0.45)).frame(width: 6, height: 6)
                        }
                    )

                // Nitrokey body
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color(red: 0.14, green: 0.16, blue: 0.28), Color(red: 0.08, green: 0.09, blue: 0.18)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .stroke(MidnightTheme.accent.opacity(0.65), lineWidth: 1.5)
                        )
                        .frame(width: 56, height: 92)
                        .shadow(color: MidnightTheme.accent.opacity(0.35), radius: 14, y: 8)

                    VStack(spacing: 8) {
                        MidnightLogoMark()
                            .frame(width: 28, height: 28)
                        Circle()
                            .fill(MidnightTheme.cyan)
                            .frame(width: 6, height: 6)
                            .shadow(color: MidnightTheme.cyan, radius: 4)
                    }
                }
            }
            .offset(y: 34)

            // Stylized iPhone top edge gently tapping down toward the Nitrokey
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(Color.white.opacity(0.10))
                .overlay(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .stroke(Color.white.opacity(0.38), lineWidth: 1.5)
                )
                .overlay(alignment: .top) {
                    Capsule()
                        .fill(Color.black.opacity(0.65))
                        .frame(width: 34, height: 7)
                        .padding(.top, 8)
                }
                .overlay(alignment: .bottom) {
                    Image(systemName: "wave.3.down")
                        .font(.caption.bold())
                        .foregroundStyle(MidnightTheme.cyan)
                        .padding(.bottom, 8)
                }
                .frame(width: 78, height: 66)
                .rotationEffect(.degrees(tapDown ? -6 : -14))
                .offset(x: tapDown ? 10 : 28, y: tapDown ? -46 : -70)
                .animation(
                    .easeInOut(duration: 1.35).repeatForever(autoreverses: true),
                    value: tapDown
                )
        }
        .onAppear {
            pulse = true
            tapDown = true
        }
    }
}

// MARK: - Wallet Dashboard

private struct WalletDashboardView: View {
    let source: KeySource
    let verifyingKeyHex: String
    let status: WalletStatusResponse?
    let busyMessage: String?
    let bannerMessage: String?
    let errorMessage: String?
    let lastTxId: String?
    let onRefresh: () -> Void
    let onReceive: () -> Void
    let onSend: () -> Void
    let onSettings: () -> Void

    @State private var copiedAddress = false

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                // Header
                HStack {
                    HStack(spacing: 10) {
                        MidnightLogoMark()
                            .frame(width: 28, height: 28)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Midnight NFC Wallet")
                                .font(.headline)
                                .foregroundStyle(.white)
                            Text(source.badgeLabel)
                                .font(.caption.monospaced())
                                .foregroundStyle(.white.opacity(0.6))
                        }
                    }
                    Spacer()
                    Button(action: onSettings) {
                        Image(systemName: "gearshape.fill")
                            .foregroundStyle(.white.opacity(0.8))
                            .padding(9)
                            .background(MidnightTheme.card, in: Circle())
                    }
                }
                .padding(.top, 8)

                // Balance Card
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        Text("Preview Balance")
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.7))
                        Spacer()
                        syncBadge
                    }

                    Text(formattedBalance)
                        .font(.system(size: 38, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                        .contentTransition(.numericText())

                    if let status {
                        HStack(spacing: 10) {
                            Text(shortAddress(status.address))
                                .font(.caption.monospaced())
                                .foregroundStyle(.white.opacity(0.75))
                            Button {
                                UIPasteboard.general.string = status.address
                                copiedAddress = true
                                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                    copiedAddress = false
                                }
                            } label: {
                                Image(systemName: copiedAddress ? "checkmark" : "doc.on.doc")
                                    .font(.caption)
                                    .foregroundStyle(copiedAddress ? .green : MidnightTheme.cyan)
                            }
                            Spacer()
                            Text("\(status.utxos.count) UTXO\(status.utxos.count == 1 ? "" : "s")")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.55))
                        }
                    }
                }
                .padding(22)
                .background(
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .fill(MidnightTheme.card)
                        .overlay(
                            RoundedRectangle(cornerRadius: 24, style: .continuous)
                                .stroke(MidnightTheme.cardBorder, lineWidth: 1)
                        )
                )

                // Primary Actions: Receive & Send
                HStack(spacing: 14) {
                    Button(action: onReceive) {
                        VStack(spacing: 8) {
                            Image(systemName: "qrcode")
                                .font(.title2.bold())
                            Text("Receive")
                                .font(.headline)
                        }
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 18)
                        .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 20, style: .continuous)
                                .stroke(MidnightTheme.cardBorder, lineWidth: 1)
                        )
                    }
                    .disabled(status == nil)

                    Button(action: onSend) {
                        VStack(spacing: 8) {
                            Image(systemName: "arrow.up.right")
                                .font(.title2.bold())
                            Text("Send")
                                .font(.headline)
                        }
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 18)
                        .background(MidnightTheme.primaryGradient, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        .shadow(color: MidnightTheme.accent.opacity(0.35), radius: 12, y: 5)
                    }
                    .disabled(status?.synced != true)
                }

                if let bannerMessage {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                        Text(bannerMessage)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.white)
                        Spacer()
                    }
                    .padding(14)
                    .background(Color.green.opacity(0.16), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }

                if let lastTxId {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label("Last Submitted Transaction", systemImage: "checkmark.circle.fill")
                                .font(.subheadline.bold())
                                .foregroundStyle(.green)
                            Spacer()
                            Button {
                                UIPasteboard.general.string = lastTxId
                            } label: {
                                Image(systemName: "doc.on.doc")
                                    .font(.caption)
                                    .foregroundStyle(MidnightTheme.cyan)
                            }
                        }
                        if let explorerURL = URL(string: "https://explorer.nightfrost.dev/#/tx/\(lastTxId)") {
                            Link(destination: explorerURL) {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(lastTxId)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.white.opacity(0.85))
                                        .multilineTextAlignment(.leading)
                                    Label("Open in Nightfrost Explorer", systemImage: "arrow.up.right.square")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(MidnightTheme.cyan)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        } else {
                            Text(lastTxId)
                                .font(.caption.monospaced())
                                .foregroundStyle(.white.opacity(0.8))
                                .textSelection(.enabled)
                        }
                    }
                    .padding(16)
                    .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                }

                if let errorMessage {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.white)
                        Spacer()
                    }
                    .padding(14)
                    .background(Color.red.opacity(0.18), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }

                Button(action: onRefresh) {
                    Label("Refresh Balance", systemImage: "arrow.clockwise")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.75))
                }
                .padding(.top, 4)
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 28)
        }
        .refreshable {
            onRefresh()
        }
    }

    @ViewBuilder
    private var syncBadge: some View {
        if status?.synced == true {
            HStack(spacing: 5) {
                Circle().fill(.green).frame(width: 7, height: 7)
                Text("Synced")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.green)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color.green.opacity(0.16), in: Capsule())
        } else {
            HStack(spacing: 6) {
                ProgressView()
                    .controlSize(.mini)
                    .tint(.orange)
                Text("Syncing…")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.orange)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color.orange.opacity(0.16), in: Capsule())
        }
    }

    private var formattedBalance: String {
        guard let star = status?.balanceStar else { return "— tNIGHT" }
        return formatNight(star: star)
    }

    private func shortAddress(_ address: String) -> String {
        guard address.count > 26 else { return address }
        return "\(address.prefix(18))…\(address.suffix(8))"
    }
}

// MARK: - Receive Sheet (QR Code)

private struct ReceiveSheetView: View {
    let address: String
    let source: KeySource?

    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    var body: some View {
        NavigationStack {
            ZStack {
                MidnightTheme.background.ignoresSafeArea()

                VStack(spacing: 22) {
                    if let source {
                        Text(source.badgeLabel)
                            .font(.caption.monospaced())
                            .foregroundStyle(.white.opacity(0.65))
                    }

                    // Crisp QR Code Card
                    if let qrImage = generateQRCode(from: address) {
                        Image(uiImage: qrImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 220, height: 220)
                            .padding(18)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
                            .shadow(color: MidnightTheme.accent.opacity(0.3), radius: 18, y: 6)
                    }

                    VStack(spacing: 8) {
                        Text("Midnight Preview Address")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.6))
                        Text(address)
                            .font(.footnote.monospaced())
                            .multilineTextAlignment(.center)
                            .foregroundStyle(.white)
                            .textSelection(.enabled)
                            .padding(14)
                            .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .padding(.horizontal, 20)

                    HStack(spacing: 12) {
                        Button {
                            UIPasteboard.general.string = address
                            copied = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                copied = false
                            }
                        } label: {
                            Label(copied ? "Copied!" : "Copy Address", systemImage: copied ? "checkmark" : "doc.on.doc")
                                .font(.headline)
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 15)
                                .background(MidnightTheme.primaryGradient, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        }

                        ShareLink(item: address) {
                            Image(systemName: "square.and.arrow.up")
                                .font(.headline)
                                .foregroundStyle(.white)
                                .padding(.horizontal, 18)
                                .padding(.vertical, 15)
                                .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        }
                    }
                    .padding(.horizontal, 20)

                    Spacer()
                }
                .padding(.top, 20)
            }
            .navigationTitle("Receive tNIGHT")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func generateQRCode(from string: String) -> UIImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

// MARK: - Send Sheet

private struct SendSheetView: View {
    let source: KeySource
    let verifyingKeyHex: String
    let balanceStar: String?
    let bridgeURL: String
    let nfc: MidnightNFCClient
    let onSubmitted: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var recipient = ""
    @State private var amountNight = "1"
    @State private var pin = ""
    @State private var busyMessage: String?
    @State private var errorMessage: String?
    @State private var liveTrace = ""

    var body: some View {
        NavigationStack {
            ZStack {
                MidnightTheme.background.ignoresSafeArea()

                VStack(spacing: 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Recipient Address")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.white.opacity(0.75))
                            Spacer()
                            Button("Paste") {
                                if let pasted = UIPasteboard.general.string {
                                    recipient = pasted.trimmingCharacters(in: .whitespacesAndNewlines)
                                }
                            }
                            .font(.caption.bold())
                            .foregroundStyle(MidnightTheme.cyan)
                        }
                        TextField("mn_addr_preview1…", text: $recipient)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.footnote.monospaced())
                            .padding(14)
                            .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Amount (tNIGHT)")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.white.opacity(0.75))
                            Spacer()
                            if let balanceStar {
                                Text("Available: \(formatNight(star: balanceStar))")
                                    .font(.caption)
                                    .foregroundStyle(.white.opacity(0.55))
                            }
                        }
                        TextField("1", text: $amountNight)
                            .keyboardType(.decimalPad)
                            .font(.title2.bold().monospacedDigit())
                            .padding(14)
                            .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Nitrokey PIN")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white.opacity(0.75))
                        SecureField("Enter PIN (if enabled)", text: $pin)
                            .keyboardType(.numberPad)
                            .font(.title3.monospacedDigit())
                            .padding(14)
                            .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if !liveTrace.isEmpty {
                        NFCTraceBoxView(trace: liveTrace)
                    }

                    Spacer()

                    Button {
                        Task { await sendTransfer() }
                    } label: {
                        HStack(spacing: 10) {
                            if busyMessage != nil {
                                ProgressView().tint(.white)
                            } else {
                                Image(systemName: "wave.3.right")
                            }
                            Text(busyMessage ?? "Hold Nitrokey to Sign & Send")
                                .font(.headline)
                        }
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 17)
                        .background(MidnightTheme.primaryGradient, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    }
                    .disabled(
                        busyMessage != nil
                            || recipient.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || amountNight.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
                .padding(20)
            }
            .navigationTitle("Send tNIGHT")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") { dismiss() }
                        .disabled(busyMessage != nil)
                }
            }
        }
    }

    private func sendTransfer() async {
        errorMessage = nil
        busyMessage = "Preparing transaction…"
        defer { busyMessage = nil }

        let client = BridgeClient(baseURLString: bridgeURL)
        do {
            let start = try await client.startTransfer(
                verifyingKeyHex: verifyingKeyHex,
                toAddress: recipient.trimmingCharacters(in: .whitespacesAndNewlines),
                amountNight: amountNight.trimmingCharacters(in: .whitespacesAndNewlines)
            )
            guard let firstData = Data(hexString: start.dataHex) else {
                throw NFCWalletError.protocolError("bridge returned invalid segment hex")
            }

            var submittedTxId: String?
            liveTrace = ""
            nfc.onTraceUpdate = { trace in
                liveTrace = trace
            }
            busyMessage = "Hold Nitrokey to iPhone…"
            try await nfc.signSegments(
                source: source,
                pin: pin.trimmingCharacters(in: .whitespacesAndNewlines),
                firstSegment: firstData
            ) { signatureHex in
                let next = try await client.submitSignature(
                    sessionId: start.sessionId,
                    signatureHex: signatureHex
                )
                if next.done {
                    submittedTxId = next.txId
                    return nil
                }
                guard let nextHex = next.dataHex, let nextData = Data(hexString: nextHex) else {
                    throw NFCWalletError.protocolError("bridge returned invalid next segment")
                }
                return nextData
            }
            if let txId = submittedTxId {
                onSubmitted(txId)
            }
            dismiss()
        } catch {
            if liveTrace.isEmpty {
                liveTrace = nfc.lastTraceSummary
            }
            errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Settings Sheet

private struct SettingsSheetView: View {
    @Binding var bridgeURL: String
    let source: KeySource?
    let verifyingKeyHex: String
    let onForgetWallet: () -> Void

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Companion Bridge") {
                    TextField("http://192.168.0.102:8000", text: $bridgeURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                }

                if let source {
                    Section("Paired Nitrokey") {
                        LabeledContent("Key Source", value: source.badgeLabel)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Verifying Key")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(verifyingKeyHex)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                    }

                    Section {
                        Button(role: .destructive) {
                            onForgetWallet()
                        } label: {
                            Label("Unpair Wallet from iPhone", systemImage: "trash")
                        }
                    } footer: {
                        Text("Your private key remains safely stored on your Nitrokey 3. Tap it again anytime to restore.")
                    }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

// MARK: - NFC Live Trace Panel

private struct NFCTraceBoxView: View {
    let trace: String
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("NFC Live Log")
                    .font(.caption.bold())
                    .foregroundStyle(MidnightTheme.cyan)
                Spacer()
                Button {
                    UIPasteboard.general.string = trace
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copied = false
                    }
                } label: {
                    Label(copied ? "Copied!" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                        .font(.caption.bold())
                        .foregroundStyle(copied ? .green : MidnightTheme.cyan)
                }
            }
            ScrollView {
                Text(trace)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.white.opacity(0.9))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(maxHeight: 110)
        }
        .padding(10)
        .background(MidnightTheme.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(MidnightTheme.cardBorder, lineWidth: 1)
        )
    }
}

// MARK: - Formatting

private func formatNight(star: String) -> String {
    guard let value = UInt64(star) else { return "\(star) STAR" }
    let whole = value / 1_000_000
    let frac = value % 1_000_000
    if frac == 0 { return "\(whole) tNIGHT" }
    let fracStr = String(format: "%06llu", frac).replacingOccurrences(of: "0+$", with: "", options: .regularExpression)
    return "\(whole).\(fracStr) tNIGHT"
}
