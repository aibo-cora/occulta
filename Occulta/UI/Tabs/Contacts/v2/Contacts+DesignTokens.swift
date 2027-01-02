//
//  Contacts+DesignTokens.swift
//  Occulta
//

import SwiftUI
import CryptoKit
import OccultaFormats

// MARK: - Color Tokens

nonisolated extension Color {
    static let occultaAccent   = Color(red: 0xD3/255, green: 0x4F/255, blue: 0x2C/255)
    static let occultaVerified = Color(red: 0x2E/255, green: 0x7D/255, blue: 0x5B/255)
    static let occultaWarn     = Color(red: 0xC0/255, green: 0x8A/255, blue: 0x2B/255)
    /// The compose indicator's middle state, a message sealed to the contact's last-resort key (prekey continuity
    /// D2). Blue, not red: `occultaDanger` is too close to `occultaAccent`, the Encrypt button beside it.
    static let occultaTemporary = Color(red: 0x3D/255, green: 0x74/255, blue: 0xA8/255)
    static let occultaDanger   = Color(red: 0xD0/255, green: 0x48/255, blue: 0x40/255)
}

// MARK: - Verification Status

/// `.unverified` is the one Not verified tier (Q-14): a contact whose card says so, and a contact whose
/// keys came from another identity (shared or transferred). It is never green.
nonisolated enum VerificationStatus {
    case verified, unverified, pending

    var color: Color {
        switch self {
        case .verified:
            .occultaVerified
        case .unverified:
            .occultaWarn
        case .pending:
            .secondary
        }
    }

    var chipLabel: String {
        switch self {
        case .verified:   
            "✓ VERIFIED"
        case .unverified: 
            "! \(IntroCardCopy.notVerifiedChip.uppercased())"
        case .pending:   
            "… PENDING"
        }
    }

    var sectionLabel: String {
        switch self {
        case .verified:   
            "VERIFIED"
        case .unverified: 
            IntroCardCopy.notVerifiedChip.uppercased()
        case .pending:    
            "PENDING EXCHANGE"
        }
    }
}

// MARK: - Avatar Gradient

func avatarGradientV2(for id: String) -> LinearGradient {
    let hash = id.unicodeScalars.reduce(0) { ($0 &* 31) &+ Int($1.value) }
    let hue  = Double(abs(hash) % 360) / 360.0
    let hue2 = (hue + 30.0 / 360.0).truncatingRemainder(dividingBy: 1.0)
    
    return LinearGradient(
        colors: [
            Color(hue: hue,  saturation: 0.62, brightness: 0.58),
            Color(hue: hue2, saturation: 0.56, brightness: 0.44)
        ],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )
}

// MARK: - Contact.Profile computed helpers

extension Contact.Profile {
    var verificationStatus: VerificationStatus {
        self.statusAndCard.status
    }

    /// The status, and the card state when reading it was needed to decide (a contact with no usable key), so a
    /// screen that wants both decrypts the card field once. Opens the key owner hash too: a list reads this once
    /// per contact per pass, not in each row and filter.
    var statusAndCard: (status: VerificationStatus, card: CardState?) {
        self.statusAndCard(card: { self.cardState }, hasInPersonKeys: { self.hasInPersonKeys })
    }

    /// Same as `statusAndCard`, under a local DB key the list already derived and our own identity hash it
    /// already read, for a pass over many contacts.
    func statusAndCard(using key: SymmetricKey, ourHash: Data?) -> (status: VerificationStatus, card: CardState?) {
        self.statusAndCard(
            card: { self.cardState(using: key) },
            hasInPersonKeys: { self.hasInPersonKeys(using: key, ourHash: ourHash) }
        )
    }

    private func statusAndCard(
        card read: () -> CardState,
        hasInPersonKeys: () -> Bool
    ) -> (status: VerificationStatus, card: CardState?) {
        let keys = self.contactPublicKeys

        // No usable key: only a card can make the contact Not verified (Q-14). It's read here and not before,
        // so a contact with keys never pays for the card field's decryption.
        guard keys?.isEmpty == false, self.currentKey != nil else {
            let card = read()
            return (CardRules.tier(card, hasInPersonKeys: false) == .notVerified ? .unverified : .pending, card)
        }

        return (hasInPersonKeys() ? .verified : .unverified, nil)
    }

    var fingerprintPreview: String? {
        self.displayedKey?.material?.decrypt().map(Self.fingerprintPreview(of:))
    }

    /// Same as `fingerprintPreview`, under a local DB key the caller already derived, for a list of many contacts.
    func fingerprintPreview(using key: SymmetricKey) -> String? {
        self.displayedKey?.material?.decrypt(using: key).map(Self.fingerprintPreview(of:))
    }

    private static func fingerprintPreview(of material: Data) -> String {
        let hex    = material.sha256.map { String(format: "%02X", $0) }
        let first  = hex.prefix(8).joined(separator: " ")
        let second = hex.dropFirst(8).prefix(8).joined(separator: " ")
        return "\(first) · \(second)…"
    }

    var fingerprintFull: String? {
        guard
            let material  = self.displayedKey?.material,
            let decrypted = material.decrypt()
        else { return nil }
        return decrypted.sha256.map { String(format: "%02X", $0) }.joined(separator: " ")
    }

    var freshnessLabel: String {
        guard
            let acquiredData = self.displayedKey?.acquiredAt,
            let decrypted    = acquiredData.decrypt(),
            let str          = String(data: decrypted, encoding: .utf8),
            let interval     = Double(str)
        else {
            return (self.contactPublicKeys?.isEmpty ?? true) ? "pending" : "never"
        }
        let date = Date(timeIntervalSince1970: interval)
        let days = Calendar.current.dateComponents([.day], from: date, to: .now).day ?? 0
        if days == 0 { return "today" }
        if days < 31 { return "\(days)d" }
        return "\(days / 30)mo"
    }

    var exchangedDateLabel: String {
        guard
            let acquiredData = self.displayedKey?.acquiredAt,
            let decrypted    = acquiredData.decrypt(),
            let str          = String(data: decrypted, encoding: .utf8),
            let interval     = Double(str)
        else { return "unknown" }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .none
        return formatter.string(from: Date(timeIntervalSince1970: interval))
    }

    @MainActor
    var encryptionSchemeLabel: String {
        self.encryptionSchemeLabel(opening: { $0.decrypt() })
    }

    /// Same as `encryptionSchemeLabel`, under a local DB key the caller already derived. Without one the field
    /// can't be opened, which reads as it does when it won't decrypt.
    @MainActor
    func encryptionSchemeLabel(using key: SymmetricKey?) -> String {
        self.encryptionSchemeLabel(opening: { data in key.flatMap { data.decrypt(using: $0) } })
    }

    @MainActor
    private func encryptionSchemeLabel(opening open: (Data) -> Data?) -> String {
        let activeKey = self.currentKey
        
        guard let enc = activeKey?.quantumKeyMaterialEncrypted else {
            return "Classical (v1) · exchange for full protection if the contact's device has iOS 26+"
        }
        guard let dec = open(enc),
              (try? BoundedJSON.decode(QuantumKeyMaterial.self, from: dec)) != nil
        else {
            return "Classical (v1) · exchange again to restore full protection"
        }
        return "Hybrid PQ · ML-KEM-1024"
    }
}
