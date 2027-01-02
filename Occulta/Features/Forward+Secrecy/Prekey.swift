//
//  Prekey.swift
//  Occulta
//
//  Created by Yura on 3/17/26.
//

import Foundation

/// The public half of a prekey pair — what gets sent to a contact inside message bundles.
///
/// Each `Prekey` is generated exclusively for one contact. The `contactID` field
/// is embedded in the SE tag, so Alice's prekey pools for Bob and Jake are
/// completely isolated — no cross-contact consumption is possible.
///
/// ## SE tag format
/// ```
/// "prekey.<contactID>.<uuid>"
///
/// e.g. "prekey.C3A1B2-...<contactID>....3.550e8400-...<uuid>"
/// ```
///
/// ## Lifecycle
/// ```
/// Generated    →  private key in SE tagged "prekey.<contactID>.<id>"
///                 public Prekey sent in outbound PrekeySyncBatch to that contact only
/// Stored       →  recipient stores [Prekey] on sender's Contact.Profile
/// Consumed     →  recipient picks oldest Prekey, uses publicKey for ECDH,
///                 removes from local store
/// Deleted      →  sender's private key deleted from SE on successful decrypt
/// ```
nonisolated
struct Prekey: Codable, Equatable {

    // MARK: - Fields

    /// Unique identifier for this prekey within its batch.
    let id: String

    /// The contact this prekey was generated for.
    ///
    /// Scopes the SE tag to a specific contact's pool. A prekey generated
    /// for Bob cannot be accidentally consumed when decrypting for Jake.
    let contactID: String

    /// x963 uncompressed public key (04 || X || Y, 65 bytes).
    ///
    /// Safe to transmit unencrypted. Forward secrecy comes from deleting
    /// the private half — not from hiding the public key.
    let publicKey: Data

    /// The key's ML-KEM-1024 encapsulation key, 1,568 bytes, when the contact's batch carried one
    /// (`PQ_FORWARD_SECRECY.md` §4.1). A key that has it is sealed to with §3.1, never the old way (§3.3). `nil` for a key
    /// without a half, and for every legacy keychain key. Absent from the encoding when `nil`.
    var kemPublicKey: Data? = nil

    // MARK: - SE tag

    /// The keychain application tag for this prekey's private key.
    ///
    /// Format: `"prekey.<contactID>.<id>"`
    var seTag: String {
        Prekey.seTag(for: self.id, contactID: self.contactID)
    }

    static func seTag(for id: String, contactID: String) -> String {
        "prekey.\(contactID).\(id)"
    }

    /// Tag prefix for ALL prekeys for a given contact, regardless of sequence.
    /// Used when a contact is deleted — clean up the entire pool.
    static func seTagPrefix(contactID: String) -> String {
        "prekey.\(contactID)."
    }
}
