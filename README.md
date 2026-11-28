# Occulta

> **The cryptographic address book the world has been missing.**

[**Download on the App Store →**](https://apps.apple.com/us/app/occulta/id6758548781)

Occulta is a contact book where every entry is a cryptographic key you collected in person. Meet someone, hold your phones close, and exchange keys over UWB — no servers, no accounts, no phone numbers. Once you have their key, you can encrypt any file for them and send it over any channel you like: AirDrop, email, iMessage, Signal, anything. Only they can open it.

---

## Who It's For

**Professionals with legally sensitive information** — doctors, lawyers, accountants, journalists. When sensitive files move through a messaging platform, they travel through infrastructure someone else controls. Occulta removes that infrastructure: files are encrypted to a key that lives only on your contact's device, so there is nothing for a platform or a subpoena to reach.

**Travelers and activists** operating in high-risk environments. Your cryptographic identity in Occulta is locked to a hardware chip on your specific iPhone. No one can impersonate you remotely to a contact who verified you in person, or take over your identity by compromising an account.

**Anyone who wants their private files to stay private.** You don't need a specific adversary to want your information to be yours.

---

## What It Doesn't Do

Know these limits before you rely on Occulta:

- **It is not a messaging app.** It has no chat interface and doesn't replace Signal or iMessage. It encrypts files and lets you verify identity — delivery is up to you.
- **It doesn't hide metadata.** The contents of a bundle are protected, but whoever carries it — your email provider, a messaging service, a network observer — can see that you sent something, to whom, when, and roughly how large. That exposure is decided by the channel you choose, not by Occulta.
- **It can't protect a compromised phone.** If someone controls your unlocked iPhone or has installed spyware on it, they can see what you see in Occulta.
- **Losing your phone loses your contacts.** Cross-device sync is intentionally absent, and keys live on one device. If you lose your iPhone, your identity and contact keys are gone and you re-exchange in person. Backup Recovery restores only your Vault, and only from a backup file you exported beforehand.
- **It is iPhone-only.** Android is not supported.

→ [Full threat model](https://github.com/aibo-cora/occulta/wiki/Threat-Model) · [Security properties](https://github.com/aibo-cora/occulta/wiki/Security-Properties)

---

## Features

### Key Exchange

To add a contact, both of you open Occulta and bring your phones within 25 cm of each other. The app uses Apple's UWB chip to confirm you're genuinely close, then exchanges your cryptographic keys directly between devices. No server is involved. After the exchange, both of you read a short set of words aloud to verify the keys match — then the contact is saved.

The result: a contact whose identity is guaranteed by physics, not by a server or a username.

Apple's Contact Key Verification brings a similar in-person check to iMessage. It requires an Apple Account on both sides and covers iMessage conversations only. Occulta needs no account of any kind, and the key you collect works for any file you send over any channel.

→ [How the exchange works technically](https://github.com/aibo-cora/occulta/wiki/Key-Exchange-Flow)

---

### Introduction Cards

When you can't meet someone yet, you can give them an introduction card: a small file you send over any channel. It lets that one person write to you before you meet. They have 24 hours to send their first message, and after that there is no time limit.

Until you meet and exchange keys in person, the contact is marked **Not verified** everywhere in the app. Whoever carried the card could have swapped it, so you can't be sure who is writing. A Not verified contact can't join a group, hold a piece of your Vault backup, or take part in identity checks. Their first messages, before you reply, don't have forward secrecy and are labelled Standard Encryption.

When you do meet, the exchange also checks that the person in front of you is the one you were writing to, and tells you if they aren't. Cards need iOS 26 on both phones.

---

### Encrypt Anything

Once you have someone's key, tap their name in Occulta and attach any file — a photo, document, video, voice note. Occulta encrypts it into an `.occ` bundle that only they can open. Share the bundle however you want. The channel doesn't matter: the encryption is independent of the delivery method. Very large videos and files are streamed, so they send and open without exhausting memory once both phones are on 2.0.

Each message is sealed to a one-time key your contact's phone gave you, and that key is thrown away once they open it, so a future device compromise cannot expose past messages. Your phones swap the first of these keys when you meet, so your first message has forward secrecy too, and Occulta refills them as you exchange messages. If you send 15 messages without a reply, it falls back to a temporary key that expires. In a few cases, such as a contact you met before version 2.0.1 who hasn't written since, it uses their long-term key, which gives no forward secrecy. Before you send, Occulta shows which one applies.

→ [How encryption works technically](https://github.com/aibo-cora/occulta/wiki/Encryption-Flow) · [Forward secrecy](https://github.com/aibo-cora/occulta/wiki/Forward-Secrecy)

---

### Post-Quantum Protection

On iOS 26 and later, Occulta adds a second layer of encryption on top of the standard key exchange using ML-KEM-1024 — a quantum-resistant algorithm standardized by NIST. This protects against adversaries who record your encrypted traffic today hoping to decrypt it years from now when quantum computers become powerful enough to break standard encryption.

Messaging apps that offer post-quantum encryption protect their own transport: it covers a message only while it travels through that app. Occulta's protection is part of the file itself. The same `.occ` bundle stays protected whether it goes by email, AirDrop, a messaging app, or a USB drive, and in a group every recipient's copy of the key is protected separately.

→ [How post-quantum protection works](https://github.com/aibo-cora/occulta/wiki/Post-Quantum-Protection)

---

### Vault

Vault is a secure place to store sensitive notes, credentials, and documents — encrypted the same way your messages are. Backup Recovery protects against losing your phone: you export an encrypted backup file and choose trustees among your contacts and a threshold (e.g. any 2 of 3). Occulta splits the backup's encryption key into pieces using secret sharing, one per trustee. If you lose your device, your trustees return their pieces when you re-pair in person, and opening the backup file on your new phone restores your vault. The file is useless without the key, and no single trustee holds enough of it.

→ [How the Vault and secret sharing work](https://github.com/aibo-cora/occulta/wiki/Vault-and-Secret-Sharing)

---

### Group Messaging

Encrypt a file or message for multiple contacts at once and share it as a single bundle. Each recipient gets their own individually wrapped copy of the decryption key — only they can open it, and no recipient can probe the key of another.

Groups are local: a named list of contacts on your device. No server, no membership notifications. Deliver the bundle over any channel, same as individual messages.

Forward secrecy and post-quantum protection apply per recipient. Occulta's full multi-layer duress model extends to groups — each duress depth shows its own independent member list, with no trace of the real one or of any other depth. Group sends can also carry Vault backup-recovery pieces to eligible trustees alongside the message.

→ [How group messaging works](https://github.com/aibo-cora/occulta/wiki/Group-Messaging)

---

### Secure Mode

Secure Mode protects against someone forcing you to unlock your phone. You set two PINs: a real one and a duress one. The duress PIN unlocks a decoy view — same app, same layout, but sensitive contacts and vault entries are hidden. A coercer cannot tell which PIN they received.

Additional protections:
- The "Disable PIN" toggle leaves depth filtering active — disabling the lock doesn't reveal hidden contacts.
- The configuration file is written from first launch on every install, so its presence doesn't reveal Secure Mode. Depth filtering is applied by the app, not by separate keys: it stops someone using the app, not an attacker who extracts data from an unlocked device.
- Up to 32 layers are supported in total: the real one plus 31 nested duress layers.

→ [How Secure Mode works technically](https://github.com/aibo-cora/occulta/wiki/Secure-Mode)

---

### Account Takeover Resistance

Occulta has no account. Your identity is a key that lives in your iPhone's Secure Enclave — a dedicated hardware chip that never lets the key leave. There is no password to phish, no phone number to SIM-swap, no cloud account to compromise, and no server to subpoena.

If someone takes over your Signal account or iCloud, they cannot read your Occulta messages or impersonate you to contacts who verified you in person. They could send an introduction card in your name, but whoever imports it sees a Not verified contact until the two of you meet. Your contacts will simply stop receiving valid bundles from "you" — and that silence is the signal.

---

## Technical Documentation

- [Cryptographic Protocol](https://github.com/aibo-cora/occulta/wiki/Cryptographic-Protocol)
- [Key Exchange Flow](https://github.com/aibo-cora/occulta/wiki/Key-Exchange-Flow)
- [Encryption Flow](https://github.com/aibo-cora/occulta/wiki/Encryption-Flow)
- [Forward Secrecy](https://github.com/aibo-cora/occulta/wiki/Forward-Secrecy)
- [Post-Quantum Protection](https://github.com/aibo-cora/occulta/wiki/Post-Quantum-Protection)
- [Vault & Secret Sharing](https://github.com/aibo-cora/occulta/wiki/Vault-and-Secret-Sharing)
- [Secure Mode](https://github.com/aibo-cora/occulta/wiki/Secure-Mode)
- [Threat Model](https://github.com/aibo-cora/occulta/wiki/Threat-Model)
- [Security Properties](https://github.com/aibo-cora/occulta/wiki/Security-Properties)
- [Architecture](https://github.com/aibo-cora/occulta/wiki/Architecture)
- [Group Messaging](https://github.com/aibo-cora/occulta/wiki/Group-Messaging)
- [Group Messaging — Technical](https://github.com/aibo-cora/occulta/wiki/Group-Messaging-Technical)
- [Security Analysis (DOCX)](https://github.com/user-attachments/files/25865710/occulta_crypto_protocol.docx)

---

## Requirements

- iOS 18.6+
- iPhone with U1 or U2 chip (required for UWB key exchange)
- iOS 26+ for post-quantum hybrid key exchange and introduction cards

---

## Building

```bash
git clone https://github.com/aibo-cora/occulta.git
cd Occulta
open Occulta.xcodeproj
```

Build and run on a physical device. UWB is not available in the Simulator, and the Vault can't be unlocked there because its Face ID-protected key isn't supported. The unit tests run in the Simulator (`OccultaTests` scheme).

---

## Contributing

Contributions are welcome. Please read [`Docs/Audit/CRYPTO_REVIEW_CHECKLIST.md`](Docs/Audit/CRYPTO_REVIEW_CHECKLIST.md) before submitting any code that touches cryptographic operations — it lists what a change to a crypto path has to answer, and the review block it must ship with.

---

## License

GNU Affero General Public License v3.0. See [LICENSE](LICENSE) for details.
