# Group Conversations — Design Findings

**Status:** Exploratory — no SPEC.md yet, not scoped for a release. Nothing here is decided; every
proposal below is open, needs a decision.
**Context:** Design discussion, 2026-12-06. Asked: what would a persistent conversation between
several people look like, given that letting members forward messages could be a privacy problem.
**Builds on:**
- `Docs/Features/Group Messaging/SPEC.md` — the v1.9.0 group bundle every thread message would be.
  Its "Out of Scope" list names conversation threading; this document is where that starts.
- `Docs/Features/Message Persistence/FINDINGS.md` — storing message content at all. Every open
  question there (D-06, D-08, D-09, D-10, Q-04) applies to a thread unchanged, and a thread adds the
  ones below.
- `Docs/Features/Feature Evolution & Trajectory.md` §1 and §4 — see T-05 and T-07.

---

## What exists today

A group send is one bundle with one wrapped slot per member (`GroupEnvelope` → `[Recipient]`). The
local `Group` record is only a recipient list. Nothing is kept after the received basket's sheet
closes (Message Persistence D-02), and `Contact.Message` is an unused model (D-04). A recipient
learns how many slots a bundle has, not who holds them. There is no thread identity, no ordering and
no history.

---

## The worked example

**Alice** has met **Bob** and **Carol**, so she holds keys for both. **Bob and Carol have never met.**
**Dave** knows only Bob.

1. Alice starts "Trip planning" with Bob and Carol and sends a message. This works with today's
   format: one group bundle, two slots. A thread ID and a per-sender counter would ride inside the
   encrypted payload, so the bundle looks like any other group message on the wire.
2. Bob replies. He can seal to Alice but not to Carol, because he holds no key for her. See T-01.
3. Bob's phone has to know who else is in the thread for reply-all to work. That is something
   today's format never tells a member. See T-02 and T-03.
4. Bob copies Carol's message and sends it to Dave. Nothing can stop that. See T-04 for what the
   copy must never be able to prove.

---

## Findings

### T-01 · Members may not hold each other's keys — relay or full mesh

Occulta's trust graph is whatever its users have met in person. A group is usually not a clique: Alice
can reach Bob and Carol, but Bob and Carol can't reach each other. Two shapes are possible:

- **Relay.** Alice's phone re-seals Bob's message for Carol. That is forwarding built into the
  protocol. Carol believes Bob wrote it only because Alice says so, and Bob's words reach a person
  he never exchanged keys with. The relaying phone also becomes a single point that sees, and can
  alter or drop, every message.
- **Full mesh only.** A thread may hold only people who all hold each other's keys. Every message
  goes from its sender straight to every other member, with nothing relayed. Bob and Carol meet
  once and the thread can start.

**Proposed: full mesh only.** It keeps the rule that trust comes only from meeting in person, the
same rule as no self-vouching between devices. The cost is that a thread can't form until everyone
has met everyone. **Open, needs a decision.**

How a phone learns that the mesh is complete is itself open. Each member's phone can see only its
own edges, and reporting "I can reach k of n" to the others leaks who knows whom (T-02).

### T-02 · A thread has to disclose its roster to members — a new leak

Today a recipient learns only the slot count. A thread can't work that way: Bob's phone needs to know
who else is in it, to send to them and to drop messages from people who aren't. So every member
learns the membership, and in particular that the other members know each other.

**Proposed: the invite carries a blinded value per member, and each recipient matches it against
their own contacts.** A recipient who matches a value holds that member's key. The rest are a count.

- **Which key: the identity key.** There is one per install (`decisions.md` 15b), and every contact
  of a person holds the same copy, so Alice's value for Carol is one Bob can reproduce. Pair keys
  can't be used: since Bug 196 each pairing has its own, so Carol's pair key with Alice is not her
  pair key with Bob. This makes the identity key a cross-contact identifier for something new, which
  is the property Bug 196 moved routing away from. If identity keys ever become per pairing, this
  breaks. A contact known through an introduction card is known by the card's agreement key, not the
  identity key (`seal(…senderIdentity:)`, Introduction Cards `SPEC.md` §3), so it won't match.
- **How: keyed per group, never a plain hash.** `SHA-256(identityKey)` would be a fixed identifier
  for that person: the same in every group, and testable by anyone holding the key, which includes
  every one of the person's contacts and a coercer who has gathered keys from other phones. The
  thread's invite carries a random `groupSecret` inside the encrypted payload, and each member
  appears as `HMAC(groupSecret, identityKey)`. Values then differ between groups and can't be tested
  by anyone without the secret. Nothing stops a member, or someone holding a member's unlocked phone,
  from testing keys they already hold. That's what matching is.
- **Where: inside the encryption only.** Never in the bundle's cleartext envelope, which is the
  mistake Group Messaging F-18 made with the group ID.
- **What the recipient's phone keeps:** the members it matched, as references to its own contacts,
  and a count of the rest. It discards the values it didn't match, because a stored value stays
  testable by anyone with the group secret and a key, including a forensic examiner with the local
  DB key. The cost: if Bob meets Carol later, his phone can't match her until a roster update
  carries the values again.
- **Matching uses only contacts visible at the current depth.** With Carol hidden, a duress session
  shows "Alice and 1 person you haven't met", which is what it would show if Bob had never met
  Carol. Matching against every contact would show a hidden contact by name. How this fits with
  T-07 (a thread with a hidden member is absent, not partial) is open.

What still leaks: each member learns that the other members they've met are in the group together,
and how many members they haven't met. The inviter learns nothing about whether Bob knows Carol
unless Bob reports back, and a report such as "I can reach 2 of 3" would leak which ties exist.

**What a member does when they can't match everyone** is open, needs a decision: read only, post to
only the members they can reach (which splits the conversation), or decline. Under full mesh (T-01)
only a member who matches everyone can take part fully. One who doesn't can't learn who the others
are without names in the roster, which would reveal people to someone who hasn't met them. Telling
them is left to the inviter, outside the app.

The whole of T-02 is **open, needs a decision.**

### T-03 · One seized or coerced phone reveals the whole roster

A consequence of T-02, and the largest privacy cost of threads compared with today. With group
bundles, a coercer holding Bob's unlocked phone learns that Alice sent Bob a message to N people.
With a thread, the coercer learns that Alice, Bob and Carol are a group, and so learns associations
among Bob's contacts that his contact list alone doesn't show. Under full mesh every member's phone
holds the whole roster, so the weakest phone in the group exposes it.

Depth gating (T-07) controls whether the thread is shown at a duress depth. It does nothing for a
forensic image taken at depth 0. **Open, needs a decision.**

### T-04 · A forwarded message must not prove who wrote it

Forwarding can't be prevented: whoever can read a message can copy it. What can be controlled is
what a copy proves to someone outside the group.

**Current state, from reading `Crypto+Manager+GroupEncrypt.swift` (`wrapRecipient`).** On the
forward-secret path the sender signs only the ephemeral public key (`senderEphemeralSignature`, over
`"occulta-sender-ephemeral-v1" || ephemeralPublicKey`, with the identity key or the pair signing
key). The body is tied to the slot by `RecipientPayload.bodyDigest`, sealed under a wrapping key the
recipient can derive. So a recipient can wrap any body under the same signed ephemeral key. A
transcript proves at most that the sender signed that ephemeral key, not what was said. Content is
deniable. **This hasn't been confirmed by a test.** A thread design should add one that shows a
recipient can build a valid slot for a body of their choosing under a received signed ephemeral key,
so a later change that signs the body fails it.

**Requirements for threads:**
- Never sign message bodies, quotes, edits, or roster changes with an Enclave or pair signing key.
  Authentication between members stays on keys both ends share.
- A quote or copy carries text only: no thread ID, no roster, no original sender identity, no
  original attachment metadata.
- No Forward button. Copying stays possible but takes deliberate effort.
- A raw `.occ` bundle passed to an outsider is already useless to them, since there's no slot they
  can open. Keep it that way: no thread key or history key that would let one member grant access to
  past bundles.

### T-05 · `Feature Evolution` §1 (signed group manifest) conflicts with T-04

§1, "Verified Group Membership Proofs", proposes that each member's Enclave key sign the roster. A
signed roster is a transferable proof of association: any member could show an outsider that
Alice, Bob and Carol are provably a group. That is the property T-04 rules out for content, applied
to membership instead. If roster integrity is wanted, it has to come from deniable authentication,
for example each member MACing the roster hash to each other member under their shared keys.
**Open, needs a decision.** §1 should not be built as written.

### T-06 · No history for members who join later; removal can't take anything back

- **Joining.** A new member sees messages from the moment they join. Sending them earlier messages
  is the app forwarding every sender's past words to someone those senders may never have chosen to
  tell. Under full mesh the newcomer must also have met every existing member before joining.
- **Removal.** A removed member keeps whatever they already received. After removal, others' phones
  stop sealing to them and drop anything they send to the thread. Since every bundle uses a fresh
  session key there's no group key to rotate (Group Messaging SPEC, "Out of Scope").
- **Who may add or remove**, with no admin roles and no server, is **open, needs a decision**. Every
  member's phone has to agree on the roster, and a member being added has to be someone every phone
  already holds keys for.

### T-07 · Depth: a thread is visible only where all its members are

A thread shown at a depth where one of its members is hidden reveals that the hidden contact exists:
"Trip planning" with a gap in it. This is `Feature Evolution` §4 applied to threads. **Proposed:** a
thread is visible at a depth only if every member is visible there. Otherwise it is absent, not
partial.

Inserting into a thread inherits Message Persistence D-08 and D-09. Files are processed after a
duress unlock too, so storing a message must be gated on depth when it is stored, whichever code
path reached it. Otherwise a coercer's session is written into the real history. D-06 also applies:
a member who becomes hidden later needs the thread re-stamped, and nothing does that today.

### T-08 · Ordering and gaps: a per-sender counter

Delivery is out-of-band and manual, so messages arrive late, out of order, twice, or not at all.
**Proposed:** each sender keeps a counter per thread, carried inside the sealed payload. Receivers
order by it, drop duplicates, and can show "a message from Bob is missing". This also bounds the
duplicates that fallback-path replay produces today (Group Messaging FINDINGS F-16) for thread
messages. Timestamps are left out: they'd add a forensic correlation point and add nothing a counter
doesn't give.

What a counter leaks to a member, such as how often each person writes, the members already see by
reading the thread.

### T-09 · Old receivers

The new fields would sit inside the sealed payload. A receiver that predates threads decodes it with
`JSONDecoder`, which ignores unknown keys, so the message would show as a plain one-off group
message. Whether that is acceptable, or whether thread members must be gated on a new `Version` case
the way group membership is gated on `.groupCapable`, is **open, needs a decision**. Either way the
change needs new interop vectors in `OccultaTests/Interop/InteropVectors.json`.

### T-10 · Storage inherits Message Persistence's open questions

Stored thread messages raise the same at-rest questions as one-to-one history, and none of them are
settled: row counts and timestamps visible in the store (D-10), which key protects content (Q-04),
and retroactive hiding (D-06). A thread record adds a roster (T-02) and a per-sender counter state
(T-08). Both have to be encrypted, fixed-width where their size would otherwise vary, and
indistinguishable across depths, following the `Group` record's 32-slot pattern.

---

## How other apps do it

From general knowledge of their published designs, not re-checked against each app's current
version, except Briar, which was checked against its spec (below). It's here to show which of the questions above the industry has settled and which Occulta
has to answer without a server.

### Encrypting one message for many people

| Approach | Used by | How it works | Cost |
|---|---|---|---|
| Separate copy per member | Threema, iMessage (per device), early Signal | Each recipient gets their own copy, encrypted with one-to-one keys | Sending grows with group size. Joining and leaving are simple |
| Sender keys | Signal, WhatsApp, Matrix (Megolm) | Each member sends everyone a personal chain key once, over one-to-one channels. After that, each message is encrypted once | Cheap per message. Removing anyone means every member must issue a new key |
| Shared key tree (MLS, RFC 9420) | Wire, Webex, RCS | The group shares a key arranged as a tree. Adding or removing someone takes about log(n) updates | Built for large groups. Members must apply membership changes in the same order, which normally needs a server |

Occulta's group bundle is a mix of the first approach: the message is encrypted once under a fresh
key, and that key is wrapped separately for each member. Removing someone costs nothing because
there is no long-lived group key to replace (T-06).

### Who keeps the member list

- **WhatsApp:** the server, in plaintext.
- **Signal:** the server, encrypted. Members prove they belong with anonymous credentials, so the
  server can't read the list.
- **Threema:** only members' phones. The creator manages the group.
- **Briar** (no server): only members' devices. Only the creator can invite.

In every one of them, all members see the full list. None hides members from each other, because
reply-all doesn't work otherwise. T-02 and T-03 are the normal cost of group chat, not something
peculiar to Occulta. Occulta can only make the list smaller, not hide it.

### Members who haven't met: Briar's relay

Briar is the closest relative: no server, offline-first, contacts added in person. Checked against
the Briar protocol spec (`briar-spec`, commit `623b8b2`, February 2025: `clients/Private-Group-Client.md`
and `clients/Private-Group-Sharing-Client.md`):

- **Only the creator invites**, so every member is a contact of the creator. Any member can post.
- **Posts and join messages are signed with the author's identity key.** The post signature covers
  the group ID, timestamp, author, parent post, the author's previous message and the text. The spec
  says outright that joins and posts are "not repudiable", and so is the creator's signature on each
  invitation.
- **Posts are relayed.** The group's sharing policy is "all messages are shared": every device keeps
  every message in the group and syncs it to each contact it shares the group with. The creator
  shares the group with everyone they invited, so the creator's device passes each member's posts to
  the others. Two members who are also contacts can share the group directly, as "peers".
- **Ordering** comes from each post naming its author's previous message, a hash chain per author,
  much like T-08's per-sender counter.

That is the relay option in T-01, and it shows the cost: Briar's signatures exist so that a member
who relays a post can't change it, and the same signatures make every post provable to anyone.
Briar chose relaying. This document proposes full mesh, to keep messages deniable.

### History for people who join later

Signal, WhatsApp and MLS show none by default. Matrix lets each room choose, and when history is
shared, members' devices hand old message keys to the newcomer. T-06's proposal, no history, matches
the cautious default.

### Forwarding

No app prevents it. What exists:

- **Making it awkward:** WhatsApp labels messages "Forwarded many times" and limits forwarding to a
  few chats at once. This targets misinformation, not privacy.
- **Making copies harder:** disappearing messages and screenshot blocking (Signal's Screen Security
  on Android). Neither stops a photo of the screen taken with another device.
- **Making a copy prove nothing:** Signal's one-to-one messages are authenticated with keys both ends
  share, so they're deniable. Its group messages under sender keys are signed, but with a per-sender
  group key handed out over those one-to-one channels, not with the sender's identity key. Briar's
  author-signed posts are not deniable.

Occulta's current slots are already in the deniable group (T-04). The thread design keeps them there.

### What Occulta can't borrow

Most of the industry relies on a server to put messages in one order and to hold group state: MLS
needs membership changes applied in the same order everywhere, Signal keeps encrypted group state on
its server, and Matrix's homeservers merge the event history. Occulta has none of that. Ordering has
to come from per-sender counters (T-08), and agreement on the member list from the members
themselves (T-06), which is why both stay open here when they're settled elsewhere.

---

## Proposed shape, in one paragraph

Full mesh only. Members are identified by per-thread blinded values. No history for members who join
later. No Forward button, and quotes carry text only. Nothing a member sends is signed by a key a
third party could verify. A thread is visible only at depths where all its members are. Each sender
keeps a counter instead of timestamps. A thread is a local record each member keeps of a set of
ordinary group bundles, so no new trust relationships are created and forwarding stays exactly as
easy as copying text.

---

## Open, needs a decision

| # | Question | Proposed |
|---|---|---|
| T-01 | Relay or full mesh | Full mesh |
| T-01 | How a phone learns the mesh is complete without leaking who knows whom | — |
| T-02 | Roster disclosure to members | `HMAC(groupSecret, identityKey)` per member, matched against visible contacts; keep matches only |
| T-02 | What a member does when they can't match everyone | — |
| T-02 | Leaning on the identity key as a cross-contact identifier | — |
| T-03 | One member's phone exposes the whole roster | — |
| T-05 | Roster integrity without a signed manifest | Pairwise MACs; don't build §1 as written |
| T-06 | Who may add or remove members | — |
| T-07 | Thread visibility with a hidden member | Absent, not partial |
| T-09 | Version-gate thread members or degrade to one-off messages | — |
| T-10 | At-rest protection tier and leaks | Inherits Message Persistence Q-04 / D-10 |

## Known Bugs

None. Nothing is implemented.
