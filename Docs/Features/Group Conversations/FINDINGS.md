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

**Proposed to limit it:** identify members in the roster by a per-thread blinded value,
`HMAC(threadKey, memberPublicKey)`. Bob's phone can match only members whose keys it already holds,
so a member Bob hasn't met appears as a count, not as a stable identifier he could correlate
elsewhere. Under full mesh (T-01) every member has met every other, so this matters mostly while a
thread is forming and for T-03.

What still leaks: each member learns that the other members know one another. **Open, needs a
decision.**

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
| T-02 | Roster disclosure to members | Blinded IDs; the remaining leak is undecided |
| T-03 | One member's phone exposes the whole roster | — |
| T-05 | Roster integrity without a signed manifest | Pairwise MACs; don't build §1 as written |
| T-06 | Who may add or remove members | — |
| T-07 | Thread visibility with a hidden member | Absent, not partial |
| T-09 | Version-gate thread members or degrade to one-off messages | — |
| T-10 | At-rest protection tier and leaks | Inherits Message Persistence Q-04 / D-10 |

## Known Bugs

None. Nothing is implemented.
