# Trust Check — top-level flow

A "Help" button in the Contacts tab opens Trust Check without the user first knowing which contact to
open. The user picks what happened, picks the contact only when the scenario is about one, and reads a remedy written
for that scenario and that contact's verification state. No model, no free text. Spec: the design doc "Occulta Trust
Check — Top-Level Flow" and its mockup "Trust Check Top-Level Mockup"; this page records what was built.

## Where it lives

| File | What it holds |
|---|---|
| `Occulta/UI/Tabs/Contacts/v2/TrustCheckPlaybook.swift` | `TrustScenario`, `TrustSection`, `TrustRemedy` (a pure function of scenario, verification status and whether the key can be revoked), all remedy copy, `RevokeConfirmationCopy`, `FileNotOpenedCopy` |
| `Occulta/UI/Tabs/Contacts/v2/TrustCheckPicker.swift` | `TrustCheckPicker.rows` (testable) and the picker view |
| `Occulta/UI/Tabs/Contacts/v2/TrustCheckV2.swift` | The sheet (grouped list), the remedy screen with Revoke, the contact-detail card, eligibility checks |
| `ContactsListV2.swift` | The toolbar button |
| `OccultaTests/TrustCheck/` | `TrustRemedyTests`, `TrustSectionTests`, `TrustScenarioCopyTests`, `TrustCheckPickerDepthTests`, `TrustFileRemedyCopyTests` |

## Shape

- One sheet, `TrustCheckSheetV2(profile:)`. From the Contacts tab `profile` is nil: scenario list, then the picker for
  the four scenarios about a contact, then the remedy. From contact detail it has the contact, lists the scenarios
  about a contact by name (Not verified only for a Not verified contact) and skips the picker. The Hide / Mark safe row
  shows only there.
- The list is an inset grouped `List`, grouped by urgency (`TrustSection`, `TrustScenario.section`). Severity is the
  section order and its header text, never colour alone; each row keeps its own icon and tint. The order is fixed:

  | Section | Rows, in order |
  |---|---|
  | Act now | A contact's phone was lost or stolen; I got a suspicious call or message from someone I know; A contact says they have a new phone or number |
  | Not sure about someone | A contact shows Not verified; Someone I've never met sent me a card |
  | Other problems | A file won't open; Someone sent text they say a contact signed (only when the Verify tab is offered); Something else |

  Contact detail shows the same sections holding only the scenarios that apply to that contact, and leaves out a
  section that ends up empty (`TrustSection.groups(of:)`, `TrustScenario.offered(forContactIn:)`). The Hide / Mark safe
  row is in its own last section, "Setting": it is a setting, not something that happened. Sections, headers and order
  are the same at every depth: nothing in them reads the depth. `TrustSectionTests` pins the mapping; the headers go
  through the same word list as the titles (`TrustScenarioCopyTests`).
- The picker lists every visible contact and marks, rather than hides, the ones a scenario can't act on. Rows whose remedy
  acts (Challenge, Revoke) sort first, then a divider, then the rest. "A contact shows Not verified" is the one scenario
  that narrows its list, to Not verified contacts. Rows come from `ContactListFilter` and nothing else.
- Revoke is reachable from here: the remedy screen shows the contact's avatar and name, and the button names them. It
  pushes `RevokeKeyV2`, the one Revoke Key screen (also used by the contact form), which names the contact, says what
  a revoke does, lists the groups they are in at the current depth, and calls `ContactManager.reset(identity:)`
  with the identifier. Its first line is the approved confirmation wording (`RevokeConfirmationCopy`).
- The scenario and contact live in the navigation stack only. Never persisted, logged or donated.
- Each body pass derives the local DB key once and opens every field under it (`ContactListFilter.listing`,
  `statusAndCard(using:ourHash:)`, `decrypt(using:)`), as the Contacts list does since
  `Docs/Bugs/v2.1.0/Contact-List-Hangs-From-Uncached-Key-Derivation-In-Body.md`: the picker's body runs on every
  keystroke, and each `decrypt()` derives afresh. `TrustScenario.lists` takes a status for that reason, and the
  picker rows carry their names so no row decrypts.

## Depth

Entry point, scenarios and remedies are identical at every depth; only the picker's rows differ. The checklist and how
each item is enforced is `Occulta/Features/SecureMode/forensic-trace-avoidance.md` U7.

## Differences from the design and mockup

- The remedy for "I got a suspicious call or message from someone I know" and "new phone" for Not verified and Pending contacts, and
  the Not verified remedy, use the design's table text lightly reworded into sentences; only the key-change copy is
  the approved wording verbatim.
- The mockup darkened the accent, danger and warn colours where small text sits on or under them (4.5:1). The app's
  tokens are unchanged; the picker's chip and remedy line use `occultaDanger`, `occultaWarn` and `occultaVerified` as
  they are. **Open, needs a decision:** whether to darken those tokens, or add text variants.
- The signed-text scenario explains and does not open the Verify tab: there is no tab switch to hook into from a sheet,
  and the scenario is off while `FeatureFlags.signature` is.
- A call is something the user receives, not something that is "sent": the top-level title reads "I got a suspicious
  call or message from someone I know", and the Challenge step says to send it "through a different channel than the one
  they used", since the contact may have called.
- "A file won't open" has no per-contact state, so it never reaches the picker.

## Known issues on this path

Bug 194 (fixed in #156) and the copy question in Bug 82 (`bugs.md`) were the two blockers; Bug 82a, whether superseded
keys are accepted, is still open there, which is why the copy promises nothing for a plain re-exchange.
