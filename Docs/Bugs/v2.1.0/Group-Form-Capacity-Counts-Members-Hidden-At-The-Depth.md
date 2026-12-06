# Group form's capacity gate counts members the depth cannot see

**Status: open, needs a decision.** The share-picker half of the same audit lead is fixed on `v2.1.0/share-picker-row-tap`. The form half, `Group.FormV3.atCapacity`, is unchanged. Audit lead `group-raw-member-count-includes-hidden` (`Docs/Audit/SkillTrial2026-10-20/NEEDS-VALIDATION.md` §17). The data state it reads is reproduced by `GroupHiddenMemberCapacityTests`; the form's rendering is a `View` and is inferred from source, not driven or observed.

## What a person at a duress depth can see

A group's member list is stored per depth. A contact who is hidden from an intermediate duress depth stays in the member list of a deeper depth, because `ContactManager.cleanUpGroupDuressMembership` purges only when the hide is made at depth 0 (`ContactManager+Classification.swift`, `purgeForReal`). Its own comment says the stale entry "stops the stale slot from permanently consuming capacity", and that this is hygiene rather than a security fix.

At the deeper depth, `Group.FormV3` shows two numbers that disagree:

- the header, `Members · N / 32`, prints the **visible** selected count (`visibleSelectedCount`), which the form's own comment says it does to avoid a "countable mismatch";
- `atCapacity` compares the **raw** list, `selectedIdentifiers.count >= Group.slotCount`, and turns the header orange and disables every unselected row.

With `h` hidden members the form reaches capacity at `32 - h` visible members, while the header reads, say, `Members · 31 / 32`. Someone holding the unlocked phone can see a group that is "full" at fewer than 32, which means the list holds members this depth cannot see. That is the fact the depth model exists to hide: a contact is hidden somewhere, so another layer exists.

Not the same as a deleted contact: `deleteContact` removes the identifier from every depth's list, so only the hidden-stale state produces the mismatch.

## Reachability

All of these are needed, which is why it is narrow rather than absent:

1. Two or more duress depths are configured.
2. A contact is a member of a group at a deeper depth (for example 2).
3. That contact is then hidden while operating at an intermediate depth (for example 1), not at depth 0.
4. The group at the deeper depth is within `h` of 32 visible members.

## What the test pins

`GroupHiddenMemberCapacityTests` (three tests, no form involved):

- a contact hidden from depth 1 stays in depth 2's member list and is invisible there;
- the same hide from depth 0 purges it, which is what makes the depth-1 case the reachable one;
- with 31 visible members and one hidden, the raw count is 32, the visible count is 31, and the next `addMember` throws `capacityExceeded`.

The tests describe the data, not the fix. Gating the form on the visible count leaves them as they are. Purging on a hide from any depth would change the first assertion of each.

## Options

1. **Gate on the visible count** (`visibleSelectedCount >= slotCount`). Small, local to the form. The orange header and disabled rows then agree with the printed count. A save that would exceed 32 raw members still fails inside `addMember` with `capacityExceeded`, so the failure message at that point must be generic or it becomes the same tell one tap later.
2. **Purge the hidden contact from deeper lists on a hide at any depth.** Closes the state itself. The comment on `cleanUpGroupDuressMembership` rejects it on purpose: depths beyond may hold decoy membership a shallower action should not destroy. That reasoning is the thing to decide.
3. **Hide only the orange state.** Leaves the disabled rows, so it does not close it.

## Does the passphrase refactor close it?

Probably, not provably. Requirement 5 of `Occulta/Features/SecureMode/PASSPHRASE_LAYER_KEYS.md` makes a group one row per depth listing only members that depth can open, which removes the state. That is rollout stage 4 (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md`), 3 to 5 months of build, and the requirement's "model sweep" is stage 2 and not done. Whether a contact hidden from depth 1 can still be named by depth 2's row is exactly what that sweep has to settle. Until it ships, this build has the exposure.

## Decision needed

Whether the interim exposure is acceptable until stage 4, or option 1 goes in now. Option 1 does not depend on the passphrase work.

## Not covered

The form was not run: the Simulator cannot unlock the vault, and the orange header and disabled rows are read from `Group+FormV3.swift`, not seen. The `(h, visible)` threshold where the form flips is arithmetic from the source.
