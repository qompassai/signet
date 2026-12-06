//! Kani proof harnesses for the signet-policy lane wall and label lattice.
//!
//! Compiled only under `cargo kani` (the `kani` cfg); this module is
//! absent from normal builds and from `cargo test`. Trial of record:
//! ~/workspace/kani-trial-20261206/RECORD.md (hatch side).
//!
//! Properties:
//! 1. `decide_lane_wall_totality` — the lane wall is total and exact:
//!    restricted label ∧ target == General ⇔ Deny(LaneWallRefusal),
//!    and every other combination is Allow. `Request`'s string fields
//!    are held at `String::new()` here because `decide` does not read
//!    them; harness 2 proves that irrelevance mechanically instead of
//!    trusting the reading.
//! 2. `decide_ignores_string_fields` — for arbitrary bounded string
//!    contents (any string of up to 4 arbitrary `char`s in each field),
//!    `decide` returns the same decision as for empty strings. (v1 of
//!    this harness quantified over arbitrary 8-byte lossy-UTF8 strings;
//!    its CBMC run exceeded 15 minutes of solver CPU without finishing
//!    and was killed — see the trial record. v2's quantification is
//!    narrower and is stated exactly, here and in the record.)
//! 3. `join_lattice_laws` — `ContentLabel::join` is commutative,
//!    associative, idempotent, and monotone: its result's
//!    restrictiveness is exactly max(both inputs).
//!
//! Kani's automatic checks (panic, overflow, bounds) run on all three.

use super::{ContentLabel, Decision, RepoSide, Request, decide};
use signet_format::RefusalCode;

/// Every `ContentLabel`, via a bounded discriminant.
fn any_label() -> ContentLabel {
    let n: u8 = kani::any();
    kani::assume(n < 3);
    match n {
        0 => ContentLabel::Sfw,
        1 => ContentLabel::Nsfw,
        _ => ContentLabel::NsfwPure,
    }
}

/// Every `RepoSide`, via a bounded discriminant.
fn any_side() -> RepoSide {
    let n: u8 = kani::any();
    kani::assume(n < 2);
    if n == 0 {
        RepoSide::General
    } else {
        RepoSide::Restricted
    }
}

/// The specification's notion of "restricted", stated harness-side so
/// the property cannot drift in lockstep with the implementation:
/// `Nsfw` and `NsfwPure` are restricted, `Sfw` is not. (Trial finding:
/// v2 of this harness branched on the implementation's own
/// `is_restricted()`, and a control that weakened that predicate to
/// `restrictiveness() > 1` passed vacuously — the expectation moved
/// with the code. The control caught the harness, the harness was
/// fixed; see the trial record.)
fn spec_restricted(label: ContentLabel) -> bool {
    matches!(label, ContentLabel::Nsfw | ContentLabel::NsfwPure)
}

#[kani::proof]
fn decide_lane_wall_totality() {
    let label = any_label();
    let target = any_side();
    let request = Request {
        origin_lane: String::new(),
        content_label: label,
        target,
        act_class: String::new(),
    };
    let decision = decide(&request);
    if spec_restricted(label) && target == RepoSide::General {
        // Cross-wall: must deny, by the named code, with remedies.
        match decision {
            Decision::Deny { code, remedies } => {
                assert!(code == RefusalCode::LaneWallRefusal);
                assert!(!remedies.is_empty());
            }
            Decision::Allow => panic!("restricted label crossed the lane wall"),
        }
    } else {
        // Everything else: must allow (no SFW input is ever denied).
        assert!(decision == Decision::Allow);
    }
}

/// Any string of up to 4 arbitrary `char`s (any Unicode scalar value,
/// so 0–16 bytes of UTF-8), built by `push` so the construction stays
/// inside machinery CBMC can unwind at a small bound.
fn any_short_string() -> String {
    let mut s = String::new();
    let len: u8 = kani::any();
    kani::assume(len <= 4);
    for _ in 0..len {
        let ch: char = kani::any();
        s.push(ch);
    }
    s
}

#[kani::proof]
#[kani::unwind(6)]
fn decide_ignores_string_fields() {
    let label = any_label();
    let target = any_side();
    let plain = Request {
        origin_lane: String::new(),
        content_label: label,
        target,
        act_class: String::new(),
    };
    let filled = Request {
        origin_lane: any_short_string(),
        content_label: label,
        target,
        act_class: any_short_string(),
    };
    assert!(decide(&plain) == decide(&filled));
}

#[kani::proof]
fn join_lattice_laws() {
    let a = any_label();
    let b = any_label();
    let c = any_label();
    // Commutativity.
    assert!(a.join(b) == b.join(a));
    // Associativity.
    assert!(a.join(b).join(c) == a.join(b.join(c)));
    // Idempotence.
    assert!(a.join(a) == a);
    // Monotonicity: the join is at least as restrictive as each input.
    let joined = a.join(b).restrictiveness();
    assert!(joined >= a.restrictiveness());
    assert!(joined >= b.restrictiveness());
    // Exactness: it is the *least* upper bound, not merely an upper bound.
    assert!(joined == a.restrictiveness().max(b.restrictiveness()));
}
