//! Signet policy surface: the APPA-style pure `decide()`.
//!
//! Design of record: DETERMINATION.md §4.5. `decide(request)` is a
//! pure function — same inputs, same answer, replayable, no model in
//! the decision path. Labels join monotonically; no operation in the
//! family lowers a label, including across sub-agent handoffs.
//!
//! Phase 1 ships the deterministic function with the bloch lane-wall
//! policy only (determination §6): content labelled `nsfw` or
//! `nsfw-pure` may never flow into a general (qompassai) repository —
//! the estate's Bloch law, which bloch's tooling already embodies and
//! this crate now states as shared, testable code. The full label
//! algebra lands in Phase 2; this stub is deliberately the smallest
//! policy that answers the Phase-1 consumer's question.

#![forbid(unsafe_code)]

use signet_format::RefusalCode;

/// A content label from the estate's existing Bloch-law vocabulary —
/// the birth metadata the estate already stamps on its artefacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentLabel {
    /// Safe-for-work content; may flow anywhere.
    Sfw,
    /// NSFW content; restricted repositories only.
    Nsfw,
    /// NSFW-pure content; restricted repositories only, never crosses.
    NsfwPure,
}

impl ContentLabel {
    /// Restrictiveness rank: labels join by taking the maximum, so a
    /// flow's label can only ever become *more* restrictive (the APPA
    /// monotone-join property, §2.4).
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Sfw => 0,
            Self::Nsfw => 1,
            Self::NsfwPure => 2,
        }
    }

    /// The monotone join of two labels: the more restrictive wins.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        if other.restrictiveness() > self.restrictiveness() {
            other
        } else {
            self
        }
    }

    /// Whether this label is restricted (may not enter general repos).
    #[must_use]
    pub const fn is_restricted(self) -> bool {
        self.restrictiveness() > 0
    }
}

/// Which side of the lane wall a repository sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoSide {
    /// A general repository (the qompassai side).
    General,
    /// A restricted repository (the `NTRanch` side).
    Restricted,
}

/// One policy question: may this labelled flow happen?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Origin lane that produced the artefact (birth metadata).
    pub origin_lane: String,
    /// The artefact's content label.
    pub content_label: ContentLabel,
    /// The repository the flow targets.
    pub target: RepoSide,
    /// The act class being attempted (e.g. `promote`).
    pub act_class: String,
}

/// The APPA remedy triple, in machine-readable form (§2.4): a denial
/// says what would make the flow lawful, never just "no".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    /// Relabel or re-derive the artefact, then ask again.
    Sanitize,
    /// An Owner act authorising this one request; never lifts the label.
    OneActionApproval,
    /// Run it in a disposable context whose outputs inherit the label.
    Isolate,
}

/// A decision: allow, or deny with the refusal code and the remedies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The flow may happen.
    Allow,
    /// The flow may not happen; `code` names why, `remedies` name the
    /// lawful paths around the denial.
    Deny {
        /// Refusal code from the family vocabulary.
        code: RefusalCode,
        /// Machine-readable remedies.
        remedies: &'static [Remedy],
    },
}

/// Decide the bloch lane-wall question. Pure and deterministic: this
/// function reads no clock, no environment, and no state.
///
/// Phase-1 policy, complete: restricted content (`nsfw`, `nsfw-pure`)
/// targeting a general repository is denied with `lane_wall_refusal`;
/// every other combination is allowed.
#[must_use]
pub fn decide(request: &Request) -> Decision {
    if request.content_label.is_restricted() && request.target == RepoSide::General {
        return Decision::Deny {
            code: RefusalCode::LaneWallRefusal,
            remedies: &[Remedy::Sanitize, Remedy::Isolate],
        };
    }
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(label: ContentLabel, target: RepoSide) -> Request {
        Request {
            origin_lane: "lane-test".to_string(),
            content_label: label,
            target,
            act_class: "promote".to_string(),
        }
    }

    #[test]
    fn sfw_into_general_is_allowed() {
        assert_eq!(
            decide(&request(ContentLabel::Sfw, RepoSide::General)),
            Decision::Allow
        );
    }

    #[test]
    fn sfw_into_restricted_is_allowed() {
        assert_eq!(
            decide(&request(ContentLabel::Sfw, RepoSide::Restricted)),
            Decision::Allow
        );
    }

    #[test]
    fn nsfw_into_restricted_is_allowed() {
        assert_eq!(
            decide(&request(ContentLabel::Nsfw, RepoSide::Restricted)),
            Decision::Allow
        );
    }

    #[test]
    fn nsfw_into_general_is_denied_by_name() {
        let decision = decide(&request(ContentLabel::Nsfw, RepoSide::General));
        match decision {
            Decision::Deny { code, remedies } => {
                assert_eq!(code, RefusalCode::LaneWallRefusal);
                assert!(remedies.contains(&Remedy::Sanitize));
            }
            Decision::Allow => panic!("nsfw into general must be denied"),
        }
    }

    #[test]
    fn nsfw_pure_into_general_is_denied_by_name() {
        let decision = decide(&request(ContentLabel::NsfwPure, RepoSide::General));
        assert!(matches!(
            decision,
            Decision::Deny {
                code: RefusalCode::LaneWallRefusal,
                ..
            }
        ));
    }

    #[test]
    fn join_is_monotone() {
        // The anti-laundering property: joining can only restrict.
        assert_eq!(
            ContentLabel::Sfw.join(ContentLabel::Nsfw),
            ContentLabel::Nsfw
        );
        assert_eq!(
            ContentLabel::Nsfw.join(ContentLabel::Sfw),
            ContentLabel::Nsfw
        );
        assert_eq!(
            ContentLabel::Nsfw.join(ContentLabel::NsfwPure),
            ContentLabel::NsfwPure
        );
        assert_eq!(ContentLabel::Sfw.join(ContentLabel::Sfw), ContentLabel::Sfw);
    }

    #[test]
    fn decide_is_deterministic() {
        let req = request(ContentLabel::Nsfw, RepoSide::General);
        assert_eq!(decide(&req), decide(&req.clone()));
    }
}

#[cfg(kani)]
mod verification;
