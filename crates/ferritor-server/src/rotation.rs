//! Rotation reminders: how old a secret (one flagged `ferritor.rotation`),
//! a namespace's active KEK and the root key may grow before they're due
//! for rotation, and how long before that they count as due soon. A
//! reminder only: nothing is ever refused for being old, since an outage
//! over a missed rotation would be worse than the old key. Nothing is
//! audited either: a deadline passing isn't a call (the puts and the
//! versions' times are the evidence).
//!
//! The ages are the config's (`rotation_max_age_days`, `kek_max_age_days`,
//! `root_key_max_age_days`, `rotation_warn_days`, and `[rotation_class]`'s
//! named ages), reloaded on SIGHUP into [`Rotation`], which everything that
//! reports a due date reads.
//!
//! A secret's age is its class's: `ferritor.rotation=true` the default
//! (`rotation_max_age_days`), `ferritor.rotation=<class>` that class's. A
//! class the config no longer has (its secrets were labelled before it was
//! taken out) counts by the shortest age configured, never as unflagged,
//! and is counted apart ([`UNKNOWN_CLASS`]), so it shows.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use jiff::{SignedDuration, Timestamp};

/// The longest any maximum may be: ten years.
pub const MAX_DAYS: u32 = 3650;

/// What the counts call `ferritor.rotation=true`'s age; no class takes the
/// name.
pub const DEFAULT_CLASS: &str = "default";
/// What the counts call a class the config doesn't have; no class takes the
/// name.
pub const UNKNOWN_CLASS: &str = "unknown";

/// The four ages, in days, and the classes'. Checked (by [`Policy::new`]
/// and [`Policy::with_classes`]): each from 1 to [`MAX_DAYS`], and the
/// warning shorter than the shortest maximum, so "due soon" always comes
/// before "overdue".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// A secret with the rotation flag, from its current version's
    /// creation.
    pub secret_max_age_days: u32,
    /// A namespace's active KEK, from its creation.
    pub kek_max_age_days: u32,
    /// The root key, from the last rekey (or the init).
    pub root_key_max_age_days: u32,
    /// How long before its maximum something counts as due soon.
    pub warn_days: u32,
    /// A secret flagged with a class (`ferritor.rotation=<class>`), by
    /// class: from its current version's creation.
    classes: BTreeMap<String, u32>,
}

/// The defaults: 90 days for secrets (the usual SOX period), a year for
/// KEKs and the root key (a rekey needs the share holders), and two weeks'
/// warning.
pub const DEFAULT: Policy = Policy {
    secret_max_age_days: 90,
    kek_max_age_days: 365,
    root_key_max_age_days: 365,
    warn_days: 14,
    classes: BTreeMap::new(),
};

impl Default for Policy {
    fn default() -> Self {
        DEFAULT
    }
}

/// What can be due for rotation besides secrets, whose age is their
/// class's ([`Policy::secret_due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Kek,
    RootKey,
}

/// Where something stands against its maximum age.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    Current,
    /// Within the warning of its maximum.
    DueSoon,
    /// Past its maximum.
    Overdue,
}

impl Policy {
    /// The four ages, checked.
    pub fn new(
        secret_max_age_days: u32,
        kek_max_age_days: u32,
        root_key_max_age_days: u32,
        warn_days: u32,
    ) -> Result<Self, String> {
        for (name, days) in [
            ("rotation_max_age_days", secret_max_age_days),
            ("kek_max_age_days", kek_max_age_days),
            ("root_key_max_age_days", root_key_max_age_days),
            ("rotation_warn_days", warn_days),
        ] {
            if !(1..=MAX_DAYS).contains(&days) {
                return Err(format!("{name} ({days}) must be from 1 to {MAX_DAYS}"));
            }
        }
        let shortest = secret_max_age_days
            .min(kek_max_age_days)
            .min(root_key_max_age_days);
        if warn_days >= shortest {
            return Err(format!(
                "rotation_warn_days ({warn_days}) must be below the shortest maximum age \
                 ({shortest} days), or nothing would be due soon before it's overdue"
            ));
        }
        Ok(Self {
            secret_max_age_days,
            kek_max_age_days,
            root_key_max_age_days,
            warn_days,
            classes: BTreeMap::new(),
        })
    }

    /// These ages with `classes` (`[rotation_class]`: a name, as
    /// `ferritor_core::labels::check_rotation_class` allows it but for
    /// [`DEFAULT_CLASS`] and [`UNKNOWN_CLASS`], and its age), each age from
    /// 1 to [`MAX_DAYS`] and longer than the warning.
    pub fn with_classes(mut self, classes: BTreeMap<String, u32>) -> Result<Self, String> {
        for (name, days) in &classes {
            if ferritor_core::labels::check_rotation_class(name).is_err()
                || name == DEFAULT_CLASS
                || name == UNKNOWN_CLASS
            {
                return Err(format!(
                    "rotation_class {name:?}: lowercase letters, digits, `-` and `_`, starting \
                     with a letter, ending with a letter or digit, at most {} characters; not \
                     `true`, `false`, `{DEFAULT_CLASS}` or `{UNKNOWN_CLASS}`",
                    ferritor_core::labels::MAX_ROTATION_CLASS_LEN
                ));
            }
            if !(1..=MAX_DAYS).contains(days) {
                return Err(format!(
                    "rotation_class `{name}` ({days}) must be from 1 to {MAX_DAYS} days"
                ));
            }
            if self.warn_days >= *days {
                return Err(format!(
                    "rotation_warn_days ({}) must be below rotation_class `{name}` ({days} days), \
                     or nothing of it would be due soon before it's overdue",
                    self.warn_days
                ));
            }
        }
        self.classes = classes;
        Ok(self)
    }

    /// The classes, by name, with their ages in days.
    pub fn classes(&self) -> &BTreeMap<String, u32> {
        &self.classes
    }

    /// Whether `value`, a `ferritor.rotation` value, names an age this
    /// policy has: `true`, or one of its classes.
    pub fn knows(&self, value: &str) -> bool {
        value == ferritor_core::labels::ROTATION_ON || self.classes.contains_key(value)
    }

    /// The maximum age, in days, of a secret whose `ferritor.rotation` is
    /// `value`: `true`'s, its class's, or for a class this policy lacks the
    /// shortest of them all.
    pub fn secret_max_age_days(&self, value: &str) -> u32 {
        if value == ferritor_core::labels::ROTATION_ON {
            return self.secret_max_age_days;
        }
        self.classes
            .get(value)
            .copied()
            .unwrap_or_else(|| self.shortest_secret_age())
    }

    fn shortest_secret_age(&self) -> u32 {
        self.classes
            .values()
            .copied()
            .fold(self.secret_max_age_days, u32::min)
    }

    /// When a secret flagged `value` whose current version was made at
    /// `since` is due for rotation.
    pub fn secret_due(&self, value: &str, since: Timestamp) -> Timestamp {
        later(since, days(self.secret_max_age_days(value)))
    }

    fn max_age(&self, kind: Kind) -> SignedDuration {
        days(match kind {
            Kind::Kek => self.kek_max_age_days,
            Kind::RootKey => self.root_key_max_age_days,
        })
    }

    /// When something of `kind` made at `since` is due for rotation.
    pub fn due(&self, kind: Kind, since: Timestamp) -> Timestamp {
        later(since, self.max_age(kind))
    }

    /// Where something of `kind` made at `since` stands at `now`: overdue
    /// once its due date has passed, due soon within the warning of it.
    pub fn standing(&self, kind: Kind, since: Timestamp, now: Timestamp) -> Standing {
        self.standing_by(self.due(kind, since), now)
    }

    /// [`Policy::standing`] for a secret flagged `value`.
    pub fn secret_standing(&self, value: &str, since: Timestamp, now: Timestamp) -> Standing {
        self.standing_by(self.secret_due(value, since), now)
    }

    fn standing_by(&self, due: Timestamp, now: Timestamp) -> Standing {
        if now >= due {
            Standing::Overdue
        } else if now >= earlier(due, days(self.warn_days)) {
            Standing::DueSoon
        } else {
            Standing::Current
        }
    }
}

/// The policy in force: the config's, swapped on SIGHUP.
#[derive(Debug, Default)]
pub struct Rotation(RwLock<Policy>);

impl Rotation {
    pub fn new(policy: Policy) -> Self {
        Self(RwLock::new(policy))
    }

    pub fn policy(&self) -> Policy {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `policy` in force for every due date reported from now on.
    pub fn reload(&self, policy: Policy) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }
}

/// How many are overdue and due soon, of one kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub overdue: u64,
    pub due_soon: u64,
}

impl Tally {
    /// Of things of `kind` made at `since`: how many stand where at `now`.
    pub fn of(
        policy: &Policy,
        kind: Kind,
        since: impl IntoIterator<Item = Timestamp>,
        now: Timestamp,
    ) -> Self {
        let mut tally = Self::default();
        for made in since {
            match policy.standing(kind, made, now) {
                Standing::Overdue => tally.overdue += 1,
                Standing::DueSoon => tally.due_soon += 1,
                Standing::Current => {}
            }
        }
        tally
    }
}

/// The secrets' count, by class ([`DEFAULT_CLASS`] for `true`,
/// [`UNKNOWN_CLASS`] for every class the config lacks), and how many are
/// flagged with a class the config lacks, whatever their age.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretTallies {
    pub by_class: BTreeMap<String, Tally>,
    pub unknown_class: u64,
}

/// The last counts, for the gauges (`metrics::observe_rotation`): each kind
/// absent until it's been counted once, and kept as it was when a count
/// fails (the stores unreachable), so a gauge never drops to 0 for want of
/// an answer.
#[derive(Debug, Default)]
pub struct RotationCounts {
    secrets: RwLock<Option<SecretTallies>>,
    keks: RwLock<Option<Tally>>,
    root_key: RwLock<Option<Tally>>,
}

impl RotationCounts {
    pub fn secrets(&self) -> Option<SecretTallies> {
        self.secrets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn keks(&self) -> Option<Tally> {
        *self.keks.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn root_key(&self) -> Option<Tally> {
        *self.root_key.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_secrets(&self, tallies: SecretTallies) {
        *self.secrets.write().unwrap_or_else(PoisonError::into_inner) = Some(tallies);
    }

    pub fn set_keks(&self, tally: Tally) {
        *self.keks.write().unwrap_or_else(PoisonError::into_inner) = Some(tally);
    }

    pub fn set_root_key(&self, tally: Tally) {
        *self
            .root_key
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(tally);
    }
}

/// The two moments a secret's count is cut at, for one maximum age: a
/// version created at or before the first is overdue, after it and at or
/// before the second due soon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoffs {
    pub overdue_at: Timestamp,
    pub due_soon_at: Timestamp,
}

impl Cutoffs {
    fn new(max_days: u32, warn_days: u32, now: Timestamp) -> Self {
        let overdue_at = earlier(now, days(max_days));
        Self {
            overdue_at,
            due_soon_at: later(overdue_at, days(warn_days)),
        }
    }
}

/// `days` whole days (of 24 hours: a timestamp's, never a calendar's).
pub(crate) fn days(days: u32) -> SignedDuration {
    SignedDuration::from_hours(i64::from(days) * 24)
}

/// `at` plus `by`, at most the latest time there is.
fn later(at: Timestamp, by: SignedDuration) -> Timestamp {
    at.checked_add(by).unwrap_or(Timestamp::MAX)
}

/// `at` minus `by`, at least the earliest time there is.
pub(crate) fn earlier(at: Timestamp, by: SignedDuration) -> Timestamp {
    at.checked_sub(by).unwrap_or(Timestamp::MIN)
}

/// The secrets' cutoffs: per `ferritor.rotation` value the policy knows
/// (`true` and each class), and for any other (a class the config lacks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretCutoffs {
    pub known: Vec<(String, Cutoffs)>,
    pub unknown: Cutoffs,
}

pub fn secret_cutoffs(policy: &Policy, now: Timestamp) -> SecretCutoffs {
    let mut known = vec![(
        ferritor_core::labels::ROTATION_ON.to_owned(),
        Cutoffs::new(policy.secret_max_age_days, policy.warn_days, now),
    )];
    known.extend(
        policy
            .classes
            .iter()
            .map(|(name, days)| (name.clone(), Cutoffs::new(*days, policy.warn_days, now))),
    );
    SecretCutoffs {
        known,
        unknown: Cutoffs::new(policy.shortest_secret_age(), policy.warn_days, now),
    }
}

/// What a count's class is called: `true` [`DEFAULT_CLASS`], a class the
/// policy lacks (`None`) [`UNKNOWN_CLASS`].
pub fn class_name(value: Option<&str>) -> &str {
    match value {
        Some(ferritor_core::labels::ROTATION_ON) => DEFAULT_CLASS,
        Some(class) => class,
        None => UNKNOWN_CLASS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_age_is_checked_and_the_warning_comes_first() {
        assert_eq!(Policy::new(90, 365, 365, 14), Ok(DEFAULT));
        assert!(Policy::new(1, 1, 1, 1).unwrap_err().contains("below"));
        for (bad, says) in [
            (Policy::new(0, 365, 365, 14), "rotation_max_age_days (0)"),
            (Policy::new(90, 3651, 365, 14), "kek_max_age_days (3651)"),
            (Policy::new(90, 365, 0, 14), "root_key_max_age_days (0)"),
            (Policy::new(90, 365, 365, 0), "rotation_warn_days (0)"),
            (
                Policy::new(90, 30, 365, 30),
                "shortest maximum age (30 days)",
            ),
        ] {
            let error = bad.unwrap_err();
            assert!(error.contains(says), "{error}");
        }
    }

    /// Current, then due soon for the last `warn_days`, then overdue from
    /// the due date itself; each kind against its own maximum.
    #[test]
    fn standing_follows_the_due_date() {
        let policy = DEFAULT;
        let made = Timestamp::UNIX_EPOCH;
        let day = |n: i64| made + SignedDuration::from_hours(n * 24);
        assert_eq!(policy.secret_due("true", made), day(90));
        assert_eq!(policy.due(Kind::Kek, made), day(365));
        let secret = |now| policy.secret_standing("true", made, now);
        assert_eq!(secret(day(0)), Standing::Current);
        assert_eq!(secret(day(75)), Standing::Current);
        assert_eq!(secret(day(76)), Standing::DueSoon);
        assert_eq!(secret(day(89)), Standing::DueSoon);
        assert_eq!(secret(day(90)), Standing::Overdue);
        assert_eq!(
            policy.standing(Kind::RootKey, made, day(90)),
            Standing::Current
        );
        assert_eq!(
            policy.standing(Kind::RootKey, made, day(352)),
            Standing::DueSoon
        );
    }

    /// The tally sorts each age as `standing` does, and the secrets'
    /// cutoffs cut where `standing` would: the database's count and the
    /// in-memory one agree on every boundary.
    #[test]
    fn tallies_and_cutoffs_agree_with_standing() {
        let policy = DEFAULT;
        let now = Timestamp::UNIX_EPOCH + days(1000);
        let ago = |days: i64| now - SignedDuration::from_hours(days * 24);
        let tally = Tally::of(
            &policy,
            Kind::Kek,
            [ago(10), ago(351), ago(364), ago(365), ago(900)],
            now,
        );
        assert_eq!(
            tally,
            Tally {
                overdue: 2,
                due_soon: 2
            }
        );
        let cutoffs = secret_cutoffs(&policy, now);
        assert_eq!(cutoffs.known.len(), 1);
        let Cutoffs {
            overdue_at,
            due_soon_at,
        } = cutoffs.known[0].1;
        assert_eq!(cutoffs.unknown, cutoffs.known[0].1);
        for days in [0, 75, 76, 77, 89, 90, 91, 400] {
            let made = ago(days);
            let by_cutoff = if made <= overdue_at {
                Standing::Overdue
            } else if made <= due_soon_at {
                Standing::DueSoon
            } else {
                Standing::Current
            };
            assert_eq!(
                by_cutoff,
                policy.secret_standing("true", made, now),
                "{days} days"
            );
        }
    }

    fn classes(pairs: &[(&str, u32)]) -> BTreeMap<String, u32> {
        pairs.iter().map(|(n, d)| ((*n).to_owned(), *d)).collect()
    }

    /// `true` is the default age, a class its own, and a class the policy
    /// lacks the shortest of them all, never none.
    #[test]
    fn a_secret_is_due_by_its_class() {
        let policy = DEFAULT
            .with_classes(classes(&[("pci", 30), ("archive", 400)]))
            .unwrap();
        let made = Timestamp::UNIX_EPOCH;
        let day = |n: i64| made + SignedDuration::from_hours(n * 24);
        assert_eq!(policy.secret_due("true", made), day(90));
        assert_eq!(policy.secret_due("pci", made), day(30));
        assert_eq!(policy.secret_due("archive", made), day(400));
        assert_eq!(
            policy.secret_due("sox", made),
            day(30),
            "unknown: the shortest"
        );
        assert!(policy.knows("true") && policy.knows("pci") && !policy.knows("sox"));
        assert_eq!(
            policy.secret_standing("pci", made, day(16)),
            Standing::DueSoon
        );
        assert_eq!(
            policy.secret_standing("true", made, day(16)),
            Standing::Current
        );
        // Without classes, an unknown one is the default's.
        assert_eq!(DEFAULT.secret_due("sox", made), day(90));

        let now = day(1000);
        let cutoffs = secret_cutoffs(&policy, now);
        let names: Vec<&str> = cutoffs.known.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["true", "archive", "pci"]);
        assert_eq!(cutoffs.known[2].1.overdue_at, now - days(30));
        assert_eq!(cutoffs.unknown.overdue_at, now - days(30));
        assert_eq!(cutoffs.unknown.due_soon_at, now - days(30) + days(14));
        assert_eq!(class_name(Some("true")), DEFAULT_CLASS);
        assert_eq!(class_name(Some("pci")), "pci");
        assert_eq!(class_name(None), UNKNOWN_CLASS);
    }

    #[test]
    fn classes_are_checked() {
        for (bad, says) in [
            (classes(&[("PCI", 30)]), "rotation_class \"PCI\""),
            (classes(&[("default", 30)]), "rotation_class \"default\""),
            (classes(&[("unknown", 30)]), "rotation_class \"unknown\""),
            (classes(&[("true", 30)]), "rotation_class \"true\""),
            (classes(&[("pci", 0)]), "rotation_class `pci` (0)"),
            (classes(&[("pci", 3651)]), "rotation_class `pci` (3651)"),
            (
                classes(&[("pci", 14)]),
                "below rotation_class `pci` (14 days)",
            ),
        ] {
            let error = DEFAULT.with_classes(bad).unwrap_err();
            assert!(error.contains(says), "{error}");
        }
        assert!(DEFAULT.with_classes(classes(&[("pci", 15)])).is_ok());
    }

    #[test]
    fn a_reload_replaces_the_policy() {
        let rotation = Rotation::default();
        assert_eq!(rotation.policy(), DEFAULT);
        let shorter = Policy::new(30, 180, 365, 7).unwrap();
        rotation.reload(shorter.clone());
        assert_eq!(rotation.policy(), shorter);
    }
}
