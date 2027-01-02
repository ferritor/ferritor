//! A static policy from `[[policy]]` entries in `ferritor.toml`: who (a
//! `ferritor://<name>` client certificate identity) may do which actions, and
//! for secret actions, under which paths.
//!
//! ```toml
//! [[policy]]
//! identity = "ops/alice"
//! actions = ["status", "unseal", "seal", "rekey", "rotate", "rewrap"]
//!
//! [[policy]]
//! identity = "apps/billing"
//! actions = ["read", "list"]
//! paths = ["billing"]   # whole segments: billing/db yes, billing2 no
//! ```
//!
//! What `list` means: metadata, never values: the paths below a prefix
//! with their latest versions, and a path's history (`ListVersions`: every
//! version still stored, deleted ones included), so a metadata-only
//! identity (a dashboard) needs no `read`. The audit log records a history
//! as `list` on the path, so "who read this secret?" is answered by the
//! `read` entries alone. Like every path grant, `paths = ["billing"]`
//! covers the secret named exactly `billing` too, so its history is visible,
//! even though a listing of the prefix `billing` shows only what's strictly
//! below it.
//!
//! What `write` means: storing a new version, restoring a deleted one, and
//! with a version limit (`max_versions`) also pushing the oldest live
//! version out (it's marked deleted, then purged after the retention). So a
//! caller with `write` but not `delete` on a path can still remove its
//! history, `max_versions` puts at a time; withholding `delete` protects the
//! current secret, not old versions.
//!
//! Deliberately strict: an unknown action is a startup error (from parsing),
//! and so is anything ambiguous. A rule without `paths` grants no secret
//! access at all; everything is `all_paths = true`, never an accident.
//! [`Caller::Unauthenticated`] is always refused, so even a handshake bug
//! can't turn into access.

use std::collections::HashSet;

use ferritor_core::path::{PathError, SecretPath};
use ferritor_core::policy::IdentityPattern;
use serde::{Deserialize, Serialize};

use crate::authz::{Action, Authorizer, Caller, Denied, Target};

/// One `[[policy]]` entry as written. Serialize only for the fingerprint.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Optional, for listing and checks (`config:<name>`; unnamed rules are
    /// `config:<n>`, by position from 1). Secret-path rules, unique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The `<name>` of a `ferritor://<name>` client certificate identity,
    /// or `<prefix>/*` for every identity below it.
    pub identity: String,
    pub actions: Vec<Action>,
    /// Path prefixes (whole segments) the secret actions apply to.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Secret actions apply everywhere. Exclusive with `paths`.
    #[serde(default)]
    pub all_paths: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error(
        "policy rule {index}: identity `{identity}` is not a valid name (`a/b`, or `a/b/*` for \
         every identity below it)"
    )]
    BadIdentity {
        index: usize,
        identity: String,
        #[source]
        source: PathError,
    },
    #[error("policy rule {index}: path `{path}` is not a valid secret path")]
    BadPath {
        index: usize,
        path: String,
        #[source]
        source: PathError,
    },
    #[error("policy rule {index}: no actions")]
    NoActions { index: usize },
    #[error("policy rule {index}: name `{name}` is not a valid name")]
    BadName {
        index: usize,
        name: String,
        #[source]
        source: PathError,
    },
    #[error(
        "policy rule {index}: name `{name}` is used by another rule (an unnamed rule is named by \
         its position from 1)"
    )]
    DuplicateName { index: usize, name: String },
    #[error("policy rule {index}: `all_paths = true` and `paths` together; choose one")]
    AllAndPaths { index: usize },
    #[error("the policy could not be fingerprinted")]
    Fingerprint(#[source] serde_json::Error),
}

#[derive(Debug)]
enum Scope {
    /// Under these prefixes (possibly none: no secret access).
    Paths(Vec<SecretPath>),
    All,
}

impl Scope {
    fn covers(&self, target: Target<'_>) -> bool {
        let within = |p: &SecretPath| match self {
            Self::All => true,
            Self::Paths(prefixes) => prefixes.iter().any(|q| p == q || p.is_under(q)),
        };
        match target {
            Target::Path(p) | Target::Below(p) => within(p),
            Target::All => matches!(self, Self::All),
            Target::System => false,
        }
    }
}

#[derive(Debug)]
struct Grant {
    /// `config:<name>`, or `config:<n>`.
    name: String,
    identity: IdentityPattern,
    actions: HashSet<Action>,
    scope: Scope,
}

#[derive(Debug)]
pub struct Policy {
    grants: Vec<Grant>,
    rules: Vec<Rule>,
}

/// The prefix that marks a config rule's name: a stored policy's name can't
/// hold `:`, so the two never collide.
pub const CONFIG_PREFIX: &str = "config:";

/// What the audit log says about the policy in force: how many rules, and
/// which ones (a fingerprint).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInfo {
    pub rules: usize,
    pub fingerprint: String,
}

impl PolicyInfo {
    /// The fingerprint is SHA-256 over the parsed rules as JSON, in their
    /// order: reformatting `ferritor.toml` or reordering keys doesn't change
    /// it, any change to a rule does. Every audited decision falls between
    /// two entries naming the policy it ran under (`policy_loaded` at
    /// startup, `policy_reload` after).
    ///
    /// Serializing these types can't fail in practice, but if it ever did,
    /// a fingerprint of nothing would silently name no policy: it's an
    /// error instead (a startup error, or a failed reload).
    pub fn of(rules: &[Rule]) -> Result<Self, PolicyError> {
        let json = serde_json::to_vec(rules).map_err(PolicyError::Fingerprint)?;
        Ok(Self {
            rules: rules.len(),
            fingerprint: crate::fingerprint(&json),
        })
    }
}

impl Policy {
    pub fn new(rules: &[Rule]) -> Result<Self, PolicyError> {
        let mut names = HashSet::new();
        let grants = rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let name = match &rule.name {
                    Some(name) => {
                        SecretPath::parse(name).map_err(|source| PolicyError::BadName {
                            index,
                            name: name.clone(),
                            source,
                        })?;
                        if !names.insert(name.clone()) {
                            return Err(PolicyError::DuplicateName {
                                index,
                                name: name.clone(),
                            });
                        }
                        format!("{CONFIG_PREFIX}{name}")
                    }
                    None => format!("{CONFIG_PREFIX}{}", index + 1),
                };
                let identity = IdentityPattern::parse(&rule.identity).map_err(|source| {
                    PolicyError::BadIdentity {
                        index,
                        identity: rule.identity.clone(),
                        source,
                    }
                })?;
                if rule.actions.is_empty() {
                    return Err(PolicyError::NoActions { index });
                }
                let scope = match (rule.all_paths, rule.paths.is_empty()) {
                    (true, false) => return Err(PolicyError::AllAndPaths { index }),
                    (true, true) => Scope::All,
                    (false, _) => Scope::Paths(
                        rule.paths
                            .iter()
                            .map(|path| {
                                SecretPath::parse(path).map_err(|source| PolicyError::BadPath {
                                    index,
                                    path: path.clone(),
                                    source,
                                })
                            })
                            .collect::<Result<_, _>>()?,
                    ),
                };
                Ok(Grant {
                    name,
                    identity,
                    actions: rule.actions.iter().copied().collect(),
                    scope,
                })
            })
            .collect::<Result<Vec<Grant>, _>>()?;
        // A name can also be an unnamed rule's number (`name = "2"` beside
        // an unnamed second rule): two rules would be one `config:2`, which
        // get, list and an access review's paging must tell apart.
        let mut qualified = HashSet::new();
        for (index, grant) in grants.iter().enumerate() {
            if !qualified.insert(grant.name.as_str()) {
                return Err(PolicyError::DuplicateName {
                    index,
                    name: grant
                        .name
                        .strip_prefix(CONFIG_PREFIX)
                        .unwrap_or(&grant.name)
                        .to_owned(),
                });
            }
        }
        Ok(Self {
            grants,
            rules: rules.to_vec(),
        })
    }

    /// The rules' count and fingerprint, as `policy_loaded` records them.
    pub fn info(&self) -> Result<PolicyInfo, PolicyError> {
        PolicyInfo::of(&self.rules)
    }

    /// Every rule with its qualified name (`config:…`), in order.
    pub fn rules(&self) -> impl Iterator<Item = (&str, &Rule)> {
        self.grants
            .iter()
            .map(|grant| grant.name.as_str())
            .zip(&self.rules)
    }

    /// The rules that grant `identity` `action` on `target`, by qualified
    /// name.
    pub fn granting(&self, identity: &SecretPath, action: Action, target: Target<'_>) -> Vec<&str> {
        self.grants
            .iter()
            .filter(|grant| grant.grants(identity, action, target))
            .map(|grant| grant.name.as_str())
            .collect()
    }

    /// Whether this only takes grants away from `before`: everything it
    /// allows, `before` allowed (each action of each rule, on each of its
    /// paths, to every identity it names, by one rule of `before`). What a
    /// reload may put in force without the `[identity]` it came with:
    /// nothing is allowed that wasn't, whatever `[identity]` admits.
    /// Conservative: a rule split across two of `before`'s counts as new.
    pub fn only_narrows(&self, before: &Self) -> bool {
        self.narrows(before, |_| true)
    }

    /// Whether this allows `action` where `before` didn't, as
    /// [`Policy::only_narrows`] compares them.
    pub fn adds(&self, action: Action, before: &Self) -> bool {
        !self.narrows(before, |a| a == action)
    }

    fn narrows(&self, before: &Self, looked_at: impl Fn(Action) -> bool) -> bool {
        self.grants.iter().all(|grant| {
            let mut actions = grant.actions.iter().filter(|action| looked_at(**action));
            actions.all(|&action| {
                let granted_by = |scope: &dyn Fn(&Scope) -> bool| {
                    before.grants.iter().any(|old| {
                        old.actions.contains(&action)
                            && pattern_within(&grant.identity, &old.identity)
                            && scope(&old.scope)
                    })
                };
                if action.is_admin() {
                    // Paths don't apply to admin actions.
                    return granted_by(&|_| true);
                }
                match &grant.scope {
                    Scope::All => granted_by(&|old| matches!(old, Scope::All)),
                    Scope::Paths(prefixes) => prefixes
                        .iter()
                        .all(|prefix| granted_by(&|old| old.covers(Target::Below(prefix)))),
                }
            })
        })
    }
}

/// Whether every identity `inner` names, `outer` names too.
fn pattern_within(inner: &IdentityPattern, outer: &IdentityPattern) -> bool {
    match (inner, outer) {
        (IdentityPattern::Exact(identity), _) => outer.matches(identity),
        // Every identity below `p`: all below `q` if `p` is `q` or under it.
        (IdentityPattern::Below(p), IdentityPattern::Below(q)) => p == q || p.is_under(q),
        (IdentityPattern::Below(_), IdentityPattern::Exact(_)) => false,
    }
}

impl Grant {
    fn grants(&self, identity: &SecretPath, action: Action, target: Target<'_>) -> bool {
        self.identity.matches(identity)
            && self.actions.contains(&action)
            && match target {
                // Admin actions are about the server; paths don't apply.
                Target::System => action.is_admin(),
                _ => !action.is_admin() && self.scope.covers(target),
            }
    }
}

impl Authorizer for Policy {
    fn authorize(&self, caller: &Caller, action: Action, target: Target<'_>) -> Result<(), Denied> {
        let Caller::Identity(identity) = caller else {
            return Err(Denied::new(caller, action, target));
        };
        let granted = self
            .grants
            .iter()
            .any(|grant| grant.grants(identity, action, target));
        if granted {
            Ok(())
        } else {
            Err(Denied::new(caller, action, target))
        }
    }

    fn as_policy(&self) -> Option<&Policy> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(toml: &str) -> Result<Policy, String> {
        #[derive(Deserialize)]
        struct File {
            policy: Vec<Rule>,
        }
        let file: File = toml::from_str(toml).map_err(|e| e.to_string())?;
        Policy::new(&file.policy).map_err(|e| e.to_string())
    }

    fn who(name: &str) -> Caller {
        Caller::Identity(SecretPath::parse(name).unwrap())
    }

    fn p(path: &str) -> SecretPath {
        SecretPath::parse(path).unwrap()
    }

    fn allowed(policy: &Policy, caller: &Caller, action: Action, target: Target<'_>) -> bool {
        policy.authorize(caller, action, target).is_ok()
    }

    const POLICY: &str = r#"
        [[policy]]
        identity = "ops/alice"
        actions = ["status", "seal", "rekey"]

        [[policy]]
        identity = "apps/billing"
        actions = ["read", "list"]
        paths = ["billing", "shared/rates"]

        [[policy]]
        identity = "ops/root"
        actions = ["read", "write", "delete", "list"]
        all_paths = true
    "#;

    /// `<prefix>/*` grants every identity below the prefix by whole
    /// segments (a group's people), never the prefix itself nor a sibling
    /// sharing its text; without `/*` a rule is one identity exactly.
    #[test]
    fn a_pattern_grants_every_identity_below_it() {
        let rules = policy(
            r#"
            [[policy]]
            name = "admins"
            identity = "sso/admins/*"
            actions = ["seal", "read"]
            all_paths = true

            [[policy]]
            identity = "ops/alice"
            actions = ["seal"]
            "#,
        )
        .unwrap();
        for person in ["sso/admins/alice", "sso/admins/a/b"] {
            assert!(
                allowed(&rules, &who(person), Action::Seal, Target::System),
                "{person}"
            );
            assert!(allowed(
                &rules,
                &who(person),
                Action::Read,
                Target::Path(&p("x/y"))
            ));
        }
        for other in [
            "sso/admins",
            "sso/adminsx/alice",
            "sso/readers/bob",
            "ops/alice/x",
        ] {
            assert!(
                !allowed(&rules, &who(other), Action::Seal, Target::System),
                "{other}"
            );
        }
        assert_eq!(
            rules.granting(&p("sso/admins/alice"), Action::Seal, Target::System),
            ["config:admins"]
        );
        for bad in ["*", "sso/*/x", "sso/a*"] {
            let error = policy(&format!(
                "[[policy]]\nidentity = \"{bad}\"\nactions = [\"seal\"]"
            ))
            .unwrap_err();
            assert!(error.contains("not a valid name"), "{bad}: {error}");
        }
    }

    #[test]
    fn grants_follow_identity_action_and_whole_segment_prefixes() {
        let policy = policy(POLICY).unwrap();
        let billing = who("apps/billing");

        assert!(allowed(
            &policy,
            &billing,
            Action::Read,
            Target::Path(&p("billing"))
        ));
        assert!(allowed(
            &policy,
            &billing,
            Action::Read,
            Target::Path(&p("billing/db"))
        ));
        assert!(allowed(
            &policy,
            &billing,
            Action::Read,
            Target::Path(&p("shared/rates"))
        ));
        // Whole segments: a sibling that merely shares the prefix text.
        assert!(!allowed(
            &policy,
            &billing,
            Action::Read,
            Target::Path(&p("billing2/db"))
        ));
        assert!(!allowed(
            &policy,
            &billing,
            Action::Read,
            Target::Path(&p("shared"))
        ));
        // Not granted that action, or no such identity.
        assert!(!allowed(
            &policy,
            &billing,
            Action::Write,
            Target::Path(&p("billing/db"))
        ));
        assert!(!allowed(
            &policy,
            &who("apps/other"),
            Action::Read,
            Target::Path(&p("billing/db"))
        ));

        // Listing: inside a prefix yes; above it or everything, no.
        assert!(allowed(
            &policy,
            &billing,
            Action::List,
            Target::Below(&p("billing"))
        ));
        assert!(!allowed(
            &policy,
            &billing,
            Action::List,
            Target::Below(&p("shared"))
        ));
        assert!(!allowed(&policy, &billing, Action::List, Target::All));
        // A path's history is `list` on the path itself: within the prefix.
        assert!(allowed(
            &policy,
            &billing,
            Action::List,
            Target::Path(&p("billing/db"))
        ));
        assert!(!allowed(
            &policy,
            &billing,
            Action::List,
            Target::Path(&p("billing2"))
        ));
        assert!(allowed(
            &policy,
            &who("ops/root"),
            Action::List,
            Target::All
        ));
    }

    #[test]
    fn admin_actions_are_about_the_server_only() {
        let policy = policy(POLICY).unwrap();
        let alice = who("ops/alice");
        assert!(
            policy
                .authorize(&alice, Action::Seal, Target::System)
                .is_ok()
        );
        assert!(
            policy
                .authorize(&alice, Action::Rotate, Target::System)
                .is_err()
        );
        // Secret actions never on the server target, admin ones never on paths.
        let root = who("ops/root");
        assert!(
            policy
                .authorize(&root, Action::Read, Target::System)
                .is_err()
        );
        assert!(
            policy
                .authorize(&alice, Action::Seal, Target::Path(&p("billing")))
                .is_err()
        );
    }

    #[test]
    fn unauthenticated_callers_are_always_refused() {
        let policy = policy(POLICY).unwrap();
        for action in [Action::Status, Action::Read, Action::List] {
            assert!(
                policy
                    .authorize(&Caller::Unauthenticated, action, Target::System)
                    .is_err()
            );
        }
    }

    /// No paths means no secret access, not "everything".
    #[test]
    fn a_rule_without_paths_grants_no_secrets() {
        let policy = policy(
            r#"
            [[policy]]
            identity = "apps/x"
            actions = ["read", "list"]
            "#,
        )
        .unwrap();
        let x = who("apps/x");
        assert!(
            policy
                .authorize(&x, Action::Read, Target::Path(&p("a")))
                .is_err()
        );
        assert!(policy.authorize(&x, Action::List, Target::All).is_err());
    }

    #[test]
    fn bad_rules_are_startup_errors() {
        let rule = |body: &str| policy(&format!("[[policy]]\nidentity = \"ops/a\"\n{body}"));
        let unknown = rule("actions = [\"sael\"]").unwrap_err();
        assert!(unknown.contains("unknown variant `sael`"), "{unknown}");
        assert!(rule("actions = []").unwrap_err().contains("no actions"));
        assert!(
            rule("actions = [\"read\"]\nall_paths = true\npaths = [\"a\"]")
                .unwrap_err()
                .contains("choose one")
        );
        assert!(
            rule("actions = [\"read\"]\npaths = [\"/a\"]")
                .unwrap_err()
                .contains("not a valid secret path")
        );
        assert!(
            rule("actions = [\"read\"]\npath = [\"a\"]")
                .unwrap_err()
                .contains("unknown field `path`")
        );
        let bad_identity =
            policy("[[policy]]\nidentity = \"ferritor://ops/a\"\nactions = [\"read\"]");
        assert!(bad_identity.unwrap_err().contains("not a valid name"));
    }

    /// Two rules can't share a name, an unnamed rule's number included:
    /// `config:1` must be one rule.
    #[test]
    fn a_name_can_be_no_other_rules() {
        let twice = policy(
            "[[policy]]\nname = \"a\"\nidentity = \"ops/a\"\nactions = [\"read\"]\n\
             [[policy]]\nname = \"a\"\nidentity = \"ops/b\"\nactions = [\"read\"]",
        )
        .unwrap_err();
        assert!(
            twice.contains("name `a` is used by another rule"),
            "{twice}"
        );
        let numbered = policy(
            "[[policy]]\nidentity = \"ops/a\"\nactions = [\"read\"]\n\
             [[policy]]\nname = \"1\"\nidentity = \"ops/b\"\nactions = [\"read\"]",
        )
        .unwrap_err();
        assert!(
            numbered.contains("name `1` is used by another rule"),
            "{numbered}"
        );
        // A number no unnamed rule has is fine.
        policy(
            "[[policy]]\nidentity = \"ops/a\"\nactions = [\"read\"]\n\
             [[policy]]\nname = \"7\"\nidentity = \"ops/b\"\nactions = [\"read\"]",
        )
        .unwrap();
    }

    /// A policy that only takes grants away from another: removed rules,
    /// actions, paths or identities, or narrowed ones. Anything it allows
    /// that the other didn't (an action, a path, an identity, a pattern
    /// wider than before) isn't.
    #[test]
    fn a_new_issue_grant_is_told_from_any_other_change() {
        let rule = |identity: &str, actions: &str, path: &str| {
            format!(
                "[[policy]]\nidentity = \"{identity}\"\nactions = [{actions}]\npaths = [\"{path}\"]\n"
            )
        };
        let before = policy(&rule("apps/*", "\"issue\", \"read\"", "orders/db")).unwrap();
        let adds = |toml: &str| policy(toml).unwrap().adds(Action::Issue, &before);
        // Taken away, as it was, narrower; other actions given.
        assert!(!adds("policy = []"));
        assert!(!adds(&rule("apps/web", "\"issue\"", "orders/db/app")));
        assert!(!adds(&rule("ops/alice", "\"read\", \"write\"", "billing")));
        // To someone else, or somewhere else, whatever else is taken away.
        assert!(adds(&rule("ops/alice", "\"issue\"", "orders/db")));
        assert!(adds(&rule("apps/web", "\"issue\"", "orders")));
    }

    #[test]
    fn only_a_policy_taking_grants_away_narrows() {
        let before = policy(
            r#"
            [[policy]]
            identity = "ops/alice"
            actions = ["status", "seal"]

            [[policy]]
            identity = "apps/*"
            actions = ["read", "write"]
            paths = ["prod/app", "dev"]

            [[policy]]
            identity = "ci/deploy"
            actions = ["read"]
            all_paths = true

            [[policy]]
            identity = "teams/a/*"
            actions = ["read"]
            paths = ["teams"]
            "#,
        )
        .unwrap();
        let narrows = |toml: &str| policy(toml).unwrap().only_narrows(&before);
        assert!(before.only_narrows(&before));
        assert!(narrows("policy = []"));
        // Fewer actions, paths, identities; under a path or a pattern
        // granted before; a path granted by `all_paths`.
        assert!(narrows(
            r#"
            [[policy]]
            identity = "ops/alice"
            actions = ["seal"]

            [[policy]]
            identity = "apps/billing/*"
            actions = ["read"]
            paths = ["prod/app/db"]

            [[policy]]
            identity = "apps/web"
            actions = ["write"]
            paths = ["dev"]

            [[policy]]
            identity = "ci/deploy"
            actions = ["read"]
            paths = ["prod"]
            "#
        ));
        for wider in [
            // Another action, admin or not.
            r#"
            [[policy]]
            identity = "ops/alice"
            actions = ["status", "seal", "rekey"]
            "#,
            r#"
            [[policy]]
            identity = "apps/*"
            actions = ["read", "delete"]
            paths = ["dev"]
            "#,
            // Another path, a parent of one, or every path.
            r#"
            [[policy]]
            identity = "apps/*"
            actions = ["read"]
            paths = ["staging"]
            "#,
            r#"
            [[policy]]
            identity = "apps/*"
            actions = ["read"]
            paths = ["prod"]
            "#,
            r#"
            [[policy]]
            identity = "apps/*"
            actions = ["read"]
            all_paths = true
            "#,
            // Another identity, the pattern's own prefix, or a pattern
            // below an identity named exactly.
            r#"
            [[policy]]
            identity = "ops/bob"
            actions = ["status"]
            "#,
            r#"
            [[policy]]
            identity = "apps"
            actions = ["read"]
            paths = ["dev"]
            "#,
            r#"
            [[policy]]
            identity = "ops/alice/*"
            actions = ["status"]
            "#,
            r#"
            [[policy]]
            identity = "ops/*"
            actions = ["status"]
            "#,
            // A pattern above one granted before.
            r#"
            [[policy]]
            identity = "teams/*"
            actions = ["read"]
            paths = ["teams"]
            "#,
        ] {
            assert!(!narrows(wider), "{wider}");
        }
    }
}
