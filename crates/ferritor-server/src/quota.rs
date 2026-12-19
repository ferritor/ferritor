//! Quotas per namespace (`[quota]`): at most so many live paths in a
//! namespace. A write that would make one more path live there is refused
//! (`QUOTA_EXCEEDED`); a write to a path already live never is, even over a
//! limit lowered since. Checked under the namespace's quota lock after the
//! write's own checks (`ferritor_datastore::PendingPut::claim_slot`), so
//! concurrent writes never store more than the limit. The limits are the
//! config's, reloaded with it; keep them alike on every server.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use ferritor_core::path::Namespace;
use serde::Deserialize;

/// The highest path limit: a write making a path live counts the
/// namespace's live paths up to the limit, serialized per namespace, and at
/// 50,000 that took 4.5 ms on a table whose every path was just updated
/// (100,000: 17 ms; `performance.md`, "Quotas"). A higher one would need a
/// count kept by the database instead.
pub const MAX_PATHS: u32 = 50_000;

/// `[quota]`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuotaSettings {
    /// Live paths a namespace may hold; 0 (the default): no limit.
    #[serde(default)]
    pub max_paths_per_namespace: u32,
    /// `[[quota.namespace]]`: one namespace's own limit, over the default.
    #[serde(default)]
    pub namespace: Vec<NamespaceQuota>,
}

/// `[[quota.namespace]]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NamespaceQuota {
    pub name: String,
    /// 0: no limit for this namespace, whatever the default.
    pub max_paths: u32,
}

/// The path limits in force, checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathLimits {
    default: u32,
    namespaces: BTreeMap<Namespace, u32>,
}

impl PathLimits {
    /// `settings` checked: each name a valid namespace, none twice, no
    /// limit above [`MAX_PATHS`].
    pub fn new(settings: &QuotaSettings) -> Result<Self, String> {
        let within = |what: &str, max: u32| {
            if max > MAX_PATHS {
                Err(format!(
                    "{what} is {max}; it must be at most {MAX_PATHS} (0: no limit)"
                ))
            } else {
                Ok(())
            }
        };
        within(
            "[quota] max_paths_per_namespace",
            settings.max_paths_per_namespace,
        )?;
        let mut namespaces = BTreeMap::new();
        for quota in &settings.namespace {
            let namespace = Namespace::parse(&quota.name).map_err(|e| {
                format!(
                    "[[quota.namespace]] name `{}`: {}",
                    quota.name,
                    crate::error_chain(&e)
                )
            })?;
            within(
                &format!("[[quota.namespace]] `{}`'s max_paths", quota.name),
                quota.max_paths,
            )?;
            if namespaces.insert(namespace, quota.max_paths).is_some() {
                return Err(format!(
                    "[[quota.namespace]] `{}` is given twice",
                    quota.name
                ));
            }
        }
        Ok(Self {
            default: settings.max_paths_per_namespace,
            namespaces,
        })
    }

    /// The default limit (0: none).
    pub fn default_max_paths(&self) -> u32 {
        self.default
    }

    /// How many namespaces have a limit of their own.
    pub fn namespaces_with_their_own(&self) -> usize {
        self.namespaces.len()
    }

    /// The live paths `namespace` may hold; `None`: no limit.
    pub fn max_paths(&self, namespace: &Namespace) -> Option<u32> {
        let max = self
            .namespaces
            .get(namespace)
            .copied()
            .unwrap_or(self.default);
        (max != 0).then_some(max)
    }
}

/// The limits in force, swapped whole by a reload.
#[derive(Debug, Default)]
pub struct Quotas(RwLock<PathLimits>);

impl Quotas {
    pub fn new(limits: PathLimits) -> Self {
        Self(RwLock::new(limits))
    }

    /// The live paths `namespace` may hold now; `None`: no limit.
    pub fn max_paths(&self, namespace: &Namespace) -> Option<u32> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_paths(namespace)
    }

    /// Puts `limits` in force for every write from now on.
    pub fn reload(&self, limits: PathLimits) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = limits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn namespace(name: &str) -> Namespace {
        Namespace::parse(name).unwrap()
    }

    #[test]
    fn a_namespaces_own_limit_wins_and_zero_means_none() {
        let limits = PathLimits::new(&QuotaSettings {
            max_paths_per_namespace: 100,
            namespace: vec![
                NamespaceQuota {
                    name: "big".to_owned(),
                    max_paths: 1000,
                },
                NamespaceQuota {
                    name: "free".to_owned(),
                    max_paths: 0,
                },
            ],
        })
        .unwrap();
        assert_eq!(limits.max_paths(&namespace("team")), Some(100));
        assert_eq!(limits.max_paths(&namespace("big")), Some(1000));
        assert_eq!(limits.max_paths(&namespace("free")), None);
        assert_eq!(
            PathLimits::default().max_paths(&namespace("team")),
            None,
            "no [quota]: no limit"
        );
    }

    #[test]
    fn a_bad_or_repeated_name_is_refused() {
        let settings = |names: &[&str]| QuotaSettings {
            max_paths_per_namespace: 0,
            namespace: names
                .iter()
                .map(|name| NamespaceQuota {
                    name: (*name).to_owned(),
                    max_paths: 1,
                })
                .collect(),
        };
        assert!(PathLimits::new(&settings(&["a/b"])).is_err());
        assert!(PathLimits::new(&settings(&[".."])).is_err());
        let error = PathLimits::new(&settings(&["a", "a"])).unwrap_err();
        assert!(error.contains("twice"), "{error}");
    }

    #[test]
    fn a_limit_above_the_highest_is_refused() {
        let at = |default: u32, own: u32| {
            PathLimits::new(&QuotaSettings {
                max_paths_per_namespace: default,
                namespace: vec![NamespaceQuota {
                    name: "app".to_owned(),
                    max_paths: own,
                }],
            })
        };
        assert!(at(MAX_PATHS, MAX_PATHS).is_ok());
        let error = at(MAX_PATHS + 1, 1).unwrap_err();
        assert!(error.contains("at most 50000"), "{error}");
        assert!(at(1, MAX_PATHS + 1).is_err());
    }
}
