//! A `MountRequest` as the driver sends it, checked. `attributes` is one
//! JSON object of strings: the `SecretProviderClass`'s `parameters` (ours:
//! `prefix` or `objects`, `templates`, `onRevoked`, `filePermission`; the
//! lists in YAML, `super::yaml`, JSON included), merged with the
//! kubelet's volume attributes (`csi.storage.k8s.io/pod.*`, the pod's
//! tokens under `csi.storage.k8s.io/serviceAccount.tokens`).

use std::collections::{BTreeMap, HashMap, HashSet};

use ferritor_core::path::SecretPath;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use super::proto::MountRequest;
use super::yaml::{self, Value};
use crate::config::OnRevoked;
use crate::template::Template;

const TOKENS: &str = "csi.storage.k8s.io/serviceAccount.tokens";
const POD_NAMESPACE: &str = "csi.storage.k8s.io/pod.namespace";
const POD_NAME: &str = "csi.storage.k8s.io/pod.name";
/// Ours, in the `SecretProviderClass`'s `parameters`.
const OURS: [&str; 5] = [
    "prefix",
    "objects",
    "templates",
    "onRevoked",
    "filePermission",
];
/// The driver's own, beside the kubelet's (`csi.storage.k8s.io/…`).
const THE_DRIVERS: [&str; 1] = ["secretProviderClass"];

/// What the volume holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Every live secret below the prefix, its file named by the path below
    /// it (subdirectories for deeper paths).
    Prefix(SecretPath),
    /// Exactly these, each to its file.
    Objects(Vec<Object>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub path: SecretPath,
    pub file: String,
}

/// One template: several secrets rendered into one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeTemplate {
    pub file: String,
    pub template: Template,
    /// A hash of the template's text, for its file's object version (with
    /// its inputs' versions): an edited template reaches the driver.
    pub digest: [u8; 32],
}

/// One volume, as asked for.
pub struct Volume {
    /// The volume's path on the node: what identifies it across refreshes.
    pub target: String,
    /// `namespace/name`, for logs.
    pub pod: String,
    pub token: Zeroizing<String>,
    pub source: Source,
    pub templates: Vec<VolumeTemplate>,
    pub on_revoked: OnRevoked,
    /// Every file's mode.
    pub mode: u32,
}

#[derive(Deserialize)]
struct Token {
    token: String,
    #[serde(rename = "expirationTimestamp")]
    expiration: Option<String>,
}

/// A file name the driver accepts (one relative path, no `..` element,
/// not starting with `..`) and that can't collide with the driver's own
/// (`..data` and the generations: they start with `..`).
fn file_name_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && !part.starts_with(".."))
}

/// The file a secret below `prefix` goes to: its path below the prefix.
pub fn file_below(prefix: &SecretPath, path: &SecretPath) -> Option<String> {
    let rest = path
        .as_str()
        .strip_prefix(prefix.as_str())?
        .strip_prefix('/')?;
    file_name_ok(rest).then(|| rest.to_owned())
}

/// The token for `audience` from the pod's tokens, and when it expires.
fn token(
    attributes: &BTreeMap<String, String>,
    audience: &str,
) -> Result<(Zeroizing<String>, Option<OffsetDateTime>), String> {
    let Some(tokens) = attributes.get(TOKENS) else {
        return Err(format!(
            "no service account token: the driver's CSIDriver needs tokenRequests with audience \
             {audience:?} (and requiresRepublish)"
        ));
    };
    let tokens: BTreeMap<String, Token> =
        serde_json::from_str(tokens).map_err(|_| "the pod's tokens aren't JSON".to_owned())?;
    let Some(token) = tokens.get(audience) else {
        return Err(format!(
            "no token with audience {audience:?} among the pod's: add it to the CSIDriver's \
             tokenRequests"
        ));
    };
    let expires = token
        .expiration
        .as_deref()
        .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok());
    Ok((Zeroizing::new(token.token.clone()), expires))
}

/// Parses and checks `request`, every mistake refused with what's wrong.
/// Also returns when the token expires, if the kubelet said.
pub fn parse(
    request: &MountRequest,
    audience: &str,
) -> Result<(Volume, Option<OffsetDateTime>), String> {
    let attributes: BTreeMap<String, String> = serde_json::from_str(&request.attributes)
        .map_err(|_| "the volume's attributes aren't a JSON object of strings".to_owned())?;
    for key in attributes.keys() {
        if !key.contains('/')
            && !OURS.contains(&key.as_str())
            && !THE_DRIVERS.contains(&key.as_str())
        {
            return Err(format!(
                "unknown parameter {key:?} (ferritor takes {})",
                OURS.join(", ")
            ));
        }
    }
    let (token, expires) = token(&attributes, audience)?;
    let templates = match attributes.get("templates") {
        Some(templates) => templates_from(templates)?,
        None => Vec::new(),
    };
    let source = match (attributes.get("prefix"), attributes.get("objects")) {
        (Some(prefix), None) => Source::Prefix(
            SecretPath::parse(prefix).map_err(|e| format!("prefix {prefix:?}: {e}"))?,
        ),
        (None, Some(objects)) => Source::Objects(objects_from(objects)?),
        (Some(_), Some(_)) => return Err("prefix or objects, not both".to_owned()),
        // Templates alone: their files only.
        (None, None) if !templates.is_empty() => Source::Objects(Vec::new()),
        (None, None) => {
            return Err("no prefix, objects or templates: nothing to mount".to_owned());
        }
    };
    // The templates' files against each other whatever the source, and
    // against the objects' (a prefix's secrets are sorted out at mount).
    let mut names: Vec<&str> = templates.iter().map(|t| t.file.as_str()).collect();
    if let Source::Objects(objects) = &source {
        names.extend(objects.iter().map(|o| o.file.as_str()));
    }
    if let Some((a, b)) = conflict(&names) {
        return Err(if a == b {
            format!("two files named {a:?} (objects and templates name one file each)")
        } else {
            format!("{a:?} and {b:?}: a file and a directory at once")
        });
    }
    let on_revoked = match attributes.get("onRevoked").map(String::as_str) {
        None | Some("keep") => OnRevoked::Keep,
        Some("remove") => OnRevoked::Remove,
        Some(other) => return Err(format!("onRevoked {other:?}: keep or remove")),
    };
    let mode = match attributes.get("filePermission") {
        Some(mode) => u32::from_str_radix(mode.trim_start_matches("0o"), 8)
            .ok()
            .filter(|mode| *mode <= 0o777)
            .ok_or_else(|| format!("filePermission {mode:?}: an octal mode, like \"0440\""))?,
        // The driver's own default, as it sends it (a JSON number).
        None => serde_json::from_str::<u32>(&request.permission)
            .ok()
            .filter(|mode| *mode <= 0o777)
            .unwrap_or(0o644),
    };
    let pod = format!(
        "{}/{}",
        attributes.get(POD_NAMESPACE).map_or("?", String::as_str),
        attributes.get(POD_NAME).map_or("?", String::as_str)
    );
    Ok((
        Volume {
            target: request.target_path.clone(),
            pod,
            token,
            source,
            templates,
            on_revoked,
            mode,
        },
        expires,
    ))
}

/// Two names that can't both be files of one volume: the same, or one a
/// directory of the other (`a` and `a/b`, outer first). Linear in the names'
/// total length, however deep one is (each component hashed once): it runs
/// before any authorization, on lists up to `MAX_OBJECTS_LEN`.
pub fn conflict<'a>(names: &[&'a str]) -> Option<(&'a str, &'a str)> {
    // The names as one tree of components, flat (a nested one would be
    // dropped recursively, as deep as the deepest name): node 0 the root,
    // a child by its parent and component.
    let mut children: HashMap<(usize, &'a str), usize> = HashMap::new();
    // Per node: the name ending there, and one passing through it.
    let mut ends: Vec<Option<&'a str>> = vec![None];
    let mut through: Vec<Option<&'a str>> = vec![None];
    for &name in names {
        let mut node = 0;
        for component in name.split('/') {
            if let Some(outer) = ends.get(node).copied().flatten() {
                return Some((outer, name));
            }
            if let Some(slot) = through.get_mut(node) {
                slot.get_or_insert(name);
            }
            let next = ends.len();
            node = *children.entry((node, component)).or_insert(next);
            if node == next {
                ends.push(None);
                through.push(None);
            }
        }
        if ends.get(node).copied().flatten().is_some() {
            return Some((name, name));
        }
        if let Some(inner) = through.get(node).copied().flatten() {
            return Some((name, inner));
        }
        if let Some(slot) = ends.get_mut(node) {
            *slot = Some(name);
        }
    }
    None
}

/// A list parameter's entries, each a mapping with only `keys`.
fn entries(
    parameter: &str,
    text: &str,
    max: usize,
    keys: &[&str],
    shape: &str,
) -> Result<Vec<Vec<(String, Value)>>, String> {
    let items = match yaml::parse(text, max).map_err(|e| format!("{parameter}: {e}"))? {
        Value::List(items) => items,
        _ => return Err(format!("{parameter}: a list of {shape}")),
    };
    if items.is_empty() {
        return Err(format!("{parameter} is empty: nothing to mount"));
    }
    items
        .into_iter()
        .map(|item| match item {
            Value::Map(entries) => {
                if let Some((key, _)) = entries.iter().find(|(k, _)| !keys.contains(&k.as_str())) {
                    return Err(format!(
                        "{parameter}: unknown key {key:?} (an entry takes {})",
                        keys.join(", ")
                    ));
                }
                Ok(entries)
            }
            _ => Err(format!("{parameter}: a list of {shape}")),
        })
        .collect()
}

/// `key`'s value in `entries`: a string, absent, or null (`None`).
fn string(
    parameter: &str,
    entries: &[(String, Value)],
    key: &str,
) -> Result<Option<String>, String> {
    match entries.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{parameter}: {key} must be a string")),
    }
}

fn objects_from(objects: &str) -> Result<Vec<Object>, String> {
    const SHAPE: &str = "{path, file} (file optional)";
    let mut files = HashSet::new();
    let mut out = Vec::new();
    for entries in entries(
        "objects",
        objects,
        yaml::MAX_OBJECTS_LEN,
        &["path", "file"],
        SHAPE,
    )? {
        let Some(raw_path) = string("objects", &entries, "path")? else {
            return Err(format!("objects: every entry needs a path ({SHAPE})"));
        };
        let path =
            SecretPath::parse(&raw_path).map_err(|e| format!("objects: path {raw_path:?}: {e}"))?;
        let file = string("objects", &entries, "file")?.unwrap_or_else(|| {
            path.as_str()
                .rsplit('/')
                .next()
                .unwrap_or(path.as_str())
                .to_owned()
        });
        if !file_name_ok(&file) {
            return Err(format!(
                "objects: file {file:?}: a relative name, no element '..' or starting with '..'"
            ));
        }
        if !files.insert(file.clone()) {
            return Err(format!("objects: two secrets name the file {file:?}"));
        }
        out.push(Object { path, file });
    }
    Ok(out)
}

fn templates_from(templates: &str) -> Result<Vec<VolumeTemplate>, String> {
    const SHAPE: &str = "{file, content}";
    const BLOCK: &str = "content goes in a block scalar: `content: |`, the template on the \
                         lines below, indented (a plain value can't start with `{{`)";
    let entries = entries(
        "templates",
        templates,
        yaml::MAX_TEMPLATES_LEN,
        &["file", "content"],
        SHAPE,
    )
    .map_err(|e| {
        if e.contains("keys are strings") || e.contains("not YAML") {
            format!("{e}; {BLOCK}")
        } else {
            e
        }
    })?;
    let mut out: Vec<VolumeTemplate> = Vec::with_capacity(entries.len());
    for entries in entries {
        let Some(file) = string("templates", &entries, "file")? else {
            return Err(format!("templates: every entry needs a file ({SHAPE})"));
        };
        if !file_name_ok(&file) {
            return Err(format!(
                "templates: file {file:?}: a relative name, no element '..' or starting with '..'"
            ));
        }
        let content = match entries.iter().find(|(k, _)| k == "content").map(|(_, v)| v) {
            Some(Value::Str(content)) => content,
            None | Some(Value::Null) => {
                return Err(format!("templates: {file}: no content; {BLOCK}"));
            }
            Some(_) => return Err(format!("templates: {file}: {BLOCK}")),
        };
        let template = Template::parse(content).map_err(|e| format!("templates: {file}: {e}"))?;
        if out.iter().any(|t| t.file == file) {
            return Err(format!("templates: two name the file {file:?}"));
        }
        out.push(VolumeTemplate {
            digest: Sha256::digest(content.as_bytes()).into(),
            file,
            template,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(parameters: &[(&str, &str)]) -> MountRequest {
        let mut attributes: BTreeMap<String, String> = parameters
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        attributes.insert("secretProviderClass".to_owned(), "billing-api".to_owned());
        attributes.insert(POD_NAMESPACE.to_owned(), "billing".to_owned());
        attributes.insert(POD_NAME.to_owned(), "api-1".to_owned());
        attributes.entry(TOKENS.to_owned()).or_insert_with(|| {
            r#"{"ferritor":{"token":"t0k3n","expirationTimestamp":"2026-10-25T12:00:00Z"}}"#
                .to_owned()
        });
        MountRequest {
            attributes: serde_json::to_string(&attributes).unwrap(),
            secrets: String::new(),
            target_path: "/var/lib/kubelet/pods/u/volumes/x".to_owned(),
            permission: "420".to_owned(),
            current_object_version: Vec::new(),
        }
    }

    #[test]
    fn a_prefix_volume_parses_with_the_drivers_permission() {
        let (volume, expires) = parse(&request(&[("prefix", "billing/api")]), "ferritor").unwrap();
        assert_eq!(
            volume.source,
            Source::Prefix(SecretPath::parse("billing/api").unwrap())
        );
        assert_eq!(volume.mode, 0o644);
        assert_eq!(volume.on_revoked, OnRevoked::Keep);
        assert_eq!(volume.pod, "billing/api-1");
        assert_eq!(*volume.token, "t0k3n");
        assert_eq!(
            expires.map(OffsetDateTime::unix_timestamp),
            Some(1_792_929_600)
        );
    }

    #[test]
    fn objects_name_their_files() {
        let objects = r#"[{"path": "billing/api/db-password"},
                         {"path": "billing/shared/redis-password", "file": "redis"}]"#;
        let (volume, _) = parse(
            &request(&[
                ("objects", objects),
                ("onRevoked", "remove"),
                ("filePermission", "0440"),
            ]),
            "ferritor",
        )
        .unwrap();
        let Source::Objects(objects) = volume.source else {
            panic!("objects")
        };
        let files: Vec<&str> = objects.iter().map(|o| o.file.as_str()).collect();
        assert_eq!(files, ["db-password", "redis"]);
        assert_eq!(volume.mode, 0o440);
        assert_eq!(volume.on_revoked, OnRevoked::Remove);
    }

    #[test]
    fn files_below_a_prefix_keep_their_subdirectories() {
        let prefix = SecretPath::parse("billing/api").unwrap();
        let file = |path: &str| file_below(&prefix, &SecretPath::parse(path).unwrap());
        assert_eq!(file("billing/api/db").as_deref(), Some("db"));
        assert_eq!(file("billing/api/tls/cert").as_deref(), Some("tls/cert"));
        // The driver's own names start with "..".
        assert_eq!(file("billing/api/..data"), None);
        assert_eq!(file("billing/apix/db"), None);
    }

    #[test]
    fn mistakes_are_refused_saying_what() {
        let two = r#"[{"path": "a/x/db"}, {"path": "a/y/db"}]"#;
        for (parameters, says) in [
            (vec![], "nothing to mount"),
            (vec![("objects", "- path: a/b\n  file: 0440")], "quote it"),
            (vec![("objects", "- path: a/b\n  mode: x")], "unknown key"),
            (vec![("objects", "- file: x")], "needs a path"),
            (vec![("objects", "path: a/b")], "a list of"),
            (vec![("prefix", "a"), ("objects", "[]")], "not both"),
            (vec![("objects", two)], "two secrets name the file"),
            (vec![("objects", "[]")], "objects is empty"),
            (vec![("objects", "[{\"path\": 3}]")], "quote it"),
            (
                vec![("objects", r#"[{"path": "a/b", "file": "../x"}]"#)],
                "relative name",
            ),
            (vec![("prefix", "a//b")], "prefix"),
            (
                vec![("prefix", "a"), ("onRevoked", "drop")],
                "keep or remove",
            ),
            (vec![("prefix", "a"), ("filePermission", "rw")], "octal"),
            (vec![("prefix", "a"), ("prefx", "a")], "unknown parameter"),
            (
                vec![("prefix", "a"), (TOKENS, "{}")],
                "no token with audience",
            ),
        ] {
            let error = parse(&request(&parameters), "ferritor").err().unwrap();
            assert!(error.contains(says), "{parameters:?} => {error}");
        }
        let mut no_tokens = request(&[("prefix", "a")]);
        no_tokens.attributes = r#"{"prefix": "a"}"#.to_owned();
        assert!(
            parse(&no_tokens, "ferritor")
                .err()
                .unwrap()
                .contains("tokenRequests")
        );
    }

    /// Every JSON `objects` list the docs and e2e/cluster.sh used before
    /// YAML parses as it did, beside its YAML spelling (`"file": null`
    /// included: no file).
    #[test]
    fn json_objects_parse_as_before() {
        for (json, yaml) in [
            (
                r#"[{"path": "billing/api/db-password"},
                    {"path": "billing/shared/redis-password", "file": "redis-password"}]"#,
                "- path: billing/api/db-password\n\
                 - path: billing/shared/redis-password\n  file: redis-password\n",
            ),
            (
                r#"[{"path": "billing/api/db-password"}, {"path": "billing/shared/redis-password", "file": "redis"}]"#,
                "- {path: billing/api/db-password}\n- {path: billing/shared/redis-password, file: redis}",
            ),
            (
                r#"[{"path": "billing/secret/x"}]"#,
                "- path: billing/secret/x",
            ),
            (
                r#"[{"path": "a/b", "file": null}]"#,
                "- path: a/b\n  file:\n",
            ),
        ] {
            let from_json = objects_from(json).unwrap();
            assert_eq!(from_json, objects_from(yaml).unwrap(), "{json}");
            assert!(from_json.iter().all(|o| !o.file.is_empty()));
        }
    }

    #[test]
    fn templates_parse_with_their_files() {
        let (volume, _) = parse(
            &request(&[
                ("objects", "- path: a/db"),
                (
                    "templates",
                    "- file: conf/app.env\n  content: |\n    DB={{ secret a/db | dotenv }}\n",
                ),
            ]),
            "ferritor",
        )
        .unwrap();
        assert_eq!(volume.templates.len(), 1);
        assert_eq!(volume.templates[0].file, "conf/app.env");
        let paths: Vec<&str> = volume.templates[0]
            .template
            .latest_paths()
            .into_iter()
            .map(SecretPath::as_str)
            .collect();
        assert_eq!(paths, ["a/db"]);
        // Templates alone.
        let (volume, _) = parse(
            &request(&[("templates", "- file: x\n  content: \"static\"")]),
            "ferritor",
        )
        .unwrap();
        assert_eq!(volume.source, Source::Objects(Vec::new()));
    }

    #[test]
    fn template_mistakes_are_refused_saying_what() {
        for (parameters, says) in [
            (
                vec![("templates", "- file: x\n  content: {{ secret a/b | raw }}")],
                "block scalar",
            ),
            (vec![("templates", "- file: x")], "no content"),
            (vec![("templates", "- content: |\n    x\n")], "needs a file"),
            (
                vec![(
                    "templates",
                    "- file: x\n  content: |\n    {{ secret a/b }}\n",
                )],
                "x: line 1: no filter",
            ),
            (
                vec![("templates", "- file: x\n  content: \"\"\n  mode: \"0400\"")],
                "unknown key",
            ),
            (
                vec![("templates", "- file: ..x\n  content: \"\"")],
                "starting with '..'",
            ),
            (
                vec![(
                    "templates",
                    "- file: x\n  content: a\n- file: x\n  content: b",
                )],
                "two name the file",
            ),
            (
                vec![
                    ("objects", "- path: a/db\n  file: app.env"),
                    ("templates", "- file: app.env\n  content: x"),
                ],
                "two files named",
            ),
            (
                vec![
                    ("objects", "- path: a/db\n  file: conf"),
                    ("templates", "- file: conf/app.env\n  content: x"),
                ],
                "a file and a directory",
            ),
            (
                vec![
                    ("prefix", "a"),
                    (
                        "templates",
                        "- file: conf\n  content: x\n- file: conf/app.env\n  content: y",
                    ),
                ],
                "a file and a directory",
            ),
            (vec![("templates", "[]")], "templates is empty"),
        ] {
            let error = parse(&request(&parameters), "ferritor").err().unwrap();
            assert!(error.contains(says), "{parameters:?} => {error}");
        }
    }

    #[test]
    fn conflicts_are_the_same_name_or_a_directory_of_another() {
        assert_eq!(conflict(&["a", "b", "a"]), Some(("a", "a")));
        assert_eq!(conflict(&["x/y/z", "x/y"]), Some(("x/y", "x/y/z")));
        assert_eq!(conflict(&["x/y/z", "x"]), Some(("x", "x/y/z")));
        assert_eq!(conflict(&["a", "ab/c", "a.b", "b/a"]), None);
        assert_eq!(conflict(&[]), None);
        // Linear: a list as long as `objects` allows is answered at once.
        let names: Vec<String> = (0..70_000).map(|i| format!("d{i}/f")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(conflict(&names), None);
        // So is one name nested as deep as it allows.
        let deep = format!("{}z", "a/".repeat(500_000));
        assert_eq!(conflict(&[deep.as_str(), "b"]), None);
        assert_eq!(
            conflict(&[deep.as_str(), "a/a"]),
            Some(("a/a", deep.as_str()))
        );
    }
}
