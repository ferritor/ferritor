//! The CSI provider's list parameters (`objects`, `templates`), YAML read
//! from the parser's events: any text parses or is refused without a
//! panic; any JSON within the limits (the lists these parameters took
//! before YAML) parses to the same value; nothing deeper than the limit,
//! or longer, is accepted.
#![no_main]

use arbitrary::Arbitrary;
use ferritor_agent::csi::yaml::{self, MAX_DEPTH, MAX_OBJECTS_LEN, MAX_TEMPLATES_LEN, Value};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Node {
    Null,
    Str(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    node: Node,
}

/// The node as JSON, and as the value it should parse to (`None`: deeper
/// than the limit).
fn build(node: &Node, depth: usize) -> Option<(serde_json::Value, Value)> {
    if depth > MAX_DEPTH {
        return None;
    }
    Some(match node {
        Node::Null => (serde_json::Value::Null, Value::Null),
        Node::Str(s) => (serde_json::Value::String(s.clone()), Value::Str(s.clone())),
        Node::List(items) => {
            let (json, values) = items
                .iter()
                .map(|item| build(item, depth + 1))
                .collect::<Option<(Vec<_>, Vec<_>)>>()?;
            (serde_json::Value::Array(json), Value::List(values))
        }
        Node::Map(entries) => {
            let mut json = serde_json::Map::new();
            let mut values: Vec<(String, Value)> = Vec::new();
            for (key, item) in entries {
                // Keys are a mapping's level, items one deeper.
                if depth + 1 > MAX_DEPTH || values.iter().any(|(k, _)| k == key) {
                    continue;
                }
                let (j, v) = build(item, depth + 1)?;
                json.insert(key.clone(), j);
                values.push((key.clone(), v));
            }
            // serde_json's map is sorted: so is the value.
            values.sort_by(|a, b| a.0.cmp(&b.0));
            (serde_json::Value::Object(json), Value::Map(values))
        }
    })
}

/// The deepest level in `value`, from `depth` (a mapping's keys and items
/// one level below it, as the parser counts).
fn deepest(value: &serde_json::Value, depth: usize) -> usize {
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| deepest(item, depth + 1))
            .max()
            .unwrap_or(depth),
        serde_json::Value::Object(entries) => entries
            .values()
            .map(|item| deepest(item, depth + 1))
            .max()
            .unwrap_or(depth),
        _ => depth,
    }
}

/// The node as JSON, however deep.
fn unbounded(node: &Node) -> serde_json::Value {
    match node {
        Node::Null => serde_json::Value::Null,
        Node::Str(s) => serde_json::Value::String(s.clone()),
        Node::List(items) => serde_json::Value::Array(items.iter().map(unbounded).collect()),
        Node::Map(entries) => serde_json::Value::Object(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), unbounded(item)))
                .collect(),
        ),
    }
}

fuzz_target!(|input: Input| {
    // Any text: a value or a refusal, never a panic; never past the limit.
    for max in [MAX_TEMPLATES_LEN, MAX_OBJECTS_LEN] {
        if yaml::parse(&input.text, max).is_ok() {
            assert!(input.text.len() <= max);
        }
    }

    let Some((json, value)) = build(&input.node, 0) else {
        // Nested past the limit (as written: JSON keeps one of a key
        // given twice): refused, whatever its size.
        let json = unbounded(&input.node);
        if deepest(&json, 0) > MAX_DEPTH {
            let text = serde_json::to_string(&json).unwrap();
            assert!(yaml::parse(&text, MAX_OBJECTS_LEN).is_err(), "{text}");
        }
        return;
    };
    let text = serde_json::to_string(&json).unwrap();
    if text.len() > MAX_TEMPLATES_LEN {
        assert!(yaml::parse(&text, MAX_TEMPLATES_LEN).is_err());
    } else {
        assert_eq!(
            yaml::parse(&text, MAX_TEMPLATES_LEN),
            Ok(value.clone()),
            "{text}"
        );
    }
    if text.len() <= MAX_OBJECTS_LEN {
        assert_eq!(yaml::parse(&text, MAX_OBJECTS_LEN), Ok(value), "{text}");
    }
});
