//! The `SecretProviderClass` parameters that hold lists (`objects`,
//! `templates`): YAML, read strictly from the parser's events, never its
//! loader (which has already turned `0440` into a number and `yes` into a
//! boolean by the time it answers). YAML 1.2 is a superset of JSON, so the
//! JSON lists these parameters took before parse to the same thing.
//!
//! Strict means:
//! - a value is a string (quoted, a block, or a plain scalar YAML 1.2 can
//!   only read as a string), a list, a mapping, or null; a plain scalar
//!   that reads as a number or a boolean is refused (quote it);
//! - anchors, aliases and tags are refused (no alias expansion: a few
//!   bytes can't become gigabytes), and so is a second document;
//! - mapping keys are strings, each once;
//! - nesting is shallow ([`MAX_DEPTH`]), and the text is checked against
//!   its size limit before parsing (the caller's: [`MAX_TEMPLATES_LEN`],
//!   [`MAX_OBJECTS_LEN`]).

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

/// The most `templates` may hold, checked before it's parsed.
pub const MAX_TEMPLATES_LEN: usize = 64 * 1024;
/// The most `objects` may hold: far more than any list a volume can be
/// read for, and than the JSON lists it took before YAML.
pub const MAX_OBJECTS_LEN: usize = 1024 * 1024;
/// The deepest nesting a list parameter may have (a list of mappings of
/// strings needs 2).
pub const MAX_DEPTH: usize = 4;

/// A parsed value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Str(String),
    List(Vec<Value>),
    /// In the order written, each key once.
    Map(Vec<(String, Value)>),
}

/// Parses `text`, one YAML document of at most `max` bytes.
pub fn parse(text: &str, max: usize) -> Result<Value, String> {
    if text.len() > max {
        return Err(format!("longer than {max} bytes"));
    }
    let mut events = Events {
        parser: Parser::new_from_str(text),
    };
    events.expect_start()?;
    let first = events.next()?;
    let value = events.node(first, 0)?;
    events.expect_end()?;
    Ok(value)
}

struct Events<'a> {
    parser: Parser<std::str::Chars<'a>>,
}

impl Events<'_> {
    fn next(&mut self) -> Result<Event, String> {
        self.parser
            .next_token()
            .map(|(event, _)| event)
            .map_err(|e| format!("not YAML: {e}"))
    }

    fn expect_start(&mut self) -> Result<(), String> {
        match (self.next()?, self.next()?) {
            (Event::StreamStart, Event::DocumentStart) => Ok(()),
            (Event::StreamStart, Event::StreamEnd) => Err("empty".to_owned()),
            _ => Err("not one YAML document".to_owned()),
        }
    }

    fn expect_end(&mut self) -> Result<(), String> {
        match (self.next()?, self.next()?) {
            (Event::DocumentEnd, Event::StreamEnd) => Ok(()),
            _ => Err("more than one YAML document".to_owned()),
        }
    }

    fn node(&mut self, event: Event, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(format!("nested deeper than {MAX_DEPTH}"));
        }
        match event {
            Event::Alias(_) => Err("aliases (*name) are refused".to_owned()),
            Event::Scalar(_, _, anchor, _)
            | Event::SequenceStart(anchor, _)
            | Event::MappingStart(anchor, _)
                if anchor != 0 =>
            {
                Err("anchors (&name) are refused".to_owned())
            }
            Event::Scalar(_, _, _, Some(_))
            | Event::SequenceStart(_, Some(_))
            | Event::MappingStart(_, Some(_)) => Err("tags (!name) are refused".to_owned()),
            Event::Scalar(text, style, ..) => scalar(text, style),
            Event::SequenceStart(..) => {
                let mut items = Vec::new();
                loop {
                    match self.next()? {
                        Event::SequenceEnd => return Ok(Value::List(items)),
                        event => items.push(self.node(event, depth + 1)?),
                    }
                }
            }
            Event::MappingStart(..) => {
                let mut entries: Vec<(String, Value)> = Vec::new();
                let mut keys = std::collections::HashSet::new();
                loop {
                    let key = match self.next()? {
                        Event::MappingEnd => return Ok(Value::Map(entries)),
                        event => match self.node(event, depth + 1)? {
                            Value::Str(key) => key,
                            _ => return Err("a mapping's keys are strings".to_owned()),
                        },
                    };
                    if !keys.insert(key.clone()) {
                        return Err(format!("{key:?} twice in one mapping"));
                    }
                    let event = self.next()?;
                    entries.push((key, self.node(event, depth + 1)?));
                }
            }
            _ => Err("not one YAML document".to_owned()),
        }
    }
}

/// A scalar: a string, or null; a plain one YAML 1.2 reads as anything
/// else (a number, a boolean) is refused rather than guessed at.
fn scalar(text: String, style: TScalarStyle) -> Result<Value, String> {
    if style != TScalarStyle::Plain {
        return Ok(Value::Str(text));
    }
    if matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL") {
        return Ok(Value::Null);
    }
    if is_bool(&text) || is_number(&text) {
        return Err(format!(
            "{text} reads as a number or a boolean in YAML: quote it (\"{text}\") for a string"
        ));
    }
    Ok(Value::Str(text))
}

fn is_bool(text: &str) -> bool {
    matches!(text, "true" | "True" | "TRUE" | "false" | "False" | "FALSE")
}

/// YAML 1.2's core schema: an integer (decimal, `0o` octal, `0x` hex) or a
/// float (`.inf`, `.nan` included).
fn is_number(text: &str) -> bool {
    let digits = |s: &str, radix: u32| !s.is_empty() && s.chars().all(|c| c.is_digit(radix));
    if let Some(octal) = text.strip_prefix("0o") {
        return digits(octal, 8);
    }
    if let Some(hex) = text.strip_prefix("0x") {
        return digits(hex, 16);
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") || matches!(text, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((whole, fraction)) => {
            (digits(whole, 10) && fraction.chars().all(|c| c.is_ascii_digit()))
                || (whole.is_empty() && digits(fraction, 10))
        }
        None => digits(mantissa, 10),
    };
    let exponent_ok = exponent.is_none_or(|e| digits(e.strip_prefix(['-', '+']).unwrap_or(e), 10));
    mantissa_ok && exponent_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(text: &str) -> Result<Value, String> {
        parse(text, MAX_OBJECTS_LEN)
    }

    fn s(text: &str) -> Value {
        Value::Str(text.to_owned())
    }

    #[test]
    fn json_and_yaml_read_alike() {
        let json = parse_all(r#"[{"path": "a/b", "file": "x"}, {"path": "a/c", "file": null}]"#);
        let yaml = parse_all("- path: a/b\n  file: x\n- path: a/c\n  file: null\n");
        let expected = Value::List(vec![
            Value::Map(vec![("path".into(), s("a/b")), ("file".into(), s("x"))]),
            Value::Map(vec![
                ("path".into(), s("a/c")),
                ("file".into(), Value::Null),
            ]),
        ]);
        assert_eq!(json.unwrap(), expected);
        assert_eq!(yaml.unwrap(), expected);
    }

    /// From the fuzzer (its oracle was wrong): empty keys, nested.
    #[test]
    fn empty_keys_are_keys() {
        assert_eq!(
            parse_all(r#"{"":{"":null}}"#).unwrap(),
            Value::Map(vec![(
                String::new(),
                Value::Map(vec![(String::new(), Value::Null)])
            )])
        );
    }

    #[test]
    fn a_block_scalar_keeps_its_lines() {
        let value = parse_all(
            "- file: app.env\n  content: |\n    A={{ secret a/b | raw }}\n    B=\"x\" # y\n",
        )
        .unwrap();
        assert_eq!(
            value,
            Value::List(vec![Value::Map(vec![
                ("file".into(), s("app.env")),
                (
                    "content".into(),
                    s("A={{ secret a/b | raw }}\nB=\"x\" # y\n")
                ),
            ])])
        );
    }

    #[test]
    fn plain_scalars_that_arent_strings_are_refused() {
        for text in [
            "0440", "1", "-2", "+3", "0o17", "0x1F", "1.5", ".5", "1e3", "-1.5E-3", ".inf",
            "-.Inf", ".nan", "true", "False", "TRUE",
        ] {
            let error = parse_all(&format!("file: {text}")).unwrap_err();
            assert!(error.contains("quote it"), "{text}: {error}");
            assert_eq!(
                parse_all(&format!("file: \"{text}\"")).unwrap(),
                Value::Map(vec![("file".into(), s(text))]),
            );
        }
        // Strings in YAML 1.2 (1.1 read some of them otherwise).
        for text in [
            "yes", "no", "on", "0o8", "0x", "1.2.3", "1e", "app.env", "e3",
        ] {
            assert_eq!(
                parse_all(&format!("file: {text}")).unwrap(),
                Value::Map(vec![("file".into(), s(text))]),
                "{text}"
            );
        }
        for text in ["", "~", "null", "Null", "NULL"] {
            assert_eq!(
                parse_all(&format!("file: {text}")).unwrap(),
                Value::Map(vec![("file".into(), Value::Null)]),
                "{text:?}"
            );
        }
    }

    #[test]
    fn anchors_aliases_tags_and_more_are_refused() {
        for (text, says) in [
            ("- &a x\n- *a", "anchors"),
            ("a: &x [1]\nb: *x", "anchors"),
            ("- !!str x", "tags"),
            ("- !secret x", "tags"),
            ("a: x\na: y", "twice"),
            ("? [a]\n: x", "keys are strings"),
            ("- a\n---\n- b", "more than one"),
            ("", "empty"),
            ("[[[[[[x]]]]]]", "nested deeper"),
            ("content: {{ secret a/b | raw }}", "keys are strings"),
            ("- [", "not YAML"),
        ] {
            let error = parse_all(text).unwrap_err();
            assert!(error.contains(says), "{text:?}: {error}");
        }
        assert!(
            parse(&"x".repeat(MAX_TEMPLATES_LEN + 1), MAX_TEMPLATES_LEN)
                .unwrap_err()
                .contains("longer than")
        );
    }
}
