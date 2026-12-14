//! Templates: several secrets rendered into one file (a config file, a
//! `.env`, a connection URL), for the agent and the CSI provider alike.
//!
//! The syntax is ours and small on purpose: literal text and
//! `{{ secret <path> | <filter> }}`, the path pinned to a version if need
//! be (`{{ secret <path> version=<n> | <filter> }}`), nothing else (no
//! loops, conditions,
//! includes or functions: a template engine is a large surface in a process
//! holding values). The path is unquoted (a [`SecretPath`] holds only ASCII
//! letters, digits, `.`, `_`, `-` and `/`), spaces and tabs inside the braces
//! are free, and a placeholder closes on its own line. A literal `{{` is
//! written `{{ "{{" }}`, the one quoted string; `}}` outside a placeholder is
//! plain text. Every mistake is found by [`Template::parse`], with its line:
//! never at render time.
//!
//! Every placeholder names its encoding ([`Filter`]), with no default: a
//! value with `&`, `#`, `"` or `\` silently breaks a file that pastes it
//! unencoded, so the template's author decides once. A value a filter can't
//! take fails the render ([`RenderError::Refused`]), and no error ever shows
//! a value.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use ferritor_core::path::{PathError, SecretPath};
use zeroize::Zeroizing;

/// The one keyword a placeholder starts with.
const KEYWORD: &str = "secret";

/// A literal `{{`, the one quoted string.
const ESCAPED_OPEN: &str = "\"{{\"";

/// How a value is written into the rendered file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Filter {
    /// The bytes as they are, newlines included (a PEM certificate or key
    /// inside a config file); refuses only NUL. The author vouches for the
    /// context.
    Raw,
    /// As `raw`, one line only: refuses a newline or carriage return too.
    Line,
    /// A double-quoted value in dotenvy's dialect: `"`, `\` and `$`
    /// escaped with `\`, a newline written `\n`. Refuses a carriage return
    /// (the dialect has no way to write one).
    Dotenv,
    /// A POSIX single-quoted word, `'` written `'\''`: read the same by
    /// every POSIX shell.
    Shell,
    /// Percent-encoded outside RFC 3986's unreserved characters
    /// (`A-Z a-z 0-9 - . _ ~`), hex in upper case.
    Url,
    /// A JSON string, quotes included.
    Json,
    /// Standard base64, padded.
    Base64,
}

impl Filter {
    pub const ALL: [Filter; 7] = [
        Filter::Raw,
        Filter::Line,
        Filter::Dotenv,
        Filter::Shell,
        Filter::Url,
        Filter::Json,
        Filter::Base64,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Filter::Raw => "raw",
            Filter::Line => "line",
            Filter::Dotenv => "dotenv",
            Filter::Shell => "shell",
            Filter::Url => "url",
            Filter::Json => "json",
            Filter::Base64 => "base64",
        }
    }

    /// Exactly how long `value` is once encoded, if this filter takes it:
    /// what a render reserves, once, so a value is never moved around (each
    /// move would leave a copy behind that [`Zeroizing`] can't wipe).
    pub fn encoded_len(self, value: &[u8]) -> Result<usize, Refusal> {
        self.check(value)?;
        let count = |bytes: &[u8]| value.iter().filter(|b| bytes.contains(b)).count();
        Ok(match self {
            Filter::Raw | Filter::Line => value.len(),
            // `\` before each of `"`, `\`, `$` and the newline (`\n`).
            Filter::Dotenv => value.len() + count(b"\"\\$\n") + 2,
            // `'\''` for each `'`.
            Filter::Shell => value.len() + 3 * count(b"'") + 2,
            Filter::Url => value
                .iter()
                .map(|b| if is_unreserved(*b) { 1 } else { 3 })
                .sum(),
            // serde_json's escapes: two characters for `"`, `\` and the
            // controls with a short form, `\u00XX` for the other controls.
            Filter::Json => {
                value
                    .iter()
                    .map(|b| match b {
                        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
                        0..=0x1f => 6,
                        _ => 1,
                    })
                    .sum::<usize>()
                    + 2
            }
            Filter::Base64 => value.len().div_ceil(3) * 4,
        })
    }

    /// Whether this filter takes `value`: every refusal is decided here,
    /// before anything is written or reserved.
    pub fn check(self, value: &[u8]) -> Result<(), Refusal> {
        match self {
            Filter::Raw => refuse(value, b"\0"),
            Filter::Line => refuse(value, b"\0\n\r"),
            Filter::Dotenv => text(value).and_then(|_| refuse(value, b"\0\r")),
            Filter::Shell => text(value).and_then(|_| refuse(value, b"\0")),
            Filter::Json => text(value).map(|_| ()),
            Filter::Url | Filter::Base64 => Ok(()),
        }
    }

    /// Appends `value`, encoded, to `out`: everything or, refused
    /// ([`Filter::check`]), nothing.
    pub fn encode(self, value: &[u8], out: &mut Vec<u8>) -> Result<(), Refusal> {
        self.check(value)?;
        match self {
            Filter::Raw | Filter::Line => out.extend_from_slice(value),
            Filter::Dotenv => {
                out.push(b'"');
                for &byte in value {
                    match byte {
                        b'"' | b'\\' | b'$' => out.extend_from_slice(&[b'\\', byte]),
                        b'\n' => out.extend_from_slice(b"\\n"),
                        _ => out.push(byte),
                    }
                }
                out.push(b'"');
            }
            Filter::Shell => {
                out.push(b'\'');
                for &byte in value {
                    if byte == b'\'' {
                        out.extend_from_slice(b"'\\''");
                    } else {
                        out.push(byte);
                    }
                }
                out.push(b'\'');
            }
            Filter::Url => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                for &byte in value {
                    if is_unreserved(byte) {
                        out.push(byte);
                    } else {
                        out.extend_from_slice(&[
                            b'%',
                            HEX[usize::from(byte >> 4)],
                            HEX[usize::from(byte & 0xf)],
                        ]);
                    }
                }
            }
            Filter::Json => {
                let start = out.len();
                // Writing checked text to a `Vec` can't fail; were it to,
                // nothing of it stays.
                if serde_json::to_writer(&mut *out, text(value)?).is_err() {
                    out.truncate(start);
                    return Err(Refusal::NotText);
                }
            }
            Filter::Base64 => {
                let start = out.len();
                out.resize(start + value.len().div_ceil(3) * 4, 0);
                // The space is exactly the encoded length, so this can't
                // fail; were it to, nothing of it stays.
                match base64::engine::general_purpose::STANDARD
                    .encode_slice(value, &mut out[start..])
                {
                    Ok(written) => out.truncate(start + written),
                    Err(_) => {
                        out.truncate(start);
                        return Err(Refusal::NotText);
                    }
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Filter {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Filter::ALL
            .into_iter()
            .find(|filter| filter.as_str() == name)
            .ok_or(())
    }
}

/// RFC 3986's unreserved characters, which `url` leaves as they are.
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

/// Why a filter refused a value. Never the value itself, nor where in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the value isn't UTF-8 text")]
    NotText,
    #[error("the value holds a NUL byte")]
    Nul,
    #[error("the value holds a newline")]
    Newline,
    #[error("the value holds a carriage return")]
    CarriageReturn,
}

/// Refuses a value holding any of `bytes`, naming the first of them in
/// `bytes`' order (never anything about where it is in the value).
fn refuse(value: &[u8], bytes: &[u8]) -> Result<(), Refusal> {
    match bytes.iter().find(|byte| value.contains(byte)) {
        None => Ok(()),
        Some(b'\0') => Err(Refusal::Nul),
        Some(b'\n') => Err(Refusal::Newline),
        Some(_) => Err(Refusal::CarriageReturn),
    }
}

fn text(value: &[u8]) -> Result<&str, Refusal> {
    std::str::from_utf8(value).map_err(|_| Refusal::NotText)
}

/// A template's mistake, with the line it's on (from 1). The caller names
/// the template.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {kind}")]
pub struct ParseError {
    pub line: usize,
    pub kind: ParseErrorKind,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseErrorKind {
    #[error(
        "`{{{{` isn't closed by `}}}}` on its line (a literal `{{{{` is written `{{{{ \"{{{{\" }}}}`)"
    )]
    Unclosed,
    #[error("an empty placeholder; expected `{{{{ secret <path> | <filter> }}}}`")]
    Empty,
    #[error("the only quoted string is `\"{{{{\"`, alone in its placeholder (a literal `{{{{`)")]
    Quoted,
    #[error("expected `secret`, found `{0}`")]
    NotSecret(String),
    #[error("`secret` needs a path")]
    MissingPath,
    #[error("invalid path: {0}")]
    Path(PathError),
    #[error("`{0}` after the path; expected `version=<n>` or `| <filter>`")]
    AfterPath(String),
    #[error("`{0}`: a version is a whole number from 1, written `version=<n>`")]
    Version(String),
    #[error("no filter; every placeholder names one: {names}", names = filter_names())]
    MissingFilter,
    #[error("unknown filter `{0}`; one of: {names}", names = filter_names())]
    UnknownFilter(String),
    #[error("one filter per placeholder; found `{0}` after it")]
    AfterFilter(String),
}

fn filter_names() -> String {
    Filter::ALL.map(Filter::as_str).join(", ")
}

/// A placeholder: whose value (the path's latest version, or the one it's
/// pinned to), encoded how, and the line it's on (for a render's error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placeholder {
    pub path: SecretPath,
    /// Pinned to this version (never refreshed), if given.
    pub version: Option<u32>,
    pub filter: Filter,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Literal(String),
    Secret(Placeholder),
}

/// A parsed template: literals and placeholders, in order, two literals
/// never side by side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
}

/// A render that couldn't finish: nothing of it is kept.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    #[error("no value for `{path}` (line {line})")]
    Missing { path: SecretPath, line: usize },
    #[error("`{path}` can't be written with `{filter}` (line {line}): {refusal}")]
    Refused {
        path: SecretPath,
        filter: Filter,
        line: usize,
        refusal: Refusal,
    },
    /// Rendered, it would be longer than the render may be: nothing was
    /// reserved.
    #[error("rendered, it would be longer than {max} bytes")]
    TooLarge { max: usize },
}

impl Template {
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = text;
        let mut line = 1;
        while let Some(open) = rest.find("{{") {
            let (before, after) = rest.split_at(open);
            literal.push_str(before);
            line += newlines(before);
            let after = &after[2..];
            let Some(close) = closing(after) else {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::Unclosed,
                });
            };
            match placeholder(&after[..close], line).map_err(|kind| ParseError { line, kind })? {
                None => literal.push_str("{{"),
                Some(placeholder) => {
                    if !literal.is_empty() {
                        parts.push(Part::Literal(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Secret(placeholder));
                }
            }
            rest = &after[close + 2..];
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self { parts })
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Every read the template needs, once each: a path at its latest
    /// version (`None`) or pinned to one. One path may be read both ways,
    /// or at several versions.
    pub fn inputs(&self) -> BTreeSet<(&SecretPath, Option<u32>)> {
        self.placeholders().map(|p| (&p.path, p.version)).collect()
    }

    /// The paths the template reads at their latest version, once each:
    /// what a listing or a watch covers (a pinned version never changes).
    pub fn latest_paths(&self) -> BTreeSet<&SecretPath> {
        self.placeholders()
            .filter(|p| p.version.is_none())
            .map(|p| &p.path)
            .collect()
    }

    fn placeholders(&self) -> impl Iterator<Item = &Placeholder> {
        self.parts.iter().filter_map(|part| match part {
            Part::Secret(placeholder) => Some(placeholder),
            Part::Literal(_) => None,
        })
    }

    /// The rendered bytes, each placeholder replaced by its input's value
    /// from `values` (by path and pinned version), encoded by its filter. All or nothing: a missing or
    /// refused value fails the whole render, found before anything is
    /// reserved; then one buffer of exactly the render's length, so a value
    /// is never moved (each move would leave a copy behind).
    pub fn render<'v>(
        &self,
        values: impl Fn(&SecretPath, Option<u32>) -> Option<&'v [u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, RenderError> {
        self.render_within(values, usize::MAX)
    }

    /// [`Template::render`], refused ([`RenderError::TooLarge`]) before
    /// anything is reserved if it would be longer than `max` bytes.
    pub fn render_within<'v>(
        &self,
        values: impl Fn(&SecretPath, Option<u32>) -> Option<&'v [u8]>,
        max: usize,
    ) -> Result<Zeroizing<Vec<u8>>, RenderError> {
        let mut found = Vec::new();
        let mut capacity = 0usize;
        for part in &self.parts {
            capacity = capacity.saturating_add(match part {
                Part::Literal(text) => text.len(),
                Part::Secret(placeholder) => {
                    let value =
                        values(&placeholder.path, placeholder.version).ok_or_else(|| {
                            RenderError::Missing {
                                path: placeholder.path.clone(),
                                line: placeholder.line,
                            }
                        })?;
                    let len = placeholder.filter.encoded_len(value).map_err(|refusal| {
                        RenderError::Refused {
                            path: placeholder.path.clone(),
                            filter: placeholder.filter,
                            line: placeholder.line,
                            refusal,
                        }
                    })?;
                    found.push(value);
                    len
                }
            });
            // Over already: the rest needn't be looked at.
            if capacity > max {
                return Err(RenderError::TooLarge { max });
            }
        }
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        let mut found = found.into_iter();
        for part in &self.parts {
            match part {
                Part::Literal(text) => out.extend_from_slice(text.as_bytes()),
                Part::Secret(placeholder) => {
                    let value = found.next().unwrap_or_default();
                    placeholder
                        .filter
                        .encode(value, &mut out)
                        .map_err(|refusal| RenderError::Refused {
                            path: placeholder.path.clone(),
                            filter: placeholder.filter,
                            line: placeholder.line,
                            refusal,
                        })?;
                }
            }
        }
        Ok(out)
    }
}

/// Line breaks in `text`: `\n`, `\r\n` and a bare `\r` count one each, as
/// an editor shows them (a placeholder ends at any of them).
fn newlines(text: &str) -> usize {
    let bytes = text.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'\n' || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n')))
        .count()
}

/// Where the placeholder starting `text` closes (its `}}`), found in one
/// pass; `None` if a line break or the end comes first.
fn closing(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\n' | b'\r' => return None,
            b'}' if bytes.get(i + 1) == Some(&b'}') => return Some(i),
            _ => {}
        }
    }
    None
}

fn is_space(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// What's between `{{` and `}}`: a placeholder, or `None` for the escaped
/// `{{`.
fn placeholder(inner: &str, line: usize) -> Result<Option<Placeholder>, ParseErrorKind> {
    let inner = inner.trim_matches(is_space);
    if inner == ESCAPED_OPEN {
        return Ok(None);
    }
    if inner.contains('"') {
        return Err(ParseErrorKind::Quoted);
    }
    if inner.is_empty() {
        return Err(ParseErrorKind::Empty);
    }
    let (reading, filter) = match inner.split_once('|') {
        Some((reading, filter)) => (reading, Some(filter)),
        None => (inner, None),
    };
    let mut words = reading.split(is_space).filter(|word| !word.is_empty());
    match words.next() {
        Some(KEYWORD) => {}
        Some(other) => return Err(ParseErrorKind::NotSecret(other.to_owned())),
        None => return Err(ParseErrorKind::NotSecret("|".to_owned())),
    }
    let path = words.next().ok_or(ParseErrorKind::MissingPath)?;
    let path = SecretPath::parse(path).map_err(ParseErrorKind::Path)?;
    let version = match words.next() {
        None => None,
        Some(word) => match word.strip_prefix("version=") {
            Some(number) => {
                Some(pinned(number).ok_or_else(|| ParseErrorKind::Version(word.to_owned()))?)
            }
            None if word.starts_with("version") => {
                return Err(ParseErrorKind::Version(word.to_owned()));
            }
            None => return Err(ParseErrorKind::AfterPath(word.to_owned())),
        },
    };
    if let Some(extra) = words.next() {
        return Err(ParseErrorKind::AfterPath(extra.to_owned()));
    }
    let filter = filter.ok_or(ParseErrorKind::MissingFilter)?;
    let mut words = filter.split(is_space).filter(|word| !word.is_empty());
    let name = words.next().ok_or(ParseErrorKind::MissingFilter)?;
    let filter = name
        .parse()
        .map_err(|()| ParseErrorKind::UnknownFilter(name.to_owned()))?;
    if let Some(extra) = words.next() {
        return Err(ParseErrorKind::AfterFilter(extra.to_owned()));
    }
    Ok(Some(Placeholder {
        path,
        version,
        filter,
        line,
    }))
}

/// A pinned version: digits only (no sign, no spaces), from 1, as the
/// server numbers them.
fn pinned(number: &str) -> Option<u32> {
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok().filter(|&version| version >= 1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn path(p: &str) -> SecretPath {
        SecretPath::parse(p).unwrap()
    }

    fn render(text: &str, values: &[(&str, &[u8])]) -> Result<Vec<u8>, RenderError> {
        let values: BTreeMap<SecretPath, &[u8]> =
            values.iter().map(|&(p, v)| (path(p), v)).collect();
        Template::parse(text)
            .unwrap()
            .render(|p, version| {
                assert_eq!(version, None, "{p}: pinned");
                values.get(p).copied()
            })
            .map(|out| out.to_vec())
    }

    fn encoded(filter: Filter, value: &[u8]) -> Result<String, Refusal> {
        let mut out = Vec::new();
        filter.encode(value, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn error(text: &str) -> ParseError {
        Template::parse(text).unwrap_err()
    }

    #[test]
    fn a_template_renders_its_placeholders_in_place() {
        let text = "DB_USER=app\nDB_PASSWORD={{ secret billing/app/db | dotenv }}\n\
                    URL=postgres://app:{{secret billing/app/db|url}}@db/app\n";
        let out = render(text, &[("billing/app/db", b"p@ss \"w$rd\"")]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "DB_USER=app\nDB_PASSWORD=\"p@ss \\\"w\\$rd\\\"\"\n\
             URL=postgres://app:p%40ss%20%22w%24rd%22@db/app\n"
        );
    }

    #[test]
    fn spaces_and_tabs_inside_the_braces_are_free() {
        for text in [
            "{{secret a|raw}}",
            "{{ secret a | raw }}",
            "{{\tsecret\ta\t|\traw\t}}",
            "{{   secret   a|   raw}}",
        ] {
            assert_eq!(render(text, &[("a", b"v")]).unwrap(), b"v", "{text}");
        }
    }

    #[test]
    fn text_without_placeholders_is_given_back() {
        for text in ["", "plain", "a } b }} c", "line\n\r\nnext}}", "{ {"] {
            let template = Template::parse(text).unwrap();
            assert!(template.inputs().is_empty());
            assert_eq!(*template.render(|_, _| None).unwrap(), text.as_bytes());
        }
    }

    #[test]
    fn a_literal_open_is_the_one_quoted_string() {
        assert_eq!(
            render("a {{ \"{{\" }} b {{\"{{\"}}}}", &[]).unwrap(),
            b"a {{ b {{}}"
        );
        // One literal, not three.
        assert_eq!(Template::parse("x{{\"{{\"}}y").unwrap().parts().len(), 1);
        for text in ["{{ \"}}\" }}", "{{ \"x\" }}", "{{ secret \"a\" | raw }}"] {
            assert_eq!(error(text).kind, ParseErrorKind::Quoted, "{text}");
        }
    }

    #[test]
    fn mistakes_are_found_at_parse_with_their_line() {
        let cases: Vec<(&str, usize, ParseErrorKind)> = vec![
            ("a\nb {{ secret a | raw\n}}", 2, ParseErrorKind::Unclosed),
            ("{{", 1, ParseErrorKind::Unclosed),
            ("\n\n{{ secret a | raw }\r}}", 3, ParseErrorKind::Unclosed),
            ("{{ }}", 1, ParseErrorKind::Empty),
            // Every line break counts once, a bare `\r` too.
            ("header\r{{ }}", 2, ParseErrorKind::Empty),
            ("a\r\n\r\n{{ }}", 3, ParseErrorKind::Empty),
            ("a\r\rb\n{{ }}", 4, ParseErrorKind::Empty),
            (
                "{{ value a | raw }}",
                1,
                ParseErrorKind::NotSecret("value".into()),
            ),
            ("{{ | raw }}", 1, ParseErrorKind::NotSecret("|".into())),
            ("{{ secret }}", 1, ParseErrorKind::MissingPath),
            ("{{ secret | raw }}", 1, ParseErrorKind::MissingPath),
            (
                "{{ secret a b | raw }}",
                1,
                ParseErrorKind::AfterPath("b".into()),
            ),
            ("{{ secret a }}", 1, ParseErrorKind::MissingFilter),
            ("{{ secret a | }}", 1, ParseErrorKind::MissingFilter),
            (
                "{{ secret a | env }}",
                1,
                ParseErrorKind::UnknownFilter("env".into()),
            ),
            (
                "{{ secret a | RAW }}",
                1,
                ParseErrorKind::UnknownFilter("RAW".into()),
            ),
            (
                "{{ secret a | raw | url }}",
                1,
                ParseErrorKind::AfterFilter("|".into()),
            ),
            (
                "{{ secret a | raw url }}",
                1,
                ParseErrorKind::AfterFilter("url".into()),
            ),
            (
                "ok {{ secret a | raw }}\n{{ secret a/../b | raw }}",
                2,
                ParseErrorKind::Path(PathError::ReservedSegment("..".into())),
            ),
            (
                "{{ secret /a | raw }}",
                1,
                ParseErrorKind::Path(PathError::EmptySegment),
            ),
        ];
        for (text, line, kind) in cases {
            assert_eq!(error(text), ParseError { line, kind }, "{text:?}");
        }
    }

    #[test]
    fn a_closing_brace_after_a_placeholder_is_text() {
        assert_eq!(
            render("{{ secret a | raw }}}", &[("a", b"v")]).unwrap(),
            b"v}"
        );
    }

    #[test]
    fn inputs_are_listed_once() {
        let template = Template::parse(
            "{{ secret b | raw }}{{ secret a | url }}{{ secret b | json }}\
             {{ secret b version=2 | raw }}{{ secret b  version=2 | url }}",
        )
        .unwrap();
        assert_eq!(
            template.inputs().into_iter().collect::<Vec<_>>(),
            [
                (&path("a"), None),
                (&path("b"), None),
                (&path("b"), Some(2))
            ]
        );
    }

    /// A pinned placeholder gets its own version's value, beside the
    /// latest of the same path.
    #[test]
    fn a_pinned_placeholder_renders_its_version() {
        let template =
            Template::parse("new={{ secret a | raw }} old={{ secret a version=3 | raw }}").unwrap();
        let out = template
            .render(|p, version| {
                assert_eq!(p, &path("a"));
                Some(match version {
                    None => b"four".as_slice(),
                    Some(3) => b"three".as_slice(),
                    Some(_) => b"other".as_slice(),
                })
            })
            .unwrap();
        assert_eq!(*out, b"new=four old=three");
        let missing = template
            .render(|_, version| version.is_none().then_some(b"four".as_slice()))
            .unwrap_err();
        assert_eq!(
            missing,
            RenderError::Missing {
                path: path("a"),
                line: 1
            }
        );
    }

    #[test]
    fn a_version_is_a_whole_number_from_one() {
        for word in [
            "version=0",
            "version=",
            "version=-1",
            "version=+3",
            "version=3x",
            "version=4294967296",
            "version",
            "versions=3",
        ] {
            assert_eq!(
                error(&format!("{{{{ secret a {word} | raw }}}}")).kind,
                ParseErrorKind::Version(word.to_owned()),
                "{word}"
            );
        }
        assert_eq!(
            error("{{ secret a version=3 version=4 | raw }}").kind,
            ParseErrorKind::AfterPath("version=4".to_owned())
        );
        assert_eq!(
            error("{{ secret a latest | raw }}").kind,
            ParseErrorKind::AfterPath("latest".to_owned())
        );
        let template = Template::parse("{{ secret a version=4294967295 | raw }}").unwrap();
        assert_eq!(
            template.inputs().into_iter().collect::<Vec<_>>(),
            [(&path("a"), Some(u32::MAX))]
        );
    }

    #[test]
    fn a_render_is_all_or_nothing_and_never_shows_a_value() {
        let text = "{{ secret a | raw }}\n{{ secret b | line }}";
        assert_eq!(
            render(text, &[("a", b"fine")]).unwrap_err(),
            RenderError::Missing {
                path: path("b"),
                line: 2
            }
        );
        let refused = render(text, &[("a", b"fine"), ("b", b"two\nlines")]).unwrap_err();
        assert_eq!(
            refused,
            RenderError::Refused {
                path: path("b"),
                filter: Filter::Line,
                line: 2,
                refusal: Refusal::Newline
            }
        );
        let message = refused.to_string();
        assert!(
            !message.contains("two") && !message.contains("fine"),
            "{message}"
        );
    }

    #[test]
    fn raw_and_line_write_the_bytes_as_they_are() {
        let pem = b"-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n";
        assert_eq!(encoded(Filter::Raw, pem).unwrap().as_bytes(), pem);
        assert_eq!(encoded(Filter::Raw, b"\0"), Err(Refusal::Nul));
        let mut out = Vec::new();
        Filter::Raw.encode(b"\xff\xfe", &mut out).unwrap();
        assert_eq!(out, b"\xff\xfe");
        assert_eq!(encoded(Filter::Line, b"a \"b\" $c").unwrap(), "a \"b\" $c");
        assert_eq!(encoded(Filter::Line, b"a\nb"), Err(Refusal::Newline));
        assert_eq!(encoded(Filter::Line, b"a\rb"), Err(Refusal::CarriageReturn));
        assert_eq!(encoded(Filter::Line, b"a\0b"), Err(Refusal::Nul));
        // By the rule's order, never the value's (found by the fuzzer).
        assert_eq!(encoded(Filter::Line, b"\x0b\n\0"), Err(Refusal::Nul));
        assert_eq!(encoded(Filter::Line, b"\r\n"), Err(Refusal::Newline));
    }

    #[test]
    fn a_refused_value_leaves_nothing_in_the_buffer() {
        let mut out = b"kept".to_vec();
        for filter in [Filter::Dotenv, Filter::Shell, Filter::Json] {
            assert_eq!(filter.encode(b"a\xff", &mut out), Err(Refusal::NotText));
        }
        assert_eq!(
            Filter::Line.encode(b"abc\n", &mut out),
            Err(Refusal::Newline)
        );
        assert_eq!(out, b"kept");
    }

    #[test]
    fn dotenv_is_read_back_by_dotenvy() {
        for value in [
            "",
            "plain",
            "with space",
            "q\"uote's",
            "back\\slash\\n",
            "$HOME ${HOME} $",
            "multi\nline\n",
            "`tick` #hash = x",
            "tab\there",
            "ünïcode ✓",
        ] {
            let line = format!(
                "KEY={}\n",
                encoded(Filter::Dotenv, value.as_bytes()).unwrap()
            );
            let read: Vec<(String, String)> = dotenvy::from_read_iter(line.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(read, [("KEY".to_owned(), value.to_owned())], "{line:?}");
        }
        assert_eq!(
            encoded(Filter::Dotenv, b"a\rb"),
            Err(Refusal::CarriageReturn)
        );
        assert_eq!(encoded(Filter::Dotenv, b"a\0b"), Err(Refusal::Nul));
        assert_eq!(encoded(Filter::Dotenv, b"\xff"), Err(Refusal::NotText));
    }

    #[cfg(unix)]
    #[test]
    fn shell_is_read_back_by_sh() {
        let values = [
            "",
            "plain",
            "it's",
            "''",
            "$(id) `id` $HOME \\ \" ; & | * ?",
            "multi\nline\n",
            "ünïcode",
        ];
        let mut script = String::new();
        for value in values {
            script.push_str("printf '%s\\0' ");
            script.push_str(&encoded(Filter::Shell, value.as_bytes()).unwrap());
            script.push('\n');
        }
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        assert!(output.status.success());
        let read: Vec<&[u8]> = output.stdout.split(|&b| b == 0).collect();
        assert_eq!(read.len(), values.len() + 1);
        for (value, read) in values.iter().zip(read) {
            assert_eq!(read, value.as_bytes());
        }
        assert_eq!(encoded(Filter::Shell, b"a\0b"), Err(Refusal::Nul));
        assert_eq!(encoded(Filter::Shell, b"\xff"), Err(Refusal::NotText));
    }

    #[test]
    fn url_json_and_base64() {
        assert_eq!(
            encoded(Filter::Url, b"aZ09-._~ /?#[]@!$&'()*+,;=%\xff").unwrap(),
            "aZ09-._~%20%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D%25%FF"
        );
        let value = "q\"\\\n\u{1}✓\0";
        let json = encoded(Filter::Json, value.as_bytes()).unwrap();
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), value);
        assert_eq!(encoded(Filter::Json, b"\xff"), Err(Refusal::NotText));
        for (value, expected) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
        ] {
            assert_eq!(encoded(Filter::Base64, value).unwrap(), expected);
        }
        assert_eq!(encoded(Filter::Base64, b"\0\xff\n").unwrap(), "AP8K");
    }

    #[test]
    fn a_value_takes_exactly_its_encoded_length() {
        let every_byte: Vec<u8> = (0..=255).collect();
        let values: [&[u8]; 7] = [
            &every_byte[1..],
            b"\x1f\x1f\x08\x0c\x7f",
            b"''''",
            b"\"\"\\$\n",
            b"\n\n",
            "ünï ✓".as_bytes(),
            b"\xff\xff",
        ];
        for value in values {
            for filter in Filter::ALL {
                match filter.encoded_len(value) {
                    Ok(len) => {
                        let mut out = Vec::with_capacity(len);
                        filter.encode(value, &mut out).unwrap();
                        assert_eq!(out.len(), len, "{filter}");
                        assert_eq!(out.capacity(), len, "{filter}: moved");
                    }
                    Err(refusal) => {
                        assert_eq!(filter.encode(value, &mut Vec::new()), Err(refusal));
                    }
                }
            }
        }
    }

    #[test]
    fn a_render_too_long_is_refused_before_anything_is_reserved() {
        let template = Template::parse("ab{{ secret a | json }}").unwrap();
        let value: &[u8] = b"\n";
        // `ab` and `"\n"`: 6 bytes.
        assert_eq!(
            *template.render_within(|_, _| Some(value), 6).unwrap(),
            *b"ab\"\\n\""
        );
        assert_eq!(
            template.render_within(|_, _| Some(value), 5).unwrap_err(),
            RenderError::TooLarge { max: 5 }
        );
    }

    #[test]
    fn filter_names_round_trip() {
        for filter in Filter::ALL {
            assert_eq!(filter.as_str().parse(), Ok(filter));
        }
    }
}
