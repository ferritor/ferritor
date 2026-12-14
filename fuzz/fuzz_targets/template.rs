//! The agent's and the CSI provider's templates: parsing never panics, text
//! without a placeholder comes back as it is, a template built from pieces
//! (pinned versions included) parses back into them, and every filter's output reads back as its input
//! (`dotenv` through dotenvy itself), accepted exactly by the documented
//! rules, at exactly the length reserved for it.
#![no_main]

use arbitrary::Arbitrary;
use base64::Engine as _;
use ferritor_agent::template::{Filter, Part, Placeholder, Refusal, RenderError, Template};
use ferritor_core::path::SecretPath;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Piece {
    Text(String),
    /// `{{ "{{" }}`.
    Open,
    Secret {
        path: String,
        /// Pinned to this version when it isn't 0.
        version: u32,
        filter: u8,
        /// Spaces or tabs at the placeholder's four free places.
        spacing: [u8; 4],
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    text: String,
    pieces: Vec<Piece>,
    value: Vec<u8>,
}

fn filter(n: u8) -> Filter {
    Filter::ALL[usize::from(n) % Filter::ALL.len()]
}

fn spacing(n: u8, at_least_one: bool) -> &'static str {
    match (n % 4, at_least_one) {
        (0, false) => "",
        (0 | 1, _) => " ",
        (2, _) => "\t",
        _ => " \t ",
    }
}

/// The rules, restated: which values each filter takes.
fn accepted(filter: Filter, value: &[u8]) -> Result<(), Refusal> {
    let text = std::str::from_utf8(value).is_ok();
    let has = |b: u8| value.contains(&b);
    let refuse = |checks: &[(bool, Refusal)]| match checks.iter().find(|(bad, _)| *bad) {
        Some((_, refusal)) => Err(*refusal),
        None => Ok(()),
    };
    match filter {
        Filter::Raw => refuse(&[(has(0), Refusal::Nul)]),
        Filter::Line => refuse(&[
            (has(0), Refusal::Nul),
            (has(b'\n'), Refusal::Newline),
            (has(b'\r'), Refusal::CarriageReturn),
        ]),
        Filter::Dotenv => refuse(&[
            (!text, Refusal::NotText),
            (has(0), Refusal::Nul),
            (has(b'\r'), Refusal::CarriageReturn),
        ]),
        Filter::Shell => refuse(&[(!text, Refusal::NotText), (has(0), Refusal::Nul)]),
        Filter::Json => refuse(&[(!text, Refusal::NotText)]),
        Filter::Url | Filter::Base64 => Ok(()),
    }
}

/// A POSIX single-quoted word read back: `'…'` runs, and `\'` between them.
fn read_shell(word: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = word;
    while let Some((&first, tail)) = rest.split_first() {
        match first {
            b'\'' => {
                let end = tail.iter().position(|&b| b == b'\'')?;
                out.extend_from_slice(&tail[..end]);
                rest = &tail[end + 1..];
            }
            b'\\' if tail.first() == Some(&b'\'') => {
                out.push(b'\'');
                rest = &tail[1..];
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Percent-decoding, where only unreserved characters may appear bare.
fn read_url(encoded: &[u8]) -> Option<Vec<u8>> {
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::new();
    let mut rest = encoded;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let [high, low, ..] = tail else { return None };
            let byte = (hex(*high)? << 4) | hex(*low)?;
            // Never an unreserved character encoded: one spelling only.
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                return None;
            }
            out.push(byte);
            rest = &tail[2..];
        } else if first.is_ascii_alphanumeric() || b"-._~".contains(&first) {
            out.push(first);
            rest = tail;
        } else {
            return None;
        }
    }
    Some(out)
}

fn read_back(filter: Filter, encoded: &[u8]) -> Option<Vec<u8>> {
    match filter {
        Filter::Raw | Filter::Line => Some(encoded.to_vec()),
        Filter::Dotenv => {
            let mut line = b"KEY=".to_vec();
            line.extend_from_slice(encoded);
            line.push(b'\n');
            let read: Vec<(String, String)> = dotenvy::from_read_iter(line.as_slice())
                .collect::<Result<_, _>>()
                .ok()?;
            match read.as_slice() {
                [(key, value)] if key == "KEY" => Some(value.as_bytes().to_vec()),
                _ => None,
            }
        }
        Filter::Shell => read_shell(encoded),
        Filter::Url => read_url(encoded),
        Filter::Json => serde_json::from_slice::<String>(encoded)
            .ok()
            .map(String::into_bytes),
        Filter::Base64 => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok(),
    }
}

fuzz_target!(|input: Input| {
    // Any text: no panic, and without a placeholder, itself.
    let parsed = Template::parse(&input.text);
    if !input.text.contains("{{") {
        let template = parsed.unwrap();
        assert!(template.inputs().is_empty());
        assert_eq!(
            *template.render(|_, _| None).unwrap(),
            *input.text.as_bytes()
        );
    }

    // Every filter on any value: accepted exactly by the rules, and read
    // back as the value; refused, nothing written.
    for filter in Filter::ALL {
        let mut out = b"kept".to_vec();
        let result = filter.encode(&input.value, &mut out);
        assert_eq!(result, accepted(filter, &input.value), "{filter}");
        assert_eq!(
            filter.encoded_len(&input.value).map(|len| len + 4),
            result.map(|()| out.len()),
            "{filter}: the length reserved isn't the length written"
        );
        if result.is_ok() {
            assert_eq!(
                read_back(filter, &out[4..]).as_deref(),
                Some(input.value.as_slice()),
                "{filter}: {:?}",
                String::from_utf8_lossy(&out[4..])
            );
        } else {
            assert_eq!(out, b"kept");
        }
    }

    // A template built from pieces parses back into exactly them (the
    // literals joined), renders as its literals and each placeholder's
    // filter applied to the value, or fails at the first refusal.
    let mut text = String::new();
    let mut parts = Vec::new();
    for piece in &input.pieces {
        match piece {
            // A `{` at the end would make the next piece's `{{` start one
            // character early: no longer a piece of its own.
            Piece::Text(t) if t.contains("{{") || t.ends_with('{') => continue,
            Piece::Text(t) => {
                text.push_str(t);
                push_literal(&mut parts, t);
            }
            Piece::Open => {
                text.push_str("{{ \"{{\" }}");
                push_literal(&mut parts, "{{");
            }
            Piece::Secret {
                path,
                version,
                filter: n,
                spacing: s,
            } => {
                let Ok(path) = SecretPath::parse(path) else {
                    continue;
                };
                let filter = filter(*n);
                let line = line_breaks(&text) + 1;
                let version = (*version != 0).then_some(*version);
                let pin = version.map_or(String::new(), |v| {
                    format!("{}version={v}", spacing(s[1] / 4, true))
                });
                text.push_str(&format!(
                    "{{{{{}secret{}{}{pin}{}|{}{filter}{}}}}}",
                    spacing(s[0], false),
                    spacing(s[1], true),
                    path.as_str(),
                    spacing(s[2], false),
                    spacing(s[3], false),
                    spacing(s[0] / 4, false),
                ));
                parts.push(Part::Secret(Placeholder {
                    path,
                    version,
                    filter,
                    line,
                }));
            }
        }
    }
    let template = Template::parse(&text).unwrap();
    assert_eq!(template.parts(), parts, "{text:?}");

    let mut expected = Ok(Vec::new());
    for part in &parts {
        let Ok(out) = &mut expected else { break };
        match part {
            Part::Literal(t) => out.extend_from_slice(t.as_bytes()),
            Part::Secret(p) => {
                if let Err(refusal) = p.filter.encode(&input.value, out) {
                    expected = Err(RenderError::Refused {
                        path: p.path.clone(),
                        filter: p.filter,
                        line: p.line,
                        refusal,
                    });
                }
            }
        }
    }
    let rendered = template.render(|_, _| Some(input.value.as_slice()));
    assert_eq!(rendered.map(|out| out.to_vec()), expected);

    // No value: the first placeholder is missing.
    let first = parts.iter().find_map(|part| match part {
        Part::Secret(p) => Some(RenderError::Missing {
            path: p.path.clone(),
            line: p.line,
        }),
        Part::Literal(_) => None,
    });
    match (template.render(|_, _| None), first) {
        (Ok(out), None) => assert_eq!(*out, *text_of(&parts)),
        (Err(error), Some(first)) => assert_eq!(error, first),
        (result, first) => panic!("{result:?}, expected {first:?}"),
    }
});

/// Appends literal text, joined to a literal before it.
fn push_literal(parts: &mut Vec<Part>, text: &str) {
    match parts.last_mut() {
        Some(Part::Literal(literal)) => literal.push_str(text),
        _ if text.is_empty() => {}
        _ => parts.push(Part::Literal(text.to_owned())),
    }
}

/// The literals of a template without placeholders.
fn text_of(parts: &[Part]) -> Vec<u8> {
    parts
        .iter()
        .flat_map(|part| match part {
            Part::Literal(t) => t.as_bytes().to_vec(),
            Part::Secret(_) => Vec::new(),
        })
        .collect()
}

/// Line breaks as an editor shows them: `\r\n` one, a bare `\r` or `\n` one.
fn line_breaks(text: &str) -> usize {
    text.replace("\r\n", "\n").matches(['\n', '\r']).count()
}
