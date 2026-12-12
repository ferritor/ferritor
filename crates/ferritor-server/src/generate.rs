//! Generated secrets: values ferritor makes up itself, from a profile in
//! the config (`[[generate_profile]]`), stored as ordinary versions
//! (`ferritor generate`). Nothing rotates them on its own: that's for
//! dynamic secrets, which also change the value where it's checked.
//!
//! A profile is a length and a list of character sets, each with its own
//! minimum, or a number of random bytes and the encoding they're written
//! in (`hex`, `base64`, `base64url`), for keys an application decodes.
//! Profiles live in `ferritor.toml` alone, and are checked whole at load,
//! so a bad profile fails at startup (or its SIGHUP reload), not at a
//! generate later.
//!
//! Bytes are `getrandom`'s as they come, every value equally likely, then
//! encoded; nothing is drawn again.
//!
//! Values are uniform among those meeting the rules: every character is
//! drawn uniformly from the union of the sets (each character once, however
//! many sets hold it), by rejection sampling over `getrandom`'s bytes, and a
//! value missing a minimum is drawn again whole, up to [`MAX_DRAWS`] times.
//! Never "place the required characters, fill, shuffle", which is biased.
//! A profile's `first`, if given, is the set the first character is drawn
//! from instead (uniformly too); the rest are drawn from the alphabet.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The profile used when a generate names none; a profile of this name in
/// the config replaces the built-in one.
pub const DEFAULT_PROFILE: &str = "default";
/// The longest value a character profile may make.
pub const MAX_LENGTH: u32 = 100;
/// The most random bytes a bytes profile may make (before encoding).
pub const MAX_BYTES: u32 = 256;
/// The fewest bits a profile's values may carry (`length × log2(alphabet)`,
/// or `bytes × 8`).
pub const MIN_BITS: f64 = 80.0;
/// The most character sets in one profile.
pub const MAX_CHARSETS: usize = 16;
/// The most whole values drawn for one generated value before giving up.
pub const MAX_DRAWS: u32 = 10_000;
/// The longest profile name.
pub const MAX_NAME_LEN: usize = 63;

/// How many values the load check draws, and the fewest of them that must
/// meet the minimums: a profile whose values meet them less than one time
/// in a hundred is refused, so a generate never runs out of draws (at one
/// in a hundred, [`MAX_DRAWS`] fail together about once in e^100).
const LOAD_SAMPLE: u32 = 10_000;
const LOAD_MIN_MET: u32 = LOAD_SAMPLE / 100;

/// `[[generate_profile]]` as written in `ferritor.toml`: characters
/// (`length`, `charsets`, `first`) or bytes (`bytes`, `encoding`), never
/// both.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileSettings {
    pub name: String,
    #[serde(default)]
    pub length: Option<u32>,
    #[serde(default)]
    pub charsets: Vec<CharsetSettings>,
    /// The characters the first one is drawn from (every one also in a
    /// charset); unset, from the whole alphabet.
    #[serde(default)]
    pub first: Option<String>,
    /// How many random bytes, written in `encoding`.
    #[serde(default)]
    pub bytes: Option<u32>,
    /// `hex`, `base64` or `base64url` ([`Encoding::NAMES`]), read as a
    /// string and checked by [`Profile::new`], so a wrong name gets a
    /// message saying which ones there are.
    #[serde(default)]
    pub encoding: Option<String>,
}

/// How a bytes profile writes its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Two lowercase hex digits a byte.
    Hex,
    /// RFC 4648's base64, padded with `=`.
    Base64,
    /// RFC 4648's URL-safe base64 (`-` and `_`), unpadded.
    Base64Url,
}

impl Encoding {
    /// Every encoding, by the name a profile gives it.
    pub const NAMES: [(&str, Self); 3] = [
        ("hex", Self::Hex),
        ("base64", Self::Base64),
        ("base64url", Self::Base64Url),
    ];

    /// The encoding named `name`, exactly (no other case).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, encoding)| *encoding)
    }

    pub fn name(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|(_, e)| *e == self)
            .map_or("", |(n, _)| n)
    }

    /// The names, for a message: `"hex", "base64" or "base64url"`.
    fn listed() -> String {
        let names: Vec<String> = Self::NAMES.iter().map(|(n, _)| format!("{n:?}")).collect();
        match names.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
            _ => names.concat(),
        }
    }

    fn encode(self, raw: &[u8]) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Hex => {
                let digit = |n: u8| if n < 10 { b'0' + n } else { b'a' + n - 10 };
                let mut out = Zeroizing::new(Vec::with_capacity(raw.len() * 2));
                for b in raw {
                    out.push(digit(b >> 4));
                    out.push(digit(b & 0x0f));
                }
                out
            }
            // `encode` sizes its buffer exactly, and `into_bytes` moves it:
            // no copy of the value is left behind unwiped.
            Self::Base64 => Zeroizing::new(STANDARD.encode(raw).into_bytes()),
            Self::Base64Url => Zeroizing::new(URL_SAFE_NO_PAD.encode(raw).into_bytes()),
        }
    }
}

/// One character set of a profile: its characters, and how many of a
/// value's characters at least must be among them (default 0).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CharsetSettings {
    pub chars: String,
    #[serde(default)]
    pub min: u32,
}

/// A profile, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    name: String,
    kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Chars(Chars),
    Bytes { bytes: usize, encoding: Encoding },
}

/// A character profile: the alphabet (the sets' union, each character
/// once, in byte order) and, for each set, which of the alphabet's
/// characters it holds and its minimum.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Chars {
    length: usize,
    alphabet: Vec<u8>,
    /// Per set: a flag per alphabet character, and the set's minimum.
    sets: Vec<(Vec<bool>, usize)>,
    /// What the first character is drawn from (in byte order), if not the
    /// alphabet.
    first: Option<Vec<u8>>,
}

/// Why a value couldn't be made.
#[derive(Debug, thiserror::Error)]
pub enum GenerateError {
    #[error("the system's random number generator failed")]
    Random(#[source] getrandom::Error),
    /// Only if the load check let through a profile whose minimums are too
    /// rare: it shouldn't.
    #[error("no value met profile `{0}`'s minimums in {MAX_DRAWS} draws")]
    TooRare(String),
}

impl Profile {
    /// `settings` checked: a name of lowercase letters, digits, `-` and `_`
    /// (at most [`MAX_NAME_LEN`]), then either the characters (a length up
    /// to [`MAX_LENGTH`], up to [`MAX_CHARSETS`] sets of printable ASCII,
    /// minimums that fit and are met often enough, a `first` of the sets'
    /// characters, at least [`MIN_BITS`]) or the bytes: from
    /// `MIN_BITS / 8` to [`MAX_BYTES`], with an encoding, and none of the
    /// characters' keys.
    pub fn new(settings: &ProfileSettings) -> Result<Self, String> {
        let name = &settings.name;
        if name.is_empty()
            || name.len() > MAX_NAME_LEN
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "generate_profile name {name:?}: from 1 to {MAX_NAME_LEN} lowercase letters, \
                 digits, `-` and `_`"
            ));
        }
        let at = |what: String| format!("generate_profile `{name}`: {what}");
        let kind = match (settings.bytes, settings.length) {
            (Some(_), Some(_)) => {
                return Err(at(
                    "has both bytes and length: a profile makes one or the other".into(),
                ));
            }
            (Some(bytes), None) => {
                if !settings.charsets.is_empty() || settings.first.is_some() {
                    return Err(at(
                        "bytes are raw bytes: leave out charsets and first".into()
                    ));
                }
                let Some(name) = &settings.encoding else {
                    return Err(at(format!(
                        "bytes needs an encoding: {}",
                        Encoding::listed()
                    )));
                };
                let Some(encoding) = Encoding::from_name(name) else {
                    return Err(at(format!("encoding {name:?}: {}", Encoding::listed())));
                };
                if bytes > MAX_BYTES {
                    return Err(at(format!("bytes ({bytes}) must be at most {MAX_BYTES}")));
                }
                let bits = f64::from(bytes) * 8.0;
                if bits < MIN_BITS {
                    return Err(at(format!(
                        "{bytes} bytes carry {bits:.0} bits, under {MIN_BITS:.0}: make it at \
                         least {}",
                        (MIN_BITS / 8.0).ceil()
                    )));
                }
                Kind::Bytes {
                    bytes: bytes as usize,
                    encoding,
                }
            }
            (None, length) => {
                if settings.encoding.is_some() {
                    return Err(at("encoding is for bytes, which it lacks".into()));
                }
                let Some(length) = length else {
                    return Err(at("needs length and charsets, or bytes and encoding".into()));
                };
                Kind::Chars(Chars::new(settings, length, &at)?)
            }
        };
        Ok(Self {
            name: name.clone(),
            kind,
        })
    }

    /// The built-in `default`: 32 characters of lowercase, uppercase,
    /// digits and `-_.`, at least one of each, starting with a letter or a
    /// digit. Only characters that need no quoting in a shell, YAML, a
    /// `.env` file or a URL, and no escaping inside a JSON or TOML string,
    /// so a value survives being pasted where no one encodes it; and never a leading `-`, which a
    /// command line reads as an option. About 193 bits.
    pub fn default_settings() -> ProfileSettings {
        const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
        const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const DIGITS: &str = "0123456789";
        let set = |chars: &str| CharsetSettings {
            chars: chars.to_owned(),
            min: 1,
        };
        ProfileSettings {
            name: DEFAULT_PROFILE.to_owned(),
            length: Some(32),
            charsets: vec![set(LOWER), set(UPPER), set(DIGITS), set("-_.")],
            first: Some(format!("{LOWER}{UPPER}{DIGITS}")),
            ..ProfileSettings::default()
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// A new value, from the system's random number generator.
    pub fn generate(&self) -> Result<Zeroizing<Vec<u8>>, GenerateError> {
        self.generate_from(&mut OsBytes::default())
    }

    fn generate_from(&self, source: &mut impl Bytes) -> Result<Zeroizing<Vec<u8>>, GenerateError> {
        match &self.kind {
            Kind::Chars(chars) => {
                for _ in 0..MAX_DRAWS {
                    let value = chars.draw(source).map_err(GenerateError::Random)?;
                    if chars.meets(&value) {
                        return Ok(value);
                    }
                }
                Err(GenerateError::TooRare(self.name.clone()))
            }
            Kind::Bytes { bytes, encoding } => {
                let mut raw = Zeroizing::new(vec![0; *bytes]);
                for b in raw.iter_mut() {
                    *b = source.next().map_err(GenerateError::Random)?;
                }
                Ok(encoding.encode(&raw))
            }
        }
    }

    #[cfg(test)]
    fn chars(&self) -> Option<&Chars> {
        match &self.kind {
            Kind::Chars(chars) => Some(chars),
            Kind::Bytes { .. } => None,
        }
    }
}

impl Chars {
    /// The characters checked: a length from 1 to [`MAX_LENGTH`]; from 1
    /// to [`MAX_CHARSETS`] sets, none empty, each character printable
    /// ASCII but space (33 to 126) and in its set once; minimums adding up
    /// to no more than the length; a `first` that isn't empty, holds each
    /// character once and only characters of the charsets; at least
    /// [`MIN_BITS`] (`first` counted for the first character); and
    /// minimums that a value meets often enough (one in a hundred, by a
    /// test batch, drawn with `first`).
    fn new(
        settings: &ProfileSettings,
        length: u32,
        at: &impl Fn(String) -> String,
    ) -> Result<Self, String> {
        if !(1..=MAX_LENGTH).contains(&length) {
            return Err(at(format!(
                "length ({length}) must be from 1 to {MAX_LENGTH}"
            )));
        }
        let length = length as usize;
        if settings.charsets.is_empty() || settings.charsets.len() > MAX_CHARSETS {
            return Err(at(format!(
                "needs from 1 to {MAX_CHARSETS} charsets, has {}",
                settings.charsets.len()
            )));
        }
        let mut alphabet = Vec::new();
        for (i, set) in settings.charsets.iter().enumerate() {
            let n = i + 1;
            if set.chars.is_empty() {
                return Err(at(format!("charset {n} is empty")));
            }
            let mut seen = [false; 128];
            for c in set.chars.chars() {
                let Some(b) = u8::try_from(c).ok().filter(|b| (33..=126).contains(b)) else {
                    return Err(at(format!(
                        "charset {n} holds {c:?}: only printable ASCII, no space (33 to 126)"
                    )));
                };
                if std::mem::replace(&mut seen[usize::from(b)], true) {
                    return Err(at(format!("charset {n} holds {c:?} twice")));
                }
                alphabet.push(b);
            }
        }
        alphabet.sort_unstable();
        alphabet.dedup();
        let sets: Vec<(Vec<bool>, usize)> = settings
            .charsets
            .iter()
            .map(|set| {
                let held = alphabet
                    .iter()
                    .map(|b| set.chars.as_bytes().contains(b))
                    .collect();
                (held, set.min as usize)
            })
            .collect();
        let minimums: u64 = settings.charsets.iter().map(|s| u64::from(s.min)).sum();
        if minimums > length as u64 {
            return Err(at(format!(
                "the minimums add up to {minimums}, past the length ({length})"
            )));
        }
        let first = match &settings.first {
            None => None,
            Some(chars) if chars.is_empty() => {
                return Err(at(
                    "first is empty: leave it out to draw from every charset".into(),
                ));
            }
            Some(chars) => {
                let mut first = Vec::with_capacity(chars.len());
                for c in chars.chars() {
                    let Some(b) = u8::try_from(c)
                        .ok()
                        .filter(|b| alphabet.binary_search(b).is_ok())
                    else {
                        return Err(at(format!("first holds {c:?}, which no charset has")));
                    };
                    if first.contains(&b) {
                        return Err(at(format!("first holds {c:?} twice")));
                    }
                    first.push(b);
                }
                first.sort_unstable();
                Some(first)
            }
        };
        let per_char = (alphabet.len() as f64).log2();
        let bits = match &first {
            None => length as f64 * per_char,
            Some(first) => (first.len() as f64).log2() + (length - 1) as f64 * per_char,
        };
        if bits < MIN_BITS {
            return Err(at(format!(
                "{length} characters of {} carry {bits:.0} bits, under {MIN_BITS:.0}: make it \
                 longer or add characters",
                alphabet.len()
            )));
        }
        let profile = Self {
            length,
            alphabet,
            sets,
            first,
        };
        // Deterministic: the same profile is accepted or refused at every
        // load, on every server.
        let mut sample = SplitMix(0x6665_7272_6974_6f72);
        let mut met = 0;
        for _ in 0..LOAD_SAMPLE {
            let value = profile.draw(&mut sample).map_err(|e| at(e.to_string()))?;
            if profile.meets(&value) {
                met += 1;
            }
        }
        if met < LOAD_MIN_MET {
            return Err(at(format!(
                "its minimums are met by {met} values in {LOAD_SAMPLE}, under one in a hundred: \
                 lower them, or make the value longer"
            )));
        }
        Ok(profile)
    }

    /// `length` characters, each uniform over the alphabet (the first over
    /// `first`, if the profile has one).
    fn draw(&self, bytes: &mut impl Bytes) -> Result<Zeroizing<Vec<u8>>, getrandom::Error> {
        let mut value = Zeroizing::new(Vec::with_capacity(self.length));
        while value.len() < self.length {
            let from = match &self.first {
                Some(first) if value.is_empty() => first,
                _ => &self.alphabet,
            };
            value.push(pick(from, bytes)?);
        }
        Ok(value)
    }

    /// Whether `value` has at least each set's minimum of its characters
    /// (a character in two sets counts toward both).
    fn meets(&self, value: &[u8]) -> bool {
        self.sets.iter().all(|(held, min)| {
            value
                .iter()
                .filter(|c| {
                    self.alphabet
                        .binary_search(c)
                        .ok()
                        .and_then(|i| held.get(i))
                        .copied()
                        .unwrap_or(false)
                })
                .count()
                >= *min
        })
    }
}

/// One of `chars` (never empty), uniformly.
fn pick(chars: &[u8], bytes: &mut impl Bytes) -> Result<u8, getrandom::Error> {
    let n = chars.len().max(1);
    // The largest multiple of n a byte can be below: a byte at or past it
    // is drawn again, so every character is equally likely (never
    // `byte % n` alone).
    let limit = 256 - 256 % n;
    loop {
        let b = usize::from(bytes.next()?);
        if b < limit
            && let Some(&c) = chars.get(b % n)
        {
            return Ok(c);
        }
    }
}

/// Random bytes, one at a time.
trait Bytes {
    fn next(&mut self) -> Result<u8, getrandom::Error>;
}

/// The system's random number generator, read 256 bytes at a time into a
/// buffer wiped when dropped.
struct OsBytes {
    buffer: Zeroizing<[u8; 256]>,
    used: usize,
}

impl Default for OsBytes {
    fn default() -> Self {
        Self {
            buffer: Zeroizing::new([0; 256]),
            used: 256,
        }
    }
}

impl Bytes for OsBytes {
    fn next(&mut self) -> Result<u8, getrandom::Error> {
        if self.used == self.buffer.len() {
            getrandom::fill(self.buffer.as_mut())?;
            self.used = 0;
        }
        let b = self.buffer.get(self.used).copied().unwrap_or(0);
        self.used += 1;
        Ok(b)
    }
}

/// SplitMix64, for the load check only: a fixed seed makes it the same
/// on every load. Never for a value.
struct SplitMix(u64);

impl Bytes for SplitMix {
    fn next(&mut self) -> Result<u8, getrandom::Error> {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok((z ^ (z >> 31)).to_le_bytes()[0])
    }
}

/// Every profile, the config's and the built-in `default` (unless the
/// config has its own), checked; refused if two share a name.
pub fn profiles(settings: &[ProfileSettings]) -> Result<BTreeMap<String, Profile>, String> {
    let mut profiles = BTreeMap::new();
    for profile in settings {
        let profile = Profile::new(profile)?;
        if profiles.contains_key(profile.name()) {
            return Err(format!(
                "generate_profile `{}` is defined twice",
                profile.name()
            ));
        }
        profiles.insert(profile.name().to_owned(), profile);
    }
    if !profiles.contains_key(DEFAULT_PROFILE) {
        let default = Profile::new(&Profile::default_settings())?;
        profiles.insert(DEFAULT_PROFILE.to_owned(), default);
    }
    Ok(profiles)
}

/// The profiles in force: the config's, swapped on SIGHUP.
#[derive(Debug)]
pub struct Profiles(RwLock<Arc<BTreeMap<String, Profile>>>);

impl Default for Profiles {
    /// The built-in `default` alone.
    fn default() -> Self {
        Self::new(profiles(&[]).unwrap_or_default())
    }
}

impl Profiles {
    pub fn new(profiles: BTreeMap<String, Profile>) -> Self {
        Self(RwLock::new(Arc::new(profiles)))
    }

    /// The profile named `name`, if this server has one.
    pub fn get(&self, name: &str) -> Option<Profile> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    pub fn reload(&self, profiles: BTreeMap<String, Profile>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(profiles);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn settings(length: u32, charsets: &[(&str, u32)]) -> ProfileSettings {
        ProfileSettings {
            name: "p".to_owned(),
            length: Some(length),
            charsets: charsets
                .iter()
                .map(|(chars, min)| CharsetSettings {
                    chars: (*chars).to_owned(),
                    min: *min,
                })
                .collect(),
            ..ProfileSettings::default()
        }
    }

    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";

    /// The built-in `default`: 32 of letters, digits and `-_.`, one of
    /// each kind, never starting with a symbol, nothing a shell, YAML, a
    /// `.env` file or a URL would need quoted.
    #[test]
    fn the_default_is_32_characters_safe_unquoted() -> TestResult {
        let profiles = profiles(&[])?;
        let default = profiles.get(DEFAULT_PROFILE).ok_or("no default")?;
        let mut expected: Vec<u8> = format!("{LOWER}{UPPER}{DIGITS}-_.").into_bytes();
        expected.sort_unstable();
        assert_eq!(default.chars().ok_or("not characters")?.alphabet, expected);
        assert_eq!(default.chars().ok_or("not characters")?.alphabet.len(), 65);
        let mut source = SplitMix(3);
        for _ in 0..1_000 {
            let value = default.generate_from(&mut source)?;
            assert_eq!(value.len(), 32);
            assert!(value.first().is_some_and(u8::is_ascii_alphanumeric));
            assert!(value.iter().any(u8::is_ascii_lowercase));
            assert!(value.iter().any(u8::is_ascii_uppercase));
            assert!(value.iter().any(u8::is_ascii_digit));
            assert!(value.iter().any(|c| b"-_.".contains(c)));
        }
        assert!(
            default
                .generate()?
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        );
        Ok(())
    }

    /// `first` is drawn from its own set, uniformly, the rest from the
    /// whole alphabet; checked at load, and counted in the bits.
    #[test]
    fn first_draws_the_first_character() -> TestResult {
        let mut s = settings(20, &[(LOWER, 0), ("0123", 0)]);
        s.first = Some("0123".to_owned());
        let profile = Profile::new(&s)?;
        let mut firsts = BTreeMap::<u8, u32>::new();
        let mut rest_digits = 0u32;
        let mut source = SplitMix(5);
        for _ in 0..4_000 {
            let value = profile.generate_from(&mut source)?;
            let (&head, tail) = value.split_first().ok_or("empty")?;
            *firsts.entry(head).or_default() += 1;
            rest_digits += u32::try_from(tail.iter().filter(|c| c.is_ascii_digit()).count())?;
        }
        assert_eq!(firsts.keys().copied().collect::<Vec<_>>(), b"0123".to_vec());
        for (c, n) in firsts {
            let off = (f64::from(n) - 1_000.0).abs() / 1_000.0;
            assert!(off < 0.1, "{:?} first {n} times", char::from(c));
        }
        // The rest stays the alphabet's: 4 of 30 characters are digits.
        let expected = 4_000.0 * 19.0 * 4.0 / 30.0;
        assert!((f64::from(rest_digits) - expected).abs() / expected < 0.05);
        Ok(())
    }

    #[test]
    fn a_bad_first_is_refused_at_load() {
        let with_first = |first: &str| {
            let mut s = settings(20, &[(LOWER, 0)]);
            s.first = Some(first.to_owned());
            Profile::new(&s).err().unwrap_or_default()
        };
        assert!(with_first("").contains("first is empty"));
        assert!(with_first("abA").contains("first holds 'A', which no charset has"));
        assert!(with_first("aba").contains("first holds 'a' twice"));
        // 16 of 36 ≈ 82.7 bits; a first of one character takes ≈ 5.2 off.
        let mut s = settings(16, &[(LOWER, 0), (DIGITS, 0)]);
        assert!(Profile::new(&s).is_ok());
        s.first = Some("a".to_owned());
        let error = Profile::new(&s).err().unwrap_or_default();
        assert!(error.contains("78 bits"), "{error}");
    }

    #[test]
    fn a_profile_named_default_replaces_the_built_in_one() -> TestResult {
        let mut own = settings(24, &[(LOWER, 0), (DIGITS, 0)]);
        own.name = DEFAULT_PROFILE.to_owned();
        let profiles = profiles(&[own])?;
        let default = profiles.get(DEFAULT_PROFILE).ok_or("no default")?;
        assert_eq!(default.chars().ok_or("not characters")?.length, 24);
        assert_eq!(profiles.len(), 1);
        Ok(())
    }

    #[test]
    fn bad_profiles_are_refused_at_load() {
        let refused = |s: ProfileSettings, why: &str| {
            let error = Profile::new(&s).err().unwrap_or_default();
            assert!(error.contains(why), "{error:?} lacks {why:?}");
        };
        let mut bad_name = settings(20, &[(LOWER, 0)]);
        bad_name.name = "Bad Name".to_owned();
        refused(bad_name, "lowercase letters");
        let mut no_name = settings(20, &[(LOWER, 0)]);
        no_name.name = String::new();
        refused(no_name, "from 1 to 63");
        refused(settings(0, &[(LOWER, 0)]), "length (0)");
        refused(settings(101, &[(LOWER, 0)]), "length (101)");
        refused(settings(20, &[]), "from 1 to 16 charsets");
        refused(settings(20, &[(LOWER, 0), ("", 0)]), "charset 2 is empty");
        refused(settings(20, &[("abc d", 0)]), "' '");
        refused(settings(20, &[("abcé", 0)]), "'é'");
        refused(settings(20, &[("ab\tc", 0)]), "'\\t'");
        refused(settings(20, &[("abca", 0)]), "'a' twice");
        refused(
            settings(20, &[(LOWER, 10), (DIGITS, 11)]),
            "add up to 21, past the length (20)",
        );
        // 8 digits ≈ 27 bits; 16 lowercase ≈ 75.
        refused(settings(8, &[(DIGITS, 0)]), "27 bits");
        refused(settings(16, &[(LOWER, 0)]), "75 bits");
        // 30 characters of 36, 15 of them from a set of one: met far less
        // than one time in a hundred.
        refused(
            settings(30, &[(LOWER, 0), (DIGITS, 0), ("#", 15)]),
            "under one in a hundred",
        );
    }

    #[test]
    fn enough_bits_pass() -> TestResult {
        // 16 letters and digits ≈ 95 bits; 20 of 70 ≈ 122.
        Profile::new(&settings(16, &[(LOWER, 0), (UPPER, 0), (DIGITS, 0)]))?;
        Profile::new(&settings(
            20,
            &[(LOWER, 1), (UPPER, 1), (DIGITS, 1), ("!@#$%^&*", 2)],
        ))?;
        Ok(())
    }

    #[test]
    fn a_name_twice_is_refused() {
        let error = profiles(&[settings(20, &[(LOWER, 0)]), settings(20, &[(LOWER, 0)])])
            .err()
            .unwrap_or_default();
        assert!(error.contains("`p` is defined twice"), "{error}");
    }

    /// The todo's example: overlapping sets (`STUVWXYZ` in two) are one
    /// alphabet, each character once, and a shared one counts for both.
    #[test]
    fn overlapping_sets_are_one_alphabet() -> TestResult {
        let profile = Profile::new(&settings(
            20,
            &[(LOWER, 1), (UPPER, 1), (DIGITS, 1), ("!@#$%^&*STUVWXYZ", 2)],
        ))?;
        let profile = profile.chars().ok_or("not characters")?;
        assert_eq!(profile.alphabet.len(), 26 + 26 + 10 + 8);
        assert!(profile.meets(b"aA1SSaaaaaaaaaaaaaaa"));
        assert!(!profile.meets(b"aA1Saaaaaaaaaaaaaaaa"));
        Ok(())
    }

    /// Every value meets the minimums, and over many draws the characters
    /// of a set come up about equally often (no skew from `% n` or from
    /// placing required characters). Across sets they needn't: values
    /// meeting a minimum of 2 digits hold more digits than an unconstrained
    /// draw, as uniform among the values meeting the rules implies.
    #[test]
    fn values_meet_the_rules_and_are_uniform() -> TestResult {
        let profile = Profile::new(&settings(20, &[(LOWER, 1), (UPPER, 1), (DIGITS, 2)]))?;
        let mut counts = BTreeMap::<u8, u32>::new();
        let mut source = SplitMix(7);
        for _ in 0..5_000 {
            let value = profile.generate_from(&mut source)?;
            assert_eq!(value.len(), 20);
            assert!(profile.chars().is_some_and(|c| c.meets(&value)));
            for c in value.iter() {
                *counts.entry(*c).or_default() += 1;
            }
        }
        assert_eq!(counts.len(), 62);
        for set in [LOWER, UPPER, DIGITS] {
            let drawn: Vec<u32> = set
                .bytes()
                .map(|c| counts.get(&c).copied().unwrap_or(0))
                .collect();
            let expected = f64::from(drawn.iter().sum::<u32>()) / drawn.len() as f64;
            for (c, n) in set.chars().zip(drawn) {
                let off = (f64::from(n) - expected).abs() / expected;
                assert!(
                    off < 0.1,
                    "{c:?} drawn {n} times, expected about {expected:.0}"
                );
            }
        }
        Ok(())
    }

    /// Without minimums, every character of the alphabet is equally likely.
    #[test]
    fn without_minimums_every_character_is_equally_likely() -> TestResult {
        let profile = Profile::new(&settings(20, &[(LOWER, 0), (DIGITS, 0), ("!#%", 0)]))?;
        let mut counts = BTreeMap::<u8, u32>::new();
        let mut source = SplitMix(11);
        for _ in 0..5_000 {
            for c in profile.generate_from(&mut source)?.iter() {
                *counts.entry(*c).or_default() += 1;
            }
        }
        assert_eq!(counts.len(), 39);
        let expected = 5_000.0 * 20.0 / 39.0;
        for (c, n) in counts {
            let off = (f64::from(n) - expected).abs() / expected;
            assert!(off < 0.1, "{:?} drawn {n} times", char::from(c));
        }
        Ok(())
    }

    fn bytes(bytes: u32, encoding: Option<Encoding>) -> ProfileSettings {
        ProfileSettings {
            name: "key".to_owned(),
            bytes: Some(bytes),
            encoding: encoding.map(|e| e.name().to_owned()),
            ..ProfileSettings::default()
        }
    }

    /// A bytes profile's value is the random bytes exactly as they came,
    /// encoded: decoding it gives them back, in every encoding, at the
    /// length the encoding makes of them.
    #[test]
    fn a_bytes_profile_encodes_the_bytes_as_they_come() -> TestResult {
        let unhex = |value: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            value
                .chunks(2)
                .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
                .collect()
        };
        for (encoding, length, alphabet) in [
            (Encoding::Hex, 64, "0123456789abcdef"),
            (
                Encoding::Base64,
                44,
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
            ),
            (
                Encoding::Base64Url,
                43,
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
            ),
        ] {
            let profile = Profile::new(&bytes(32, Some(encoding)))?;
            for seed in 0..200 {
                let value = profile.generate_from(&mut SplitMix(seed))?;
                let mut source = SplitMix(seed);
                let raw = (0..32)
                    .map(|_| source.next())
                    .collect::<Result<Vec<u8>, _>>()?;
                assert_eq!(value.len(), length, "{encoding:?}");
                assert!(value.iter().all(|c| alphabet.as_bytes().contains(c)));
                let decoded = match encoding {
                    Encoding::Hex => unhex(&value)?,
                    Encoding::Base64 => STANDARD.decode(&*value)?,
                    Encoding::Base64Url => URL_SAFE_NO_PAD.decode(&*value)?,
                };
                assert_eq!(decoded, raw, "{encoding:?}");
            }
            assert_eq!(profile.generate()?.len(), length);
        }
        // Padded only where the length calls for it.
        let value = Profile::new(&bytes(30, Some(Encoding::Base64)))?.generate()?;
        assert_eq!(value.len(), 40);
        assert!(!value.contains(&b'='));
        Ok(())
    }

    #[test]
    fn bad_bytes_profiles_are_refused_at_load() {
        let refused = |s: ProfileSettings, why: &str| {
            let error = Profile::new(&s).err().unwrap_or_default();
            assert!(error.contains(why), "{error:?} lacks {why:?}");
        };
        refused(
            bytes(32, None),
            "bytes needs an encoding: \"hex\", \"base64\" or \"base64url\"",
        );
        refused(bytes(9, Some(Encoding::Hex)), "9 bytes carry 72 bits");
        refused(bytes(0, Some(Encoding::Hex)), "0 bytes carry 0 bits");
        refused(bytes(257, Some(Encoding::Hex)), "bytes (257)");
        let mut both = bytes(32, Some(Encoding::Hex));
        both.length = Some(20);
        refused(both, "both bytes and length");
        let mut with_charsets = bytes(32, Some(Encoding::Hex));
        with_charsets.charsets = settings(20, &[(LOWER, 0)]).charsets;
        refused(with_charsets, "leave out charsets and first");
        let mut with_first = bytes(32, Some(Encoding::Hex));
        with_first.first = Some("a".to_owned());
        refused(with_first, "leave out charsets and first");
        for wrong in ["base32", "Base64", "base64 ", ""] {
            let mut misnamed = bytes(32, None);
            misnamed.encoding = Some(wrong.to_owned());
            refused(
                misnamed,
                &format!("encoding {wrong:?}: \"hex\", \"base64\" or \"base64url\""),
            );
        }
        let mut encoding_alone = settings(20, &[(LOWER, 0)]);
        encoding_alone.encoding = Some("base64".to_owned());
        refused(encoding_alone, "encoding is for bytes");
        let mut neither = settings(20, &[(LOWER, 0)]);
        neither.length = None;
        refused(neither, "needs length and charsets, or bytes and encoding");
        assert!(Profile::new(&bytes(10, Some(Encoding::Hex))).is_ok());
        assert!(Profile::new(&bytes(256, Some(Encoding::Base64Url))).is_ok());
    }

    #[test]
    fn reloading_swaps_the_profiles() -> TestResult {
        let in_force = Profiles::default();
        assert!(in_force.get("p").is_none());
        in_force.reload(profiles(&[settings(20, &[(LOWER, 0), (DIGITS, 0)])])?);
        assert_eq!(
            in_force.get("p").and_then(|p| p.chars().map(|c| c.length)),
            Some(20)
        );
        assert!(in_force.get(DEFAULT_PROFILE).is_some());
        Ok(())
    }
}
