//! `ferritor report`: a compliance report for a period. What happened comes
//! from the audit logs, verified as `ferritor audit verify` verifies them
//! (the signed record is the evidence; nothing else keeps it); the ages now
//! come from the server. Refused unless complete (every chain proven, the
//! logs covering the period, the server unsealed) without `--partial`.
//!
//! The logs can't show a file left out of the period (one chain names
//! nothing of the one before it), nor a whole chain removed from a file:
//! every report says so ([`LIMITATIONS`]).

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use anyhow::Context;
use ferritor_core::audit_chain::{self, ChainState, Verdict};
use ferritor_core::proto::v1 as pb;
use jiff::Timestamp;
use jiff::tz::Offset;
use serde_json::{Value, json};

use crate::cli::ReportFormat;
use crate::run::{SecretsClient, SystemClient, answer, utc};

/// What `ferritor report` was asked for.
pub struct Request<'a> {
    pub since: Given,
    pub until: Option<Given>,
    pub audit_logs: &'a [PathBuf],
    pub public_keys: &'a [PathBuf],
    pub format: ReportFormat,
    pub partial: bool,
}

/// The sections events are sorted into, in the report's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Section {
    Seal,
    Rekey,
    Keys,
    Identity,
    Policies,
}

impl Section {
    const ALL: [Self; 5] = [
        Self::Seal,
        Self::Rekey,
        Self::Keys,
        Self::Identity,
        Self::Policies,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Seal => "Init, unseal and seal",
            Self::Rekey => "Rekeys (the root key and its shares)",
            Self::Keys => "KEKs and namespaces",
            Self::Identity => "Workload-identity issuing keys",
            Self::Policies => "Policies (stored ones written, config rules loaded)",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Seal => "seal",
            Self::Rekey => "rekey",
            Self::Keys => "keys",
            Self::Identity => "identity",
            Self::Policies => "policies",
        }
    }
}

/// The section an audit entry belongs to, if any: the admin changes the
/// report is about. A put or generate is a candidate rotation instead.
fn section_of(entry: &Value) -> Option<Section> {
    let event = entry["event"].as_str()?;
    match event {
        "outcome" => match entry["operation"].as_str()? {
            "init" | "unseal" | "seal" => Some(Section::Seal),
            "rekey_start" | "rekey_submit" | "rekey_verify" | "rekey_cancel" => {
                Some(Section::Rekey)
            }
            "rotate_kek" | "destroy_kek" | "create_namespace" | "delete_namespace" => {
                Some(Section::Keys)
            }
            "identity_init" | "identity_rotate" => Some(Section::Identity),
            "policy_put" | "policy_delete" | "policy_apply" => Some(Section::Policies),
            _ => None,
        },
        "auto_unseal" => Some(Section::Seal),
        // The config rules at startup, and each time they're reloaded: a
        // change. A server loading the stored set (`database`) or dropping
        // it at a seal isn't one: their writes are listed themselves.
        "policy_loaded" => Some(Section::Policies),
        "policy_reload" if entry["source"] == "config" => Some(Section::Policies),
        _ => None,
    }
}

/// A new version of a secret, by a put or a generate that succeeded: a
/// rotation, if the secret is flagged.
fn new_version(entry: &Value) -> Option<(&str, u64)> {
    if entry["event"] != "outcome" || entry["result"] != "succeeded" {
        return None;
    }
    if !matches!(entry["operation"].as_str(), Some("put" | "generate")) {
        return None;
    }
    let path = entry["target"]["path"].as_str()?;
    let version = entry["details"]["version"].as_u64()?;
    Some((path, version))
}

/// One entry the report lists, and where in which chain: an entry is its
/// chain and sequence number, however many files hold a copy.
struct Event {
    time: Timestamp,
    log: String,
    chain: String,
    seq: u64,
    entry: Value,
}

impl Event {
    fn json(&self) -> Value {
        let mut entry = self.entry.clone();
        if let Some(fields) = entry.as_object_mut() {
            // The link to the line before: the log's, not the event's.
            fields.remove("prev");
        }
        json!({"log": self.log, "chain": self.chain, "seq": self.seq, "entry": entry})
    }

    /// One line: time, caller, what, result, and the rest compact.
    fn line(&self) -> String {
        let e = &self.entry;
        let caller = e["caller"].as_str().unwrap_or("-");
        let what = e["operation"]
            .as_str()
            .or_else(|| e["event"].as_str())
            .unwrap_or("?");
        let result = e["result"].as_str().unwrap_or("");
        let mut rest = serde_json::Map::new();
        for key in [
            "target",
            "details",
            "error",
            "fingerprint",
            "rules",
            "reason",
            "provider",
        ] {
            if let Some(value) = e.get(key).filter(|v| !v.is_null()) {
                rest.insert(key.to_owned(), value.clone());
            }
        }
        let rest = if rest.is_empty() {
            String::new()
        } else {
            Value::Object(rest).to_string()
        };
        let chain = self.chain.get(..8).unwrap_or(&self.chain);
        let line = format!("{}  {caller}  {what}  {result}  {rest}", rfc3339(self.time));
        format!("{}  [{chain}#{}]", line.trim_end(), self.seq)
    }
}

/// One log file: how it verified, and the span of its entries.
struct Log {
    path: String,
    verdict: Verdict,
    chains: Vec<(String, String)>,
    entries: u64,
    /// Events left out: no signature covers them.
    left_out: u64,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
}

fn rfc3339(at: Timestamp) -> String {
    at.to_string()
}

/// A time given on the command line: compared as the instant it names,
/// shown back with the offset it was written with.
#[derive(Clone, Copy, Debug)]
pub struct Given {
    at: Timestamp,
    offset: Offset,
}

impl Given {
    /// `2026-10-01` (midnight UTC) or an RFC 3339 time.
    pub fn parse(text: &str) -> Option<Self> {
        if let Ok(at) = text.parse::<Timestamp>() {
            let offset = jiff::fmt::temporal::Pieces::parse(text)
                .ok()
                .and_then(|pieces| pieces.offset())
                .map_or(Offset::UTC, |offset| match offset {
                    jiff::fmt::temporal::PiecesOffset::Numeric(numeric) => numeric.offset(),
                    _ => Offset::UTC,
                });
            return Some(Self { at, offset });
        }
        // Exactly `YYYY-MM-DD`: jiff's own date parsing would take a date
        // and time and drop the time, and `%Y` fewer than four digits.
        let shaped = text.len() == 10
            && text.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            });
        let day = jiff::civil::Date::strptime("%Y-%m-%d", text)
            .ok()
            .filter(|_| shaped)?;
        let at = Offset::UTC
            .to_timestamp(day.to_datetime(jiff::civil::Time::midnight()))
            .ok()?;
        Some(Self::utc(at))
    }

    fn utc(at: Timestamp) -> Self {
        Self {
            at,
            offset: Offset::UTC,
        }
    }

    /// As written: UTC as `Z`, any other offset as itself.
    fn shown(self) -> String {
        if self.offset == Offset::UTC {
            rfc3339(self.at)
        } else {
            self.at.display_with_offset(self.offset).to_string()
        }
    }
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Proven => "proven",
        Verdict::Unproven => "UNPROVEN",
        Verdict::Broken => "BROKEN",
    }
}

fn chain_state(state: &ChainState) -> String {
    match state {
        ChainState::Complete => "complete".to_owned(),
        ChainState::Open => "open (no chain_end yet: rotate the log first)".to_owned(),
        ChainState::Unterminated => "unterminated".to_owned(),
        ChainState::Unverifiable(why) => format!("unverifiable: {why}"),
        ChainState::Broken(problem) => format!("broken at line {}: {}", problem.line, problem.what),
    }
}

fn entry_seq(entry: &Value) -> u64 {
    entry["seq"].as_u64().unwrap_or_default()
}

/// `events` once each (an entry is its chain and sequence number: a file
/// given twice, or a copy, counts once), each chain's in the order it
/// signed them, the chains merged by time: within a chain, a clock that
/// stepped back can't reorder what happened.
fn in_order(events: Vec<Event>) -> Vec<Event> {
    use std::collections::{BTreeMap, HashSet, VecDeque};
    let mut seen = HashSet::new();
    let mut chains: BTreeMap<String, VecDeque<Event>> = BTreeMap::new();
    for event in events {
        if seen.insert((event.chain.clone(), event.seq)) {
            chains
                .entry(event.chain.clone())
                .or_default()
                .push_back(event);
        }
    }
    for queue in chains.values_mut() {
        queue.make_contiguous().sort_by_key(|e| e.seq);
    }
    let mut merged = Vec::new();
    loop {
        let next = chains
            .iter()
            .filter_map(|(id, queue)| queue.front().map(|e| (e.time, id.clone())))
            .min();
        let Some((_, id)) = next else {
            return merged;
        };
        if let Some(event) = chains.get_mut(&id).and_then(VecDeque::pop_front) {
            merged.push(event);
        }
    }
}

/// Reads one log: verifies it, then collects every entry the report may
/// list (filtered by period later, once the period's end is known).
fn read_log(
    path: &PathBuf,
    keys: &[ed25519_dalek::VerifyingKey],
    events: &mut Vec<Event>,
    versions: &mut Vec<(String, u64, Event)>,
) -> anyhow::Result<Log> {
    let shown = path.display().to_string();
    // Read once: the verifier and the events see the same bytes, never a
    // file changed (or a path rotated) between two reads.
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .with_context(|| format!("reading {shown}"))?;
    let verified =
        audit_chain::verify(&bytes[..], keys).with_context(|| format!("reading {shown}"))?;
    let mut log = Log {
        path: shown.clone(),
        verdict: verified.verdict(),
        chains: verified
            .chains
            .iter()
            .map(|chain| (chain.chain.clone(), chain_state(&chain.state)))
            .collect(),
        entries: 0,
        left_out: 0,
        first: None,
        last: None,
    };
    // The lines a verified checkpoint or end covers, by position (1-based,
    // as the verifier numbers them), never by a line's own `seq`, which an
    // unsigned line may set to anything: a chain's lines are linked from
    // its start, the k-th after it at seq k, so its last verified seal is at
    // line `first_line + signed_through`, and signs every line before it.
    // A break ends the coverage at its line, whatever came before it.
    let covered: Vec<std::ops::Range<usize>> = verified
        .chains
        .iter()
        .filter_map(|chain| {
            let through = usize::try_from(chain.signed_through?).ok()?;
            let mut end = chain.first_line.saturating_add(through);
            if let ChainState::Broken(problem) = &chain.state {
                end = end.min(problem.line);
            }
            Some(chain.first_line..end)
        })
        .collect();
    let signed = |line: usize| covered.iter().any(|range| range.contains(&line));
    let mut chain = String::new();
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        // A damaged line is the verifier's to report; it's no event.
        let Ok(entry) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if entry["event"] == "chain_start" {
            chain = entry["chain"].as_str().unwrap_or_default().to_owned();
        }
        let Some(time) = entry["time"]
            .as_str()
            .and_then(|t| t.parse::<Timestamp>().ok())
        else {
            continue;
        };
        log.entries += 1;
        // A chain_end's own time is no signature's (it signs the chain
        // through the line before it): it proves no coverage.
        if entry["event"] != "chain_end" {
            log.first = Some(log.first.map_or(time, |first| first.min(time)));
            log.last = Some(log.last.map_or(time, |last| last.max(time)));
        }
        let listed = section_of(&entry).is_some() || new_version(&entry).is_some();
        if !listed {
            continue;
        }
        // Only what a signature covers is history: never a line outside a
        // chain, after a break or in an unsigned tail, whatever else the
        // file proves (`--partial` lists the rest, never these).
        if !signed(index + 1) {
            log.left_out += 1;
            continue;
        }
        let event = |entry| Event {
            time,
            log: shown.clone(),
            chain: chain.clone(),
            seq: entry_seq(&entry),
            entry,
        };
        if section_of(&entry).is_some() {
            events.push(event(entry));
        } else if let Some((path, version)) = new_version(&entry) {
            let path = path.to_owned();
            versions.push((path, version, event(entry)));
        }
    }
    Ok(log)
}

/// The status reply's totals, for every caller.
#[derive(Clone, Copy)]
struct StatusNow {
    sealed: bool,
    /// Live namespaces the server has, and how many of their active KEKs
    /// are past their maximum age.
    namespaces: u32,
    keks_overdue: u32,
}

/// What the server says now: the ages, and the flagged secrets.
struct Now {
    /// What the status reply said; `None` without one (never taken for
    /// sealed and empty).
    status: Option<StatusNow>,
    root_key: Option<pb::RotationDue>,
    keks: Vec<pb::ActiveKekRotation>,
    /// Every secret flagged for rotation, its live version.
    flagged: Vec<pb::SecretMetadata>,
    /// The flagged ones past the server's maximum age, by path and
    /// version (a version written since isn't the overdue one); `None` when
    /// that's not known, never taken for "none".
    overdue: Option<std::collections::BTreeSet<(String, u32)>>,
    /// What it couldn't say, and why: the report's gaps.
    problems: Vec<String>,
}

impl Now {
    /// Nothing known yet.
    fn empty() -> Self {
        Self {
            status: None,
            root_key: None,
            keks: Vec::new(),
            flagged: Vec::new(),
            overdue: None,
            problems: Vec::new(),
        }
    }

    /// Nothing known, for `why`: the server couldn't be asked.
    fn unknown(why: String) -> Self {
        let mut now = Self::empty();
        now.problems.push(why);
        now
    }

    /// Whether `secret`'s version is overdue; `None` if that isn't known.
    fn overdue(&self, secret: &pb::SecretMetadata) -> Option<bool> {
        self.overdue
            .as_ref()
            .map(|overdue| overdue.contains(&(secret.path.clone(), secret.version)))
    }
}

/// Every secret flagged for rotation, any class's. A server older than
/// this CLI ignores `flagged` and would list every secret: it gives no due
/// dates, so its first page is refused, and no other asked for.
async fn secrets_listed(client: &mut SecretsClient) -> anyhow::Result<Vec<pb::SecretMetadata>> {
    let mut found = Vec::new();
    let mut token = String::new();
    loop {
        let reply = answer(
            client
                .list_secrets(pb::ListSecretsRequest {
                    flagged: true,
                    page_token: token,
                    ..Default::default()
                })
                .await,
        )?;
        if reply.secrets.iter().any(|s| s.rotation_due_unix.is_none()) {
            return Err(older_server());
        }
        found.extend(reply.secrets);
        if reply.next_page_token.is_empty() {
            return Ok(found);
        }
        token = reply.next_page_token;
    }
}

fn older_server() -> anyhow::Error {
    anyhow::anyhow!(
        "the server gave no due dates: it's older than this CLI, so use a CLI of the server's \
         version"
    )
}

/// The ages, as far as the server will tell this caller: what it won't
/// (sealed, a permission missing) is a problem, so a `--partial` report
/// still has its history.
async fn now(system: &mut SystemClient, secrets: &mut SecretsClient) -> Now {
    let mut now = Now::empty();
    let status = match answer(system.status(pb::StatusRequest {}).await) {
        Ok(reply) => {
            let status = StatusNow {
                sealed: reply.status.as_ref().is_none_or(|s| s.sealed),
                namespaces: reply.namespaces,
                keks_overdue: reply.keks_rotation_overdue,
            };
            now.status = Some(status);
            now.root_key = reply.root_key_rotation;
            now.keks = reply.active_keks;
            status
        }
        Err(e) => {
            now.problems.push(format!("the server's status: {e}"));
            return now;
        }
    };
    if now.keks.len() < status.namespaces as usize {
        // Without the namespace permission the KEKs come as totals only.
        now.problems.push(format!(
            "{} namespaces, but {} KEKs listed: the `namespace` permission shows them by name \
             ({} overdue)",
            status.namespaces,
            now.keks.len(),
            status.keks_overdue
        ));
    }
    if status.sealed {
        now.problems
            .push("the server is sealed: no secret ages".to_owned());
        return now;
    }
    match flagged_and_overdue(secrets).await {
        Ok((flagged, overdue)) => {
            now.flagged = flagged;
            now.overdue = Some(overdue);
        }
        Err(e) => now
            .problems
            .push(format!("the secrets flagged for rotation: {e:#}")),
    }
    now
}

/// The flagged secrets from one listing, and which of those versions are
/// overdue: each version's due date, which the listing gives by its own
/// class's maximum age (`true`'s `rotation_max_age_days`, or its rotation
/// class's), against the time the listing began, by this machine's clock
/// (the server doesn't give its own). Separate listings of the overdue
/// ones would be separate observations, which writes in between can split.
async fn flagged_and_overdue(secrets: &mut SecretsClient) -> anyhow::Result<FlaggedAndOverdue> {
    let at = Timestamp::now().as_second();
    let flagged = secrets_listed(secrets).await?;
    let overdue = overdue_at(&flagged, at).ok_or_else(older_server)?;
    Ok((flagged, overdue))
}

type FlaggedAndOverdue = (
    Vec<pb::SecretMetadata>,
    std::collections::BTreeSet<(String, u32)>,
);

/// The versions of `flagged` due at or before `at`: as the server's overdue
/// listing decides (created at or before its class's cutoff). `None` if
/// one has no due date.
fn overdue_at(
    flagged: &[pb::SecretMetadata],
    at: i64,
) -> Option<std::collections::BTreeSet<(String, u32)>> {
    let mut overdue = std::collections::BTreeSet::new();
    for secret in flagged {
        if secret.rotation_due_unix? <= at {
            overdue.insert((secret.path.clone(), secret.version));
        }
    }
    Some(overdue)
}

/// What no report can show, whatever its logs: in every one, so it's never
/// read as complete about it.
const LIMITATIONS: &[&str] = &[
    "a log file left out of the period goes unnoticed: one chain names nothing of the one \
     before it",
    "a whole chain removed from a file holding several goes unnoticed",
];

/// Builds the report and writes it in `request.format`.
/// `clients` is the connection's outcome: a server that can't be reached is
/// a gap, like one that won't answer, so `--partial` still has the history.
pub async fn report(
    clients: anyhow::Result<(SystemClient, SecretsClient)>,
    request: &Request<'_>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let keys = crate::run::audit_keys(request.public_keys)?;
    let mut events = Vec::new();
    let mut versions = Vec::new();
    let mut logs = Vec::new();
    for path in request.audit_logs {
        logs.push(read_log(path, &keys, &mut events, &mut versions)?);
    }
    let first = logs.iter().filter_map(|l| l.first).min();
    let last = logs.iter().filter_map(|l| l.last).max();
    let shown_since = request.since;
    let since = shown_since.at;
    let shown_until = match (request.until, last) {
        (Some(until), _) => {
            anyhow::ensure!(until.at > since, "--until must be after --since");
            until
        }
        (None, Some(last)) => {
            anyhow::ensure!(
                last > since,
                "the audit logs end at {}, before --since: give the logs of the period",
                rfc3339(last)
            );
            Given::utc(last)
        }
        (None, None) => anyhow::bail!(
            "the audit logs hold no entries, so they give the period no end: pass --until"
        ),
    };
    let until = shown_until.at;
    let now = match clients {
        Ok((mut system, mut secrets)) => now(&mut system, &mut secrets).await,
        Err(e) => Now::unknown(format!("the server: {e:#}")),
    };

    let mut gaps = Vec::new();
    for log in &logs {
        if log.verdict != Verdict::Proven {
            gaps.push(format!(
                "{} is {} (`ferritor audit verify` says why)",
                log.path,
                verdict_name(log.verdict)
            ));
        }
    }
    match first {
        None => gaps.push("the audit logs hold no entries".to_owned()),
        Some(first) if first > since => gaps.push(format!(
            "the audit logs start at {}, after the period's start",
            rfc3339(first)
        )),
        Some(_) => {}
    }
    if let (Some(last), Some(_)) = (last, request.until)
        && last < until
    {
        gaps.push(format!(
            "the audit logs end at {}, before the period's end",
            rfc3339(last)
        ));
    }
    gaps.extend(now.problems.iter().cloned());
    if !gaps.is_empty() && !request.partial {
        anyhow::bail!(
            "the report would be incomplete: {}. Fix that, or pass --partial to output it anyway",
            gaps.join("; ")
        );
    }

    // An --until given is excluded; the logs' end, inferred, is included
    // (it's their last entry).
    let inferred = request.until.is_none();
    let in_period =
        |time: Timestamp| time >= since && (time < until || (inferred && time == until));
    events.retain(|e| in_period(e.time));
    let events = in_order(events);
    let flagged: std::collections::BTreeSet<&str> =
        now.flagged.iter().map(|s| s.path.as_str()).collect();
    let candidates = versions
        .into_iter()
        .filter(|(path, _, event)| in_period(event.time) && flagged.contains(path.as_str()))
        .map(|(_, _, event)| event)
        .collect();
    // The path and version from the entry kept, never another copy's.
    let rotations: Vec<(String, u64, Event)> = in_order(candidates)
        .into_iter()
        .filter_map(|event| {
            let (path, version) = new_version(&event.entry)?;
            Some((path.to_owned(), version, event))
        })
        .collect();

    let generated = Timestamp::now();
    match request.format {
        ReportFormat::Json => {
            let sections: serde_json::Map<String, Value> = Section::ALL
                .iter()
                .map(|section| {
                    let listed: Vec<Value> = events
                        .iter()
                        .filter(|e| section_of(&e.entry) == Some(*section))
                        .map(Event::json)
                        .collect();
                    (section.key().to_owned(), Value::Array(listed))
                })
                .collect();
            let report = json!({
                "period": {"since": shown_since.shown(), "until": shown_until.shown()},
                "generated_at": rfc3339(generated),
                "complete": gaps.is_empty(),
                "gaps": gaps,
                "limitations": LIMITATIONS,
                "audit_logs": logs.iter().map(|log| json!({
                    "file": log.path,
                    "verdict": verdict_name(log.verdict).to_lowercase(),
                    "chains": log.chains.iter().map(|(id, state)| json!({"chain": id, "state": state})).collect::<Vec<_>>(),
                    "entries": log.entries,
                    "events_left_out": log.left_out,
                    "first": log.first.map(rfc3339),
                    "last": log.last.map(rfc3339),
                })).collect::<Vec<_>>(),
                "events": sections,
                "rotations": rotations.iter().map(|(path, version, e)| {
                    let mut listed = e.json();
                    listed["path"] = json!(path);
                    listed["version"] = json!(version);
                    listed
                }).collect::<Vec<_>>(),
                "ages": ages_json(&now),
            });
            serde_json::to_writer_pretty(&mut *out, &report)?;
            writeln!(out)?;
        }
        ReportFormat::Text => {
            write_text(
                out,
                &TextReport {
                    since: shown_since,
                    until: shown_until,
                    generated,
                    gaps: &gaps,
                    logs: &logs,
                    events: &events,
                    rotations: &rotations,
                    now: &now,
                },
            )?;
        }
    }
    Ok(())
}

fn due_json(due: &pb::RotationDue) -> Value {
    json!({"since": utc(due.since_unix), "due": utc(due.due_unix)})
}

fn ages_json(now: &Now) -> Value {
    json!({
        "sealed": now.status.map(|s| s.sealed),
        "namespaces": now.status.map(|s| s.namespaces),
        "keks_overdue": now.status.map(|s| s.keks_overdue),
        "root_key": now.root_key.as_ref().map(due_json),
        "keks": now.keks.iter().map(|k| json!({
            "namespace": k.namespace,
            "version": k.version,
            "rotation": k.rotation.as_ref().map(due_json),
        })).collect::<Vec<_>>(),
        "flagged_secrets": now.flagged.iter().map(|s| json!({
            "path": s.path,
            "version": s.version,
            "created": utc(s.created_at_unix),
            "overdue": now.overdue(s),
        })).collect::<Vec<_>>(),
    })
}

struct TextReport<'a> {
    since: Given,
    until: Given,
    generated: Timestamp,
    gaps: &'a [String],
    logs: &'a [Log],
    events: &'a [Event],
    rotations: &'a [(String, u64, Event)],
    now: &'a Now,
}

fn write_text(out: &mut impl Write, r: &TextReport<'_>) -> io::Result<()> {
    writeln!(
        out,
        "Compliance report, {} to {} (generated {})",
        r.since.shown(),
        r.until.shown(),
        rfc3339(r.generated)
    )?;
    if !r.gaps.is_empty() {
        writeln!(out, "\nINCOMPLETE:")?;
        for gap in r.gaps {
            writeln!(out, "- {gap}")?;
        }
    }
    writeln!(out, "\n## Audit logs")?;
    for log in r.logs {
        let span = match (log.first, log.last) {
            (Some(first), Some(last)) => format!(", {} to {}", rfc3339(first), rfc3339(last)),
            _ => String::new(),
        };
        writeln!(
            out,
            "{}: {}, {} chains, {} entries{span}",
            log.path,
            verdict_name(log.verdict),
            log.chains.len(),
            log.entries
        )?;
        if log.left_out > 0 {
            writeln!(
                out,
                "  {} events left out: no signature covers them",
                log.left_out
            )?;
        }
        for (id, state) in &log.chains {
            if state != "complete" {
                writeln!(out, "  chain {id}: {state}")?;
            }
        }
    }
    writeln!(out, "What no report can show:")?;
    for limitation in LIMITATIONS {
        writeln!(out, "- {limitation}")?;
    }
    for section in Section::ALL {
        let listed: Vec<&Event> = r
            .events
            .iter()
            .filter(|e| section_of(&e.entry) == Some(section))
            .collect();
        writeln!(out, "\n## {} ({})", section.title(), listed.len())?;
        for event in listed {
            writeln!(out, "{}", event.line())?;
        }
    }
    writeln!(
        out,
        "\n## New versions of secrets flagged for rotation ({})",
        r.rotations.len()
    )?;
    for (path, version, event) in r.rotations {
        let caller = event.entry["caller"].as_str().unwrap_or("-");
        let how = event.entry["operation"].as_str().unwrap_or("?");
        writeln!(
            out,
            "{}  {caller}  {how}  {path} version {version}",
            rfc3339(event.time)
        )?;
    }
    writeln!(out, "\n## Ages now")?;
    for problem in &r.now.problems {
        writeln!(out, "not known: {problem}")?;
    }
    if let Some(root) = &r.now.root_key {
        writeln!(
            out,
            "root key: since {}, due {}",
            utc(root.since_unix),
            utc(root.due_unix)
        )?;
    }
    for kek in &r.now.keks {
        if let Some(due) = &kek.rotation {
            writeln!(
                out,
                "KEK {} v{}: since {}, due {}",
                kek.namespace,
                kek.version,
                utc(due.since_unix),
                utc(due.due_unix)
            )?;
        }
    }
    let overdue = match r.now.overdue {
        Some(_) => r
            .now
            .flagged
            .iter()
            .filter(|s| r.now.overdue(s) == Some(true))
            .count()
            .to_string(),
        None => "unknown".to_owned(),
    };
    writeln!(
        out,
        "secrets flagged for rotation: {}, overdue: {overdue}",
        r.now.flagged.len()
    )?;
    for secret in &r.now.flagged {
        let state = match r.now.overdue(secret) {
            Some(true) => "  OVERDUE",
            Some(false) => "",
            None => "  (overdue unknown)",
        };
        writeln!(
            out,
            "  {} version {}, created {}{state}",
            secret.path,
            secret.version,
            utc(secret.created_at_unix)
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(operation: &str, result: &str) -> Value {
        json!({"event": "outcome", "operation": operation, "result": result,
               "target": {"kind": "path", "path": "billing/db"}, "details": {"version": 3}})
    }

    /// Each admin change in its section, whatever its result (a failed
    /// rekey is evidence too); config reloads, never a server loading or
    /// dropping the stored set; reads and decisions in none.
    #[test]
    fn entries_are_sorted_into_sections() {
        let section = |entry: Value| section_of(&entry);
        assert_eq!(section(outcome("unseal", "failed")), Some(Section::Seal));
        assert_eq!(
            section(outcome("rekey_verify", "succeeded")),
            Some(Section::Rekey)
        );
        assert_eq!(
            section(outcome("destroy_kek", "unknown")),
            Some(Section::Keys)
        );
        assert_eq!(
            section(outcome("identity_rotate", "succeeded")),
            Some(Section::Identity)
        );
        assert_eq!(
            section(outcome("policy_apply", "succeeded")),
            Some(Section::Policies)
        );
        assert_eq!(
            section(json!({"event": "auto_unseal", "result": "ok"})),
            Some(Section::Seal)
        );
        assert_eq!(
            section(json!({"event": "policy_reload", "source": "config"})),
            Some(Section::Policies)
        );
        for source in ["database", "seal"] {
            assert_eq!(
                section(json!({"event": "policy_reload", "source": source})),
                None
            );
        }
        assert_eq!(section(outcome("put", "succeeded")), None);
        assert_eq!(
            section(json!({"event": "authorization", "decision": "allowed"})),
            None
        );
    }

    fn at(chain: &str, seq: u64, unix: i64) -> Event {
        Event {
            time: Timestamp::from_second(unix).unwrap_or(Timestamp::UNIX_EPOCH),
            log: "audit.log".to_owned(),
            chain: chain.to_owned(),
            seq,
            entry: json!({}),
        }
    }

    /// Each entry once, however many files hold it; each chain in its own
    /// order even when its clock stepped back; chains merged by time.
    #[test]
    fn events_keep_their_chains_order_once_each() {
        let events = vec![
            at("a", 1, 10),
            // The clock stepped back: still after a#1, as signed.
            at("a", 2, 5),
            at("b", 1, 7),
            // The same entry from a copy of the file.
            at("a", 1, 10),
        ];
        let order: Vec<(String, u64)> = in_order(events)
            .into_iter()
            .map(|e| (e.chain, e.seq))
            .collect();
        assert_eq!(
            order,
            [
                ("b".to_owned(), 1),
                ("a".to_owned(), 1),
                ("a".to_owned(), 2)
            ]
        );
    }

    /// Overdue once its age reaches the maximum, by version: the cutoff
    /// itself counts, as the server's listing counts it.
    #[test]
    fn a_version_is_overdue_from_its_deadline() {
        let secret = |path: &str, version: u32, due: Option<i64>| pb::SecretMetadata {
            path: path.to_owned(),
            version,
            created_at_unix: 0,
            rotation_due_unix: due,
        };
        // Each by its own due date (its class's age): a 30-day class's is
        // overdue before a 90-day one made earlier.
        let flagged = [
            secret("a", 1, Some(100)),
            secret("b", 3, Some(150)),
            secret("c", 2, Some(151)),
        ];
        let overdue = overdue_at(&flagged, 150);
        assert_eq!(
            overdue.map(|o| o.into_iter().collect::<Vec<_>>()),
            Some(vec![("a".to_owned(), 1), ("b".to_owned(), 3)])
        );
        // One without a due date (an older server): unknown, never "not
        // overdue".
        let older = [secret("a", 1, Some(100)), secret("b", 3, None)];
        assert_eq!(overdue_at(&older, 150), None);
    }

    /// Only lines a verified seal covers are history, by their position in
    /// the file: an unsigned tail after the last checkpoint, and a forged
    /// final line claiming `seq` 0 (damaged: no newline), are left out and
    /// counted, never listed.
    #[test]
    fn only_signed_lines_are_history() {
        use ferritor_core::audit_chain::{Chain, Seal};
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let mut chain = Chain::new(Some(key.clone())).unwrap_or_else(|e| panic!("{e}"));
        let time = "2026-11-01T00:00:00Z";
        let mut log = Vec::new();
        let mut write = |chain: &mut Chain, line: Vec<u8>, seal: Option<Seal>| {
            chain.written(&line, seal);
            log.extend_from_slice(&line);
        };
        let start = chain.start(time).unwrap_or_default();
        write(&mut chain, start, None);
        for operation in ["create_namespace", "rotate_kek"] {
            let entry = format!(
                "{}\n",
                json!({"time": time, "event": "outcome", "caller": "ops/a",
                       "operation": operation, "result": "succeeded"})
            );
            let linked = chain.link(entry.as_bytes()).unwrap_or_default();
            write(&mut chain, linked, None);
        }
        let checkpoint = chain
            .seal(Seal::Checkpoint, time)
            .unwrap_or_default()
            .unwrap_or_default();
        write(&mut chain, checkpoint, Some(Seal::Checkpoint));
        let tail = format!(
            "{}\n",
            json!({"time": time, "event": "outcome", "caller": "ops/tail",
                   "operation": "destroy_kek", "result": "succeeded"})
        );
        let tail = chain.link(tail.as_bytes()).unwrap_or_default();
        write(&mut chain, tail, None);
        // Forged: no newline, a seq a verified line would have.
        log.extend_from_slice(
            json!({"time": time, "event": "outcome", "caller": "ops/forger",
                   "operation": "rotate_kek", "result": "succeeded", "seq": 0})
            .to_string()
            .as_bytes(),
        );

        let path =
            std::env::temp_dir().join(format!("ferritor-report-test-{}.log", std::process::id()));
        std::fs::write(&path, &log).unwrap_or_else(|e| panic!("{e}"));
        let (mut events, mut versions) = (Vec::new(), Vec::new());
        let read = read_log(&path, &[key.verifying_key()], &mut events, &mut versions);
        std::fs::remove_file(&path).ok();
        let read = read.unwrap_or_else(|e| panic!("{e:#}"));
        let callers: Vec<(&str, &str)> = events
            .iter()
            .map(|e| {
                (
                    e.entry["caller"].as_str().unwrap_or_default(),
                    e.entry["operation"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            callers,
            [("ops/a", "create_namespace"), ("ops/a", "rotate_kek")]
        );
        assert_eq!(read.left_out, 2, "the tail and the forgery");
        assert_ne!(read.verdict, Verdict::Proven);
    }

    /// A new version is a put or generate that succeeded, with its path and
    /// version; a failed one, or another operation, isn't.
    #[test]
    fn new_versions_are_succeeded_puts_and_generates() {
        assert_eq!(
            new_version(&outcome("put", "succeeded")),
            Some(("billing/db", 3))
        );
        assert_eq!(
            new_version(&outcome("generate", "succeeded")),
            Some(("billing/db", 3))
        );
        assert_eq!(new_version(&outcome("put", "failed")), None);
        assert_eq!(new_version(&outcome("put", "unknown")), None);
        assert_eq!(new_version(&outcome("restore", "succeeded")), None);
    }
}
