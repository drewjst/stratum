//! The anchor lock: a committed ledger of what was agreed.
//!
//! The lock holds two kinds of record:
//!
//! - A `doc` record for every binding doc, with a hash of the doc's text.
//! - A `bind` record for every `[[sym:...]]` and `[[test:...]]` anchor, with
//!   the hashes of the symbol that the anchor resolved to.
//!
//! Together they say which text was reviewed against which code. `ply ack` is
//! the only command that writes the lock, so the lock's git diff is the list of
//! everything that a change re-acknowledged.
//!
//! The file is JSON Lines, sorted, with one record per line, so that two
//! branches that touch different anchors merge without a conflict.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use ply_ast::{Resolution, SymbolIndex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::graph::KnowledgeGraph;
use crate::model::{Anchor, AnchorKind, Document, Evidence};

pub const LOCK_PATH: &str = ".ply/anchors.lock";
pub const LOCK_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindRecord {
    /// ID of the doc that holds the anchor.
    #[serde(rename = "bind")]
    pub doc: String,
    /// The anchor as written, for example `sym:KnowledgeGraph::compile_context`.
    pub anchor: String,
    /// Fully qualified name of the symbol that the anchor resolved to.
    pub symbol: String,
    pub sig: String,
    pub body: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lock {
    /// Text hash of every binding doc, by doc ID.
    pub docs: BTreeMap<String, String>,
    /// Bind records by `(doc ID, anchor)`.
    pub binds: BTreeMap<(String, String), BindRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// No lock file exists.
    Missing,
    /// The file is a version 1 lock, which has no doc records and uses hashes
    /// from the line-based extractor. Nothing in it is comparable.
    Legacy,
    Loaded(Lock),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Header { ply_lock: u32 },
    Doc { doc: String, text: String },
    Bind(BindRecord),
}

impl Lock {
    /// Renders the lock as one JSON record per line.
    ///
    /// # Errors
    ///
    /// Returns an error if a record fails to serialize. The records hold only
    /// strings and integers, so this is not expected in practice, but the caller
    /// must not write a partial lock if it happens.
    pub fn render(&self) -> Result<String, serde_json::Error> {
        let mut out = String::new();
        let mut push = |line: &Line| -> Result<(), serde_json::Error> {
            out.push_str(&serde_json::to_string(line)?);
            out.push('\n');
            Ok(())
        };
        push(&Line::Header {
            ply_lock: LOCK_VERSION,
        })?;
        for (doc, text) in &self.docs {
            push(&Line::Doc {
                doc: doc.clone(),
                text: text.clone(),
            })?;
        }
        for record in self.binds.values() {
            push(&Line::Bind(record.clone()))?;
        }
        Ok(out)
    }
}

pub fn parse_lock(raw: &str) -> Result<LockState> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        if value.get("version").is_some() && value.get("entries").is_some() {
            return Ok(LockState::Legacy);
        }
    }

    let mut lock = Lock::default();
    let mut saw_header = false;
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: Line = serde_json::from_str(line)
            .with_context(|| format!("invalid lock record on line {}", idx + 1))?;
        match record {
            Line::Header { ply_lock } => {
                if ply_lock != LOCK_VERSION {
                    bail!("unsupported lock version {ply_lock}; this build reads version {LOCK_VERSION}");
                }
                saw_header = true;
            }
            _ if !saw_header => bail!("lock is missing its `ply_lock` header line"),
            Line::Doc { doc, text } => {
                lock.docs.insert(doc, text);
            }
            Line::Bind(record) => {
                lock.binds
                    .insert((record.doc.clone(), record.anchor.clone()), record);
            }
        }
    }
    if !saw_header {
        bail!("lock is missing its `ply_lock` header line");
    }
    Ok(LockState::Loaded(lock))
}

pub fn load_lock(repo_root: &Path) -> Result<LockState> {
    let path = repo_root.join(LOCK_PATH);
    if !path.exists() {
        return Ok(LockState::Missing);
    }
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    parse_lock(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

/// The lock key for an anchor, or `None` for anchor kinds that are not locked.
pub fn anchor_key(anchor: &Anchor) -> Option<String> {
    match anchor.kind {
        AnchorKind::Sym => Some(format!("sym:{}", anchor.target)),
        AnchorKind::Test => Some(format!("test:{}", anchor.target)),
        _ => None,
    }
}

/// Resolves a `sym` or `test` anchor. Test anchors match test functions only.
pub fn resolve_anchor<'a>(syms: &'a SymbolIndex, anchor: &Anchor) -> Resolution<'a> {
    match anchor.kind {
        AnchorKind::Test => syms.resolve_test(&anchor.target),
        _ => syms.resolve(&anchor.target),
    }
}

/// The evidence tier that a doc's anchors support. A `sym` or `test` anchor
/// counts only when it resolves to exactly one symbol, so a doc whose cited
/// test was renamed or deleted is not reported as backed by a test.
pub fn resolved_evidence(doc: &Document, syms: &SymbolIndex) -> Evidence {
    let mut evidence = Evidence::Prose;
    for anchor in &doc.anchors {
        let tier = match anchor.kind {
            AnchorKind::Doc | AnchorKind::Ext => continue,
            AnchorKind::Sym | AnchorKind::Test
                if !matches!(resolve_anchor(syms, anchor), Resolution::Unique(_)) =>
            {
                continue
            }
            AnchorKind::Test => Evidence::Tested,
            _ => Evidence::Anchored,
        };
        evidence = evidence.max(tier);
    }
    evidence
}

/// Hashes what a doc claims: its text, and the fields that decide how much
/// weight the text carries (kind, status, authority, and `superseded_by`). Whitespace runs are collapsed, so rewrapping a
/// paragraph is not an intent change.
pub fn doc_text_hash(doc: &Document) -> String {
    let mut hasher = Sha256::new();
    hasher.update(doc.kind.as_str().as_bytes());
    hasher.update(format!("|{:?}|{:?}|", doc.status, doc.authority).as_bytes());
    let body = doc.body.split_whitespace().collect::<Vec<_>>().join(" ");
    hasher.update(body.as_bytes());
    // Supersession removes a doc from every context bundle, so it is part of
    // what the doc claims. It is hashed only when set, which leaves the hash of
    // every other doc as it was.
    if let Some(successor) = &doc.superseded_by {
        hasher.update(format!("|superseded_by:{successor}").as_bytes());
    }
    hex::encode(hasher.finalize())[..16].to_string()
}

/// Builds the lock that acknowledges the current docs and code. Anchors that do
/// not resolve to exactly one symbol get no record; `verify` reports those.
pub fn build_lock(kg: &KnowledgeGraph, syms: &SymbolIndex) -> Lock {
    let mut lock = Lock::default();
    for doc in kg.sorted_docs() {
        if doc.is_binding() {
            lock.docs.insert(doc.id.clone(), doc_text_hash(doc));
        }
        for anchor in &doc.anchors {
            let Some(key) = anchor_key(anchor) else {
                continue;
            };
            if let Resolution::Unique(sym) = resolve_anchor(syms, anchor) {
                lock.binds.insert(
                    (doc.id.clone(), key.clone()),
                    BindRecord {
                        doc: doc.id.clone(),
                        anchor: key,
                        symbol: sym.fqn.clone(),
                        sig: sym.sig_hash.clone(),
                        body: sym.body_hash.clone(),
                    },
                );
            }
        }
    }
    lock
}

/// What changed between two locks. This is the knowledge diff of a change:
/// which binding text was edited, and which code drift was acknowledged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LockDiff {
    /// Binding docs whose text hash changed.
    pub intent_changed: Vec<String>,
    /// Docs that are binding in the new lock and were not in the old one.
    pub binding_added: Vec<String>,
    /// Docs that were binding in the old lock and are not in the new one.
    pub binding_removed: Vec<String>,
    /// Anchors whose symbol hashes changed and were acknowledged.
    pub reacked: Vec<Reack>,
    pub anchors_added: Vec<(String, String)>,
    pub anchors_removed: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reack {
    pub doc: String,
    pub anchor: String,
    pub signature_changed: bool,
    pub body_changed: bool,
    /// Set when the anchor resolves to a different symbol than before.
    pub retargeted_from: Option<String>,
}

impl LockDiff {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

pub fn diff_locks(old: &Lock, new: &Lock) -> LockDiff {
    let mut diff = LockDiff::default();

    for (doc, text) in &new.docs {
        match old.docs.get(doc) {
            None => diff.binding_added.push(doc.clone()),
            Some(prev) if prev != text => diff.intent_changed.push(doc.clone()),
            Some(_) => {}
        }
    }
    for doc in old.docs.keys() {
        if !new.docs.contains_key(doc) {
            diff.binding_removed.push(doc.clone());
        }
    }

    for (key, record) in &new.binds {
        match old.binds.get(key) {
            None => diff.anchors_added.push(key.clone()),
            Some(prev) if prev != record => diff.reacked.push(Reack {
                doc: record.doc.clone(),
                anchor: record.anchor.clone(),
                signature_changed: prev.sig != record.sig,
                body_changed: prev.body != record.body,
                retargeted_from: (prev.symbol != record.symbol).then(|| prev.symbol.clone()),
            }),
            Some(_) => {}
        }
    }
    for key in old.binds.keys() {
        if !new.binds.contains_key(key) {
            diff.anchors_removed.push(key.clone());
        }
    }

    diff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind(doc: &str, anchor: &str, sig: &str, body: &str) -> BindRecord {
        BindRecord {
            doc: doc.into(),
            anchor: anchor.into(),
            symbol: "billing::charge".into(),
            sig: sig.into(),
            body: body.into(),
        }
    }

    fn lock(docs: &[(&str, &str)], binds: &[BindRecord]) -> Lock {
        Lock {
            docs: docs
                .iter()
                .map(|(d, t)| (d.to_string(), t.to_string()))
                .collect(),
            binds: binds
                .iter()
                .map(|b| ((b.doc.clone(), b.anchor.clone()), b.clone()))
                .collect(),
        }
    }

    #[test]
    fn lock_round_trips_through_its_file_format() {
        let original = lock(
            &[("inv/a", "t1")],
            &[
                bind("spec/z", "sym:charge", "s", "b"),
                bind("inv/a", "test:rejects_dupes", "s2", "b2"),
            ],
        );
        let rendered = original.render().unwrap();
        assert_eq!(parse_lock(&rendered).unwrap(), LockState::Loaded(original));
    }

    /// Parallel branches both append to the lock. One record per line in a
    /// stable order is what lets git merge them without a conflict.
    #[test]
    fn lock_file_is_one_sorted_record_per_line() {
        let rendered = lock(
            &[("inv/b", "t"), ("inv/a", "t")],
            &[
                bind("spec/z", "sym:charge", "s", "b"),
                bind("inv/a", "sym:charge", "s", "b"),
            ],
        )
        .render()
        .unwrap();
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], r#"{"ply_lock":2}"#);
        assert!(lines[1].contains(r#""doc":"inv/a""#));
        assert!(lines[2].contains(r#""doc":"inv/b""#));
        assert!(lines[3].contains(r#""bind":"inv/a""#));
        assert!(lines[4].contains(r#""bind":"spec/z""#));
        assert!(rendered.ends_with('\n'));
    }

    /// Version 1 hashes came from a different extractor. Comparing against them
    /// would report drift on every anchor, or worse, none.
    #[test]
    fn version_1_lock_is_reported_as_legacy_not_parsed() {
        let v1 = r#"{ "version": 1, "entries": { "a::sym:b": { "doc_id": "a", "target": "b", "sig_hash": "x", "body_hash": "y" } } }"#;
        assert_eq!(parse_lock(v1).unwrap(), LockState::Legacy);
    }

    #[test]
    fn corrupt_or_headerless_lock_is_an_error() {
        assert!(parse_lock(r#"{"doc":"inv/a","text":"t"}"#).is_err());
        assert!(parse_lock("{\"ply_lock\":2}\nnot json\n").is_err());
        assert!(parse_lock(r#"{"ply_lock":99}"#).is_err());
    }

    /// The lock diff is how a reviewer sees that a change acknowledged drift or
    /// edited binding text. Every such event must appear in it.
    #[test]
    fn diff_reports_reacks_intent_changes_and_removed_bindings() {
        let old = lock(
            &[("inv/a", "t1"), ("inv/gone", "t")],
            &[
                bind("inv/a", "sym:charge", "s1", "b1"),
                bind("inv/a", "sym:refund", "s", "b"),
                bind("inv/a", "sym:dropped", "s", "b"),
            ],
        );
        let new = lock(
            &[("inv/a", "t2"), ("inv/new", "t")],
            &[
                bind("inv/a", "sym:charge", "s1", "b2"),
                bind("inv/a", "sym:refund", "s", "b"),
                bind("inv/a", "sym:added", "s", "b"),
            ],
        );
        let diff = diff_locks(&old, &new);
        assert_eq!(diff.intent_changed, vec!["inv/a"]);
        assert_eq!(diff.binding_added, vec!["inv/new"]);
        assert_eq!(diff.binding_removed, vec!["inv/gone"]);
        assert_eq!(diff.reacked.len(), 1);
        assert_eq!(diff.reacked[0].anchor, "sym:charge");
        assert!(diff.reacked[0].body_changed && !diff.reacked[0].signature_changed);
        assert_eq!(
            diff.anchors_added,
            vec![("inv/a".to_string(), "sym:added".to_string())]
        );
        assert_eq!(
            diff.anchors_removed,
            vec![("inv/a".to_string(), "sym:dropped".to_string())]
        );
        assert!(diff_locks(&old, &old).is_empty());
    }
}
