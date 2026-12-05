//! Anchor verification: compares docs, code, and the lock, and reports every
//! difference. Nothing that `verify` cannot check is counted as verified.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Component, Path};

use ply_ast::{Resolution, SymbolIndex};
use serde::Serialize;

use crate::config::PlyConfig;
use crate::graph::KnowledgeGraph;
use crate::lock::{
    anchor_key, doc_text_hash, resolve_anchor, resolved_evidence, Lock, LockState, LOCK_PATH,
};
use crate::model::{AnchorKind, Evidence};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    /// Reported, but never fails a check.
    Note,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
    pub path: String,
    pub line: usize,
    pub help: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub diagnostics: Vec<Diagnostic>,
    /// Anchors that resolved to exactly one target.
    pub verified_anchors: usize,
    /// Anchors of a kind that Ply has no resolver for (`route`, `proto`, `table`, `ext`).
    pub unverifiable_anchors: usize,
    /// Evidence tier of every binding doc, by doc ID.
    pub binding_docs: BTreeMap<String, Evidence>,
}

impl Report {
    pub fn count(&self, severity: Severity) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == severity)
            .count()
    }

    pub fn has(&self, code: &str) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    /// A check passes when it has no errors. In strict mode, warnings fail it too.
    pub fn passes(&self, strict: bool) -> bool {
        self.count(Severity::Error) == 0 && !(strict && self.count(Severity::Warning) > 0)
    }
}

/// Maps a `[drift]` setting to a severity. `off` disables the diagnostic. An
/// unrecognized value is treated as `error`, so a typo never disables a check.
fn configured(level: &str) -> Option<Severity> {
    match level.trim().to_ascii_lowercase().as_str() {
        "off" | "ignore" | "none" => None,
        "warn" | "warning" => Some(Severity::Warning),
        _ => Some(Severity::Error),
    }
}

/// Verifies every anchor in the graph against the symbol index and the lock.
pub fn verify(
    repo_root: &Path,
    kg: &KnowledgeGraph,
    syms: &SymbolIndex,
    lock: &LockState,
    cfg: &PlyConfig,
) -> Report {
    let mut report = Report::default();
    let empty = Lock::default();
    let (locked, have_lock) = match lock {
        LockState::Loaded(l) => (l, true),
        _ => (&empty, false),
    };

    let broken = configured(&cfg.drift.broken_anchor);
    let sig_drift = configured(&cfg.drift.signature_drift);
    let body_drift = configured(&cfg.drift.body_drift);

    // Every (doc, anchor) pair that a doc still declares, resolved or not.
    let mut declared: BTreeSet<(String, String)> = BTreeSet::new();
    let mut lockable = 0usize;

    for doc in kg.sorted_docs() {
        let path = doc.path.to_string_lossy().to_string();
        let mut seen: HashSet<String> = HashSet::new();
        let mut code_drifted = false;
        let emit = |report: &mut Report,
                    severity: Option<Severity>,
                    code: &'static str,
                    line: usize,
                    message: String,
                    help: Option<String>| {
            if let Some(severity) = severity {
                report.diagnostics.push(Diagnostic {
                    severity,
                    code,
                    message,
                    path: path.clone(),
                    line,
                    help,
                });
            }
        };

        for anchor in &doc.anchors {
            if !seen.insert(anchor.raw.clone()) {
                continue;
            }
            match anchor.kind {
                AnchorKind::Sym | AnchorKind::Test => {
                    // `anchor_key` returns a key for every `sym` and `test` anchor, so
                    // this arm never skips. The `else` replaces a panic.
                    let Some(key) = anchor_key(anchor) else {
                        continue;
                    };
                    let lock_key = (doc.id.clone(), key.clone());
                    declared.insert(lock_key.clone());
                    lockable += 1;
                    let prev = locked.binds.get(&lock_key);
                    let noun = if anchor.kind == AnchorKind::Test {
                        "test"
                    } else {
                        "symbol"
                    };

                    match resolve_anchor(syms, anchor) {
                        Resolution::Missing => {
                            let help = prev
                                .and_then(|p| syms.find_by_body_hash(&p.body))
                                .map(|c| {
                                    format!(
                                        "the acknowledged body matches `{}` ({}:{}); the {noun} might have been renamed",
                                        c.fqn,
                                        c.file.display(),
                                        c.line
                                    )
                                })
                                .or_else(|| {
                                    (anchor.kind == AnchorKind::Test
                                        && !matches!(syms.resolve(&anchor.target), Resolution::Missing))
                                    .then(|| {
                                        format!(
                                            "`{}` exists but is not a test function",
                                            anchor.target
                                        )
                                    })
                                });
                            emit(
                                &mut report,
                                broken,
                                "E_BROKEN_ANCHOR",
                                anchor.line,
                                format!("{noun} `{}` not found", anchor.target),
                                help,
                            );
                        }
                        Resolution::Ambiguous(candidates) => {
                            let names: Vec<String> = candidates
                                .iter()
                                .map(|c| format!("`{}` ({}:{})", c.fqn, c.file.display(), c.line))
                                .collect();
                            emit(
                                &mut report,
                                broken,
                                "E_AMBIGUOUS_ANCHOR",
                                anchor.line,
                                format!("`{}` matches {} {noun}s", anchor.target, candidates.len()),
                                Some(format!(
                                    "add leading path segments to pick one of: {}",
                                    names.join(", ")
                                )),
                            );
                        }
                        Resolution::Unique(sym) => {
                            report.verified_anchors += 1;
                            if !have_lock {
                                continue;
                            }
                            let Some(prev) = prev else {
                                emit(
                                    &mut report,
                                    Some(Severity::Warning),
                                    "W_UNLOCKED_ANCHOR",
                                    anchor.line,
                                    format!(
                                        "`{}` has no lock record, so drift on it is not tracked",
                                        anchor.raw
                                    ),
                                    Some("run `ply ack` to record it".to_string()),
                                );
                                continue;
                            };
                            let retargeted = (prev.symbol != sym.fqn)
                                .then(|| format!(" (was `{}`, is `{}`)", prev.symbol, sym.fqn));
                            if prev.sig != sym.sig_hash {
                                code_drifted = true;
                                emit(
                                    &mut report,
                                    sig_drift,
                                    "E_SIGNATURE_DRIFT",
                                    anchor.line,
                                    format!(
                                        "signature of `{}` changed since it was acknowledged{}",
                                        anchor.target,
                                        retargeted.unwrap_or_default()
                                    ),
                                    Some(format!(
                                        "confirm `{}` still holds, then run `ply ack`",
                                        doc.id
                                    )),
                                );
                            } else if prev.body != sym.body_hash {
                                code_drifted = true;
                                emit(
                                    &mut report,
                                    body_drift,
                                    "W_BODY_DRIFT",
                                    anchor.line,
                                    format!(
                                        "implementation of `{}` changed since it was acknowledged{}",
                                        anchor.target,
                                        retargeted.unwrap_or_default()
                                    ),
                                    Some(format!(
                                        "review section {} of `{}`, then run `ply ack`",
                                        anchor.section.as_deref().unwrap_or("(top)"),
                                        doc.id
                                    )),
                                );
                            } else if let Some(note) = retargeted {
                                emit(
                                    &mut report,
                                    Some(Severity::Warning),
                                    "W_ANCHOR_RETARGETED",
                                    anchor.line,
                                    format!(
                                        "`{}` resolves to a different {noun} with identical code{note}",
                                        anchor.target
                                    ),
                                    Some("run `ply ack` to record the move".to_string()),
                                );
                            }
                        }
                    }
                }
                AnchorKind::File => {
                    // A file anchor is a claim about this repository. A target
                    // outside it resolves differently on every machine.
                    let target = Path::new(&anchor.target);
                    let outside = target.is_absolute()
                        || target.components().any(|c| c == Component::ParentDir);
                    if outside {
                        emit(
                            &mut report,
                            broken,
                            "E_BROKEN_ANCHOR",
                            anchor.line,
                            format!("file `{}` is outside the repository", anchor.target),
                            Some("use a path relative to the repository root".to_string()),
                        );
                    } else if repo_root.join(target).exists() {
                        report.verified_anchors += 1;
                    } else {
                        emit(
                            &mut report,
                            broken,
                            "E_BROKEN_ANCHOR",
                            anchor.line,
                            format!("file `{}` does not exist", anchor.target),
                            None,
                        );
                    }
                }
                AnchorKind::Doc => {
                    if kg.docs.contains_key(&anchor.target) {
                        report.verified_anchors += 1;
                    } else {
                        emit(
                            &mut report,
                            broken,
                            "E_BROKEN_DOC_LINK",
                            anchor.line,
                            format!("referenced doc `{}` not found", anchor.target),
                            None,
                        );
                    }
                }
                AnchorKind::Route | AnchorKind::Proto | AnchorKind::Table | AnchorKind::Ext => {
                    report.unverifiable_anchors += 1;
                    emit(
                        &mut report,
                        Some(Severity::Note),
                        "N_UNVERIFIED_ANCHOR",
                        anchor.line,
                        format!(
                            "`{}` is not checked: this build has no resolver for that anchor kind",
                            anchor.raw
                        ),
                        None,
                    );
                }
            }
        }

        if !doc.is_binding() {
            continue;
        }
        report
            .binding_docs
            .insert(doc.id.clone(), resolved_evidence(doc, syms));
        lockable += 1;
        if !have_lock {
            continue;
        }
        match locked.docs.get(&doc.id) {
            None => emit(
                &mut report,
                Some(Severity::Warning),
                "W_UNLOCKED_DOC",
                1,
                format!(
                    "binding doc `{}` has no lock record, so edits to it are not tracked",
                    doc.id
                ),
                Some("run `ply ack` to record it".to_string()),
            ),
            Some(text) if *text != doc_text_hash(doc) => {
                let message = if code_drifted {
                    format!(
                        "binding doc `{}` and the code it anchors both changed since they were acknowledged",
                        doc.id
                    )
                } else {
                    format!(
                        "binding doc `{}` was edited since it was acknowledged",
                        doc.id
                    )
                };
                let help = if code_drifted {
                    "confirm that the doc was not rewritten to match the code; a binding doc changes only with human approval"
                } else {
                    "a binding doc changes only with human approval; after approval, run `ply ack`"
                };
                emit(
                    &mut report,
                    Some(Severity::Warning),
                    "W_INTENT_CHANGED",
                    1,
                    message,
                    Some(help.to_string()),
                );
            }
            Some(_) => {}
        }
    }

    // Lock records that no doc declares any more. Removing an anchor or a
    // binding doc is a change to what the repo promises, so it is reported.
    for (doc, anchor) in locked.binds.keys() {
        if !declared.contains(&(doc.clone(), anchor.clone())) {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code: "W_STALE_LOCK_ENTRY",
                message: format!(
                    "`{doc}` no longer declares `{anchor}`, which is still in the lock"
                ),
                path: LOCK_PATH.to_string(),
                line: 0,
                help: Some("if removing the anchor was intended, run `ply ack`".to_string()),
            });
        }
    }
    for doc in locked.docs.keys() {
        if !report.binding_docs.contains_key(doc) {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code: "W_BINDING_DOC_REMOVED",
                message: format!(
                    "`{doc}` was binding when it was acknowledged and is now missing or no longer binding"
                ),
                path: LOCK_PATH.to_string(),
                line: 0,
                help: Some(
                    "removing or downgrading a binding doc needs human approval; after approval, run `ply ack`"
                        .to_string(),
                ),
            });
        }
    }

    if lockable > 0 {
        let no_baseline = match lock {
            LockState::Missing => Some((
                "W_NO_LOCK",
                "no lock file exists, so drift and binding-doc edits are not tracked",
            )),
            LockState::Legacy => Some((
                "W_LEGACY_LOCK",
                "the lock is version 1, whose hashes are not comparable; nothing is tracked until it is rewritten",
            )),
            LockState::Loaded(_) => None,
        };
        if let Some((code, message)) = no_baseline {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code,
                message: message.to_string(),
                path: LOCK_PATH.to_string(),
                line: 0,
                help: Some(
                    "review the anchored docs against the code, then run `ply ack`".to_string(),
                ),
            });
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::build_lock;
    use crate::parser::parse_document_str;

    const INVARIANT: &str = "---\nid: inv/idempotent\nkind: invariant\n---\n# Idempotent writes\n\n[[sym:Billing::charge]] must persist the key first.\n";
    const CODE: &str = "pub struct Billing;\nimpl Billing {\n    pub fn charge(&self, amount: u64) -> u64 { amount }\n}\n";

    fn graph(docs: &[(&str, &str)]) -> KnowledgeGraph {
        let docs = docs
            .iter()
            .map(|(path, raw)| parse_document_str(Path::new(path), raw).unwrap())
            .collect();
        KnowledgeGraph::from_documents(docs).unwrap()
    }

    fn index(src: &str) -> SymbolIndex {
        SymbolIndex::from_sources(&[("src/billing.rs", src)]).unwrap()
    }

    fn acked(docs: &[(&str, &str)], src: &str) -> LockState {
        LockState::Loaded(build_lock(&graph(docs), &index(src)))
    }

    fn run(docs: &[(&str, &str)], src: &str, lock: &LockState) -> Report {
        verify(
            Path::new("/nonexistent"),
            &graph(docs),
            &index(src),
            lock,
            &PlyConfig::default(),
        )
    }

    const DOCS: &[(&str, &str)] = &[("docs/invariants/idempotent.md", INVARIANT)];

    #[test]
    fn acknowledged_state_is_clean() {
        let report = run(DOCS, CODE, &acked(DOCS, CODE));
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.verified_anchors, 1);
        assert!(report.passes(true));
    }

    /// A body change might break the invariant without touching the signature.
    /// It must reach a reviewer, and it must fail a strict check.
    #[test]
    fn body_change_is_a_warning_that_fails_strict_mode() {
        let changed = CODE.replace("{ amount }", "{ amount + 1 }");
        let report = run(DOCS, &changed, &acked(DOCS, CODE));
        assert!(report.has("W_BODY_DRIFT"));
        assert!(!report.has("E_SIGNATURE_DRIFT"));
        assert!(report.passes(false));
        assert!(!report.passes(true));
    }

    #[test]
    fn signature_change_is_an_error() {
        let changed = CODE.replace("amount: u64", "amount: u32");
        let report = run(DOCS, &changed, &acked(DOCS, CODE));
        assert!(report.has("E_SIGNATURE_DRIFT"));
        assert!(!report.passes(false));
    }

    #[test]
    fn missing_symbol_is_an_error_with_a_rename_hint() {
        let renamed = CODE.replace("pub fn charge", "pub fn charge_card");
        let report = run(DOCS, &renamed, &acked(DOCS, CODE));
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.code == "E_BROKEN_ANCHOR")
            .expect("broken anchor");
        assert!(diag
            .help
            .as_deref()
            .unwrap()
            .contains("Billing::charge_card"));
        assert_eq!(report.verified_anchors, 0);
    }

    /// Before this check, an anchor that was added without `ply ack` had no
    /// baseline and could never report drift, and CI stayed green.
    #[test]
    fn anchor_without_a_lock_record_is_reported() {
        let two_anchors = INVARIANT.replace("must persist", "and [[sym:Billing]] must persist");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &two_anchors)];
        let lock = match acked(DOCS, CODE) {
            LockState::Loaded(mut l) => {
                // Keep the doc record current so that only the anchor is unlocked.
                l.docs = build_lock(&graph(docs), &index(CODE)).docs;
                LockState::Loaded(l)
            }
            other => other,
        };
        let report = run(docs, CODE, &lock);
        assert!(report.has("W_UNLOCKED_ANCHOR"));
        assert!(!report.passes(true));
    }

    /// Deleting the anchor is the cheapest way to make drift disappear. The
    /// lock still remembers the anchor, so the deletion is visible.
    #[test]
    fn removing_an_anchor_leaves_a_stale_lock_entry_that_is_reported() {
        let lock = acked(DOCS, CODE);
        let without_anchor = INVARIANT.replace("[[sym:Billing::charge]]", "The charge call");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &without_anchor)];
        let changed = CODE.replace("amount: u64", "amount: u32");
        let report = run(docs, &changed, &lock);
        assert!(report.has("W_STALE_LOCK_ENTRY"));
        assert!(report.has("W_INTENT_CHANGED"));
        assert!(!report.passes(true));
    }

    /// Rule 2 of the architecture: agents must not rewrite intent to match the
    /// code. An edit to a binding doc is reported until a human acknowledges it.
    #[test]
    fn editing_a_binding_doc_is_reported_as_an_intent_change() {
        let weakened = INVARIANT.replace("must persist", "should try to persist");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &weakened)];
        let report = run(docs, CODE, &acked(DOCS, CODE));
        assert!(report.has("W_INTENT_CHANGED"));
        assert!(!report.passes(true));

        let rewrapped = INVARIANT.replace("must persist", "must\npersist");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &rewrapped)];
        assert!(run(docs, CODE, &acked(DOCS, CODE)).diagnostics.is_empty());
    }

    /// `compile_context` drops every doc that names a successor. Setting
    /// `superseded_by` therefore retires a binding doc just as an edit to its
    /// status does, and it must be reported the same way.
    #[test]
    fn marking_a_binding_doc_as_superseded_is_an_intent_change() {
        let retired =
            INVARIANT.replace("kind: invariant", "kind: invariant\nsuperseded_by: adr/999");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &retired)];
        let report = run(docs, CODE, &acked(DOCS, CODE));
        assert!(report.has("W_INTENT_CHANGED"), "{:?}", report.diagnostics);
        assert!(!report.passes(true));
    }

    #[test]
    fn code_and_binding_doc_changing_together_is_called_out() {
        let weakened = INVARIANT.replace("must persist", "may persist");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &weakened)];
        let changed = CODE.replace("{ amount }", "{ 0 }");
        let report = run(docs, &changed, &acked(DOCS, CODE));
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.code == "W_INTENT_CHANGED")
            .unwrap();
        assert!(diag.message.contains("both changed"));
    }

    #[test]
    fn downgrading_or_deleting_a_binding_doc_is_reported() {
        let lock = acked(DOCS, CODE);
        let downgraded =
            INVARIANT.replace("kind: invariant", "kind: invariant\nauthority: advisory");
        let docs: &[(&str, &str)] = &[("docs/invariants/idempotent.md", &downgraded)];
        assert!(run(docs, CODE, &lock).has("W_BINDING_DOC_REMOVED"));
        assert!(run(&[], CODE, &lock).has("W_BINDING_DOC_REMOVED"));
    }

    /// An editor of an advisory doc owes nobody an acknowledgment.
    #[test]
    fn editing_an_advisory_doc_is_not_an_intent_change() {
        let spec = "---\nid: spec/x\nkind: spec\n---\n# X\n\nSee [[sym:Billing::charge]].\n";
        let docs: &[(&str, &str)] = &[("docs/specs/x.md", spec)];
        let lock = acked(docs, CODE);
        let edited = spec.replace("See", "Refer to");
        let docs: &[(&str, &str)] = &[("docs/specs/x.md", &edited)];
        assert!(run(docs, CODE, &lock).diagnostics.is_empty());
    }

    /// Anchor kinds without a resolver were once skipped and the check still
    /// printed a clean result. They are counted and reported as unchecked.
    #[test]
    fn anchor_kinds_without_a_resolver_are_reported_not_counted_as_verified() {
        let doc = "---\nid: spec/api\nkind: spec\n---\n# API\n\n[[route:POST /v1/charges]] and [[ext:billing::contract/x]].\n";
        let docs: &[(&str, &str)] = &[("docs/specs/api.md", doc)];
        let report = run(docs, CODE, &acked(docs, CODE));
        assert_eq!(report.verified_anchors, 0);
        assert_eq!(report.unverifiable_anchors, 2);
        assert!(report.has("N_UNVERIFIED_ANCHOR"));
        assert!(report.passes(true));
    }

    /// A test anchor is the strongest evidence a doc can cite, so it must point
    /// at a real test. Editing that test is drift like any other.
    #[test]
    fn test_anchors_must_resolve_to_tests_and_are_drift_tracked() {
        let code = "pub fn charge() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn rejects_duplicate_key() { assert!(true); }\n}\n";
        let good = "---\nid: inv/t\nkind: invariant\n---\n# T\n\nEnforced by [[test:tests::rejects_duplicate_key]].\n";
        let docs: &[(&str, &str)] = &[("docs/invariants/t.md", good)];
        let lock = acked(docs, code);
        let report = run(docs, code, &lock);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.binding_docs["inv/t"], Evidence::Tested);

        let gutted = code.replace("assert!(true);", "");
        assert!(run(docs, &gutted, &lock).has("W_BODY_DRIFT"));

        let bad = good.replace("test:tests::rejects_duplicate_key", "test:charge");
        let docs: &[(&str, &str)] = &[("docs/invariants/t.md", &bad)];
        let report = run(docs, code, &LockState::Missing);
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.code == "E_BROKEN_ANCHOR")
            .unwrap();
        assert!(diag
            .help
            .as_deref()
            .unwrap()
            .contains("not a test function"));
        // A citation that does not resolve to a test is not evidence.
        assert_eq!(report.binding_docs["inv/t"], Evidence::Prose);
    }

    /// A file anchor that leaves the repository would count as verified on a
    /// machine where the path happens to exist, and fail on every other one.
    #[test]
    fn file_anchors_outside_the_repository_are_broken() {
        let root = std::env::temp_dir();
        let inside = root.join(format!("ply-verify-test-{}", std::process::id()));
        std::fs::write(&inside, "").unwrap();
        let name = inside.file_name().unwrap().to_string_lossy().to_string();
        let doc = format!(
            "---\nid: spec/f\nkind: spec\n---\n# F\n\n[[file:{name}]] [[file:{}]] [[file:../]] [[file:sub/../{name}]]\n",
            inside.display()
        );
        let docs: &[(&str, &str)] = &[("docs/specs/f.md", &doc)];
        let report = verify(
            &root,
            &graph(docs),
            &index(CODE),
            &LockState::Missing,
            &PlyConfig::default(),
        );
        std::fs::remove_file(&inside).unwrap();

        assert_eq!(report.verified_anchors, 1, "{:?}", report.diagnostics);
        let outside = report
            .diagnostics
            .iter()
            .filter(|d| d.code == "E_BROKEN_ANCHOR" && d.message.contains("outside"))
            .count();
        assert_eq!(outside, 3);
    }

    /// A citation that matches two tests names neither, so it backs nothing.
    #[test]
    fn an_ambiguous_test_citation_is_not_evidence() {
        let code = "#[cfg(test)]\nmod a {\n    #[test]\n    fn dup() {}\n}\n#[cfg(test)]\nmod b {\n    #[test]\n    fn dup() {}\n}\n";
        let doc = "---\nid: inv/t\nkind: invariant\n---\n# T\n\nEnforced by [[test:dup]].\n";
        let docs: &[(&str, &str)] = &[("docs/invariants/t.md", doc)];
        let report = run(docs, code, &LockState::Missing);
        assert!(report.has("E_AMBIGUOUS_ANCHOR"));
        assert_eq!(report.binding_docs["inv/t"], Evidence::Prose);
    }

    #[test]
    fn ambiguous_anchor_is_an_error_that_lists_the_candidates() {
        let code = "pub mod a { pub fn load() {} }\npub mod b { pub fn load() {} }\n";
        let doc = "---\nid: spec/l\nkind: spec\n---\n# L\n\n[[sym:load]]\n";
        let docs: &[(&str, &str)] = &[("docs/specs/l.md", doc)];
        let report = run(docs, code, &LockState::Missing);
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.code == "E_AMBIGUOUS_ANCHOR")
            .unwrap();
        let help = diag.help.as_deref().unwrap();
        assert!(help.contains("a::load") && help.contains("b::load"));
    }

    #[test]
    fn missing_or_legacy_lock_is_a_warning_when_there_is_something_to_track() {
        assert!(run(DOCS, CODE, &LockState::Missing).has("W_NO_LOCK"));
        assert!(run(DOCS, CODE, &LockState::Legacy).has("W_LEGACY_LOCK"));
        let plain: &[(&str, &str)] = &[("docs/guide.md", "# Guide\n")];
        assert!(run(plain, CODE, &LockState::Missing).diagnostics.is_empty());
    }

    #[test]
    fn drift_severity_follows_the_config_and_typos_fail_closed() {
        let changed = CODE.replace("{ amount }", "{ amount + 1 }");
        let mut cfg = PlyConfig::default();
        cfg.drift.body_drift = "off".into();
        let quiet = verify(
            Path::new("/nonexistent"),
            &graph(DOCS),
            &index(&changed),
            &acked(DOCS, CODE),
            &cfg,
        );
        assert!(quiet.diagnostics.is_empty());

        cfg.drift.body_drift = "wran".into();
        let typo = verify(
            Path::new("/nonexistent"),
            &graph(DOCS),
            &index(&changed),
            &acked(DOCS, CODE),
            &cfg,
        );
        assert_eq!(typo.count(Severity::Error), 1);
    }
}
