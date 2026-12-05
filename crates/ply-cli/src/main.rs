#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI writes results and diagnostics to the terminal"
)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use ply_ast::SymbolIndex;
use ply_core::{
    build_lock, diff_locks, load_lock, parse_lock, verify, Evidence, KnowledgeGraph, Lock,
    LockDiff, LockState, PlyConfig, Severity, LOCK_PATH,
};

#[derive(Parser)]
#[command(
    name = "ply",
    version,
    about = "Code-bound engineering knowledge engine: AST-anchored Markdown, drift compiler, and agent context engine."
)]
struct Cli {
    /// Repository root directory (defaults to current working directory).
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize ply.toml in the current repository.
    Init,
    /// Verify semantic code anchors and check for AST signature/body drift.
    Check {
        /// Fail on warnings as well as errors.
        #[arg(long)]
        strict: bool,
        /// Emit the full report as JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge the current docs and code, and rewrite .ply/anchors.lock.
    Ack,
    /// Show what a change acknowledged: compare the lock at a git ref with the lock on disk.
    Diff {
        /// Git ref to compare against, for example `main` or `origin/main`.
        base: String,
        #[arg(long)]
        json: bool,
    },
    /// Compile an authority-ranked, token-budgeted context bundle for AI agents.
    Context {
        /// One or more source file paths to compile context for.
        #[arg(long = "for", required = true)]
        paths: Vec<String>,
        /// Maximum approximate token budget.
        #[arg(long)]
        budget: Option<usize>,
        /// Emit machine-readable JSON instead of Markdown.
        #[arg(long)]
        json: bool,
    },
    /// Inspect the repository's document-to-symbol knowledge graph.
    Graph {
        #[arg(long)]
        json: bool,
    },
    /// Emit ply-manifest.json for exported cross-repo contracts.
    Manifest,
    /// Preview the bidirectional LSP hover card for a code symbol.
    Hover { symbol: String },
    /// Inspect advertised MCP server tools for agent integration.
    Mcp,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let root = match cli.root {
        Some(p) => p,
        None => env::current_dir().context("failed to determine current directory")?,
    };

    match cli.command {
        Commands::Init => cmd_init(&root),
        Commands::Check { strict, json } => cmd_check(&root, strict, json),
        Commands::Ack => cmd_ack(&root),
        Commands::Diff { base, json } => cmd_diff(&root, &base, json),
        Commands::Context {
            paths,
            budget,
            json,
        } => cmd_context(&root, &paths, budget, json),
        Commands::Graph { json } => cmd_graph(&root, json),
        Commands::Manifest => cmd_manifest(&root),
        Commands::Hover { symbol } => cmd_hover(&root, &symbol),
        Commands::Mcp => cmd_mcp(),
    }
}

fn cmd_init(root: &Path) -> Result<ExitCode> {
    let cfg_path = root.join("ply.toml");
    if cfg_path.exists() {
        println!("ply.toml already exists at {}", cfg_path.display());
    } else {
        let cfg = PlyConfig::load_or_default(root)?;
        let rendered = toml::to_string_pretty(&cfg)?;
        fs::write(&cfg_path, rendered)?;
        println!("created {}", cfg_path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_check(root: &Path, strict: bool, json_out: bool) -> Result<ExitCode> {
    let started = Instant::now();
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let syms = SymbolIndex::build_from_repo(root, &cfg.project.code)?;
    let lock = load_lock(root)?;
    let report = verify(root, &kg, &syms, &lock, &cfg);
    let passed = report.passes(strict);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(exit_code(passed));
    }

    for diag in &report.diagnostics {
        let label = match diag.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        eprintln!("{label}[{}]: {}", diag.code, diag.message);
        if diag.line > 0 {
            eprintln!("  --> {}:{}", diag.path, diag.line);
        } else {
            eprintln!("  --> {}", diag.path);
        }
        if let Some(help) = &diag.help {
            eprintln!("  help: {help}");
        }
        eprintln!();
    }

    let unsupported = syms.unsupported_files();
    if !unsupported.is_empty() {
        let total: usize = unsupported.values().sum();
        let by_ext: Vec<String> = unsupported
            .iter()
            .map(|(ext, n)| format!("{n} .{ext}"))
            .collect();
        eprintln!(
            "note[N_UNINDEXED_SOURCES]: {total} source files are not indexed ({}); this build indexes Rust only, so anchors into those files cannot resolve\n",
            by_ext.join(", ")
        );
    }

    println!(
        "ply check: {} docs, {} source files ({} symbols), {} anchors verified, {} not checkable, in {}ms [{} errors, {} warnings]",
        kg.docs.len(),
        syms.total_files(),
        syms.total_symbols(),
        report.verified_anchors,
        report.unverifiable_anchors,
        started.elapsed().as_millis(),
        report.count(Severity::Error),
        report.count(Severity::Warning)
    );
    let tier = |e: Evidence| report.binding_docs.values().filter(|v| **v == e).count();
    println!(
        "binding docs: {} ({} backed by a test, {} anchored to code only, {} prose only)",
        report.binding_docs.len(),
        tier(Evidence::Tested),
        tier(Evidence::Anchored),
        tier(Evidence::Prose)
    );

    Ok(exit_code(passed))
}

fn exit_code(passed: bool) -> ExitCode {
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_ack(root: &Path) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let syms = SymbolIndex::build_from_repo(root, &cfg.project.code)?;
    let previous = load_lock(root)?;
    let lock = build_lock(&kg, &syms);

    let lock_path = root.join(LOCK_PATH);
    if let Some(dir) = lock_path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(&lock_path, lock.render()?)?;
    println!(
        "updated {} ({} binding docs, {} anchors locked)",
        lock_path.display(),
        lock.docs.len(),
        lock.binds.len()
    );

    // Say exactly what this ack accepted, so that it is a decision and not a reflex.
    match previous {
        LockState::Loaded(prev) => {
            let diff = diff_locks(&prev, &lock);
            if diff.is_empty() {
                println!("nothing changed since the last ack");
            } else {
                println!("this ack accepted:");
                print_lock_diff(&diff, &kg);
            }
        }
        LockState::Legacy => println!("replaced a version 1 lock; every record is new"),
        LockState::Missing => println!("created the lock; every record is new"),
    }

    let report = verify(root, &kg, &syms, &LockState::Loaded(lock), &cfg);
    let unresolved = report
        .diagnostics
        .iter()
        .filter(|d| matches!(d.code, "E_BROKEN_ANCHOR" | "E_AMBIGUOUS_ANCHOR"))
        .count();
    if unresolved > 0 {
        eprintln!(
            "warning: {unresolved} anchors do not resolve and were not locked; run `ply check` for details"
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn print_lock_diff(diff: &LockDiff, kg: &KnowledgeGraph) {
    let tag = |doc: &str| match kg.docs.get(doc) {
        Some(d) if d.is_binding() => " [binding]",
        _ => "",
    };
    for doc in &diff.intent_changed {
        println!("  binding doc edited:     {doc}");
    }
    for doc in &diff.binding_removed {
        println!("  binding doc removed or downgraded: {doc}");
    }
    for doc in &diff.binding_added {
        println!("  binding doc added:      {doc}");
    }
    for r in &diff.reacked {
        let what = match (r.signature_changed, r.body_changed) {
            (true, true) => "signature and body changed",
            (true, false) => "signature changed",
            (false, true) => "body changed",
            (false, false) => "moved, code identical",
        };
        println!(
            "  drift acknowledged:     {} <-> {} ({what}){}",
            r.doc,
            r.anchor,
            tag(&r.doc)
        );
    }
    for (doc, anchor) in &diff.anchors_removed {
        println!("  anchor removed:         {doc} <-> {anchor}{}", tag(doc));
    }
    for (doc, anchor) in &diff.anchors_added {
        println!("  anchor added:           {doc} <-> {anchor}{}", tag(doc));
    }
}

/// Reads the lock as it was at a git ref. A ref without a lock file is an empty baseline.
fn lock_at_ref(root: &Path, base: &str) -> Result<LockState> {
    let verify_ref = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "--quiet"])
        .arg(format!("{base}^{{commit}}"))
        .output()
        .context("failed to run git")?;
    if !verify_ref.status.success() {
        bail!("`{base}` is not a commit in this repository");
    }
    let show = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("show")
        // `./` makes git resolve the path against `root`. Without it, git
        // resolves from the top of the repository, which is a different
        // directory when the Ply root is a subdirectory.
        .arg(format!("{base}:./{LOCK_PATH}"))
        .output()
        .context("failed to run git")?;
    if !show.status.success() {
        return Ok(LockState::Missing);
    }
    parse_lock(&String::from_utf8_lossy(&show.stdout))
        .with_context(|| format!("failed to parse {LOCK_PATH} at `{base}`"))
}

fn cmd_diff(root: &Path, base: &str, json_out: bool) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let old = match lock_at_ref(root, base)? {
        LockState::Loaded(lock) => lock,
        LockState::Missing => Lock::default(),
        LockState::Legacy => {
            eprintln!(
                "note: the lock at `{base}` is version 1 and is not comparable; every record is shown as new"
            );
            Lock::default()
        }
    };
    let new = match load_lock(root)? {
        LockState::Loaded(lock) => lock,
        LockState::Missing => Lock::default(),
        LockState::Legacy => bail!("{LOCK_PATH} is version 1; run `ply ack` to rewrite it"),
    };
    let diff = diff_locks(&old, &new);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else if diff.is_empty() {
        println!("ply diff {base}: the lock is unchanged; nothing was acknowledged");
    } else {
        println!("ply diff {base}: acknowledged since `{base}`");
        print_lock_diff(&diff, &kg);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_context(
    root: &Path,
    paths: &[String],
    budget: Option<usize>,
    json_out: bool,
) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let syms = SymbolIndex::build_from_repo(root, &cfg.project.code)?;
    let paths = target_paths(root, paths)?;
    let compiled = kg.compile_context(&paths, &syms, &cfg, budget);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&compiled)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "# Ply Context Bundle ({} / {} tokens · naive repo docs: {} tokens · pruned: {})\n",
        compiled.tokens_used,
        compiled.token_budget,
        compiled.naive_repo_doc_tokens,
        compiled.pruned_inactive_docs
    );
    if compiled.over_budget {
        println!(
            "> Over budget: the binding docs that govern these files need {} tokens. None was dropped.\n",
            compiled.tokens_used
        );
    }

    for slice in &compiled.slices {
        println!(
            "---\n## [{}] {} (`{}`)\n- **Authority:** {:?} | **Agent Editable:** {} | **Evidence:** {:?} | **Why:** {}\n",
            slice.kind.as_str().to_uppercase(),
            slice.title,
            slice.path,
            slice.authority,
            slice.editable_by_agent,
            slice.evidence,
            slice.reason
        );
        println!("{}\n", slice.body.trim());
    }

    if !compiled.omitted.is_empty() {
        println!("---\n## Omitted: relevant docs that did not fit the budget\n");
        for doc in &compiled.omitted {
            println!(
                "- [{}] {} (`{}`, ~{} tokens, {:?}): {}",
                doc.kind.as_str().to_uppercase(),
                doc.title,
                doc.path,
                doc.approx_tokens,
                doc.authority,
                doc.reason
            );
        }
        println!("\nRead an omitted doc before you change code that it might govern.");
    }

    Ok(ExitCode::SUCCESS)
}

/// Converts `--for` arguments to repo-relative paths. A path that does not
/// exist is an error: it would match no symbol, and the bundle would look
/// complete while missing every doc that governs the intended file.
fn target_paths(root: &Path, args: &[String]) -> Result<Vec<String>> {
    args.iter()
        .map(|arg| {
            let rel = repo_relative(root, arg);
            if !root.join(&rel).exists() {
                bail!(
                    "`--for {arg}` does not exist under {}; pass an existing file or directory, relative to the repository root",
                    root.display()
                );
            }
            Ok(rel)
        })
        .collect()
}

/// Converts a `--for` argument to a repo-relative path with forward slashes.
fn repo_relative(root: &Path, arg: &str) -> String {
    let path = Path::new(arg);
    let rel = if path.is_absolute() {
        path.strip_prefix(root).unwrap_or(path)
    } else {
        path
    };
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn cmd_graph(root: &Path, json_out: bool) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;

    if json_out {
        let mut docs: Vec<_> = kg.docs.values().collect();
        docs.sort_by(|a, b| a.id.cmp(&b.id));
        println!("{}", serde_json::to_string_pretty(&docs)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Ply Knowledge Graph: {} nodes, {} edges",
        kg.graph.node_count(),
        kg.graph.edge_count()
    );
    let mut docs: Vec<_> = kg.docs.values().collect();
    docs.sort_by(|a, b| a.id.cmp(&b.id));
    for doc in docs {
        println!(
            "  [{:9}] {:34} ({} anchors, ~{} tok)",
            doc.kind.as_str(),
            doc.id,
            doc.anchors.len(),
            doc.approx_tokens
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_manifest(root: &Path) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let manifest = ply_federation::build_manifest(&cfg.project.name, &kg);
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_hover(root: &Path, symbol: &str) -> Result<ExitCode> {
    let cfg = PlyConfig::load_or_default(root)?;
    let kg = KnowledgeGraph::build_from_repo(root, &cfg)?;
    let card = ply_lsp::hover_for_symbol(&kg, symbol);
    println!("{}", serde_json::to_string_pretty(&card)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_mcp() -> Result<ExitCode> {
    let tools = ply_mcp::advertised_tools();
    println!("{}", serde_json::to_string_pretty(&tools)?);
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mistyped path once produced a bundle with no direct matches and no
    /// warning, so an agent could not tell "nothing governs this file" from
    /// "this file was not found".
    #[test]
    fn context_rejects_a_target_path_that_does_not_exist() {
        let root = env::temp_dir().join(format!("ply-cli-test-{}", std::process::id()));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/graph.rs"), "").unwrap();
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        let ok = target_paths(&root, &args(&["./src/graph.rs", "src"]));
        let typo = target_paths(&root, &args(&["src/graph.rs", "src/grpah.rs"]));
        let absolute = root.join("src/graph.rs").to_string_lossy().to_string();
        let abs = target_paths(&root, &[absolute]);
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(ok.unwrap(), vec!["src/graph.rs", "src"]);
        assert_eq!(abs.unwrap(), vec!["src/graph.rs"]);
        let err = typo.unwrap_err().to_string();
        assert!(err.contains("src/grpah.rs"), "{err}");
    }
}
