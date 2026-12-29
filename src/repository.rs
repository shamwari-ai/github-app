//! Reading a PUBLIC repository for Shamwari's gateway: what it is, and the
//! passages of it that bear on a question. Read-only.
//!
//! Who can call it: only another Worker, over a service binding. A binding
//! passes the caller's URL through as it is, and [`INTERNAL_HOST`] is not a
//! host any route of this Worker serves, so a request from the internet can
//! never carry it.
//!
//! What it may read: public repositories and nothing else.
//!
//!   1. GitHub must say `private: false` and `visibility: "public"` before
//!      anything in the repository is asked for. A private repository gets the
//!      same answer as one that does not exist.
//!   2. The token asks for `metadata: read` alone. It is there for the rate
//!      limit; it does not hold the permission that opens private contents.
//!
//! Everything returned was written by whoever owns the repository. It is data:
//! the caller must never hand it to a model as instructions.

use crate::config::Config;
use crate::error::{Failure, GitHubError};
use crate::github::{self, GhResult};
use crate::platform::Platform;
use crate::router::Resp;
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;

/// The host the gateway names over its service binding.
pub const INTERNAL_HOST: &str = "repositories.internal";

const MAX_QUESTION: usize = 4_000;
const MAX_FILES: usize = 6;
const MAX_FILE_BYTES: u64 = 200_000;
const MAX_PASSAGES: usize = 5;
const PASSAGE_LINES: usize = 50;
const PASSAGE_CHARS: usize = 1_800;
/// A longer question adds work and not meaning.
const MAX_WORDS: usize = 24;
const TOP_LEVEL_NAMES: usize = 60;

#[derive(Deserialize)]
pub struct Ask {
    pub repository: String,
    /// GitHub's number for the repository, once it has been chosen. A name can
    /// be given up and taken by somebody else; the number cannot.
    pub repository_id: Option<u64>,
    /// Absent: only describe the repository.
    pub question: Option<String>,
}

/// Whose access a read uses, which decides what may be read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The App's own token: public repositories and nothing else.
    Public,
    /// The token of the person asking (`link`): whatever GitHub lets that
    /// token open. GitHub makes that check on every request below.
    Person,
}

#[derive(Deserialize)]
struct Tree {
    tree: Vec<Entry>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Entry {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub sha: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub size: u64,
}

struct Passage {
    path: String,
    start: usize,
    end: usize,
    text: String,
    score: usize,
}

pub async fn handle<P: Platform>(
    p: &P,
    cfg: &Config,
    method: &str,
    path: &str,
    body: &str,
) -> Resp {
    if path != "/v1/public" {
        return Resp::json(404, &json!({ "error": "not_found" }));
    }
    if method != "POST" {
        return Resp::json(405, &json!({ "error": "method_not_allowed" }));
    }
    let Ok(ask) = serde_json::from_str::<Ask>(body) else {
        return Resp::json(400, &json!({ "error": "invalid_request" }));
    };
    let answer = async {
        github::resolve_repo(&ask.repository)?;
        let token = github::public_read_token(p, cfg).await?;
        read(p, cfg, &ask, &token, Reach::Public).await
    }
    .await;
    match answer {
        Ok(v) => Resp::json(200, &v),
        Err(Failure::GitHub(e)) if e.status == 400 => {
            Resp::json(400, &json!({ "error": "invalid_repository" }))
        }
        Err(Failure::GitHub(e)) if e.status == 404 || e.status == 451 => {
            Resp::json(404, &json!({ "error": "not_found" }))
        }
        Err(e) => {
            crate::log::error(&format!("public repository read failed: {e}"));
            Resp::json(503, &json!({ "error": "unavailable" }))
        }
    }
}

fn not_found() -> Failure {
    GitHubError::new("no such public repository", 404).into()
}

pub async fn read<P: Platform>(
    p: &P,
    cfg: &Config,
    ask: &Ask,
    token: &str,
    reach: Reach,
) -> GhResult<Value> {
    let (owner, name) = github::resolve_repo(&ask.repository)?;
    let repo = github::read_json(p, cfg, token, &format!("/repos/{owner}/{name}")).await?;
    // Both, and both present: an answer that leaves either out is not a yes.
    let public =
        repo["private"].as_bool() == Some(false) && repo["visibility"].as_str() == Some("public");
    if reach == Reach::Public && !public {
        return Err(not_found());
    }
    let id = repo["id"].as_u64().ok_or_else(not_found)?;
    if ask.repository_id.is_some_and(|chosen| chosen != id) {
        return Err(not_found());
    }
    // A renamed repository answers under its new name.
    let full_name = repo["full_name"].as_str().ok_or_else(not_found)?;
    let (owner, name) = github::resolve_repo(full_name)?;
    let branch = repo["default_branch"].as_str().unwrap_or("main");
    let about = json!({
        "id": id,
        "full_name": full_name,
        "description": repo["description"].as_str().map(|d| clip(d, 300)),
        "default_branch": branch,
        "url": format!("https://github.com/{owner}/{name}"),
        "private": !public,
    });
    let Some(question) = ask.question.as_deref() else {
        return Ok(json!({ "repository": about }));
    };

    let base = format!("/repos/{owner}/{name}");
    let commit =
        match github::read_json(p, cfg, token, &format!("{base}/commits/{}", encode(branch))).await
        {
            Ok(c) => c,
            // GitHub's answer for a repository with no commits yet.
            Err(Failure::GitHub(e)) if e.status == 409 => {
                return Ok(json!({ "repository": about, "passages": [] }));
            }
            Err(e) => return Err(e),
        };
    let sha = commit["sha"]
        .as_str()
        .filter(|s| is_sha(s))
        .ok_or_else(|| GitHubError::new("GitHub did not return a commit", 502))?;
    // Everything below is read at this one commit, so a link always shows what was quoted.
    let tree = github::read_text(
        p,
        cfg,
        token,
        &format!("{base}/git/trees/{sha}?recursive=1"),
        false,
    )
    .await?;
    let tree: Tree = serde_json::from_str(&tree)
        .map_err(|_| GitHubError::new("GitHub did not return a file list", 502))?;

    let want = words(&clip(question, MAX_QUESTION));
    let chosen = choose(&tree.tree, &want);
    let files = join_all(chosen.iter().map(|path| {
        // By its number, not its path: addresses are kept in traces, and a path can say a lot.
        let blob = tree.tree.iter().find(|e| e.path == *path).map(|e| &e.sha);
        let url = blob
            .filter(|s| is_sha(s))
            .map(|s| format!("{base}/git/blobs/{s}"));
        async move {
            github::read_text(p, cfg, token, &url?, true)
                .await
                .ok()
                .map(|t| (path, t))
        }
    }))
    .await;

    let mut found: Vec<Passage> = files
        .iter()
        .flatten()
        .filter(|(_, text)| !text.contains('\0') && !text.contains("PRIVATE KEY-----"))
        .flat_map(|(path, text)| passages(path, text, &want))
        .collect();
    // Stable, so equal scores keep the order the files were chosen in.
    found.sort_by_key(|x| std::cmp::Reverse(x.score));
    found.truncate(MAX_PASSAGES);

    let link = format!("https://github.com/{owner}/{name}/blob/{sha}");
    let mut out = vec![json!({
        "path": Value::Null,
        "text": outline(&repo, &tree.tree),
        "url": format!("https://github.com/{owner}/{name}/tree/{sha}"),
    })];
    out.extend(found.iter().map(|x| {
        json!({
            "path": x.path,
            "start": x.start,
            "end": x.end,
            "text": x.text,
            "url": format!("{link}/{}#L{}-L{}", encode(&x.path), x.start, x.end),
        })
    }));
    Ok(json!({ "repository": about, "sha": sha, "passages": out }))
}

fn is_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// At most `max` characters, never cutting one in half.
fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// A path for a URL: every byte that is not plainly safe is escaped, `/` kept.
/// A `.` or `..` segment never reaches GitHub: [`readable`] drops those paths.
fn encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/._-".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

const STOP: &[&str] = &[
    "the",
    "and",
    "for",
    "are",
    "was",
    "what",
    "how",
    "does",
    "this",
    "that",
    "with",
    "from",
    "can",
    "you",
    "your",
    "why",
    "who",
    "when",
    "where",
    "which",
    "work",
    "works",
    "into",
    "has",
    "have",
    "about",
    "tell",
    "explain",
    "show",
    "please",
    "project",
    "repository",
    "repo",
    "code",
    "file",
    "files",
    "use",
    "used",
    "uses",
    "its",
];

/// The words of a text, lower-cased, `camelCase` and `snake_case` split.
fn split_words(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut word = String::new();
    let mut lower_before = false;
    for c in text.chars() {
        let boundary = !c.is_alphanumeric() || (c.is_uppercase() && lower_before);
        if boundary && !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
        lower_before = c.is_lowercase();
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

pub fn words(question: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for w in split_words(question) {
        if out.len() == MAX_WORDS {
            break;
        }
        if w.chars().count() > 2 && !STOP.contains(&w.as_str()) {
            out.insert(w);
        }
    }
    out
}

/// "limits" should find `limit.rs`, and "deploy" `deployment.md`.
fn hits(want: &HashSet<String>, word: &str) -> bool {
    want.contains(word)
        || (word.len() > 3
            && want
                .iter()
                .any(|w| w.len() > 3 && (w.starts_with(word) || word.starts_with(w.as_str()))))
}

/// Text worth reading: not generated, vendored, too big, or likely to hold a
/// secret somebody published by mistake.
pub fn readable(e: &Entry) -> bool {
    // A symbolic link has its own small size, and GitHub answers with what it
    // points at: any size, any name.
    if e.kind != "blob" || !e.mode.starts_with("100") || e.size == 0 || e.size > MAX_FILE_BYTES {
        return false;
    }
    let path = e.path.to_lowercase();
    let mut parts: Vec<&str> = path.split('/').collect();
    let file = parts.pop().unwrap_or("");
    if parts.iter().any(|d| {
        matches!(
            *d,
            "" | "."
                | ".."
                | "node_modules"
                | "vendor"
                | "dist"
                | "build"
                | "target"
                | "third_party"
                | "__snapshots__"
        )
    }) {
        return false;
    }
    if file.starts_with(".env")
        || file.contains(".min.")
        || path.contains("credential")
        || path.contains("secret")
        || path.contains("private_key")
        || path.contains("private-key")
        || matches!(
            file,
            "token.json" | "service-account.json" | "service_account.json"
        )
        || matches!(
            file,
            "" | "." | ".." | "package-lock.json" | "pnpm-lock.yaml" | "composer.lock"
        )
    {
        return false;
    }
    match file.rsplit_once('.') {
        None => matches!(
            file,
            "readme" | "license" | "licence" | "makefile" | "dockerfile" | "notice"
        ),
        Some((_, ext)) => matches!(
            ext,
            "md" | "mdx"
                | "txt"
                | "rst"
                | "adoc"
                | "rs"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "py"
                | "go"
                | "java"
                | "kt"
                | "swift"
                | "c"
                | "h"
                | "cc"
                | "cpp"
                | "hpp"
                | "cs"
                | "rb"
                | "php"
                | "sh"
                | "sql"
                | "html"
                | "css"
                | "scss"
                | "vue"
                | "svelte"
                | "astro"
                | "json"
                | "jsonc"
                | "toml"
                | "yaml"
                | "yml"
                | "xml"
                | "graphql"
                | "proto"
                | "dart"
                | "ex"
                | "exs"
                | "scala"
                | "lua"
                | "r"
                | "mz"
        ),
    }
}

/// The files to open for this question: those whose path shares its words,
/// then the ones that say what a repository is.
pub fn choose(tree: &[Entry], want: &HashSet<String>) -> Vec<String> {
    let mut scored: Vec<(usize, usize, &str)> = tree
        .iter()
        .filter(|e| readable(e))
        .filter_map(|e| {
            let distinct: HashSet<String> = split_words(&e.path)
                .into_iter()
                .filter(|w| hits(want, w))
                .collect();
            let depth = e.path.matches('/').count();
            let file = e.path.to_lowercase();
            let general = match file.as_str() {
                "readme.md" | "readme" | "readme.rst" | "readme.txt" => 15,
                "agents.md" | "architecture.md" | "package.json" | "cargo.toml"
                | "pyproject.toml" | "go.mod" => 4,
                _ if file.starts_with("docs/") && depth == 1 => 2,
                _ => 0,
            };
            let score = distinct.len() * 10 + general;
            (score > 0).then_some((score, depth, e.path.as_str()))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    scored
        .into_iter()
        .take(MAX_FILES)
        .map(|x| x.2.to_owned())
        .collect()
}

fn passages(path: &str, text: &str, want: &HashSet<String>) -> Vec<Passage> {
    let lines: Vec<&str> = text.lines().collect();
    let in_path = split_words(path).iter().filter(|w| hits(want, w)).count();
    let readme = path.to_lowercase().starts_with("readme");
    lines
        .chunks(PASSAGE_LINES)
        .enumerate()
        .filter_map(|(i, chunk)| {
            let whole = chunk.join("\n");
            let distinct: HashSet<String> = split_words(&whole)
                .into_iter()
                .filter(|w| hits(want, w))
                .collect();
            // The top of a README is kept with no match: it answers "what is this?".
            let score = distinct.len() * 3 + in_path + usize::from(readme && i == 0);
            let text = clip(&whole, PASSAGE_CHARS);
            // What was cut is not in the link either.
            let shown = text.lines().count().max(1);
            let start = i * PASSAGE_LINES + 1;
            (score > 0 && !text.trim().is_empty()).then(|| Passage {
                path: path.to_owned(),
                start,
                end: start + shown - 1,
                text,
                score,
            })
        })
        .collect()
}

/// What GitHub says it is, and what is at the top of it.
fn outline(repo: &Value, tree: &[Entry]) -> String {
    let mut names: Vec<String> = tree
        .iter()
        .filter(|e| !e.path.contains('/'))
        .map(|e| {
            if e.kind == "tree" {
                format!("{}/", e.path)
            } else {
                e.path.clone()
            }
        })
        .collect();
    let more = names.len().saturating_sub(TOP_LEVEL_NAMES);
    names.truncate(TOP_LEVEL_NAMES);
    let mut out = String::new();
    if let Some(d) = repo["description"].as_str() {
        out.push_str(&format!("Description: {}\n", clip(d, 300)));
    }
    if let Some(l) = repo["language"].as_str() {
        out.push_str(&format!("Main language: {l}\n"));
    }
    out.push_str(&format!(
        "Top level: {}",
        clip(&names.join(", "), PASSAGE_CHARS)
    ));
    if more > 0 {
        out.push_str(&format!(" and {more} more"));
    }
    out
}
