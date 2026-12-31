//! Reading a public repository for the gateway: who can reach it, what it may
//! read, and what it picks.

use super::*;
use crate::github::clear_caches;
use crate::repository::{choose, readable, words, Entry};
use crate::router::{handle, Req};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const README: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RATE_LIMIT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LINK: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn cfg() -> Config {
    Config {
        github_app_id: Some("5579098".into()),
        github_app_private_key: Some(pem("PRIVATE KEY", &pkcs8_der(test_key()))),
        ..auth_config()
    }
}

fn ok(body: Value) -> Option<HttpResponse> {
    Some(HttpResponse {
        status: 200,
        body: body.to_string(),
    })
}

/// GitHub, with one repository whose facts the test chooses.
fn github(repo: Value) -> Mock {
    clear_caches();
    Mock::default().route(move |r| {
        let path = r.url.strip_prefix("https://api.github.com")?;
        if path.starts_with("/app/installations?") {
            return ok(json!([{ "id": 1, "suspended_at": "2026-01-01T00:00:00Z" }, { "id": 7, "suspended_at": null }]));
        }
        if path == "/app/installations/7/access_tokens" {
            return ok(json!({ "token": "public-token", "expires_at": "2027-01-01T00:00:00Z" }));
        }
        if path == "/repos/acme/shop" {
            return ok(repo.clone());
        }
        if path == "/repos/acme/shop/issues/7/comments?per_page=5" {
            return ok(json!([{"user":{"login":"synthetic"},"body":"Synthetic comment"}]));
        }
        if path == "/repos/acme/shop/issues/5" {
            return ok(json!({"number":5,"title":"Repair dashboard","state":"open","body":"Synthetic issue body","updated_at":"2026-12-31T03:00:00Z"}));
        }
        if path == "/repos/acme/shop/pulls/7" {
            return ok(json!({"number":7,"title":"Repair navigation","state":"closed","merged_at":"2026-12-31T03:00:00Z","body":"Synthetic PR body"}));
        }
        if path.starts_with("/repos/acme/shop/issues?") {
            return ok(json!([{"number":5,"title":"Repair dashboard","state":"open"},
                {"number":7,"title":"PR must not be called issue","state":"open","pull_request":{}}]));
        }
        if path.starts_with("/repos/acme/shop/pulls?") {
            return ok(json!([{"number":7,"title":"Repair navigation","state":"open","draft":true}]));
        }
        if path == "/repos/acme/shop/commits/main" {
            return ok(json!({ "sha": SHA }));
        }
        if path.starts_with("/repos/acme/shop/git/trees/") {
            return ok(json!({ "tree": [
                { "path": "README.md", "type": "blob", "sha": README, "mode": "100644", "size": 40 },
                { "path": "src", "type": "tree" },
                { "path": "src/rateLimit.ts", "type": "blob", "sha": RATE_LIMIT, "mode": "100644", "size": 90 },
                { "path": "src/other.ts", "type": "blob", "mode": "100644", "size": 90 },
                { "path": "limit.md", "type": "blob", "sha": LINK, "mode": "120000", "size": 9 },
                { "path": ".env.production", "type": "blob", "mode": "100644", "size": 90 },
            ]}));
        }
        if path == format!("/repos/acme/shop/git/blobs/{README}") {
            return Some(HttpResponse { status: 200, body: "# Shop\nSells maize.".into() });
        }
        if path == format!("/repos/acme/shop/git/blobs/{RATE_LIMIT}") {
            return Some(HttpResponse {
                status: 200,
                body: "// the limit is thirty orders a minute\nexport const ORDER_LIMIT = 30;".into(),
            });
        }
        Some(HttpResponse { status: 404, body: json!({ "message": "Not Found" }).to_string() })
    })
}

fn public() -> Value {
    json!({ "id": 42, "full_name": "acme/shop", "private": false, "visibility": "public",
            "default_branch": "main", "description": "A shop", "language": "TypeScript" })
}

fn ask_at(p: &Mock, url: &str, body: Value) -> (u16, Value) {
    let out = run(handle(
        p,
        &cfg(),
        Req {
            method: "POST".into(),
            url: url.into(),
            headers: vec![],
            body: body.to_string(),
        },
    ));
    (
        out.resp.status,
        serde_json::from_str(&out.resp.body).unwrap(),
    )
}

fn ask(p: &Mock, body: Value) -> (u16, Value) {
    ask_at(p, "https://repositories.internal/v1/public", body)
}

#[test]
fn the_public_address_does_not_serve_it() {
    let p = github(public());
    for host in [
        "github.shamwari.ai",
        "shamwari-github-mcp.example.workers.dev",
    ] {
        let (status, _) = ask_at(
            &p,
            &format!("https://{host}/v1/public"),
            json!({ "repository": "acme/shop" }),
        );
        assert_eq!(status, 404, "{host}");
    }
    assert!(p.requests.borrow().is_empty());
}

#[test]
fn the_internal_host_serves_nothing_else() {
    let p = github(public());
    let (status, _) = ask_at(&p, "https://repositories.internal/mcp", json!({}));
    assert_eq!(status, 404);
}

#[test]
fn a_public_repository_is_described() {
    let (status, v) = ask(&github(public()), json!({ "repository": "acme/shop" }));
    assert_eq!(status, 200);
    assert_eq!(v["repository"]["id"], 42);
    assert_eq!(v["repository"]["full_name"], "acme/shop");
    assert!(v.get("passages").is_none());
}

#[test]
fn a_private_repository_answers_exactly_as_a_missing_one_and_is_not_read() {
    let missing = ask(
        &github(public()),
        json!({ "repository": "acme/none", "question": "limit" }),
    );
    let mut cases = vec![];
    for (private, visibility) in [
        (json!(true), json!("private")),
        (json!(true), json!("internal")),
        (json!(false), json!("internal")),
        (json!(true), json!("public")),
        (Value::Null, json!("public")),
        (json!(false), Value::Null),
    ] {
        let mut r = public();
        r["private"] = private;
        r["visibility"] = visibility;
        cases.push(r);
    }
    for r in cases {
        let p = github(r.clone());
        assert_eq!(
            ask(
                &p,
                json!({ "repository": "acme/shop", "question": "limit" })
            ),
            missing,
            "{r}"
        );
        assert_eq!(
            p.count("/git/trees/") + p.count("/git/blobs/") + p.count("/commits/"),
            0,
            "{r}"
        );
    }
}

#[test]
fn a_name_that_now_belongs_to_another_repository_is_refused() {
    let p = github(public());
    let (status, _) = ask(
        &p,
        json!({ "repository": "acme/shop", "repository_id": 41, "question": "limit" }),
    );
    assert_eq!(status, 404);
    assert_eq!(p.count("/git/blobs/"), 0);
}

#[test]
fn the_token_asks_for_metadata_only_from_an_active_installation() {
    let p = github(public());
    ask(&p, json!({ "repository": "acme/shop" }));
    let reqs = p.requests.borrow();
    let mint = reqs
        .iter()
        .find(|r| r.url.ends_with("/access_tokens"))
        .unwrap();
    assert!(mint.url.contains("/installations/7/"));
    let body: Value = serde_json::from_str(mint.body.as_deref().unwrap()).unwrap();
    assert_eq!(body, json!({ "permissions": { "metadata": "read" } }));
}

#[test]
fn a_question_finds_its_passage_and_links_to_the_commit_it_was_read_at() {
    let (status, v) = ask(
        &github(public()),
        json!({ "repository": "acme/shop", "repository_id": 42, "question": "How does the order limit work?" }),
    );
    assert_eq!(status, 200);
    let ps = v["passages"].as_array().unwrap();
    assert!(ps[0]["path"].is_null());
    assert!(ps[0]["text"].as_str().unwrap().contains("README.md, src/"));
    assert_eq!(ps[1]["path"], "src/rateLimit.ts");
    assert_eq!(
        ps[1]["url"],
        format!("https://github.com/acme/shop/blob/{SHA}/src/rateLimit.ts#L1-L2")
    );
}

#[test]
fn malformed_names_never_reach_github() {
    for bad in ["shop", "a/b/c", "../x", "acme/..", "acme/shop?x=1", ""] {
        let p = github(public());
        assert_eq!(ask(&p, json!({ "repository": bad })).0, 400, "{bad}");
        assert!(p.requests.borrow().is_empty(), "{bad}");
    }
}

#[test]
fn our_own_credentials_failing_is_unavailable_not_missing() {
    clear_caches();
    let p = Mock::default().route(|_| {
        Some(HttpResponse {
            status: 404,
            body: "{}".into(),
        })
    });
    assert_eq!(ask(&p, json!({ "repository": "acme/shop" })).0, 503);
}

fn blob(path: &str) -> Entry {
    Entry {
        path: path.into(),
        kind: "blob".into(),
        sha: SHA.into(),
        mode: "100644".into(),
        size: 10,
    }
}

#[test]
fn generated_vendored_and_secret_looking_files_are_not_opened() {
    for p in [
        "secrets/prod.yaml",
        "keys/service-account.json",
        ".env",
        ".env.local",
        "config/.env.production",
        "node_modules/a/index.js",
        "dist/app.js",
        "app.min.js",
        "package-lock.json",
        "key.pem",
        "deploy/credentials.json",
        "secrets.yaml",
        "logo.png",
        "a/../b.md",
        "../b.md",
    ] {
        assert!(!readable(&blob(p)), "{p}");
    }
    for p in [
        "README.md",
        "README",
        "src/a.rs",
        "docs/plan.md",
        "Dockerfile",
    ] {
        assert!(readable(&blob(p)), "{p}");
    }
}

#[test]
fn files_named_in_the_question_come_first_and_the_readme_is_always_read() {
    let tree = [
        blob("README.md"),
        blob("a.ts"),
        blob("src/usage/limits.ts"),
        blob("docs/usage-limits.md"),
    ];
    let got = choose(&tree, &words("What are the usage limits?"));
    assert_eq!(
        got,
        ["docs/usage-limits.md", "src/usage/limits.ts", "README.md"]
    );
}

#[test]
fn a_link_to_another_file_is_never_followed() {
    let p = github(public());
    ask(
        &p,
        json!({ "repository": "acme/shop", "question": "order limit" }),
    );
    assert_eq!(p.count(LINK), 0);
    assert_eq!(p.count(RATE_LIMIT), 1);
    // Addresses are kept in traces: no file is asked for by its name.
    assert_eq!(p.count("rateLimit"), 0);
    let mut e = blob("notes.md");
    e.mode = "120000".into();
    assert!(!readable(&e));
}

#[test]
fn a_very_long_question_is_matched_on_its_first_words() {
    let long: String = (0..2_000).map(|i| format!("word{i} ")).collect();
    assert_eq!(words(&long).len(), 24);
}

#[test]
fn live_work_context_reads_only_the_selected_repo_and_uses_read_only_paths() {
    let p = github(public());
    let (status, v) = ask(
        &p,
        json!({"repository":"acme/shop","repository_id":42,"question":"Show open issues and PRs"}),
    );
    assert_eq!(status, 200);
    let out = v["passages"].as_array().unwrap();
    assert_eq!(out.len(), 2);
    assert!(out
        .iter()
        .any(|p| p["text"].as_str().unwrap().contains("Repair dashboard")));
    assert!(out
        .iter()
        .any(|p| p["text"].as_str().unwrap().contains("Repair navigation")));
    assert!(out
        .iter()
        .all(|p| p["text"].as_str().unwrap().contains("not exhaustive")));
    assert!(!v.to_string().contains("PR must not be called issue"));
    assert_eq!(p.count("/git/trees/"), 0);
    assert_eq!(p.count("/repos/acme/shop/issues?state=open"), 1);
    assert_eq!(p.count("/repos/acme/shop/pulls?state=open"), 1);
    assert!(p
        .requests
        .borrow()
        .iter()
        .filter(|r| r.url.contains("/repos/"))
        .all(|r| r.method == "GET"));
}

#[test]
fn live_work_detail_returns_exact_number_and_canonical_url() {
    let (status, v) = ask(
        &github(public()),
        json!({"repository":"acme/shop","repository_id":42,"question":"Read PR 7 and comment on it"}),
    );
    assert_eq!(status, 200);
    assert_eq!(
        v["passages"][0]["url"],
        "https://github.com/acme/shop/pull/7"
    );
    assert!(v["passages"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Synthetic PR body"));
    assert!(v["passages"][0]["text"]
        .as_str()
        .unwrap()
        .contains("no GitHub action"));
    assert!(v["passages"][1]["text"]
        .as_str()
        .unwrap()
        .contains("Synthetic comment"));
    let (status, v) = ask(
        &github(public()),
        json!({"repository":"acme/shop","repository_id":42,"question":"Read issue #5"}),
    );
    assert_eq!(status, 200);
    assert_eq!(
        v["passages"][0]["url"],
        "https://github.com/acme/shop/issues/5"
    );
    assert!(v["passages"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Synthetic issue body"));
}

#[test]
fn denied_or_replaced_repository_never_reads_work_items() {
    let p = github(public());
    assert_eq!(
        ask(
            &p,
            json!({"repository":"acme/shop","repository_id":41,"question":"List PRs"})
        )
        .0,
        404
    );
    assert_eq!(p.count("/pulls"), 0);
    let private =
        github(json!({"id":42,"full_name":"acme/shop","private":true,"visibility":"private"}));
    assert_eq!(
        ask(
            &private,
            json!({"repository":"acme/shop","repository_id":42,"question":"Read issue #5"})
        )
        .0,
        404
    );
    assert_eq!(private.count("/issues"), 0);
}

#[test]
fn general_code_question_with_singular_issue_is_still_a_code_read() {
    let p = github(public());
    let (status, _) = ask(
        &p,
        json!({"repository":"acme/shop","repository_id":42,"question":"Fix the issue with the order limit"}),
    );
    assert_eq!(status, 200);
    assert_eq!(p.count("/git/trees/"), 1);
    assert_eq!(p.count("/issues"), 0);
}
