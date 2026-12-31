//! Linking a person's GitHub account: who can finish a link, what is stored,
//! how it is renewed, and that a read uses that person's token and no other.

use super::*;
use crate::link::{person_of, Link, Store};
use crate::router::{handle, Req};
use futures_util::lock::Mutex;
use std::collections::HashMap;
use std::rc::Rc;
use url::Url;

const HOUR: u64 = 3_600_000;
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[derive(Default, Clone)]
struct Mem {
    kept: Rc<RefCell<HashMap<String, String>>>,
    clear_at: Rc<Cell<u64>>,
}

impl Store for Mem {
    async fn get(&self, key: &str) -> Result<Option<String>, String> {
        let kept = self.kept.borrow().get(key).cloned();
        // Gives way once, as real storage does, so two requests can overlap.
        let mut gave_way = false;
        std::future::poll_fn(|cx| {
            if std::mem::replace(&mut gave_way, true) {
                return std::task::Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        })
        .await;
        Ok(kept)
    }
    async fn put(&self, key: &str, value: &str) -> Result<(), String> {
        self.kept.borrow_mut().insert(key.into(), value.into());
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), String> {
        self.kept.borrow_mut().remove(key);
        Ok(())
    }
    async fn clear(&self) -> Result<(), String> {
        self.kept.borrow_mut().clear();
        Ok(())
    }
    async fn clear_at(&self, ms: u64) -> Result<(), String> {
        self.clear_at.set(ms);
        Ok(())
    }
}

fn cfg() -> Config {
    Config {
        github_link_client_id: Some("Iv1.link".into()),
        github_link_client_secret: Some("the-client-secret".into()),
        github_link_redirect_url: Some("https://shamwari.ai/chat/github/".into()),
        github_link_app_slug: Some("shamwari-reader".into()),
        ..Default::default()
    }
}

fn res(status: u16, body: Value) -> Option<HttpResponse> {
    Some(HttpResponse {
        status,
        body: body.to_string(),
    })
}

/// GitHub, where `n` counts the tokens it has given out and `good` is the one it honours.
struct GitHub {
    p: Mock,
    n: Rc<Cell<u32>>,
    good: Rc<RefCell<String>>,
    renews: Rc<Cell<bool>>,
    identity: Rc<RefCell<Value>>,
}

fn github() -> GitHub {
    github_with_secret("the-client-secret".into())
}

fn github_with_secret(secret: String) -> GitHub {
    let n = Rc::new(Cell::new(0));
    let good = Rc::new(RefCell::new(String::new()));
    let renews = Rc::new(Cell::new(true));
    let identity = Rc::new(RefCell::new(json!({ "id": 9, "login": "tariro" })));
    let (n2, good2, renews2, identity2) =
        (n.clone(), good.clone(), renews.clone(), identity.clone());
    let p = Mock::default().route(move |r| {
        if r.url == "https://github.com/login/oauth/access_token" {
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(r.body.as_deref().unwrap().as_bytes())
                    .into_owned()
                    .collect();
            if form.get("client_secret").map(String::as_str) != Some(secret.as_str()) {
                return res(200, json!({ "error": "incorrect_client_credentials" }));
            }
            if form.contains_key("refresh_token") {
                let now = format!("refresh-{}", n2.get());
                if !renews2.get() || form["refresh_token"] != now {
                    return res(200, json!({ "error": "bad_refresh_token" }));
                }
            } else if form["code"] != "good-code" || form["code_verifier"].len() != 43 {
                return res(200, json!({ "error": "bad_verification_code" }));
            }
            n2.set(n2.get() + 1);
            *good2.borrow_mut() = format!("access-{}", n2.get());
            return res(
                200,
                json!({ "access_token": format!("access-{}", n2.get()), "expires_in": 28800,
                        "refresh_token": format!("refresh-{}", n2.get()), "refresh_token_expires_in": 15897600 }),
            );
        }
        let path = r.url.strip_prefix("https://api.github.com")?;
        if path == "/applications/Iv1.link/grant" || path == "/applications/Iv1.link/token" {
            return res(204, Value::Null);
        }
        let bearer = r.headers.iter().find(|(k, _)| k == "Authorization")?.1.clone();
        if bearer != format!("Bearer {}", good2.borrow()) {
            return res(401, json!({ "message": "Bad credentials" }));
        }
        match path {
            "/user" => {
                let identity = identity2.borrow();
                if identity.is_null() { res(503, Value::Null) } else { res(200, identity.clone()) }
            },
            "/user/installations?per_page=100" => res(
                200,
                json!({ "installations": [
                    { "id": 1 }, { "id": 2, "suspended_at": "2026-01-01T00:00:00Z" }, { "id": 3, "suspended_at": null }
                ]}),
            ),
            "/user/installations/1/repositories?per_page=100" => res(
                200,
                json!({ "total_count": 2, "repositories": [
                    { "id": 42, "full_name": "acme/shop", "private": true },
                    { "id": 41, "full_name": "acme/Docs", "private": false },
                ]}),
            ),
            "/user/installations/3/repositories?per_page=100" => res(500, Value::Null),
            "/repos/acme/shop" => res(
                200,
                json!({ "id": 42, "full_name": "acme/shop", "private": true, "visibility": "private", "default_branch": "main" }),
            ),
            "/repos/locked/one" => res(403, json!({ "message": "Resource protected by organization SAML enforcement." })),
            "/repos/acme/shop/issues/9" => res(200, json!({"number":9,"title":"Private issue","state":"open","body":"Private synthetic body"})),
            "/repos/acme/shop/pulls/11" => res(200, json!({"number":11,"title":"Private PR","state":"open","draft":true,"body":"Private synthetic PR"})),
            "/repos/acme/shop/commits/main" => res(200, json!({ "sha": SHA })),
            _ if path.starts_with("/repos/acme/shop/git/trees/") => res(
                200,
                json!({ "tree": [{ "path": "README.md", "type": "blob", "sha": SHA, "mode": "100644", "size": 9 }]}),
            ),
            _ if path == format!("/repos/acme/shop/git/blobs/{SHA}") => Some(HttpResponse {
                status: 200,
                body: "Our prices.".into(),
            }),
            _ => res(404, json!({ "message": "Not Found" })),
        }
    });
    GitHub {
        p,
        n,
        good,
        renews,
        identity,
    }
}

fn call_with(g: &GitHub, cfg: &Config, m: &Mem, path: &str, body: Value) -> (u16, Value) {
    let lock = Mutex::new(());
    let link = Link {
        p: &g.p,
        cfg,
        store: m,
        lock: &lock,
    };
    let r = run(link.handle(path, &body.to_string()));
    (r.status, serde_json::from_str(&r.body).unwrap())
}

fn call(g: &GitHub, m: &Mem, action: &str, extra: Value) -> (u16, Value) {
    let mut body = json!({ "person": "p_1" });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    call_with(g, &cfg(), m, &format!("/v1/link/{action}"), body)
}

fn start(g: &GitHub, m: &Mem) -> HashMap<String, String> {
    let (status, v) = call(g, m, "start", json!({}));
    assert_eq!(status, 200);
    let url = Url::parse(v["url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("github.com"));
    url.query_pairs().into_owned().collect()
}

fn linked() -> (GitHub, Mem) {
    let (g, m) = (github(), Mem::default());
    let state = start(&g, &m)["state"].clone();
    let done = call(
        &g,
        &m,
        "finish",
        json!({ "code": "good-code", "state": state }),
    );
    assert_eq!(done, (200, json!({ "linked": true, "login": "tariro" })));
    (g, m)
}

#[test]
fn a_link_is_started_finished_and_seen() {
    let (g, m) = (github(), Mem::default());
    let q = start(&g, &m);
    assert_eq!(q["client_id"], "Iv1.link");
    assert_eq!(q["redirect_uri"], "https://shamwari.ai/chat/github/");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!((q["state"].len(), q["code_challenge"].len()), (43, 43));
    assert!(g.p.requests.borrow().is_empty());
    // An unfinished sign-in is deleted on its own.
    assert_eq!(m.clear_at.get(), NOW_MS + 600_000);

    let (g, m) = linked();
    assert_eq!(
        call(&g, &m, "status", json!({})).1,
        json!({ "available": true, "linked": true, "login": "tariro" })
    );
    assert_eq!(m.clear_at.get(), NOW_MS + 15_897_600_000);
}

#[test]
fn only_the_person_who_started_a_sign_in_can_finish_it() {
    let g = github();
    let (sender, reader) = (Mem::default(), Mem::default());
    let sent = start(&g, &sender)["state"].clone();
    // The reader opened a link the sender made. The code is real; the sign-in is not theirs.
    let body = json!({ "code": "good-code", "state": sent });
    assert_eq!(call(&g, &reader, "finish", body.clone()).0, 409);
    // Nor when the reader has a sign-in of their own under way, which still works after.
    let own = start(&g, &reader)["state"].clone();
    assert_eq!(call(&g, &reader, "finish", body).0, 409);
    assert_eq!(g.n.get(), 0);
    let body = json!({ "code": "good-code", "state": own });
    assert_eq!(call(&g, &reader, "finish", body).0, 200);
}

#[test]
fn a_sign_in_works_once_and_for_ten_minutes() {
    let (g, m) = (github(), Mem::default());
    let state = start(&g, &m)["state"].clone();
    let bad = json!({ "code": "bad-code", "state": state });
    assert_eq!(call(&g, &m, "finish", bad).1["error"], "link_expired");
    let good = json!({ "code": "good-code", "state": state });
    assert_eq!(call(&g, &m, "finish", good).1["error"], "link_expired");

    let state = start(&g, &m)["state"].clone();
    g.p.now.set(NOW_MS + 600_000);
    let late = json!({ "code": "good-code", "state": state });
    assert_eq!(call(&g, &m, "finish", late).1["error"], "link_expired");
    assert_eq!(g.n.get(), 0);
}

#[test]
fn what_is_stored_opens_only_for_that_person_and_secret() {
    let (g, m) = linked();
    let kept = m.kept.borrow().values().cloned().collect::<String>();
    for secret in ["access-1", "refresh-1", "tariro"] {
        assert!(!kept.contains(secret));
    }
    let other = m.kept.borrow().clone();
    let copied = Mem {
        kept: Rc::new(RefCell::new(other)),
        ..Default::default()
    };
    let (_, v) = call_with(
        &g,
        &cfg(),
        &copied,
        "/v1/link/status",
        json!({ "person": "p_2" }),
    );
    assert_eq!(v["linked"], false);
    let changed = Config {
        github_link_client_secret: Some("another".into()),
        ..cfg()
    };
    let (_, v) = call_with(
        &g,
        &changed,
        &m,
        "/v1/link/status",
        json!({ "person": "p_1" }),
    );
    assert_eq!(v["linked"], false);
    assert!(m.kept.borrow().is_empty());
}

#[test]
fn a_private_repository_is_read_with_the_persons_token() {
    let (g, m) = linked();
    let ask = json!({ "repository": "acme/shop", "repository_id": 42, "question": "prices" });
    let (status, v) = call(&g, &m, "read", ask);
    assert_eq!(status, 200);
    assert_eq!(v["repository"]["private"], true);
    assert_eq!(v["passages"][1]["text"], "Our prices.");
    assert!(g
        .p
        .requests
        .borrow()
        .iter()
        .filter(|r| r.url.contains("/repos/"))
        .all(|r| {
            r.headers
                .contains(&("Authorization".into(), "Bearer access-1".into()))
        }));
}

#[test]
fn a_read_needs_the_number_and_a_repository_they_can_open() {
    let (g, m) = linked();
    let read = |b: Value| call(&g, &m, "read", b);
    assert_eq!(
        read(json!({ "repository": "acme/shop", "question": "x" })).0,
        400
    );
    assert_eq!(read(json!({ "question": "x" })).0, 400);
    assert_eq!(read(json!({ "repository": "../x" })).0, 400);
    assert_eq!(
        read(json!({ "repository": "acme/shop", "repository_id": 7, "question": "x" })).0,
        404
    );
    assert_eq!(read(json!({ "repository": "other/secret" })).0, 404);
    let (status, v) = read(json!({ "repository": "locked/one" }));
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("organisation_sign_in_required"))
    );
    let (status, v) = call(
        &g,
        &Mem::default(),
        "read",
        json!({ "repository": "acme/shop" }),
    );
    assert_eq!((status, v["error"].as_str()), (409, Some("not_linked")));
}

#[test]
fn the_list_is_what_github_gives_for_both_and_says_when_it_is_short() {
    let (g, m) = linked();
    let (status, v) = call(&g, &m, "repositories", json!({}));
    assert_eq!(status, 200);
    assert_eq!(
        v["repositories"],
        json!([
            { "id": 41, "full_name": "acme/Docs", "private": false },
            { "id": 42, "full_name": "acme/shop", "private": true },
        ])
    );
    // One organisation could not be read.
    assert_eq!(v["more"], true);
    assert_eq!(
        v["choose_url"],
        "https://github.com/apps/shamwari-reader/installations/new"
    );
    assert_eq!(g.p.count("/user/installations/2/"), 0);
}

#[test]
fn a_token_is_renewed_before_it_ends_once_even_for_two_at_a_time() {
    let (g, m) = linked();
    g.p.now.set(NOW_MS + 8 * HOUR - 60_000);
    let (cfg, lock) = (cfg(), Mutex::new(()));
    let link = Link {
        p: &g.p,
        cfg: &cfg,
        store: &m,
        lock: &lock,
    };
    let body = json!({ "person": "p_1", "repository": "acme/shop" }).to_string();
    let (a, b) = run(futures::future::join(
        link.handle("/v1/link/read", &body),
        link.handle("/v1/link/read", &body),
    ));
    assert_eq!((a.status, b.status), (200, 200));
    assert_eq!(g.n.get(), 2);
    assert_eq!(call(&g, &m, "status", json!({})).1["login"], "tariro");
}

#[test]
fn a_link_github_no_longer_honours_is_forgotten() {
    // Removed on GitHub during the token's life.
    let (g, m) = linked();
    *g.good.borrow_mut() = "none".into();
    let (status, v) = call(&g, &m, "read", json!({ "repository": "acme/shop" }));
    assert_eq!((status, v["error"].as_str()), (409, Some("not_linked")));
    assert!(m.kept.borrow().is_empty());
    // Or found out at the next renewal.
    let (g, m) = linked();
    g.renews.set(false);
    g.p.now.set(NOW_MS + 9 * HOUR);
    assert_eq!(call(&g, &m, "repositories", json!({})).0, 409);
    assert!(m.kept.borrow().is_empty());
}

#[test]
fn a_fault_of_ours_does_not_sign_anyone_out() {
    let (g, m) = linked();
    let before = m.kept.borrow().clone();
    let broken = Mock::default().route(|_| res(502, Value::Null));
    broken.now.set(NOW_MS + 9 * HOUR);
    let g = GitHub { p: broken, ..g };
    let (status, v) = call(&g, &m, "read", json!({ "repository": "acme/shop" }));
    assert_eq!((status, v["error"].as_str()), (503, Some("unavailable")));
    assert_eq!(*m.kept.borrow(), before);
}

/// The tokens this App told GitHub to stop honouring, one at a time.
fn dropped(g: &GitHub) -> Vec<String> {
    let requests = g.p.requests.borrow();
    let ends = |r: &&HttpRequest| r.method == "DELETE" && r.url.ends_with("/token");
    requests
        .iter()
        .filter(ends)
        .map(|r| {
            let body: Value = serde_json::from_str(r.body.as_deref().unwrap()).unwrap();
            body["access_token"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn a_token_that_is_not_kept_is_ended_at_github() {
    // Linking again replaces the first one.
    let (g, m) = linked();
    let state = start(&g, &m)["state"].clone();
    let again = json!({ "code": "good-code", "state": state });
    assert_eq!(call(&g, &m, "finish", again).0, 200);
    assert_eq!(dropped(&g), ["access-1"]);
    assert_eq!(call(&g, &m, "status", json!({})).1["linked"], true);
    // GitHub gave a token and then would not say whose it is.
    let g = GitHub {
        p: Mock::default().route(|r| {
            if r.url.ends_with("/access_token") {
                return res(200, json!({ "access_token": "lost", "expires_in": 60, "refresh_token": "r", "refresh_token_expires_in": 600 }));
            }
            res(if r.method == "DELETE" { 204 } else { 502 }, Value::Null)
        }),
        ..g
    };
    let m = Mem::default();
    let state = start(&g, &m)["state"].clone();
    let body = json!({ "code": "good-code", "state": state });
    assert_eq!(call(&g, &m, "finish", body).0, 503);
    assert_eq!(dropped(&g), ["lost"]);
    assert_eq!(call(&g, &m, "status", json!({})).1["linked"], false);
}

#[test]
fn removing_a_link_forgets_it_here_and_on_github() {
    let (g, m) = linked();
    let (status, v) = call(&g, &m, "remove", json!({}));
    assert_eq!((status, v["revoked"].as_bool()), (200, Some(true)));
    assert!(m.kept.borrow().is_empty());
    let last = g.p.requests.borrow().last().unwrap().clone();
    assert_eq!(last.method, "DELETE");
    assert_eq!(
        last.body.unwrap(),
        json!({ "access_token": "access-1" }).to_string()
    );
    // Forgotten here even when GitHub does not answer, and it says so.
    let (g, m) = linked();
    let g = GitHub {
        p: Mock::default(),
        ..g
    };
    assert_eq!(call(&g, &m, "remove", json!({})).1["revoked"], false);
    assert!(m.kept.borrow().is_empty());
}

#[test]
fn it_is_off_until_it_is_set_up() {
    let (g, m) = (github(), Mem::default());
    let off = Config::default();
    let ask = |a: &str| call_with(&g, &off, &m, a, json!({ "person": "p_1" }));
    assert_eq!(ask("/v1/link/status").1["available"], false);
    for a in ["start", "repositories", "finish"] {
        assert_eq!(ask(&format!("/v1/link/{a}")).0, 503, "{a}");
    }
    assert!(g.p.requests.borrow().is_empty() && m.kept.borrow().is_empty());
}

#[test]
fn a_request_must_name_a_person() {
    for bad in [
        "",
        "{}",
        r#"{"person":""}"#,
        r#"{"person":"a b"}"#,
        r#"{"person":5}"#,
        r#"{"person":"a/b"}"#,
    ] {
        assert_eq!(person_of(bad), None, "{bad}");
    }
    assert_eq!(
        person_of(r#"{"person":"user_01AB-c"}"#).as_deref(),
        Some("user_01AB-c")
    );
}

#[test]
fn the_public_address_does_not_serve_it() {
    let g = github();
    let out = run(handle(
        &g.p,
        &cfg(),
        Req {
            method: "POST".into(),
            url: "https://github.shamwari.ai/v1/link/status".into(),
            headers: vec![],
            body: json!({ "person": "p_1" }).to_string(),
        },
    ));
    assert_eq!(out.resp.status, 404);
}

#[test]
fn new_link_requires_a_positive_numeric_id() {
    for identity in [
        json!({"login":"tariro"}),
        json!({"id":"9","login":"tariro"}),
        json!({"id":0,"login":"tariro"}),
    ] {
        let (g, m) = (github(), Mem::default());
        *g.identity.borrow_mut() = identity;
        let state = start(&g, &m)["state"].clone();
        assert_eq!(
            call(&g, &m, "finish", json!({"code":"good-code","state":state})).0,
            503
        );
        assert_eq!(dropped(&g), ["access-1"]);
        assert_eq!(call(&g, &m, "status", json!({})).1["linked"], false);
    }
}

#[test]
fn refresh_preserves_numeric_identity_but_accepts_a_renamed_login() {
    let (g, m) = linked();
    g.p.now.set(NOW_MS + 8 * HOUR - 60_000);
    *g.identity.borrow_mut() = json!({"id":9,"login":"renamed"});
    assert_eq!(call(&g, &m, "repositories", json!({})).0, 200);
    assert_eq!(call(&g, &m, "status", json!({})).1["login"], "renamed");
    g.p.now.set(NOW_MS + 16 * HOUR - 120_000);
    *g.identity.borrow_mut() = json!({"id":99,"login":"renamed"});
    let before = g.p.count("/user/installations");
    assert_eq!(
        call(&g, &m, "repositories", json!({})).1["error"],
        "not_linked"
    );
    assert_eq!(g.p.count("/user/installations"), before);
    assert_eq!(dropped(&g), ["access-3"]);
    assert_eq!(call(&g, &m, "status", json!({})).1["linked"], false);
}

#[test]
fn transient_identity_failure_does_not_reuse_or_lose_the_refreshed_token() {
    let (g, m) = linked();
    g.p.now.set(NOW_MS + 8 * HOUR - 60_000);
    *g.identity.borrow_mut() = Value::Null;
    let before = g.p.count("/user/installations");
    assert_eq!(call(&g, &m, "repositories", json!({})).0, 503);
    assert_eq!(call(&g, &m, "status", json!({})).0, 503);
    assert_eq!(g.p.count("/user/installations"), before);
    assert_eq!(g.n.get(), 2);
    *g.identity.borrow_mut() = json!({"id":9,"login":"tariro"});
    assert_eq!(call(&g, &m, "repositories", json!({})).0, 200);
    assert_eq!(g.n.get(), 2);
}

#[test]
fn legacy_record_backfills_identity_from_the_existing_token() {
    // Generate an ephemeral fixture key instead of passing a hard-coded
    // cryptographic value directly into the storage encryption primitive.
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    let secret = crate::util::b64url_encode(&bytes);
    let g = github_with_secret(secret.clone());
    let m = Mem::default();
    let cfg = Config {
        github_link_client_secret: Some(secret.clone()),
        ..cfg()
    };
    // Simulate a token issued before the immutable ID was stored.
    g.n.set(1);
    *g.good.borrow_mut() = "access-1".into();
    let legacy = json!({
        "access":"access-1", "access_until":NOW_MS + 8 * HOUR,
        "refresh":"refresh-1", "refresh_until":NOW_MS + 15_897_600_000u64,
        "login":"old-login"
    });
    m.kept.borrow_mut().insert(
        "token".into(),
        crate::link::seal_test_record(&secret, "p_1", &legacy),
    );
    let ask = |action| call_with(&g, &cfg, &m, action, json!({"person":"p_1"}));
    assert_eq!(ask("/v1/link/status").1["login"], "tariro");
    assert_eq!(g.n.get(), 1);
    g.p.now.set(NOW_MS + 8 * HOUR - 60_000);
    *g.identity.borrow_mut() = json!({"id":999,"login":"tariro"});
    assert_eq!(ask("/v1/link/repositories").1["error"], "not_linked");
}

#[test]
fn linked_work_reads_use_only_person_token_and_require_the_selected_id() {
    let (g, m) = linked();
    let (status, v) = call(
        &g,
        &m,
        "read",
        json!({"repository":"acme/shop","repository_id":42,"question":"Read issue #9"}),
    );
    assert_eq!(status, 200);
    assert!(v["passages"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Private synthetic body"));
    let (status, v) = call(
        &g,
        &m,
        "read",
        json!({"repository":"acme/shop","repository_id":42,"question":"Read PR #11"}),
    );
    assert_eq!(status, 200);
    assert!(v["passages"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Private synthetic PR"));
    assert_eq!(
        call(
            &g,
            &m,
            "read",
            json!({"repository":"acme/shop","question":"Read issue #9"})
        )
        .0,
        400
    );
    assert_eq!(
        call(
            &g,
            &m,
            "read",
            json!({"repository":"acme/shop","repository_id":99,"question":"Read PR #11"})
        )
        .0,
        404
    );
    assert_eq!(g.p.count("/repos/acme/shop/issues/9"), 1);
    assert_eq!(g.p.count("/repos/acme/shop/pulls/11"), 1);
    let requests = g.p.requests.borrow();
    let reads = requests
        .iter()
        .filter(|r| {
            r.url.contains("/repos/acme/shop/issues/") || r.url.contains("/repos/acme/shop/pulls/")
        })
        .collect::<Vec<_>>();
    assert!(reads.iter().all(|r| r.method == "GET"
        && r.headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer access-1")));
}
