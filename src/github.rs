//! GitHub App client.
//!
//! Does the three things that matter by hand:
//!
//!   1. Sign an App JWT (RS256).
//!   2. Exchange it for an INSTALLATION token scoped down to one repository
//!      and a reduced permission set.
//!   3. Call the REST API with that token.
//!
//! Step 2 is the security story. The App holds more than the agent needs
//! (it may hold `workflows`, and its installation may hold `contents:write`);
//! an installation token may request a SUBSET of what the App holds, so the
//! agent runs with `pull_requests: write`, `issues: write`, `contents: read`
//! and NO `workflows`. It can review and file; it cannot push a workflow file
//! or cut a release.

use crate::config::{non_empty, Config};
use crate::error::{Failure, GitHubError};
use crate::platform::{HttpRequest, HttpResponse, Platform};
use crate::util::{b64_decode, b64url_encode, parse_iso8601_ms, split_csv};
use rsa::pkcs8::DecodePrivateKey;
use rsa::PrivateKey;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

pub type GhResult<T> = Result<T, Failure>;

pub const DEFAULT_PERMISSIONS: &str =
    "pull_requests:write,issues:write,contents:read,metadata:read";
/// Webhook-only reviews read diffs and create commit comments (Contents read
/// suffices for the documented create endpoint). Never request write grants.
pub const PUBLIC_REVIEW_PERMISSIONS: &str =
    "pull_requests:read,issues:read,contents:read,metadata:read";

fn api(cfg: &Config) -> &str {
    non_empty(&cfg.github_api).unwrap_or("https://api.github.com")
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

/// Resolve "owner/repo" into its two parts, or refuse a malformed slug.
///
/// Checked before a token is minted, so a malformed slug never reaches
/// GitHub. There is no worker-side repository list: the outer bound is what
/// each installation grants (GitHub's own repository selection), and the
/// token mint narrows it further, per repository and per permission.
pub fn resolve_repo(repo: &str) -> Result<(String, String), GitHubError> {
    let slug = repo.trim();
    let mut it = slug.split('/');
    let (owner, name) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    let segment = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if !segment(owner) || !segment(name) || it.next().is_some() {
        return Err(GitHubError::new(
            format!("malformed repo \"{slug}\", expected owner/repo"),
            400,
        ));
    }
    Ok((owner.to_owned(), name.to_owned()))
}

// ---------------------------------------------------------------------------
// App JWT
// ---------------------------------------------------------------------------

/// DER length octets: short form below 128, long form at or above it.
pub fn der_length(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let mut bytes = vec![];
    let mut v = n;
    while v > 0 {
        bytes.insert(0, (v & 0xff) as u8);
        v >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

/// Wrap a PKCS#1 RSA key in the PKCS#8 envelope:
///
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID rsaEncryption, NULL }, OCTET STRING pkcs1 }`
///
/// GitHub hands out "BEGIN RSA PRIVATE KEY" (PKCS#1). Rather than make every
/// operator run `openssl pkcs8 -topk8`, the Worker wraps it itself.
pub fn pkcs1_to_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    let version = [0x02, 0x01, 0x00];
    // rsaEncryption (1.2.840.113549.1.1.1) + NULL params.
    let algorithm = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut octet = vec![0x04];
    octet.extend(der_length(pkcs1.len()));
    let body_len = version.len() + algorithm.len() + octet.len() + pkcs1.len();
    let mut out = vec![0x30];
    out.extend(der_length(body_len));
    out.extend(version);
    out.extend(algorithm);
    out.extend(octet);
    out.extend(pkcs1);
    out
}

/// The DER bytes of a PEM private key and whether it is PKCS#1.
pub fn pem_body(pem: &str) -> Result<(Vec<u8>, bool), GitHubError> {
    let bad = || GitHubError::new("GITHUB_APP_PRIVATE_KEY is empty or not a PEM", 500);
    let trimmed = pem.trim();
    // Insist on the markers: without them any base64-shaped string would
    // survive to produce a junk key that fails much later with an opaque error.
    let begin = trimmed.find("-----BEGIN ").ok_or_else(bad)?;
    let after = &trimmed[begin + "-----BEGIN ".len()..];
    let label_end = after.find("-----").ok_or_else(bad)?;
    let label = &after[..label_end];
    if !label.ends_with("PRIVATE KEY") || !label.chars().all(|c| c.is_ascii_uppercase() || c == ' ')
    {
        return Err(bad());
    }
    let pkcs1 = trimmed.contains("BEGIN RSA PRIVATE KEY");
    let body_start = begin + "-----BEGIN ".len() + label_end + "-----".len();
    let body = &trimmed[body_start..];
    let body = match body.find("-----END ") {
        Some(i) => &body[..i],
        None => body,
    };
    let base64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    if base64.is_empty() {
        return Err(bad());
    }
    let der = b64_decode(&base64).map_err(|_| bad())?;
    Ok((der, pkcs1))
}

thread_local! {
    static SIGNING_KEY: RefCell<Option<Rc<PrivateKey>>> = const { RefCell::new(None) };
}

fn signing_key(cfg: &Config) -> Result<Rc<PrivateKey>, GitHubError> {
    if let Some(k) = SIGNING_KEY.with(|c| c.borrow().clone()) {
        return Ok(k);
    }
    let Some(pem) = non_empty(&cfg.github_app_private_key) else {
        return Err(GitHubError::new("GITHUB_APP_PRIVATE_KEY is not set", 500));
    };
    let (der, pkcs1) = pem_body(pem)?;
    let pkcs8 = if pkcs1 { pkcs1_to_pkcs8(&der) } else { der };
    let key = PrivateKey::from_pkcs8_der(&pkcs8).map_err(|_| {
        GitHubError::new("GITHUB_APP_PRIVATE_KEY is not a valid RSA private key", 500)
    })?;
    let key = Rc::new(key);
    SIGNING_KEY.with(|c| *c.borrow_mut() = Some(key.clone()));
    Ok(key)
}

/// Forget the parsed key and cached tokens (tests).
pub fn clear_caches() {
    SIGNING_KEY.with(|c| *c.borrow_mut() = None);
    TOKEN_CACHE.with(|c| c.borrow_mut().clear());
}

/// Mint an App JWT. `iat` is backdated 60s because GitHub rejects a token
/// whose `iat` is in the future relative to its own clock and a Worker's
/// clock can be marginally ahead. Ten-minute maximum life; nine is polite.
pub fn app_jwt<P: Platform>(p: &P, cfg: &Config) -> Result<String, GitHubError> {
    let app_id = cfg.github_app_id.as_deref().unwrap_or("").trim();
    if app_id.is_empty() {
        return Err(GitHubError::new("GITHUB_APP_ID is not set", 500));
    }
    let now = (p.now_ms() / 1000) as i64;
    let header = json!({ "alg": "RS256", "typ": "JWT" });
    let payload = json!({ "iat": now - 60, "exp": now + 540, "iss": app_id });
    let unsigned = format!(
        "{}.{}",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(payload.to_string().as_bytes())
    );
    let key = signing_key(cfg)?;
    let sig = key
        .pkcs1v15_sign::<Sha256>(unsigned.as_bytes())
        .map_err(|_| GitHubError::new("signing the App JWT failed", 500))?;
    Ok(format!("{unsigned}.{}", b64url_encode(&sig)))
}

// ---------------------------------------------------------------------------
// Installation tokens, scoped down
// ---------------------------------------------------------------------------

thread_local! {
    // Per-isolate cache keyed by owner/repo (lower-cased): token + expiry ms.
    static TOKEN_CACHE: RefCell<HashMap<String, (String, u64)>> = RefCell::new(HashMap::new());
}

/// The permission set a minted token asks for: GITHUB_TOKEN_PERMISSIONS, or
/// the default.
pub fn requested_permissions(cfg: &Config) -> Map<String, Value> {
    let spec = if cfg.public_review_only {
        PUBLIC_REVIEW_PERMISSIONS
    } else {
        non_empty(&cfg.github_token_permissions).unwrap_or(DEFAULT_PERMISSIONS)
    };
    let mut out = Map::new();
    for pair in split_csv(Some(spec)) {
        let mut it = pair.splitn(2, ':').map(str::trim);
        let name = it.next().unwrap_or("");
        let level = it.next().unwrap_or("");
        if !name.is_empty() && !level.is_empty() {
            out.insert(name.to_owned(), Value::String(level.to_owned()));
        }
    }
    out
}

fn default_headers() -> Vec<(String, String)> {
    vec![
        ("Accept".into(), "application/vnd.github+json".into()),
        ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
        ("User-Agent".into(), "shamwari-github-mcp".into()),
    ]
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value.to_owned()));
}

async fn net<P: Platform>(p: &P, req: HttpRequest) -> GhResult<HttpResponse> {
    p.fetch(req)
        .await
        .map_err(|e| Failure::Internal(format!("fetch failed: {e}")))
}

/// One GitHub JSON call. Non-2xx becomes a [`GitHubError`] whose message is
/// GitHub's own, so a missing permission is diagnosable rather than mysterious.
async fn github_json<P: Platform>(
    p: &P,
    method: &str,
    url: String,
    extra: Vec<(String, String)>,
    body: Option<String>,
    context: &str,
) -> GhResult<Value> {
    let mut headers = default_headers();
    for (k, v) in extra {
        set_header(&mut headers, &k, &v);
    }
    let res = net(
        p,
        HttpRequest {
            method: method.to_owned(),
            url,
            headers,
            body,
        },
    )
    .await?;
    let parsed = if res.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&res.body).unwrap_or(Value::String(res.body.clone()))
    };
    if !res.ok() {
        let message = parsed
            .get("message")
            .map(|m| m.as_str().map(str::to_owned).unwrap_or(m.to_string()))
            .unwrap_or_else(|| format!("HTTP {}", res.status));
        return Err(
            GitHubError::new(format!("{context}: {message}"), res.status)
                .with_detail(parsed)
                .into(),
        );
    }
    Ok(parsed)
}

/// Which requested permissions an installation does not satisfy, as
/// `name:level`. `write` satisfies a `read` request; `read` does not satisfy
/// `write`. Getting that backwards would hide a real gap or report a false one.
pub fn missing_permissions(
    requested: &Map<String, Value>,
    granted: &Map<String, Value>,
) -> Vec<String> {
    requested
        .iter()
        .filter(|(perm, level)| {
            let level = level.as_str().unwrap_or("");
            match granted.get(*perm).and_then(Value::as_str) {
                None | Some("") => true,
                Some(held) => level == "write" && held != "write",
            }
        })
        .map(|(perm, level)| format!("{perm}:{}", level.as_str().unwrap_or("")))
        .collect()
}

/// Exact differences, not the permissive read-vs-write comparison used for a
/// token mint. An unexpectedly broader grant is reviewable even if tools work.
pub fn permission_changes(
    expected: &Map<String, Value>,
    actual: &Map<String, Value>,
) -> Vec<Value> {
    let keys: std::collections::BTreeSet<_> = expected.keys().chain(actual.keys()).collect();
    keys.into_iter()
        .filter(|key| expected.get(*key) != actual.get(*key))
        .map(|key| {
            json!({
                "permission": key,
                "expected": expected.get(key),
                "actual": actual.get(key),
            })
        })
        .collect()
}

async fn installation_for<P: Platform>(
    p: &P,
    cfg: &Config,
    owner: &str,
    name: &str,
    jwt: &str,
) -> GhResult<Value> {
    github_json(
        p,
        "GET",
        format!("{}/repos/{owner}/{name}/installation", api(cfg)),
        vec![("Authorization".into(), format!("Bearer {jwt}"))],
        None,
        &format!("resolving the App installation on {owner}/{name}"),
    )
    .await
}

async fn installation_token<P: Platform>(
    p: &P,
    cfg: &Config,
    owner: &str,
    name: &str,
) -> GhResult<String> {
    if let Some(scope) = &cfg.review_delivery {
        return delivery_token(p, cfg, owner, name, scope).await;
    }
    if cfg.public_review_only {
        return Err(
            GitHubError::new("review requires an authenticated webhook target", 403).into(),
        );
    }
    let cache_key = format!("{owner}/{name}").to_lowercase();
    if let Some((tok, expires)) = TOKEN_CACHE.with(|c| c.borrow().get(&cache_key).cloned()) {
        if expires.saturating_sub(60_000) > p.now_ms() {
            return Ok(tok);
        }
    }

    let jwt = app_jwt(p, cfg)?;
    let install = installation_for(p, cfg, owner, name, &jwt).await?;
    let Some(id) = install.get("id").and_then(Value::as_i64) else {
        return Err(GitHubError::new(
            format!("no installation id returned for {owner}/{name}"),
            502,
        )
        .with_detail(install)
        .into());
    };

    let minted = github_json(
        p,
        "POST",
        format!("{}/app/installations/{id}/access_tokens", api(cfg)),
        vec![
            ("Authorization".into(), format!("Bearer {jwt}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(
            json!({
                "repositories": [name],
                "permissions": requested_permissions(cfg),
            })
            .to_string(),
        ),
        &format!("minting a scoped installation token for {owner}/{name}"),
    )
    .await?;

    let Some(token) = minted.get("token").and_then(Value::as_str) else {
        return Err(
            GitHubError::new("no token in installation token response", 502)
                .with_detail(minted)
                .into(),
        );
    };
    let expires = minted
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(parse_iso8601_ms)
        .unwrap_or_else(|| p.now_ms() + 30 * 60_000);
    let token = token.to_owned();
    TOKEN_CACHE.with(|c| {
        c.borrow_mut().insert(cache_key, (token.clone(), expires));
    });
    Ok(token)
}

/// A signed delivery can run after a repository changed names or installation.
/// Never use the ordinary name-based token cache for it. Revalidate the actual
/// installation and target each operation, then mint by repository ID. For
/// mentions also recheck the current human's write-level repository role.
async fn delivery_token<P: Platform>(
    p: &P,
    cfg: &Config,
    owner: &str,
    name: &str,
    scope: &crate::config::ReviewDelivery,
) -> GhResult<String> {
    let denied = || GitHubError::new("webhook target or actor not authorized", 403);
    if !scope
        .repository
        .eq_ignore_ascii_case(&format!("{owner}/{name}"))
    {
        return Err(denied().into());
    }
    let app_id = cfg
        .github_app_id
        .as_deref()
        .and_then(|id| id.parse::<u64>().ok())
        .ok_or_else(denied)?;
    let jwt = app_jwt(p, cfg)?;
    let install = installation_for(p, cfg, owner, name, &jwt).await?;
    if install["id"].as_u64() != Some(scope.installation_id)
        || install["app_id"].as_u64() != Some(app_id)
        || install.get("suspended_at") != Some(&Value::Null)
        || (cfg.public_review_only && install["repository_selection"].as_str() != Some("selected"))
    {
        return Err(denied().into());
    }
    let minted = github_json(
        p,
        "POST",
        format!(
            "{}/app/installations/{}/access_tokens",
            api(cfg),
            scope.installation_id
        ),
        vec![
            ("Authorization".into(), format!("Bearer {jwt}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(
            json!({
                "repository_ids": [scope.repository_id],
                "permissions": requested_permissions(cfg),
            })
            .to_string(),
        ),
        "minting a webhook-scoped installation token",
    )
    .await?;
    // GitHub returns the repository grant when narrowing an installation token.
    // If present it must confirm exactly one expected ID. The public reviewer
    // requires that explicit grant instead of accepting absent metadata.
    if let Some(repos) = minted.get("repositories").and_then(Value::as_array) {
        if repos.len() != 1 || repos[0]["id"].as_u64() != Some(scope.repository_id) {
            return Err(denied().into());
        }
    } else if cfg.public_review_only {
        return Err(denied().into());
    }
    let token = minted["token"].as_str().ok_or_else(denied)?;
    let metadata = read_json(p, cfg, token, &format!("/repos/{owner}/{name}")).await?;
    if metadata["id"].as_u64() != Some(scope.repository_id)
        || !metadata["full_name"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(&scope.repository))
    {
        return Err(denied().into());
    }
    if let Some(actor) = &scope.actor {
        let current = read_json(
            p,
            cfg,
            token,
            &format!(
                "/repos/{owner}/{name}/collaborators/{}/permission",
                actor.login
            ),
        )
        .await?;
        if current["user"]["id"].as_u64() != Some(actor.id)
            || current["user"]["type"].as_str() != Some("User")
            || !matches!(current["permission"].as_str(), Some("admin" | "write"))
        {
            return Err(denied().into());
        }
    } else if cfg.public_review_only {
        return Err(denied().into());
    }
    Ok(token.into())
}

// ---------------------------------------------------------------------------
// Public repositories, read for Shamwari's gateway (repository.rs)
// ---------------------------------------------------------------------------

/// The cache key of the public-read token. Not a repository name, so it can
/// never be mistaken for one.
const PUBLIC_TOKEN: &str = "*public*";

/// A token that asks for `metadata: read` and nothing else. GitHub limits
/// anonymous readers by address, and Workers share theirs; any installation's
/// token lifts that. It does not hold the permission private contents need.
pub async fn public_read_token<P: Platform>(p: &P, cfg: &Config) -> GhResult<String> {
    if let Some((tok, expires)) = TOKEN_CACHE.with(|c| c.borrow().get(PUBLIC_TOKEN).cloned()) {
        if expires.saturating_sub(60_000) > p.now_ms() {
            return Ok(tok);
        }
    }
    let auth = vec![(
        "Authorization".to_owned(),
        format!("Bearer {}", app_jwt(p, cfg)?),
    )];
    let installs = github_json(
        p,
        "GET",
        format!("{}/app/installations?per_page=100", api(cfg)),
        auth.clone(),
        None,
        "listing installations",
    )
    .await
    .map_err(service_fault)?;
    let id = installs
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i.get("suspended_at").is_none_or(Value::is_null))
        .find_map(|i| i["id"].as_u64())
        .ok_or_else(|| GitHubError::new("the App has no active installation", 503))?;
    let minted = github_json(
        p,
        "POST",
        format!("{}/app/installations/{id}/access_tokens", api(cfg)),
        auth,
        Some(json!({ "permissions": { "metadata": "read" } }).to_string()),
        "minting the public read token",
    )
    .await
    .map_err(service_fault)?;
    let token = minted["token"]
        .as_str()
        .ok_or_else(|| GitHubError::new("no token in installation token response", 502))?
        .to_owned();
    let expires = minted["expires_at"]
        .as_str()
        .and_then(parse_iso8601_ms)
        .unwrap_or_else(|| p.now_ms() + 30 * 60_000);
    TOKEN_CACHE.with(|c| {
        c.borrow_mut()
            .insert(PUBLIC_TOKEN.to_owned(), (token.clone(), expires));
    });
    Ok(token)
}

/// Our own credentials failing is our fault, never "no such repository".
fn service_fault(e: Failure) -> Failure {
    GitHubError::new(format!("public read token: {e}"), 503).into()
}

pub async fn read_json<P: Platform>(
    p: &P,
    cfg: &Config,
    token: &str,
    path: &str,
) -> GhResult<Value> {
    github_json(
        p,
        "GET",
        format!("{}{path}", api(cfg)),
        vec![("Authorization".into(), format!("Bearer {token}"))],
        None,
        "repository read",
    )
    .await
}

/// The same as text: a file as it is (`raw`), or JSON for the caller to read into a type of its own.
pub async fn read_text<P: Platform>(
    p: &P,
    cfg: &Config,
    token: &str,
    path: &str,
    raw: bool,
) -> GhResult<String> {
    let mut headers = default_headers();
    set_header(&mut headers, "Authorization", &format!("Bearer {token}"));
    if raw {
        set_header(&mut headers, "Accept", "application/vnd.github.raw+json");
    }
    let res = net(
        p,
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{path}", api(cfg)),
            headers,
            body: None,
        },
    )
    .await?;
    if !res.ok() {
        return Err(
            GitHubError::new(format!("repository read: HTTP {}", res.status), res.status).into(),
        );
    }
    Ok(res.body)
}

/// Authenticated REST call against a repository granted by an installation.
async fn repo_api<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    path: &str,
    method: &str,
    body: Option<Value>,
) -> GhResult<Value> {
    if cfg.public_review_only
        && method != "GET"
        && !(method == "POST"
            && path
                .strip_prefix("/commits/")
                .and_then(|s| s.strip_suffix("/comments"))
                .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return Err(GitHubError::new("public reviewer may only post a commit comment", 403).into());
    }
    let (owner, name) = resolve_repo(repo)?;
    let token = installation_token(p, cfg, &owner, &name).await?;
    let mut extra = vec![("Authorization".to_owned(), format!("Bearer {token}"))];
    if body.is_some() {
        extra.push(("Content-Type".into(), "application/json".into()));
    }
    github_json(
        p,
        method,
        format!("{}/repos/{owner}/{name}{path}", api(cfg)),
        extra,
        body.map(|b| b.to_string()),
        &format!("{method} {path}"),
    )
    .await
}

/// Raw-text REST call (diffs and patches are not JSON).
async fn repo_text<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    path: &str,
    accept: &str,
) -> GhResult<String> {
    let (owner, name) = resolve_repo(repo)?;
    let token = installation_token(p, cfg, &owner, &name).await?;
    let res = net(
        p,
        HttpRequest {
            method: "GET".into(),
            url: format!("{}/repos/{owner}/{name}{path}", api(cfg)),
            headers: vec![
                ("Authorization".into(), format!("Bearer {token}")),
                ("Accept".into(), accept.into()),
                ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
                ("User-Agent".into(), "shamwari-github-mcp".into()),
            ],
            body: None,
        },
    )
    .await?;
    if !res.ok() {
        return Err(
            GitHubError::new(format!("GET {path}: HTTP {}", res.status), res.status)
                .with_detail(Value::String(res.body))
                .into(),
        );
    }
    Ok(res.body)
}

/// A read-only, immutable coding-session admission snapshot. This is not a
/// credential or a publishing grant. It must be revalidated before each
/// checkout or write operation, and only the authenticated server-side
/// account-link adapter may construct the input to the check below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodingRepository {
    pub github_user_id: u64,
    pub repository_id: u64,
    pub installation_id: u64,
    pub full_name: String,
    pub base_ref: String,
    pub base_sha: String,
    /// Exact root tree of the admitted commit; never resolve the moving branch again.
    pub tree_sha: String,
    /// Current user's GitHub push permission, NOT the App's write permission.
    pub user_can_push: bool,
}

fn coding_ref(branch: &str) -> Option<&str> {
    let name = branch.strip_prefix("refs/heads/")?;
    if name.is_empty()
        || name.len() > 255
        || name.ends_with('.')
        || name.contains("..")
        || name.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || part.ends_with(".lock")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return None;
    }
    Some(name)
}

fn denied(message: &'static str) -> Failure {
    GitHubError::new(message, 403).into()
}

/// Perform a GET using the authenticated user's linked GitHub credential.
/// Do not surface upstream bodies/errors, which might contain private data.
async fn coding_get<P: Platform>(
    p: &P,
    cfg: &Config,
    credential: &str,
    path: &str,
) -> GhResult<Value> {
    let result = github_json(
        p,
        "GET",
        format!("{}{path}", api(cfg)),
        vec![("Authorization".into(), format!("Bearer {credential}"))],
        None,
        "coding repository admission",
    )
    .await;
    match result {
        Ok(body) => Ok(body),
        Err(Failure::GitHub(e)) if matches!(e.status, 401 | 403 | 404) => Err(denied(
            "GitHub did not grant access to the coding repository",
        )),
        Err(_) => Err(GitHubError::new("GitHub coding admission unavailable", 502).into()),
    }
}

/// Confirm the current linked GitHub user, exact repository and base branch
/// against GitHub, then independently check that the App is installed with
/// read access. Pass the user access token from the server-owned link vault;
/// neither a model argument nor a WorkOS organization role is a substitute.
/// No installation token is minted and no write is performed by this check.
pub async fn verify_coding_repository<P: Platform>(
    p: &P,
    cfg: &Config,
    linked_user_id: u64,
    linked_user_token: &str,
    repository_id: u64,
    repository: &str,
    base_ref: &str,
) -> GhResult<CodingRepository> {
    let (owner, name) = resolve_repo(repository)?;
    let branch = coding_ref(base_ref)
        .ok_or_else(|| GitHubError::new("expected an explicit refs/heads/ branch", 400))?;
    if linked_user_id == 0 || repository_id == 0 || linked_user_token.is_empty() {
        return Err(denied(
            "a verified GitHub account and repository are required",
        ));
    }

    let user = coding_get(p, cfg, linked_user_token, "/user").await?;
    if user["id"].as_u64() != Some(linked_user_id) {
        return Err(denied("the GitHub account link no longer matches"));
    }

    let repo = coding_get(p, cfg, linked_user_token, &format!("/repos/{owner}/{name}")).await?;
    let canonical = format!("{owner}/{name}");
    if repo["id"].as_u64() != Some(repository_id)
        || !repo["full_name"]
            .as_str()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(&canonical))
        || repo["permissions"]["pull"].as_bool() != Some(true)
    {
        return Err(denied(
            "the linked GitHub user cannot read the selected repository",
        ));
    }

    let jwt = app_jwt(p, cfg)?;
    let installation =
        coding_get(p, cfg, &jwt, &format!("/repos/{owner}/{name}/installation")).await?;
    let installation_id = installation["id"]
        .as_u64()
        .filter(|id| *id > 0)
        .ok_or_else(|| denied("the App is not installed on the selected repository"))?;
    if installation.get("suspended_at") != Some(&Value::Null)
        || !matches!(
            installation["permissions"]["contents"].as_str(),
            Some("read" | "write")
        )
    {
        return Err(denied("the App lacks active repository contents access"));
    }

    let head = coding_get(
        p,
        cfg,
        linked_user_token,
        &format!("/repos/{owner}/{name}/git/ref/heads/{branch}"),
    )
    .await?;
    let sha = head["object"]["sha"]
        .as_str()
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| GitHubError::new("GitHub did not return a valid commit SHA", 502))?;
    if head["ref"].as_str() != Some(base_ref) || head["object"]["type"].as_str() != Some("commit") {
        return Err(GitHubError::new("GitHub did not return the requested branch", 502).into());
    }

    // Resolve the immutable commit through the same linked user's credential.
    // A ref response alone is insufficient evidence that its object is readable.
    let commit = coding_get(
        p,
        cfg,
        linked_user_token,
        &format!("/repos/{owner}/{name}/git/commits/{sha}"),
    )
    .await?;
    let tree_sha = commit["tree"]["sha"]
        .as_str()
        .filter(|tree| tree.len() == 40 && tree.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| GitHubError::new("GitHub did not return a valid root tree SHA", 502))?;
    if commit["sha"].as_str() != Some(sha) {
        return Err(GitHubError::new("GitHub did not return the admitted commit", 502).into());
    }

    Ok(CodingRepository {
        github_user_id: linked_user_id,
        repository_id,
        installation_id,
        full_name: canonical,
        base_ref: base_ref.to_owned(),
        base_sha: sha.to_owned(),
        tree_sha: tree_sha.to_owned(),
        user_can_push: repo["permissions"]["push"].as_bool() == Some(true),
    })
}

// ---------------------------------------------------------------------------
// Operations: plain functions, so the webhook-driven layer calls the same
// code the MCP tools do rather than reimplementing it.
// ---------------------------------------------------------------------------

pub async fn whoami<P: Platform>(p: &P, cfg: &Config) -> GhResult<Value> {
    let jwt = app_jwt(p, cfg)?;
    let app = github_json(
        p,
        "GET",
        format!("{}/app", api(cfg)),
        vec![("Authorization".into(), format!("Bearer {jwt}"))],
        None,
        "reading the authenticated App",
    )
    .await?;
    let declared = app
        .get("permissions")
        .and_then(Value::as_object)
        .ok_or_else(|| GitHubError::new("GitHub App permission metadata is missing", 502))?;
    let manifest: Value = serde_json::from_str(crate::setup::MANIFEST)
        .map_err(|_| Failure::Internal("invalid embedded App manifest".into()))?;
    let expected = manifest["default_permissions"]
        .as_object()
        .ok_or_else(|| Failure::Internal("App manifest has no permission baseline".into()))?;
    let registration_changes = permission_changes(expected, declared);
    let requested = requested_permissions(cfg);
    let mut installation_list = Vec::new();
    // A partial first page is not a complete permission audit. Bound the work
    // and fail closed on an unexpectedly large or malformed response.
    for page in 1..=100 {
        let result = github_json(
            p,
            "GET",
            format!("{}/app/installations?per_page=100&page={page}", api(cfg)),
            vec![("Authorization".into(), format!("Bearer {jwt}"))],
            None,
            "listing the App's installations",
        )
        .await?;
        let rows = result
            .as_array()
            .ok_or_else(|| GitHubError::new("GitHub returned an invalid installation list", 502))?;
        installation_list.extend(rows.iter().cloned());
        if rows.len() < 100 {
            break;
        }
        if page == 100 {
            return Err(GitHubError::new("installation audit exceeds page limit", 502).into());
        }
    }

    // Probe every installation rather than reporting the App alone: a token
    // mint asks for the WHOLE permission set at once, so one missing
    // permission fails every tool on that installation, and an App declaring
    // a permission does not mean the installation has accepted it.
    // `GET /app/installations` already carries what each installation holds,
    // so no further requests are needed.
    let installations: Vec<Value> = installation_list.iter()
        .map(|install| {
            let granted = install
                .get("permissions")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let missing = missing_permissions(&requested, &granted);
            // A normal organization installation does not grant enterprise
            // permissions. Keep any actual excess grant visible regardless
            // of its type; only enterprise requests are inapplicable here.
            let is_enterprise = install["target_type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("enterprise"))
                || install.pointer("/account/type").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("enterprise"));
            let baseline: Map<String, Value> = expected.iter()
                .filter(|(key, _)| is_enterprise || !key.starts_with("enterprise_"))
                .map(|(k, v)| (k.clone(), v.clone())).collect();
            let grant_changes = permission_changes(&baseline, &granted);
            json!({
                "account": install.pointer("/account/login").cloned().unwrap_or(Value::Null),
                "installation_id": install.get("id").cloned().unwrap_or(Value::Null),
                "repository_selection": install.get("repository_selection").cloned().unwrap_or(Value::Null),
                "granted": granted,
                "missing": missing,
                "manifest_grant_changes": grant_changes,
                "ok": missing.is_empty(),
            })
        })
        .collect();

    let broken: Vec<&str> = installations
        .iter()
        .filter(|i| i.get("ok") != Some(&Value::Bool(true)))
        .filter_map(|i| i.get("account").and_then(Value::as_str))
        .collect();
    let note = if installations.is_empty() {
        "The App is not installed anywhere yet; install it on an organisation to switch it on."
            .to_owned()
    } else if broken.is_empty() {
        "Every installation grants the permissions the scoped token asks for.".to_owned()
    } else {
        format!(
            "Not ready: {}. A token mint requests the whole permission set at once, so any gap here fails EVERY tool on that installation, not only the ones needing the missing permission. Inspect the actual grants; GitHub can automatically accept changes for enterprise-owned Apps.",
            broken.join(", ")
        )
    };
    let ready = !installations.is_empty() && installations.iter().all(|i| i["ok"] == true);
    let token_permissions_beyond_manifest = missing_permissions(&requested, expected);
    let permission_review_required = !registration_changes.is_empty()
        || !token_permissions_beyond_manifest.is_empty()
        || installations.iter().any(|i| {
            i["manifest_grant_changes"]
                .as_array()
                .is_none_or(|changes| !changes.is_empty())
        });
    let mut app_info = Map::new();
    if let Some(s) = app.get("slug") {
        app_info.insert("slug".into(), s.clone());
    }
    if let Some(n) = app.get("name") {
        app_info.insert("name".into(), n.clone());
    }
    Ok(json!({
        "app": app_info,
        "app_declared_permissions": declared,
        "manifest_permissions": expected,
        "registration_permission_changes": registration_changes,
        "permission_review_required": permission_review_required,
        "permission_review_note": "Differences from the checked-in manifest require an operator review. They do not imply a pending GitHub approval; enterprise-owner changes may take effect immediately. No grants or tokens were changed.",
        "token_permissions_requested": requested,
        "token_permissions_beyond_manifest": token_permissions_beyond_manifest,
        "installations": installations,
        "ready": ready,
        "note": note,
    }))
}

/// One page of results, fetched one item over the limit: if the extra item
/// arrives, another page exists. Costs nothing and needs no Link parsing.
pub fn paginate(rows: Vec<Value>, limit: usize, page: u64) -> Value {
    let has_more = rows.len() > limit;
    let items: Vec<Value> = rows.into_iter().take(limit).collect();
    let count = items.len();
    let mut out = Map::new();
    out.insert("items".into(), Value::Array(items));
    out.insert("count".into(), json!(count));
    out.insert("page".into(), json!(page));
    out.insert("has_more".into(), json!(has_more));
    if has_more {
        out.insert("next_page".into(), json!(page + 1));
    }
    Value::Object(out)
}

/// `v[key]`, omitted from the result when absent (JavaScript `undefined`).
fn put(out: &mut Map<String, Value>, key: &str, v: Option<Value>) {
    if let Some(v) = v {
        out.insert(key.to_owned(), v);
    }
}

fn nested(v: &Value, a: &str, b: &str) -> Option<Value> {
    v.get(a).and_then(|x| x.get(b)).cloned()
}

fn names(v: &Value, key: &str, field: &str) -> Option<Value> {
    v.get(key).and_then(Value::as_array).map(|a| {
        Value::Array(
            a.iter()
                .map(|l| l.get(field).cloned().unwrap_or(Value::Null))
                .collect(),
        )
    })
}

/// Trim a GitHub pull request down to what a reviewer or triager needs. A raw
/// pull request carries 36 top-level fields, 99% of the payload being
/// structure nothing reads; anything omitted is one `get_pull_request` away.
pub fn slim_pull(p: &Value) -> Value {
    let mut o = Map::new();
    for k in ["number", "title", "state", "draft"] {
        put(&mut o, k, p.get(k).cloned());
    }
    put(&mut o, "author", nested(p, "user", "login"));
    put(&mut o, "base", nested(p, "base", "ref"));
    put(&mut o, "head", nested(p, "head", "ref"));
    put(&mut o, "labels", names(p, "labels", "name"));
    put(&mut o, "created_at", p.get("created_at").cloned());
    put(&mut o, "updated_at", p.get("updated_at").cloned());
    put(&mut o, "url", p.get("html_url").cloned());
    Value::Object(o)
}

pub fn slim_issue(i: &Value) -> Value {
    let mut o = Map::new();
    for k in ["number", "title", "state"] {
        put(&mut o, k, i.get(k).cloned());
    }
    // GitHub returns pull requests from the issues endpoint too; flagging it
    // is cheaper than making the caller notice the pull_request field.
    o.insert(
        "is_pull_request".into(),
        json!(i.get("pull_request").is_some()),
    );
    put(&mut o, "author", nested(i, "user", "login"));
    put(&mut o, "labels", names(i, "labels", "name"));
    put(&mut o, "assignees", names(i, "assignees", "login"));
    put(&mut o, "comments", i.get("comments").cloned());
    put(&mut o, "created_at", i.get("created_at").cloned());
    put(&mut o, "updated_at", i.get("updated_at").cloned());
    put(&mut o, "url", i.get("html_url").cloned());
    Value::Object(o)
}

fn list_query(state: &str, limit: usize, page: u64) -> String {
    format!(
        "state={state}&per_page={}&page={page}&sort=updated&direction=desc",
        limit + 1
    )
}

fn rows(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        _ => vec![],
    }
}

pub async fn list_pull_requests<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    state: &str,
    limit: usize,
    page: u64,
) -> GhResult<Value> {
    let path = format!("/pulls?{}", list_query(state, limit, page));
    let v = repo_api(p, cfg, repo, &path, "GET", None).await?;
    let mut result = paginate(rows(v), limit, page);
    let items: Vec<Value> = result["items"]
        .as_array()
        .map(|a| a.iter().map(slim_pull).collect())
        .unwrap_or_default();
    result["items"] = Value::Array(items);
    Ok(result)
}

pub async fn get_pull_request<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
) -> GhResult<Value> {
    let pr = repo_api(p, cfg, repo, &format!("/pulls/{number}"), "GET", None).await?;
    let head = pr
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let files_path = format!("/pulls/{number}/files?per_page=100");
    let files_fut = repo_api(p, cfg, repo, &files_path, "GET", None);
    let checks_fut = async {
        match &head {
            Some(h) => {
                let path = format!("/commits/{h}/check-runs");
                repo_api(p, cfg, repo, &path, "GET", None).await.ok()
            }
            None => None,
        }
    };
    let (files, checks) = futures_util::future::join(files_fut, checks_fut).await;
    let files = files?;
    let runs: Vec<Value> = checks
        .as_ref()
        .and_then(|c| c.get("check_runs"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let name_of = |c: &Value| c.get("name").cloned().unwrap_or(Value::Null);
    let status = |c: &Value| {
        c.get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let failing: Vec<Value> = runs
        .iter()
        .filter(|c| {
            status(c) == "completed"
                && !matches!(
                    c.get("conclusion").and_then(Value::as_str),
                    Some("success" | "skipped" | "neutral")
                )
        })
        .map(name_of)
        .collect();
    let pending: Vec<Value> = runs
        .iter()
        .filter(|c| status(c) != "completed")
        .map(name_of)
        .collect();

    let mut o = Map::new();
    for k in ["number", "title", "state", "draft"] {
        put(&mut o, k, pr.get(k).cloned());
    }
    put(&mut o, "author", nested(&pr, "user", "login"));
    put(&mut o, "base", nested(&pr, "base", "ref"));
    put(&mut o, "head", nested(&pr, "head", "ref"));
    put(&mut o, "head_sha", head.map(Value::String));
    for k in [
        "mergeable",
        "mergeable_state",
        "additions",
        "deletions",
        "changed_files",
        "body",
    ] {
        put(&mut o, k, pr.get(k).cloned());
    }
    let files: Vec<Value> = rows(files)
        .iter()
        .map(|f| {
            let mut m = Map::new();
            for k in ["filename", "status", "additions", "deletions"] {
                put(&mut m, k, f.get(k).cloned());
            }
            Value::Object(m)
        })
        .collect();
    o.insert("files".into(), Value::Array(files));
    o.insert(
        "checks".into(),
        json!({ "total": runs.len(), "failing": failing, "pending": pending }),
    );
    Ok(Value::Object(o))
}

pub async fn get_pull_request_diff<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
) -> GhResult<String> {
    repo_text(
        p,
        cfg,
        repo,
        &format!("/pulls/{number}"),
        "application/vnd.github.v3.diff",
    )
    .await
}

pub struct PullHead {
    pub sha: String,
    pub draft: bool,
    pub state: String,
}

/// Just the head sha and draft flag of a pull request. The `issue_comment`
/// payload carries neither (a pull request is an issue with extra URLs), so a
/// mention costs one lookup, and this is the cheap one.
pub async fn get_pull_request_head<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
) -> GhResult<PullHead> {
    let pr = repo_api(p, cfg, repo, &format!("/pulls/{number}"), "GET", None).await?;
    let Some(sha) = pr
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
    else {
        return Err(GitHubError::new(format!("{repo}#{number}: no head sha"), 502).into());
    };
    Ok(PullHead {
        sha: sha.to_owned(),
        draft: pr.get("draft") == Some(&Value::Bool(true)),
        state: pr
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
    })
}

/// The diff a push introduced, as a unified diff: what the reviewer reads
/// after a commit (what just arrived, not the whole pull request).
pub async fn compare_commits<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    base: &str,
    head: &str,
) -> GhResult<String> {
    repo_text(
        p,
        cfg,
        repo,
        &format!("/compare/{base}...{head}"),
        "application/vnd.github.v3.diff",
    )
    .await
}

/// Comment on a commit. Deliberately NOT a pull request review: a commit
/// comment carries no review event, so it cannot request changes, cannot
/// approve and cannot satisfy or block branch protection.
pub async fn create_commit_comment<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    sha: &str,
    body: &str,
) -> GhResult<Value> {
    repo_api(
        p,
        cfg,
        repo,
        &format!("/commits/{sha}/comments"),
        "POST",
        Some(json!({ "body": body })),
    )
    .await
}

/// Existing comments on a commit: how the reviewer knows it already ran.
pub async fn list_commit_comments<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    sha: &str,
) -> GhResult<Vec<Value>> {
    let v = repo_api(
        p,
        cfg,
        repo,
        &format!("/commits/{sha}/comments?per_page=100"),
        "GET",
        None,
    )
    .await?;
    Ok(rows(v))
}

pub async fn list_issues<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    state: &str,
    limit: usize,
    page: u64,
) -> GhResult<Value> {
    let path = format!("/issues?{}", list_query(state, limit, page));
    let v = repo_api(p, cfg, repo, &path, "GET", None).await?;
    let mut result = paginate(rows(v), limit, page);
    let items: Vec<Value> = result["items"]
        .as_array()
        .map(|a| a.iter().map(slim_issue).collect())
        .unwrap_or_default();
    result["items"] = Value::Array(items);
    Ok(result)
}

pub async fn get_issue<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
) -> GhResult<Value> {
    repo_api(p, cfg, repo, &format!("/issues/{number}"), "GET", None).await
}

/// Open a pull request. Draft unless explicitly told otherwise: a PR this
/// agent opens should not start demanding review attention on its own.
pub async fn create_pull_request<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    args: Map<String, Value>,
) -> GhResult<Value> {
    let mut body = args;
    let draft = body.get("draft") != Some(&Value::Bool(false));
    body.insert("draft".into(), Value::Bool(draft));
    repo_api(p, cfg, repo, "/pulls", "POST", Some(Value::Object(body))).await
}

pub async fn update_pull_request<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
    patch: Map<String, Value>,
) -> GhResult<Value> {
    repo_api(
        p,
        cfg,
        repo,
        &format!("/pulls/{number}"),
        "PATCH",
        Some(Value::Object(patch)),
    )
    .await
}

/// Submit a review. APPROVE is refused, deliberately and permanently.
///
/// An agent that can approve can satisfy a repository's own review
/// requirement and let code reach a protected branch with no human having
/// read it. COMMENT and REQUEST_CHANGES carry every finding a review needs to
/// carry, and neither one unblocks a merge. This runs before any repository
/// is touched, so no installation grant can reach it.
pub async fn create_review<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
    event: &str,
    body: &str,
    comments: Vec<Value>,
) -> GhResult<Value> {
    let ev = event.to_uppercase();
    if ev == "APPROVE" {
        return Err(GitHubError::new(
            "this server does not approve pull requests; use COMMENT or REQUEST_CHANGES",
            403,
        )
        .into());
    }
    if ev != "COMMENT" && ev != "REQUEST_CHANGES" {
        return Err(GitHubError::new(format!("unsupported review event \"{event}\""), 400).into());
    }
    repo_api(
        p,
        cfg,
        repo,
        &format!("/pulls/{number}/reviews"),
        "POST",
        Some(json!({ "event": ev, "body": body, "comments": comments })),
    )
    .await
}

pub async fn create_comment<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
    body: &str,
) -> GhResult<Value> {
    // Issues and PRs share the issue-comments endpoint.
    repo_api(
        p,
        cfg,
        repo,
        &format!("/issues/{number}/comments"),
        "POST",
        Some(json!({ "body": body })),
    )
    .await
}

pub async fn create_issue<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    args: Map<String, Value>,
) -> GhResult<Value> {
    repo_api(p, cfg, repo, "/issues", "POST", Some(Value::Object(args))).await
}

pub async fn update_issue<P: Platform>(
    p: &P,
    cfg: &Config,
    repo: &str,
    number: u64,
    patch: Map<String, Value>,
) -> GhResult<Value> {
    repo_api(
        p,
        cfg,
        repo,
        &format!("/issues/{number}"),
        "PATCH",
        Some(Value::Object(patch)),
    )
    .await
}
