//! A person's own GitHub account, linked to Shamwari so that a project can use
//! repositories only they can open. Read-only.
//!
//! Who can call it: only another Worker, over a service binding, as for
//! [`crate::repository`]. The gateway has checked who the person is and says so
//! in `person`; nothing here takes that from a browser. The binding itself must
//! also carry [`Caller`] in its `props`, which no request from outside can set.
//!
//! How access is decided: every read uses the person's own token, so GitHub
//! itself decides, each time, what they may open. The token also reaches only
//! what the App was installed on. Shamwari keeps no list of its own that could
//! fall behind when somebody leaves a team.
//!
//! How a link is made: GitHub's web sign-in with PKCE. GitHub sends the browser
//! back to a page of the app, and that page finishes the link as whoever is
//! signed in there. A sign-in started by one person can therefore only be
//! finished by the same person: anybody else's object has never seen its
//! `state`. That is what stops somebody from sending a link that joins the
//! reader's GitHub account to the sender's Shamwari account.
//!
//! What is kept: one record per person, in an object of its own, encrypted
//! under a key made from the App's client secret and the person. It is deleted
//! when they unlink, when GitHub says the token is no longer good, and when it
//! can no longer be renewed.

use crate::config::{non_empty, Config};
use crate::error::{Failure, GitHubError};
use crate::github;
use crate::platform::{HttpRequest, Platform};
use crate::repository::{self, Ask, Reach};
use crate::router::Resp;
use crate::util::{b64url_decode, b64url_encode};
use aes_gcm::aead::{Aead, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::future::join_all;
use futures_util::lock::Mutex;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

/// The host the gateway's side names over its service binding.
pub const INTERNAL_HOST: &str = "link.internal";

const GITHUB: &str = "https://github.com";
/// How long a person has to agree on GitHub's page. A code lasts as long.
const START_MS: u64 = 10 * 60_000;
/// Renewed this long before it ends, so it cannot end during a read.
const RENEW_MS: u64 = 5 * 60_000;
const MAX_INSTALLATIONS: usize = 10;

const TOKEN: &str = "token";
const STARTED: &str = "started";

/// One person's storage.
#[allow(async_fn_in_trait)]
pub trait Store {
    async fn get(&self, key: &str) -> Result<Option<String>, String>;
    async fn put(&self, key: &str, value: &str) -> Result<(), String>;
    async fn delete(&self, key: &str) -> Result<(), String>;
    async fn clear(&self) -> Result<(), String>;
    /// Delete everything at this time, unless it is called again first.
    async fn clear_at(&self, ms: u64) -> Result<(), String>;
}

#[derive(Serialize, Deserialize)]
struct Started {
    state: String,
    verifier: String,
    until: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct Token {
    access: String,
    access_until: u64,
    refresh: String,
    refresh_until: u64,
    login: String,
    // Old encrypted records had only the mutable login. Backfill from /user,
    // never from a request or a repository response.
    #[serde(default)]
    github_id: Option<u64>,
    #[serde(default)]
    pending_identity: bool,
}

#[derive(Deserialize)]
struct Body {
    person: String,
    code: Option<String>,
    state: Option<String>,
    repository: Option<String>,
    repository_id: Option<u64>,
    question: Option<String>,
}

/// What a binding must say in its `props` to reach this. Cloudflare sets them from
/// the calling Worker's own configuration: a request cannot.
#[derive(Deserialize)]
pub struct Caller {
    #[serde(default)]
    pub github_link: bool,
}

/// Why nothing could be done.
#[derive(Debug)]
enum No {
    /// Linking is not set up on this Worker.
    Off,
    /// No link, or one GitHub no longer honours. The person can link again.
    NotLinked,
    /// The sign-in was not started by this person, was used, or is too old.
    Expired,
    Invalid,
    NotFound,
    /// Their organisation wants them to sign in to it on GitHub first.
    SignInToOrganisation,
    Fault(String),
}

impl From<String> for No {
    fn from(e: String) -> Self {
        No::Fault(e)
    }
}

impl No {
    fn answer(self) -> Resp {
        match self {
            No::Off => refuse(503, "linking_off"),
            No::NotLinked => refuse(409, "not_linked"),
            No::Expired => refuse(409, "link_expired"),
            No::Invalid => refuse(400, "invalid_request"),
            No::NotFound => refuse(404, "not_found"),
            No::SignInToOrganisation => refuse(403, "organisation_sign_in_required"),
            No::Fault(e) => {
                // Never a token, a code or a repository's name: see each `Fault`.
                crate::log::error(&format!("github link failed: {e}"));
                refuse(503, "unavailable")
            }
        }
    }
}

pub fn refuse(status: u16, error: &str) -> Resp {
    Resp::json(status, &json!({ "error": error }))
}

/// The person a request is for, when it names one that could be real.
pub fn person_of(body: &str) -> Option<String> {
    let person = serde_json::from_str::<Body>(body).ok()?.person;
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':');
    ((1..=128).contains(&person.len()) && person.bytes().all(plain)).then_some(person)
}

struct App<'a> {
    id: &'a str,
    secret: &'a str,
    redirect: &'a str,
}

pub struct Link<'a, P, S> {
    pub p: &'a P,
    pub cfg: &'a Config,
    pub store: &'a S,
    /// Held while the token is renewed, replaced or removed. GitHub takes a
    /// renewal once: two at a time would leave the person signed out.
    pub lock: &'a Mutex<()>,
}

impl<P: Platform, S: Store> Link<'_, P, S> {
    pub async fn handle(&self, path: &str, body: &str) -> Resp {
        let (Some(person), Ok(body)) = (person_of(body), serde_json::from_str::<Body>(body)) else {
            return refuse(400, "invalid_request");
        };
        let done = match path {
            "/v1/link/start" => self.start().await,
            "/v1/link/finish" => self.finish(&person, &body).await,
            "/v1/link/status" => self.status(&person).await,
            "/v1/link/repositories" => self.repositories(&person).await,
            "/v1/link/read" => self.read(&person, body).await,
            "/v1/link/remove" => self.remove(&person).await,
            _ => return refuse(404, "no_such_route"),
        };
        done.map_or_else(No::answer, |v| Resp::json(200, &v))
    }

    fn app(&self) -> Result<App<'_>, No> {
        match (
            non_empty(&self.cfg.github_link_client_id),
            non_empty(&self.cfg.github_link_client_secret),
            non_empty(&self.cfg.github_link_redirect_url),
        ) {
            (Some(id), Some(secret), Some(redirect)) => Ok(App {
                id,
                secret,
                redirect,
            }),
            _ => Err(No::Off),
        }
    }

    async fn start(&self) -> Result<Value, No> {
        let app = self.app()?;
        let _held = self.lock.lock().await;
        let started = Started {
            state: random()?,
            verifier: random()?,
            until: self.p.now_ms() + START_MS,
        };
        let record = serde_json::to_string(&started).map_err(|e| e.to_string())?;
        self.store.put(STARTED, &record).await?;
        if self.store.get(TOKEN).await?.is_none() {
            self.store.clear_at(started.until).await?;
        }
        let challenge = b64url_encode(&Sha256::digest(started.verifier.as_bytes()));
        let url = Url::parse_with_params(
            &format!("{GITHUB}/login/oauth/authorize"),
            [
                ("client_id", app.id),
                ("redirect_uri", app.redirect),
                ("state", &started.state),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                // Not a permission: it makes the token one that ends and is renewed.
                ("scope", "offline_access"),
                // Somebody with a work and a personal account chooses, every time.
                ("prompt", "select_account"),
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({ "url": url.as_str() }))
    }

    async fn finish(&self, person: &str, body: &Body) -> Result<Value, No> {
        let app = self.app()?;
        let (Some(code), Some(state)) = (&body.code, &body.state) else {
            return Err(No::Invalid);
        };
        if code.is_empty() || code.len() > 256 {
            return Err(No::Invalid);
        }
        let _held = self.lock.lock().await;
        let started = self.store.get(STARTED).await?.ok_or(No::Expired)?;
        let started: Started = serde_json::from_str(&started).map_err(|_| No::Expired)?;
        if !same(&started.state, state) {
            // Left in place: a stranger's link must not cancel the person's own sign-in.
            return Err(No::Expired);
        }
        // Once, whatever happens next.
        self.store.delete(STARTED).await?;
        if self.p.now_ms() >= started.until {
            return Err(No::Expired);
        }
        let mut token = self
            .exchange(
                &app,
                &[
                    ("client_id", app.id),
                    ("client_secret", app.secret),
                    ("code", code),
                    ("redirect_uri", app.redirect),
                    ("code_verifier", &started.verifier),
                ],
            )
            .await?
            .ok_or(No::Expired)?;
        if let Err(e) = self.identify(&mut token).await {
            self.revoke(&app, "token", &token.access).await;
            return Err(e);
        }
        let before = self.stored(&app, person).await.ok();
        if let Err(e) = self.save(&app, person, &token).await {
            self.revoke(&app, "token", &token.access).await;
            return Err(e);
        }
        // The one it replaces would otherwise stay good at GitHub with nobody holding it.
        if let Some(old) = before {
            self.revoke(&app, "token", &old.access).await;
        }
        Ok(json!({ "linked": true, "login": token.login }))
    }

    /// One call to GitHub's token endpoint. `None`: GitHub will not honour what was sent.
    async fn exchange(&self, app: &App<'_>, form: &[(&str, &str)]) -> Result<Option<Token>, No> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        // The answer is not in any message below: it holds the tokens.
        let res = self
            .p
            .fetch(HttpRequest {
                method: "POST".into(),
                url: format!("{GITHUB}/login/oauth/access_token"),
                headers: vec![
                    ("Accept".into(), "application/json".into()),
                    (
                        "Content-Type".into(),
                        "application/x-www-form-urlencoded".into(),
                    ),
                    ("User-Agent".into(), "shamwari-github-mcp".into()),
                ],
                body: Some(body),
            })
            .await
            .map_err(|_| No::Fault("the token endpoint did not answer".into()))?;
        let v: Value = serde_json::from_str(&res.body).unwrap_or_default();
        // GitHub answers 200 with an `error` when it refuses.
        if let Some(error) = v["error"].as_str() {
            return match error {
                "bad_verification_code" | "bad_refresh_token" => Ok(None),
                // Ours to fix (a wrong secret or address), so the person's link is kept.
                _ => Err(No::Fault(format!(
                    "the token endpoint refused: {}",
                    error.chars().take(60).collect::<String>()
                ))),
            };
        }
        let now = self.p.now_ms();
        let until = |k: &str| v[k].as_u64().map(|s| now + s * 1000);
        match (
            v["access_token"].as_str(),
            until("expires_in"),
            v["refresh_token"].as_str(),
            until("refresh_token_expires_in"),
        ) {
            (Some(access), Some(access_until), Some(refresh), Some(refresh_until)) if res.ok() => {
                Ok(Some(Token {
                    access: access.into(),
                    access_until,
                    refresh: refresh.into(),
                    refresh_until,
                    login: String::new(),
                    github_id: None,
                    pending_identity: true,
                }))
            }
            // A token that never ends is not one to keep for somebody.
            (access, ..) => {
                if let Some(access) = access {
                    self.revoke(app, "token", access).await;
                }
                Err(No::Fault(format!(
                    "the token endpoint answered {} without a token that expires",
                    res.status
                )))
            }
        }
    }

    async fn save(&self, app: &App<'_>, person: &str, token: &Token) -> Result<(), No> {
        let plain = serde_json::to_vec(token).map_err(|e| e.to_string())?;
        self.store
            .put(TOKEN, &seal(app.secret, person, &plain)?)
            .await?;
        self.store.clear_at(token.refresh_until).await?;
        Ok(())
    }

    /// What is stored. One that cannot be opened (the client secret was changed) is no link at all.
    async fn stored(&self, app: &App<'_>, person: &str) -> Result<Token, No> {
        let sealed = self.store.get(TOKEN).await?.ok_or(No::NotLinked)?;
        let token = open(app.secret, person, &sealed)
            .and_then(|plain| serde_json::from_slice::<Token>(&plain).ok())
            .filter(|t| t.refresh_until > self.p.now_ms());
        match token {
            Some(t) => Ok(t),
            None => {
                self.store.delete(TOKEN).await?;
                Err(No::NotLinked)
            }
        }
    }

    /// The authenticated /user identity, not its mutable display login, is the
    /// continuity check. No token can be used for a repository until verified.
    async fn identify(&self, token: &mut Token) -> Result<(), No> {
        let v = github::read_json(self.p, self.cfg, &token.access, "/user")
            .await
            .map_err(|e| match e {
                Failure::GitHub(GitHubError { status: 401, .. }) => No::NotLinked,
                _ => No::Fault("GitHub did not say who signed in".into()),
            })?;
        let id = v["id"]
            .as_u64()
            .filter(|id| *id != 0)
            .ok_or_else(|| No::Fault("GitHub account ID missing".into()))?;
        let login = v["login"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| No::Fault("GitHub account login missing".into()))?;
        if token.github_id.is_some_and(|known| known != id) {
            return Err(No::NotLinked);
        }
        token.github_id = Some(id);
        token.login = login.to_owned();
        token.pending_identity = false;
        Ok(())
    }

    async fn validate_stored(
        &self,
        app: &App<'_>,
        person: &str,
        mut token: Token,
    ) -> Result<Token, No> {
        match self.identify(&mut token).await {
            Ok(()) => {
                self.save(app, person, &token).await?;
                Ok(token)
            }
            Err(No::NotLinked) => {
                self.store.delete(TOKEN).await?;
                self.revoke(app, "token", &token.access).await;
                Err(No::NotLinked)
            }
            // Keep a pending token encrypted so a temporary /user outage can
            // recover. It remains unusable for repository reads until checked.
            Err(e) => Err(e),
        }
    }

    /// A token good for the next few minutes. The caller holds the lock.
    async fn renewed(&self, app: &App<'_>, person: &str) -> Result<Token, No> {
        let token = self.stored(app, person).await?;
        if token.access_until > self.p.now_ms() + RENEW_MS {
            if token.pending_identity || token.github_id.is_none() {
                return self.validate_stored(app, person, token).await;
            }
            return Ok(token);
        }
        let fresh = self
            .exchange(
                app,
                &[
                    ("client_id", app.id),
                    ("client_secret", app.secret),
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &token.refresh),
                ],
            )
            .await?;
        let Some(fresh) = fresh else {
            self.store.delete(TOKEN).await?;
            return Err(No::NotLinked);
        };
        let fresh = Token {
            login: token.login,
            github_id: token.github_id,
            ..fresh
        };
        // Before it is used: GitHub has already stopped honouring the old one.
        // Persist the pending credential first so a transient /user failure
        // will not lose the one-time refresh token.
        self.save(app, person, &fresh).await?;
        self.validate_stored(app, person, fresh).await
    }

    async fn token(&self, person: &str) -> Result<Token, No> {
        let app = self.app()?;
        let _held = self.lock.lock().await;
        self.renewed(&app, person).await
    }

    /// What a failed read means. A 401 is GitHub no longer honouring the token: the person
    /// removed Shamwari there, so it is removed here too.
    async fn failed(&self, person: &str, used: &Token, e: Failure) -> No {
        match e {
            Failure::GitHub(GitHubError { status: 401, .. }) => {
                let _held = self.lock.lock().await;
                let now = match self.app() {
                    Ok(app) => self.stored(&app, person).await,
                    Err(e) => Err(e),
                };
                // Not when a newer link has taken its place meanwhile.
                if now.is_ok_and(|t| t.access == used.access) {
                    if let Err(e) = self.store.delete(TOKEN).await {
                        return No::Fault(e);
                    }
                }
                No::NotLinked
            }
            Failure::GitHub(GitHubError { status: 400, .. }) => No::Invalid,
            Failure::GitHub(GitHubError {
                status: 404 | 451, ..
            }) => No::NotFound,
            Failure::GitHub(e) if e.status == 403 && e.message.contains("SAML") => {
                No::SignInToOrganisation
            }
            Failure::GitHub(e) => No::Fault(format!("GitHub answered {}", e.status)),
            Failure::Argument(_) | Failure::Internal(_) => {
                No::Fault("GitHub could not be read".into())
            }
        }
    }

    async fn status(&self, person: &str) -> Result<Value, No> {
        let app = match self.app() {
            Ok(app) => app,
            Err(_) => return Ok(json!({ "available": false, "linked": false })),
        };
        let _held = self.lock.lock().await;
        match self.stored(&app, person).await {
            Ok(t) => {
                let t = if t.pending_identity || t.github_id.is_none() {
                    match self.renewed(&app, person).await {
                        Ok(t) => t,
                        Err(No::NotLinked) => {
                            return Ok(json!({ "available": true, "linked": false }))
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    t
                };
                Ok(json!({ "available": true, "linked": true, "login": t.login }))
            }
            Err(No::NotLinked) => Ok(json!({ "available": true, "linked": false })),
            Err(e) => Err(e),
        }
    }

    /// The repositories this person can open and has let Shamwari see: GitHub lists only those in both.
    async fn repositories(&self, person: &str) -> Result<Value, No> {
        let token = self.token(person).await?;
        let get = |path: String| {
            let access = &token.access;
            async move { github::read_json(self.p, self.cfg, access, &path).await }
        };
        let found = match get("/user/installations?per_page=100".into()).await {
            Ok(v) => v,
            Err(e) => return Err(self.failed(person, &token, e).await),
        };
        let ids: Vec<u64> = found["installations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i.get("suspended_at").is_none_or(Value::is_null))
            .filter_map(|i| i["id"].as_u64())
            .collect();
        let mut more = ids.len() > MAX_INSTALLATIONS;
        let pages = join_all(ids.iter().take(MAX_INSTALLATIONS).map(|id| {
            get(format!(
                "/user/installations/{id}/repositories?per_page=100"
            ))
        }))
        .await;
        let mut out: Vec<Value> = vec![];
        for page in pages {
            let page = match page {
                Ok(v) => v,
                Err(e @ Failure::GitHub(GitHubError { status: 401, .. })) => {
                    return Err(self.failed(person, &token, e).await)
                }
                // One organisation that cannot be read must not hide the others.
                Err(_) => {
                    more = true;
                    continue;
                }
            };
            let list = page["repositories"].as_array().cloned().unwrap_or_default();
            more |= page["total_count"].as_u64().unwrap_or(0) > list.len() as u64;
            out.extend(list.iter().filter_map(|r| {
                Some(json!({
                    "id": r["id"].as_u64()?,
                    "full_name": r["full_name"].as_str()?,
                    // Anything but a clear no is shown as private.
                    "private": r["private"].as_bool() != Some(false),
                }))
            }));
        }
        out.sort_by_cached_key(|r| r["full_name"].as_str().unwrap_or("").to_lowercase());
        Ok(json!({ "repositories": out, "more": more, "choose_url": self.choose_url() }))
    }

    /// GitHub's page for choosing which repositories Shamwari may see.
    fn choose_url(&self) -> Option<String> {
        non_empty(&self.cfg.github_link_app_slug)
            .map(|slug| format!("{GITHUB}/apps/{slug}/installations/new"))
    }

    async fn read(&self, person: &str, body: Body) -> Result<Value, No> {
        let ask = Ask {
            repository: body.repository.ok_or(No::Invalid)?,
            repository_id: body.repository_id,
            question: body.question,
        };
        // Its contents only once it has been chosen, by number.
        if ask.question.is_some() && ask.repository_id.is_none() {
            return Err(No::Invalid);
        }
        let token = self.token(person).await?;
        match repository::read(self.p, self.cfg, &ask, &token.access, Reach::Person).await {
            Ok(v) => Ok(v),
            Err(e) => Err(self.failed(person, &token, e).await),
        }
    }

    /// Forgets the person here first, then asks GitHub to do the same. `revoked: false` means
    /// GitHub did not confirm, and `settings_url` is where the person can do it.
    async fn remove(&self, person: &str) -> Result<Value, No> {
        let _held = self.lock.lock().await;
        let token = match self.app() {
            Ok(app) => self.renewed(&app, person).await.ok(),
            Err(_) => None,
        };
        self.store.clear().await?;
        let revoked = match (&token, self.app()) {
            (Some(t), Ok(app)) => self.revoke(&app, "grant", &t.access).await,
            _ => false,
        };
        Ok(json!({
            "linked": false,
            "revoked": revoked,
            "settings_url": format!("{GITHUB}/settings/apps/authorizations"),
        }))
    }

    /// `token`: this one alone. `grant`: everything the person agreed to for this App.
    async fn revoke(&self, app: &App<'_>, what: &str, access: &str) -> bool {
        let basic = STANDARD.encode(format!("{}:{}", app.id, app.secret));
        let api = non_empty(&self.cfg.github_api).unwrap_or("https://api.github.com");
        let res = self
            .p
            .fetch(HttpRequest {
                method: "DELETE".into(),
                url: format!("{api}/applications/{}/{what}", app.id),
                headers: vec![
                    ("Accept".into(), "application/vnd.github+json".into()),
                    ("Authorization".into(), format!("Basic {basic}")),
                    ("Content-Type".into(), "application/json".into()),
                    ("User-Agent".into(), "shamwari-github-mcp".into()),
                ],
                body: Some(json!({ "access_token": access }).to_string()),
            })
            .await;
        res.is_ok_and(|r| r.status == 204)
    }
}

/// 256 random bits, as the 43 characters PKCE and `state` both allow.
fn random() -> Result<String, No> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| No::Fault("no entropy source".into()))?;
    Ok(b64url_encode(&b))
}

/// Compared by hash, so the time taken says nothing about where they differ.
fn same(a: &str, b: &str) -> bool {
    Sha256::digest(a.as_bytes()) == Sha256::digest(b.as_bytes())
}

/// A key for this person alone, so one record can never be opened as another's.
fn cipher(secret: &str, person: &str) -> Option<Aes256Gcm> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(b"shamwari github link v1\0");
    mac.update(person.as_bytes());
    Aes256Gcm::new_from_slice(&mac.finalize().into_bytes()).ok()
}

fn seal(secret: &str, person: &str, plain: &[u8]) -> Result<String, No> {
    let fail = || No::Fault("the token could not be encrypted".into());
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| fail())?;
    let sealed = cipher(secret, person)
        .ok_or_else(fail)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: person.as_bytes(),
            },
        )
        .map_err(|_| fail())?;
    Ok(b64url_encode(&[&nonce[..], &sealed].concat()))
}

fn open(secret: &str, person: &str, sealed: &str) -> Option<Vec<u8>> {
    let bytes = b64url_decode(sealed).ok()?;
    let (nonce, sealed) = bytes.split_at_checked(12)?;
    let nonce: [u8; 12] = nonce.try_into().ok()?;
    cipher(secret, person)?
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: sealed,
                aad: person.as_bytes(),
            },
        )
        .ok()
}

#[cfg(test)]
pub(crate) fn seal_test_record(secret: &str, person: &str, value: &Value) -> String {
    seal(secret, person, &serde_json::to_vec(value).unwrap()).unwrap()
}
