//! The Cloudflare Workers entry point: the only module that touches the
//! runtime. Everything it calls is plain Rust over [`Platform`].

use crate::config::Config;
use crate::link;
use crate::platform::{HttpRequest, HttpResponse, Platform};
use crate::review_ledger::{self, Claim};
use crate::router::{self, Req, Resp};
use crate::tracing::SpanHandle;
use crate::webhook::run_job;
use futures_util::future::{select, Either};
use futures_util::lock::Mutex;
use js_sys::futures::JsFuture;
use js_sys::{Function, Reflect, JSON};
use serde_json::{Map, Value};
use std::future::Future;
use std::pin::pin;
use std::time::Duration;
use wasm_bindgen::{JsCast, JsValue};
use worker::observability::enter_span_async;
use worker::{
    durable_object, event, AbortController, Context, Delay, DurableObject, Env, Fetch, Headers,
    Method, RequestInit, Response, Result, State,
};

/// No answer is worth waiting longer for, and a person's link is locked while GitHub is asked to renew it.
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// The Workers runtime behind [`Platform`].
#[derive(Clone)]
struct WorkerPlatform {
    env: Env,
}

impl WorkerPlatform {
    fn ai_binding(&self) -> Option<JsValue> {
        Reflect::get(&self.env, &JsValue::from_str("AI"))
            .ok()
            .filter(|v| !v.is_undefined() && !v.is_null())
    }
}

fn js_err(e: JsValue) -> String {
    e.as_string()
        .or_else(|| {
            Reflect::get(&e, &JsValue::from_str("message"))
                .ok()
                .and_then(|m| m.as_string())
        })
        .unwrap_or_else(|| "javascript exception".to_owned())
}

impl Platform for WorkerPlatform {
    async fn fetch(&self, req: HttpRequest) -> std::result::Result<HttpResponse, String> {
        let headers = Headers::new();
        for (k, v) in &req.headers {
            headers.set(k, v).map_err(|e| e.to_string())?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::from(req.method.clone()))
            .with_headers(headers);
        if let Some(body) = &req.body {
            init.with_body(Some(JsValue::from_str(body)));
        }
        let request = worker::Request::new_with_init(&req.url, &init).map_err(|e| e.to_string())?;
        let controller = AbortController::default();
        let signal = controller.signal();
        let answer = async {
            let mut response = Fetch::Request(request)
                .send_with_signal(&signal)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status_code();
            let body = response.text().await.map_err(|e| e.to_string())?;
            Ok(HttpResponse { status, body })
        };
        let done = match select(pin!(answer), pin!(Delay::from(FETCH_TIMEOUT))).await {
            Either::Left((answer, _)) => answer,
            Either::Right(_) => {
                controller.abort();
                Err("timed out".into())
            }
        };
        done
    }

    async fn ai_run(
        &self,
        model: &str,
        input: &Value,
        options: Option<&Value>,
    ) -> std::result::Result<Value, String> {
        let ai = self.ai_binding().ok_or("no AI binding")?;
        let run: Function = Reflect::get(&ai, &JsValue::from_str("run"))
            .map_err(js_err)?
            .dyn_into()
            .map_err(|_| "AI.run is not a function".to_owned())?;
        let input = JSON::parse(&input.to_string()).map_err(js_err)?;
        let options = match options {
            Some(o) => JSON::parse(&o.to_string()).map_err(js_err)?,
            None => JsValue::UNDEFINED,
        };
        // The gateway options are the THIRD argument of AI.run, not part of
        // the input: see review::gateway_options.
        let promise = run
            .call3(&ai, &JsValue::from_str(model), &input, &options)
            .map_err(js_err)?;
        let out = JsFuture::from(js_sys::Promise::from(promise))
            .await
            .map_err(js_err)?;
        let json = JSON::stringify(&out)
            .map_err(js_err)?
            .as_string()
            .ok_or("AI returned a non-serialisable value")?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    }

    fn has_ai(&self) -> bool {
        self.ai_binding().is_some()
    }

    fn now_ms(&self) -> u64 {
        js_sys::Date::now() as u64
    }

    async fn in_span<T, F, Fut>(&self, name: &str, attrs: Map<String, Value>, f: F) -> T
    where
        F: FnOnce(SpanHandle) -> Fut,
        Fut: Future<Output = T>,
    {
        enter_span_async(name, |span| {
            let set = |span: &worker::observability::Span, k: &str, v: &Value| match v {
                Value::Bool(b) => {
                    span.set_attribute(k, *b);
                }
                Value::Number(n) => {
                    span.set_attribute(k, n.as_f64().unwrap_or(0.0));
                }
                Value::String(s) => {
                    span.set_attribute(k, s.as_str());
                }
                _ => {}
            };
            for (k, v) in &attrs {
                set(&span, k, v);
            }
            let handle_span = span.clone();
            f(SpanHandle::new(move |k, v| set(&handle_span, k, v)))
        })
        .await
    }
}

/// A binding as a string, whether it is a `[vars]` entry or a Worker secret.
fn binding(env: &Env, name: &str) -> Option<String> {
    env.var(name)
        .map(|v| v.to_string())
        .or_else(|_| env.secret(name).map(|s| s.to_string()))
        .ok()
}

fn config_from(env: &Env) -> Config {
    let b = |n: &str| binding(env, n);
    Config {
        github_app_private_key: b("GITHUB_APP_PRIVATE_KEY"),
        github_app_id: b("GITHUB_APP_ID"),
        github_api: b("GITHUB_API"),
        github_token_permissions: b("GITHUB_TOKEN_PERMISSIONS"),
        github_webhook_secret: b("GITHUB_WEBHOOK_SECRET"),
        github_link_client_id: b("GITHUB_LINK_CLIENT_ID"),
        github_link_client_secret: b("GITHUB_LINK_CLIENT_SECRET"),
        github_link_redirect_url: b("GITHUB_LINK_REDIRECT_URL"),
        github_link_app_slug: b("GITHUB_LINK_APP_SLUG"),
        workos_jwks_url: b("WORKOS_JWKS_URL"),
        workos_issuer: b("WORKOS_ISSUER"),
        workos_audience: b("WORKOS_AUDIENCE"),
        workos_authorization_server: b("WORKOS_AUTHORIZATION_SERVER"),
        workos_org_id: b("WORKOS_ORG_ID"),
        workos_required_roles: b("WORKOS_REQUIRED_ROLES"),
        workos_required_permissions: b("WORKOS_REQUIRED_PERMISSIONS"),
        mcp_resource_url: b("MCP_RESOURCE_URL"),
        mcp_resource_hosts: b("MCP_RESOURCE_HOSTS"),
        review_model: b("REVIEW_MODEL"),
        review_max_diff_bytes: b("REVIEW_MAX_DIFF_BYTES"),
        review_mention: b("REVIEW_MENTION"),
        review_trigger_associations: b("REVIEW_TRIGGER_ASSOCIATIONS"),
        ai_gateway_id: b("AI_GATEWAY_ID"),
        review_enabled: b("REVIEW_ENABLED"),
        public_review_only: b("PUBLIC_REVIEW_ONLY").as_deref() == Some("true"),
        review_delivery: None,
    }
}

#[event(fetch)]
async fn fetch(mut request: worker::Request, env: Env, ctx: Context) -> Result<Response> {
    let method = request.method().to_string();
    let url = request.url()?.to_string();
    let headers: Vec<(String, String)> = request
        .headers()
        .entries()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    // The body is read once, as text: the webhook signature is over exactly
    // these bytes, so nothing may re-serialise them.
    let body = if matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "DELETE") {
        String::new()
    } else {
        request.text().await.unwrap_or_default()
    };

    // Account linking, over a service binding only (`link::INTERNAL_HOST`). Each
    // person's link lives in an object of its own, named after them.
    let cfg = config_from(&env);
    let parsed = url::Url::parse(&url).ok();
    if let Some(u) = parsed.filter(|u| u.host_str() == Some(link::INTERNAL_HOST)) {
        // As if there were no such address, for a binding that was not given this.
        if cfg.public_review_only || !ctx.props::<link::Caller>().is_ok_and(|c| c.github_link) {
            return respond(link::refuse(404, "not_found"));
        }
        return to_link(&env, &method, u.path(), &body).await;
    }

    let platform = WorkerPlatform { env: env.clone() };
    let outcome = router::handle(
        &platform,
        &cfg,
        Req {
            method,
            url,
            headers,
            body,
        },
    )
    .await;

    if let Some(job) = outcome.job {
        if cfg.public_review_only {
            // No in-memory fallback. The commit-comment side effect may have
            // happened even if the Worker died before returning its receipt.
            let Some(claim) = job.public_claim.as_ref() else {
                return respond(Resp::json(
                    503,
                    &serde_json::json!({"error":"review admission unavailable"}),
                ));
            };
            match admit_public_review(&env, claim).await {
                Ok(202) => {}
                Ok(200) => {
                    return respond(Resp::json(
                        200,
                        &serde_json::json!({"ok":true,"skipped":"duplicate, stale or quota limited"}),
                    ))
                }
                _ => {
                    return respond(Resp::json(
                        503,
                        &serde_json::json!({"error":"review admission unavailable"}),
                    ))
                }
            }
        }
        // Answer GitHub now; the review runs after (it takes far longer than
        // the ten seconds a webhook is allowed).
        ctx.wait_until(async move {
            run_job(&platform, &cfg, &job).await;
        });
    }

    respond(outcome.resp)
}

fn respond(resp: Resp) -> Result<Response> {
    let mut out = if resp.body.is_empty() {
        Response::empty()?
    } else {
        Response::ok(resp.body)?
    }
    .with_status(resp.status);
    for (k, v) in &resp.headers {
        out.headers_mut().set(k, v)?;
    }
    Ok(out)
}

async fn to_link(env: &Env, method: &str, path: &str, body: &str) -> Result<Response> {
    if method != "POST" {
        return respond(link::refuse(405, "method_not_allowed"));
    }
    let Some(person) = link::person_of(body) else {
        return respond(link::refuse(400, "invalid_request"));
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(JsValue::from_str(body)));
    let request =
        worker::Request::new_with_init(&format!("https://{}{path}", link::INTERNAL_HOST), &init)?;
    env.durable_object("GITHUB_LINK")?
        .get_by_name(&format!("person:{person}"))?
        .fetch_with_request(request)
        .await
}

/// One person's link to GitHub. Everything it decides is in `link`.
#[durable_object]
pub struct GitHubLink {
    state: State,
    env: Env,
    lock: Mutex<()>,
}

struct ObjectStore(worker::Storage);

impl link::Store for ObjectStore {
    async fn get(&self, key: &str) -> std::result::Result<Option<String>, String> {
        self.0.get(key).await.map_err(|e| e.to_string())
    }
    async fn put(&self, key: &str, value: &str) -> std::result::Result<(), String> {
        self.0.put(key, value).await.map_err(|e| e.to_string())
    }
    async fn delete(&self, key: &str) -> std::result::Result<(), String> {
        self.0
            .delete(key)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    async fn clear(&self) -> std::result::Result<(), String> {
        self.0.delete_all().await.map_err(|e| e.to_string())?;
        self.0.delete_alarm().await.map_err(|e| e.to_string())
    }
    async fn clear_at(&self, ms: u64) -> std::result::Result<(), String> {
        let at = js_sys::Date::new(&JsValue::from_f64(ms as f64));
        self.0
            .set_alarm(worker::ScheduledTime::new(at))
            .await
            .map_err(|e| e.to_string())
    }
}

impl DurableObject for GitHubLink {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            lock: Mutex::new(()),
        }
    }

    async fn fetch(&self, mut request: worker::Request) -> Result<Response> {
        let path = request.path();
        let body = request.text().await?;
        let platform = WorkerPlatform {
            env: self.env.clone(),
        };
        let link = link::Link {
            p: &platform,
            cfg: &config_from(&self.env),
            store: &ObjectStore(self.state.storage()),
            lock: &self.lock,
        };
        respond(link.handle(&path, &body).await)
    }

    /// Set for the moment what is stored stops being usable (`link::Store::clear_at`).
    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::ok("")
    }
}

/// Only the Worker that verified the signed webhook can reach this object.
async fn admit_public_review(env: &Env, claim: &Claim) -> Result<u16> {
    let namespace = env.durable_object(review_ledger::BINDING)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(JsValue::from_str(&serde_json::to_string(claim)?)));
    let request = worker::Request::new_with_init("https://review-ledger.internal/admit", &init)?;
    let response = namespace
        .get_by_name(&claim.object_name())?
        .fetch_with_request(request)
        .await?;
    Ok(response.status_code())
}

/// One app-installation tenant per object, deliberately separate from the
/// person's OAuth credential object. No repository payload is stored.
#[durable_object]
pub struct PublicReviewLedger {
    state: State,
    env: Env,
}
impl DurableObject for PublicReviewLedger {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }
    async fn fetch(&self, mut request: worker::Request) -> Result<Response> {
        if request.method() != Method::Post
            || request.path() != "/admit"
            || !config_from(&self.env).public_review_only
        {
            return Response::error("not found", 404);
        }
        let Ok(claim) = serde_json::from_str::<Claim>(&request.text().await?) else {
            return Response::error("invalid claim", 400);
        };
        let cfg = config_from(&self.env);
        if cfg
            .github_app_id
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            != Some(claim.app_id)
            || !claim.valid_ids()
            || self.state.id().to_string()
                != self
                    .env
                    .durable_object(review_ledger::BINDING)?
                    .id_from_name(&claim.object_name())?
                    .to_string()
        {
            return Response::error("invalid scope", 403);
        }
        let now = js_sys::Date::now() as u64;
        if !claim.fresh(now) {
            return Response::ok("skipped");
        }
        // SQLite operations below are synchronous. The admission is a single
        // conditional INSERT and Cloudflare's output gate makes it durable
        // before the Worker receives the success response.
        use worker::SqlStorageValue as Sql;
        let sql = self.state.storage().sql();
        let to_sql = |n: u64| Sql::try_from_i64(i64::try_from(n).unwrap_or(i64::MAX));
        sql.exec(review_ledger::SCHEMA, None)?;
        let daily = to_sql(now.saturating_sub(review_ledger::DAY_MS))?;
        sql.exec(
            review_ledger::PRUNE,
            Some(vec![daily.clone(), daily.clone()]),
        )?;
        let admitted = sql
            .exec(
                review_ledger::ADMIT,
                Some(vec![
                    Sql::from(claim.repository_id.to_string()),
                    Sql::from(claim.comment_id.to_string()),
                    to_sql(claim.created_ms)?,
                    to_sql(now)?,
                    to_sql(now.saturating_sub(review_ledger::HOUR_MS))?,
                    Sql::from(review_ledger::INSTALL_HOURLY),
                    daily,
                    Sql::from(review_ledger::INSTALL_DAILY),
                    Sql::from(review_ledger::REPO_HOURLY),
                    Sql::from(review_ledger::REPO_DAILY),
                ]),
            )?
            .to_array::<Value>()?;
        if admitted.len() == 1 {
            Ok(Response::ok("admitted")?.with_status(202))
        } else {
            Response::ok("skipped")
        }
    }
}
