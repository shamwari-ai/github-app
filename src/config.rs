//! Worker configuration: the `[vars]` in wrangler.toml plus the secrets.
//!
//! Every field is optional because an unset value must fail closed in the
//! place that needs it, with a message that says what to set, rather than
//! stop the Worker from starting.

/// The immutable target in an authenticated GitHub App webhook delivery.
#[derive(Debug, Clone)]
pub struct ReviewDelivery {
    pub repository: String,
    pub repository_id: u64,
    pub installation_id: u64,
    pub actor: Option<ReviewActor>,
}

#[derive(Debug, Clone)]
pub struct ReviewActor {
    pub login: String,
    pub id: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    // ---- GitHub App (secret + public identity) -------------------------
    /// SECRET. The App's `.pem`, PKCS#1 ("BEGIN RSA PRIVATE KEY") or PKCS#8.
    pub github_app_private_key: Option<String>,
    /// The App's numeric id (public, `[vars]`).
    pub github_app_id: Option<String>,
    pub github_api: Option<String>,
    /// Inner bound: `name:level` pairs requested when minting a token.
    pub github_token_permissions: Option<String>,
    /// SECRET. GitHub's webhook secret. Unset means /webhook answers 503.
    pub github_webhook_secret: Option<String>,

    // ---- Account linking (`link`): a second, read-only GitHub App --------
    /// Public. Unset: linking is off.
    pub github_link_client_id: Option<String>,
    /// SECRET. Also what each person's stored token is encrypted under.
    pub github_link_client_secret: Option<String>,
    /// Where GitHub sends the person back: a page of the app, never this Worker.
    pub github_link_redirect_url: Option<String>,
    /// The App's name in its GitHub address, for the "choose repositories" link.
    pub github_link_app_slug: Option<String>,

    // ---- WorkOS (verification only) ------------------------------------
    pub workos_jwks_url: Option<String>,
    pub workos_issuer: Option<String>,
    pub workos_audience: Option<String>,
    pub workos_authorization_server: Option<String>,
    pub workos_org_id: Option<String>,
    pub workos_required_roles: Option<String>,
    pub workos_required_permissions: Option<String>,
    pub mcp_resource_url: Option<String>,
    pub mcp_resource_hosts: Option<String>,

    // ---- Review agent ---------------------------------------------------
    pub review_model: Option<String>,
    pub review_max_diff_bytes: Option<String>,
    pub review_mention: Option<String>,
    pub review_trigger_associations: Option<String>,
    pub ai_gateway_id: Option<String>,
    /// Exactly `"false"` disables the reviewer.
    pub review_enabled: Option<String>,
    /// A separate public reviewer serves only signed mention webhooks and health.
    pub public_review_only: bool,
    /// Derived from a verified webhook, never a binding or request parameter.
    pub review_delivery: Option<ReviewDelivery>,
}

/// A config value that is set and non-empty (JavaScript `value || default`).
pub fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}
