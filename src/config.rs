//! Worker configuration: the `[vars]` in wrangler.toml plus the secrets.
//!
//! Every field is optional because an unset value must fail closed in the
//! place that needs it, with a message that says what to set, rather than
//! stop the Worker from starting.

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
}

/// A config value that is set and non-empty (JavaScript `value || default`).
pub fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}

impl Config {
    /// WorkOS publishes an AuthKit domain's keys and issuer at fixed places on
    /// that domain, so naming the domain is enough: `<domain>/oauth2/jwks` and
    /// `<domain>`. An explicit value still wins, and with no domain configured
    /// both stay unset, which refuses every token.
    ///
    /// Only these two. Who may come in (audience, organisation, role or
    /// permission) is checked from its own settings, exactly as before.
    pub fn with_sign_in_from_domain(mut self) -> Self {
        if let Some(domain) = crate::auth::authorization_server(&self) {
            if non_empty(&self.workos_jwks_url).is_none() {
                self.workos_jwks_url = Some(format!("{domain}/oauth2/jwks"));
            }
            if non_empty(&self.workos_issuer).is_none() {
                self.workos_issuer = Some(domain);
            }
        }
        self
    }
}
