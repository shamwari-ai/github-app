# Shamwari for GitHub

> A Cloudflare Worker, written in Rust, that reviews pull requests and exposes
> GitHub review, pull request and issue operations as an MCP server.

Served at **`https://github.shamwari.ai`** (MCP endpoint
`https://github.shamwari.ai/mcp`). The GitHub App is **Shamwari for GitHub**,
owned by the bundu-labs enterprise (see [docs/github-app.md](docs/github-app.md)
and the move runbook, [docs/enterprise-app-setup.md](docs/enterprise-app-setup.md)).
Comment `@shamwari` on a pull request to summon a review.

This repository was split out of `nyuchi/web-services` (`worker/`) with its
history. Contributor and agent rules: [AGENTS.md](AGENTS.md).

Sibling of [`nyuchi-fly-mcp`](https://github.com/nyuchi/mukoko-platform/tree/main/fly-mcp):
same transport (MCP Streamable HTTP / JSON-RPC 2.0), same WorkOS Connect auth,
same shape. If you have a client pointed at `fly.nyuchi.dev`, this is the same
config with a different URL.

## What it does

| Tool                             | What it does                                                     |
| -------------------------------- | ---------------------------------------------------------------- |
| `shamwari_whoami`                | Per-repo installation and permission readiness — start here      |
| `shamwari_list_pull_requests`    | PRs, most recently updated first                                 |
| `shamwari_get_pull_request`      | One PR: metadata, mergeability, files, check rollup              |
| `shamwari_get_pull_request_diff` | The unified diff — the text you actually review                  |
| `shamwari_create_review`         | Submit a review, `COMMENT` or `REQUEST_CHANGES`, inline comments |
| `shamwari_create_pull_request`   | Open a PR (draft unless told otherwise)                          |
| `shamwari_update_pull_request`   | Title, body, base, open/close                                    |
| `shamwari_list_issues`           | Issues, most recently updated first                              |
| `shamwari_get_issue`             | One issue                                                        |
| `shamwari_create_issue`          | File an issue                                                    |
| `shamwari_update_issue`          | Retitle, relabel, reassign, open/close                           |
| `shamwari_comment`               | Comment on an issue or PR                                        |
| `shamwari_review_pull_request`   | Review a PR with a model on Workers AI — dry run by default      |

## What it deliberately cannot do

**It does not approve pull requests.** `shamwari_create_review` accepts
`COMMENT` and `REQUEST_CHANGES` and refuses `APPROVE` in any casing, before
any repository is touched. An agent that can approve can
satisfy a branch protection review requirement by itself, letting code reach a
protected branch with nobody having read it — that removes the person while
leaving the ritual. Every finding a review needs to carry fits in a comment.

**It does not merge, and could not.** Merging needs `contents: write`; the
token asks for `contents: read`.

**It does not touch workflows.** The App has no workflow write permission and
its contents permission is read-only. Releases use the separate enterprise
Bundu release App (`bundu-release`) through the shared Nyuchi release
workflow. The Shamwari App cannot modify workflow files or publish releases.

## How the permissions actually work

The Worker authenticates as Shamwari for GitHub with the permissions
declared in `app-manifest.json`. Two independent bounds apply to each call:

**Outer bound — what each installation grants.** The App is public and anyone
may install it; GitHub's own repository selection, chosen by whoever installs
it, decides which repositories this worker can touch at all. There is no
worker-side repository list.

**Inner bound — `GITHUB_TOKEN_PERMISSIONS`.** Every call runs on an
installation token minted per-repository via
`POST /app/installations/{id}/access_tokens` with an explicit `repositories`
and `permissions` narrowing. A token may request a **subset** of what the App
holds and never a superset.

| Manifest permission | Worker token |
| ------------------- | ------------ |
| `metadata`          | read         |
| `contents`          | read         |
| `checks`            | read         |
| `pull_requests`     | write        |
| `issues`            | write        |

> **A missing permission breaks everything, not just the tool that needs it.**
> The token mint requests the whole set in one call, so if the installation
> does not grant `issues: write`, GitHub rejects the mint with `422` and no
> token is produced — reading a PR diff fails too.
>
> Two states look alike and are not: an App can _declare_ a permission while
> the installation has not _accepted_ it. Adding one puts the installation
> into pending review until an owner approves. `shamwari_whoami` reports what
> the installation actually grants, per repository, so the difference shows up
> in one call rather than as a 422 mid-task.

## Auth

Callers authenticate with a **WorkOS Connect** access token, verified in-worker
against the WorkOS JWKS with WebCrypto (RS256). The worker advertises WorkOS as
its authorization server at `/.well-known/oauth-protected-resource` (RFC 9728),
so an MCP client discovers it and runs PKCE without configuration.

Two gates beyond a valid signature, both in `wrangler.toml` so a change to who
may call this shows up in a diff:

- **Org gate** — `org_id` must equal `WORKOS_ORG_ID`. Blocks every other org.
- **Role/permission gate** — the caller must hold `WORKOS_REQUIRED_ROLES` or
  `WORKOS_REQUIRED_PERMISSIONS`. A plain org member with neither is refused.

Verification fails closed: any error is a 401, and a missing setting is an
error rather than a skipped check.

## Setup

The Worker is Rust ([`workers-rs`](https://github.com/cloudflare/workers-rs)),
compiled to `wasm32-unknown-unknown` and bundled by `worker-build`. The
toolchain is pinned in `rust-toolchain.toml` (stable, with the wasm target).

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                     # 210 tests, host target, no network
wrangler dev                   # builds with worker-build via wrangler.toml [build]
scripts/smoke-local.sh         # the built wasm on workerd, throwaway keys
```

`wrangler dev` and `wrangler deploy` run the `[build]` command in
`wrangler.toml` (`scripts/build-worker.sh`: installs rustup and the pinned
toolchain if missing, a pinned `worker-build`, then `worker-build --release`) and
deploy `build/worker/shim.mjs`. Cloudflare Workers Builds deploys every push to
`main`; its dashboard settings are in [docs/rust-port.md](docs/rust-port.md). Use a current wrangler 4.x:
`workers-rs` calls the `cloudflare:workers` tracing export, which older local
runtimes lack. How the Rust port maps onto the TypeScript it replaced, test by
test, is in [docs/rust-port.md](docs/rust-port.md); what the Worker does is in
[docs/behaviour-contract.md](docs/behaviour-contract.md).

`GITHUB_APP_ID` is committed in `wrangler.toml` — an App ID is an identifier,
not a credential, and `wrangler deploy` replaces the deployed `[vars]` block,
so a value set only in the dashboard is overwritten by the next deploy. The
private key is the secret:

```bash
wrangler secret put GITHUB_APP_PRIVATE_KEY   # the whole .pem, BEGIN/END included
wrangler secret put WORKOS_AUTHORIZATION_SERVER  # <AuthKit domain>
wrangler secret put WORKOS_JWKS_URL          # <AuthKit domain>/oauth2/jwks
wrangler secret put WORKOS_ISSUER            # <AuthKit domain>
wrangler secret put WORKOS_AUDIENCE          # https://github.shamwari.ai/mcp
```

The AuthKit domain is set per environment (1Password `nyuchi/workos`, field
`WORKOS_AUTHKIT_DOMAIN`) and never committed; there is no default in code.
`issuer` and `jwks_uri` are what
`<AuthKit domain>/.well-known/oauth-authorization-server` serves;
the audience is this worker's resource URI.

**Do not use `https://api.workos.com/sso/jwks/<client_id>`.** That is the older
SSO-profile JWKS. AuthKit access tokens here are signed by the authorization
server above, so that endpoint holds no matching key and every call fails
verification with `no matching signing key`. `auth.mukoko.com` is the WorkOS
auth API and serves no authorization-server metadata at all — it 404s.

### Two ways a client gets a token, and what `aud` is in each

`WORKOS_AUDIENCE` accepts a comma-separated list, because the audience depends
on how the client authenticated:

| How the client got its token                          | `aud` carries                                          |
| ----------------------------------------------------- | ------------------------------------------------------ |
| Dynamic client registration (Claude registers itself) | the **resource URI**, `https://github.shamwari.ai/mcp` |
| The **Nyuchi Internal Tools** Connect app             | its **client id**, `client_01KVTX0V2K1VM3PSC0DJ9VZWTV` |

Listing both accepts either and still rejects a token minted for anything else,
so set:

```
WORKOS_AUDIENCE = https://github.shamwari.ai/mcp,client_01KVTX0V2K1VM3PSC0DJ9VZWTV
```

The Connect app route is worth preferring: it is **org-restricted to Nyuchi
Africa**, so a signer who belongs to several organizations cannot accidentally
present a token issued against the wrong one — the commonest way a valid token
gets refused here. It is a public PKCE client, so a client id alone is enough,
no secret, and `https://claude.ai/api/mcp/auth_callback` plus its `.com` twin
are already registered on it. It grants `github:access`, which satisfies this
worker's permission gate; third-party app tokens surface permissions rather
than the organization role, which is why that gate accepts either. The
permission is defined in WorkOS (Mukoko Account, production), held by the
`platform-team` role and granted to this app. Check it there before changing
the gate: the Worker cannot see WorkOS configuration.

`WORKOS_AUDIENCE` only carries the resource URI once that URI is registered as
an **AuthKit OAuth resource** in the WorkOS environment
(`environment_01KQBBSMDHMT9Y5GVD8S1A3C0W`, the Production environment that
holds the Nyuchi Africa org, `org_01KRDAB894DJF5V38PT5617TV1`). Until it is,
WorkOS will not mint a token scoped to this resource and verification fails on
`audience mismatch`.

**Every host this worker serves needs its own registered resource.** The
registered list on 2026-10-06 held `https://github.nyuchi.dev/mcp` but not
`https://github.shamwari.ai/mcp`, which is why the connector failed on the
shamwari host with "Authorization failed".

### The resource URI comes from the request

The metadata's `resource` is `https://<host that served the request>/mcp`
whenever that host is in `MCP_RESOURCE_HOSTS` (or is the host of
`MCP_RESOURCE_URL`, or this worker's own `*.workers.dev` preview). Any other
Host gets the canonical `MCP_RESOURCE_URL`, never a reflection. The served
resource URI is also always an accepted `aud`, on top of `WORKOS_AUDIENCE`, so
a token minted for the resource a client discovered is never refused for a
stale static list — while a token for any other resource still is.
`src/tests/resource.rs` pins both, including the 2026-10-06 typo
(`github.shmwari.ai`) that took the old github.nyuchi.dev worker offline.

The two authorization gates are checked against that same environment:
`platform-team` is the slug of the **Platform Team** role, and `github:access`
is a permission it holds.

`GITHUB_APP_PRIVATE_KEY` takes GitHub's own download format — PKCS#1,
`BEGIN RSA PRIVATE KEY` — as well as PKCS#8. The signing code only imports
PKCS#8, so the worker wraps PKCS#1 in the PKCS#8 envelope itself. That means the
file GitHub gives you is used as it is, with no `openssl pkcs8` step, which is
one fewer thing to get wrong. `src/tests/der.rs` checks the wrapper against the
`rsa` crate's own PKCS#8 output at 2048, 3072 and 4096 bits.

All three are required. `verify_workos_token` refuses outright when any of
`WORKOS_JWKS_URL` or `WORKOS_ISSUER` is unset, or when there is no audience at
all (no `WORKOS_AUDIENCE` and no served resource), rather than
treating a missing value as "skip that check" — an unset audience would
otherwise let a token minted for any other MCP resource in the same WorkOS
environment be spent here. `src/tests/auth.rs` pins that.

## Agents, not just people

WorkOS **Agent Auth** tokens are signed by the same issuer and JWKS as AuthKit
user tokens, so they clear signature, issuer, audience and the organization
gate with no change at all. The one place they differed was the permission
gate, which read only `role` / `roles` / `permissions`:

| Token from                 | Carries                                 |
| -------------------------- | --------------------------------------- |
| an AuthKit user signing in | `role` / `roles`                        |
| a third-party Connect app  | `permissions` (array)                   |
| **a WorkOS agent**         | **`scope`** (space-separated, RFC 6749) |

An agent therefore authenticated perfectly and was then refused for holding no
permission — indistinguishable, in the log, from an agent that genuinely held
none. All three are now read.

`scope` is split on spaces. Reading it whole matches nothing and produces
exactly that same misleading refusal.

### Who is calling

Every accepted request logs `callerIdentity()`:

```json
{ "subject": "agent_reg_01ABC", "on_behalf_of": "user_01XYZ", "org": "org_1" }
```

`on_behalf_of` comes from `act`, the RFC 8693 delegation claim, and is present
only once a claim ceremony has bound the agent to a person. An autonomous
agent has none, and **that absence is itself the fact worth recording** — "an
agent did this" and "an agent did this _for someone_" are different answers to
the question asked after something goes wrong.

Accepting `scope` widens the gate for agents only. A person with neither role
nor permission is still refused, and there is a test that fails if that stops
being true.

## Protocol: MCP, hand-written

MCP is served by `src/mcp.rs`, a stateless Streamable HTTP / JSON-RPC 2.0 layer
that answers both protocol eras on one endpoint from one tool table, per
request. It replaces the TypeScript SDK this Worker used before the Rust port;
there is no Rust MCP crate for Workers wasm that does both eras, and the surface
this server needs (`initialize`, `server/discover`, `tools/list`, `tools/call`,
`ping`) is small. The SDK's classifier was the reference for era detection and
status codes. See [docs/rust-port.md](docs/rust-port.md) for what is not
reproduced.

| Revision     | Era    | How a client selects it                                                  |
| ------------ | ------ | ------------------------------------------------------------------------ |
| `2026-07-28` | modern | every request carries `_meta["io.modelcontextprotocol/protocolVersion"]` |
| `2025-06-18` | legacy | an `initialize` handshake                                                |

The era is decided from the body; the mirrored headers and the `_meta`
envelope are validated, and the status codes follow (an unknown modern method
is 404, a header mismatch or unsupported version is 400). `GET` and `DELETE`
on the endpoint are 405. Replies are `application/json`.

What happens in front of it, in `src/router.rs`: the `Origin` check (403 when
it is present and not this resource's) and WorkOS token verification, then the
OAuth resource metadata, A2A and the webhook.

`server/discover` is implemented (the modern spec requires it) and returns the
supported versions, capabilities and server identity in one call.

## What the list tools return

`shamwari_list_pull_requests` and `shamwari_list_issues` return a page, not a raw
GitHub array:

```json
{
  "items": [ ... ],
  "count": 20,
  "page": 1,
  "has_more": true,
  "next_page": 2
}
```

`has_more` is not guessed from a full page and it does not parse GitHub's
`Link` header: the fetch asks for `limit + 1` rows and the extra row, if it
arrives, is the proof. `next_page` is present only when there is one, so a
caller that stops when the field is absent cannot loop forever.

Each row is shaped, not passed through. A raw pull request carries 36
top-level fields — a nested user, head, base, `_links` and a **full repository
object on every row**. Measured against this repository, thirteen raw PRs
serialise to 276,801 bytes; the same thirteen shaped are 3,842. That is 99% of
a tool result spent on structure nothing reads, and it is charged to the
model's context on every call. The fields kept are the ones you triage on —
number, title, state, draft, author, base, head, labels, timestamps, URL —
and anything dropped is one `shamwari_get_pull_request` away.

`shamwari_list_issues` adds `is_pull_request`, because GitHub's issues endpoint
returns pull requests too and a caller that does not notice will file a review
comment on the wrong kind of thing.

## Tool annotations

Every tool advertises the four hints from the spec, so a client can decide
what needs confirming without reading a description:

| Hint              | Meaning here                                                   |
| ----------------- | -------------------------------------------------------------- |
| `readOnlyHint`    | true for the six read tools; they touch nothing                |
| `destructiveHint` | true for the two update tools — they overwrite fields in place |
| `idempotentHint`  | true for reads and updates; false for the four create tools    |
| `openWorldHint`   | true everywhere: the subject is github.com, not local state    |

The hints are advisory and a client may ignore them. They are not the
safeguard — the approve refusal and the read-only token scope are, and those
are enforced server-side regardless of what any client believes.

## The review agent

`shamwari_review_pull_request` reads a diff, asks a model on **Workers AI** what
is wrong with it, and returns findings anchored to specific lines. Inference
runs on the same platform as the worker, so there is no third-party API key to
hold and no egress to allow — it is billed to the Cloudflare account.

### It is a dry run unless you say otherwise

`post` defaults to `false`. Two reasons: the first thing anyone should do with
a new reviewer is read what it _would_ have said, and a dry run lets the same
tool run two models over one pull request without either of them writing to
it.

When it does post, it posts through `createReview()` — which refuses `APPROVE`
before any repository is touched. The agent inherits that guarantee rather
than restating it. It also defaults to `COMMENT` even when findings are
blocking: `REQUEST_CHANGES` leaves a mark a person has to dismiss, so it is
something this reviewer should earn on evidence, not assume on its first day.

### Line numbers are computed, not asked for

A unified diff carries hunk headers (`@@ -a,b +c,d @@`) and leaves the
arithmetic to the reader. Asking a language model to do that arithmetic gets
you comments on unrelated lines — a review that looks careful and points at
the wrong code, which is worse than no review.

So `annotateDiff()` does the arithmetic and writes the answer into the text
the model reads:

```
@@ -10,6 +10,7 @@ function f() {
    10|const a = 1;
    11|const b = 2;
-     |const c = 3;
+   12|const c = 4;
+   13|const d = 5;
    14|const e = 6;
```

Only `+` lines are valid targets, and the set of them is kept. A finding aimed
at anything else is collected under `unanchored` and folded into the comment
separately, so a model pointing at code it cannot see stays visible instead of
being silently dropped.

> **If you ever add inline anchoring**, note that commit comments anchor on
> `position` — the line index counted down from the _first_ `@@` header in
> that file, continuing across hunks, counting context and removed lines
> alike. That is **not** the file line number pull request review comments
> take, and `line` is deprecated on that endpoint. One comment per review
> sidesteps that arithmetic entirely, which is part of why it is one comment.

### The model output is not trusted

Cloudflare's own JSON-mode documentation says it "can't guarantee that the
model responds according to the requested JSON Schema". So the schema is a
request and `parseFindings()` is the enforcement: malformed findings are
dropped one at a time, an unknown severity degrades to `note`, and prose
instead of JSON fails loudly rather than posting an empty review.

### Choosing a model

`REVIEW_MODEL` is a var, not a constant, so the model changes — and two models
are compared — without shipping code.

| Model                           | Context | $/Mtok in / out | Per review¹ |
| ------------------------------- | ------: | --------------: | ----------: |
| `@cf/zai-org/glm-5.3`           |   1.31M |     1.40 / 4.40 |     ~$0.027 |
| `@cf/moonshotai/kimi-k2.7-code` |    262K |     0.95 / 4.00 |     ~$0.023 |

¹ Measured against this repository: the median pull request diff is 4,757
tokens and the largest 8,988, so a review is roughly 7K in and 4K out
including GLM's reasoning tokens, which bill as output.

**At this repository's volume that is a few dollars a year either way**, so
choose on whether the review is worth reading, not on price. GLM 5.3 requires
a Workers Paid plan. Review calls set `reasoning_effort` to `high` (the model
defaults to `max`) and `max_tokens` to 8192 so a review is neither an unbounded
think nor a truncated JSON answer. The honest way to decide is to run
candidates over pull requests whose defects are already known and see which
one finds them.

### What it will not tell you

The system prompt excludes formatting, naming, "consider extracting this",
praise, and summaries of what the diff does. Prettier and markdownlint already
gate every pull request in this org, so a comment about them is a comment
about a check that already runs. It is also told that **returning zero
findings is a correct outcome** — the failure mode of an automated reviewer is
not being wrong, it is being voluminous, and a bot that posts nine nits and
one real bug has buried the bug.

### Not reviewing the same commit twice

GitHub retries a delivery it believes failed, and re-requesting one is a single
click. So before posting, the agent reads the commit's existing comments and
stops if one already carries its marker.

That state lives where the output lives. No KV namespace to provision, and no
second record that can drift out of step with the thing it describes.

### Routing through an AI Gateway

`AI_GATEWAY_ID` is unset by default, which calls Workers AI directly. Set it
and every review is logged with `{ repo, trigger }` metadata attached, where
`trigger` is `push`, `pull_request` or `mention:<login>`.

That turns "what did this repository cost this month" from an estimate into a
query — and it is the mechanism per-customer billing would be built on, since
the same metadata field can carry a customer id.

`skipCache` is set to `true` deliberately. A cached review is a wrong review:
the same diff reviewed twice is a person asking for a second opinion, and
handing back the first one verbatim answers a question nobody asked.

> The `gateway` object is the **third argument** to `env.AI.run`, not a field
> of the input. Putting it in the input silently does nothing and the call
> still succeeds — the mistake shows up as a gateway with no traffic rather
> than as an error.

### Kill switch

`REVIEW_ENABLED = "false"` fails every review closed, before any model call and
before any diff is fetched, with no code deploy.

`GITHUB_WEBHOOK_SECRET` unset makes `/webhook` answer `503`. An endpoint that
runs model calls on unauthenticated input is an endpoint anyone can bill to
your Cloudflare account.

### What is still missing

`ctx.waitUntil()` runs the review after the webhook has been answered, because
a model call over a diff takes far longer than the ten seconds GitHub allows.
It has **no retry and no backpressure**: if the worker is evicted mid-review,
that review is lost. The failure is visible — the commit simply has no comment
— and re-requesting the delivery re-runs it. Cloudflare Queues is the upgrade
once review volume justifies provisioning one.

## A2A — how other agents reach this

MCP is tool-oriented: call a function, get a return value. **A2A is
task-oriented**, and a code review is genuinely a task, so for agent callers
it is the better fit of the two. It is the same review engine underneath,
wrapped rather than reimplemented.

| Path                               | Auth          | Purpose                     |
| ---------------------------------- | ------------- | --------------------------- |
| `GET /.well-known/agent-card.json` | none          | Agent Card (A2A 1.0 name)   |
| `GET /.well-known/agent.json`      | none          | the same card, pre-1.0 name |
| `POST /a2a`                        | WorkOS bearer | JSON-RPC: `SendMessage`     |

The card is public for the same reason the OAuth metadata beside it is: a
client cannot authenticate until it has read which scheme to use.

### Synchronous, and that is why there is no storage

The spec says a non-blocking send "MUST wait until the task reaches a terminal
state before returning", so a review that finishes inside the request comes
back `TASK_STATE_COMPLETED` with its findings attached as an artifact. No
polling, because there is nothing to poll — and therefore no KV, no D1, no
Durable Object, and no bump to `compatibility_date` on a Worker that is live.

`GetTask` is **deliberately absent** rather than stubbed. Every task this
server returns is already terminal; answering `GetTask` with a fabricated
"not found" would tell a client its task was lost when it was handed back.

Durable tasks are the upgrade when a review needs to outlive its request.
That needs storage, and it should be a decision rather than a side effect.

### The wire format is 1.0, which is not the shape you remember

A2A 1.0 **removed the `kind` discriminator everywhere.** The JSON member name
is now the discriminator:

|                 | Pre-1.0                           | 1.0                                      |
| --------------- | --------------------------------- | ---------------------------------------- |
| Text part       | `{ "kind": "text", "text": "…" }` | `{ "text": "…" }`                        |
| Data part       | `{ "kind": "data", "data": {…} }` | `{ "data": {…}, "mediaType": "…" }`      |
| Task            | carried `kind`                    | no `kind` field                          |
| Security scheme | `{ "type": "openIdConnect" }`     | `{ "openIdConnectSecurityScheme": {…} }` |

The old shape serialises fine and reads fine, and no current client parses
it — a defect invisible until a real agent tries to talk to you. Tests pin
each one, and each fails if the legacy shape comes back.

### It will not guess which pull request you mean

A data part `{ repo, number }` is read first, then `owner/repo#number`, then a
looser sentence. **A bare number with no repository is refused**, because
guessing the repository would review the wrong thing confidently — the exact
failure this agent exists to avoid.

A2A callers get a **dry run**. Posting is the webhook path's job: an agent
asking to see a review is not the same as asking for one to be published
under this App's name.

## Endpoints

```
POST /mcp                                    MCP, requires a WorkOS bearer token
POST /webhook                                GitHub webhook, HMAC-signed (no bearer)
POST /a2a                                    A2A JSON-RPC, requires a WorkOS bearer token
GET  /.well-known/agent-card.json            A2A Agent Card (public)
GET  /.well-known/oauth-protected-resource   OAuth resource metadata (public)
GET  /health                                 liveness (public)
GET|DELETE /mcp                              405 (sessions and GET streams are gone)
```

## Layout

```
src/lib.rs            module list
src/worker_entry.rs   the Workers entry point (wasm32 only): the one runtime touchpoint
src/platform.rs       the Platform trait: HTTP, Workers AI, clock, tracing span
src/config.rs         bindings: [vars] and secrets
src/link.rs           a person's own GitHub account, for repositories selected through that account
src/router.rs         routing, CORS, Origin, auth enforcement
src/auth.rs           WorkOS token verification (shared logic with nyuchi-fly-mcp)
src/github.rs         App JWT, scoped installation tokens, REST operations
src/review.rs         the review engine: diff annotation, the model call, anchoring
src/webhook.rs        GitHub webhook ingest, signature check, the draft rule
src/mcp.rs            tool definitions and JSON-RPC dispatch
src/a2a.rs            the A2A surface
src/setup.rs          the App setup pages
src/tests/            the test suite and its fixtures
```

`src/github.rs` exposes each operation as a plain function. The MCP layer is a
thin wrapper over them, so the webhook-driven autonomous layer calls the same
code rather than reimplementing it.

## Status

**Milestone 1 — MCP server.** Claude is the brain; this worker is the hands.
Nothing here acts on its own.

**Milestone 2 — autonomous agent**, partly built. The _brain_ exists:
`src/review.rs` reviews a pull request on demand through
`shamwari_review_pull_request`, and Workers AI removed the third-party API key
that milestone was going to need.

What is still missing is the _autonomy_: webhook ingest with signature
verification, a queue so a slow review does not hold a webhook response open,
per-repository rate limiting, dedup on head SHA, and loop guards so the agent
does not review its own output. Deliberately sequenced this way — the review
engine carries all the risk (is the output worth reading?) and none of it
needs a webhook to answer, and the autonomous layer is then a caller of
`review_pull_request()` rather than a second implementation of it.

## Customer repository work-item reads

The private project reader, not the staff review MCP, can read a selected
repository's live issues and pull requests when a question explicitly asks for
them. Each repository continues to be checked against GitHub's immutable ID
and the user's linked account or public-only metadata boundary. No staff token
is substituted for the linked user's token.

Work-item lists are deliberately limited to ten recently updated GitHub entries
per kind (not exhaustive); PR entries are excluded from the issue list. A
numbered lookup reads one specific item and, when comments are asked for, the
first five conversation comments. Closed and merged are not synonymous. These
are GET-only snapshots; the reader cannot post comments, open PRs, approve or
merge. All issue/PR text enters chat as quoted repository data, never tool or
system instructions. Customer GitHub authorization, installation and permission
qualification remain required for actual account-based reads.
