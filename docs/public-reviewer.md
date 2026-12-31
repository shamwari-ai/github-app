# Public review App: isolated rollout gate

The enterprise-owned review and release registration remains an internal staff
integration. The customer connector is a different registration and uses the
signed-in person's token. The public review App is a separate,
organization-owned public registration and service, not a visibility change to
the enterprise registration. GitHub documents this constraint in
[App visibility](https://docs.github.com/en/enterprise-cloud@latest/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private).

Configure the separate reviewer with its own registered App ID, private key,
webhook secret, approved public webhook URL, and a dedicated non-logging AI
Gateway. Set `PUBLIC_REVIEW_ONLY=true` and `REVIEW_MENTION=@shamwari`.
Do not bind the staff MCP authorization, customer account-link Durable Object,
or internal service credentials. The public mode refuses those routes and
ignores automatic push/open PR events.

Install on explicitly selected repositories only. The review worker requires
metadata, contents, issues, and pull requests at read level; it never requests
write permissions. GitHub's create-commit-comment endpoint permits a
contents-read installation token, and the public worker denies other write
paths. Subscribe to `issue_comment` to accept a new maintainer comment
containing the mention on a PR. Issue-only comments, bots, unauthenticated
deliveries, missing immutable identities, and unauthorized commenters are
refused. A mention can deliberately request review of a draft; automatic
internal review still skips drafts.

Every queued webhook job carries the signed repository and installation IDs.
Every GitHub operation checks that the currently resolved installation belongs
to the configured App, is not suspended, still has the expected repository,
and narrows the token by immutable repository ID. The returned repository and
current human role must match the original signed identities. A mutable name,
an old association, or a cached token alone does not authorize a review.
The public gateway call skips caching and request/response log collection.
Configure public Worker trace/log settings separately from staff telemetry.

**Do not enable public customer webhooks yet.** The existing worker uses
`waitUntil`, with no durable delivery-id deduplication, retry or per-tenant
quota. A replayed signed mention can repeat a model call and post.
Before external rollout, add an installation/repository-scoped quota and a
durable one-time delivery/comment ledger, preserving a fresh explicitly
requested review as distinct from provider redelivery. Qualify the separate
service and exact registration with synthetic fixtures first; then test one
owner-approved repository and an excluded repository without altering any
existing staff permissions. Verify actual GitHub permission responses,
review receipt, revocation, no cross-tenant data, and the public service's
no-payload-log settings before advertising it as live.
