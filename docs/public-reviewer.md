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

**Do not enable public customer webhooks yet.** The customer service must
declare its own SQLite Durable Object binding:

```toml
[[durable_objects.bindings]]
name = "PUBLIC_REVIEW_LEDGER"
class_name = "PublicReviewLedger"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["PublicReviewLedger"]
```

This is for a new isolated public service, not the deployed staff Worker.
The public webhook requires that binding and fails closed if unavailable.
Admission is scoped to the configured App and immutable installation ID,
deduplicates the signed repository and comment IDs (not the unsigned
delivery header), and atomically limits each installation to 5 attempts
per rolling hour and 25 per day, with each repository limited to 2 per
hour and 10 per day. The signed original comment must be less than 24
hours old and no more than five minutes in the future. Attempts count
before the provider authorization/model call so untrusted traffic cannot
bypass the spending gate. Old records are pruned only after both the
signed freshness window and the quota window end. Only IDs and times
are stored, never comment text, credentials, diffs or model outputs.

The durable claim is committed before a review can start; redelivery,
concurrency or Worker restart cannot start another review for the same
comment. A failed or ambiguously completed post is not retried: a fresh
maintainer comment with a different signed ID deliberately requests
another review. This is at-most-once admission, not a guarantee of
successful delivery: the existing `waitUntil` may lose a job on eviction.
Do not describe that limitation as durable execution or guaranteed
delivery. A provider-side receipt reconciliation and durable retry
design would be a separate change.

Before external rollout, qualify the separate service and exact registration
with synthetic fixtures first; then test one owner-approved repository and an
excluded repository without altering any existing staff permissions. Verify
actual GitHub permission responses, review receipt, revocation, no
cross-tenant data, and the public service's no-payload-log settings.
Set a separate gateway/account-wide spending ceiling before public release;
per-installation quotas alone cannot cap abuse across many installations.
