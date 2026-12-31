#!/usr/bin/env bash
# No Cloudflare or GitHub credentials; use a separate local config and persistence.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
PORT="${PORT_LEDGER:-8789}"
config="$(mktemp "$PWD/wrangler.ledger.XXXXXX")"
mv "$config" "$config.toml"
config="$config.toml"
pid=""
stop() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=""
  fi
}
trap 'stop; rm -rf "$WORK" "$config"' EXIT
# No staff binding, production names, routes, or real secrets in this config.
cat >"$config" <<'TOML'
name = "local-public-review-ledger-test"
main = "build/worker/shim.mjs"
compatibility_date = "2025-06-01"
[build]
command = "bash scripts/build-worker.sh"
[vars]
PUBLIC_REVIEW_ONLY = "true"
GITHUB_APP_ID = "424242"
GITHUB_API = "http://127.0.0.1:9"
GITHUB_WEBHOOK_SECRET = "synthetic-local-test"
REVIEW_ENABLED = "true"
[[durable_objects.bindings]]
name = "PUBLIC_REVIEW_LEDGER"
class_name = "PublicReviewLedger"
[[migrations]]
tag = "v1"
new_sqlite_classes = ["PublicReviewLedger"]
TOML
start() {
  if curl -fsS --max-time 1 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "Local port $PORT is already serving; refusing to reuse it" >&2
    exit 1
  fi
  npx --yes wrangler@4.166.0 dev --local -c "$config" --port "$PORT" --persist-to "$WORK/db" >"$WORK/dev.log" 2>&1 &
  pid="$!"
  for _ in $(seq 1 240); do
    if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  tail -80 "$WORK/dev.log" >&2
  exit 1
}
start
python3 - "$PORT" <<'PY'
import concurrent.futures, datetime, hashlib, hmac, json, sys, urllib.error, urllib.request
port=sys.argv[1]
def request(installation, repo, comment, delivery="a", age=0, good=True):
    stamp=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=age)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body=json.dumps({"action":"created","repository":{"id":repo,"full_name":"example/repo"},
        "installation":{"id":installation},"issue":{"number":5,"state":"open","pull_request":{"url":"synthetic"}},
        "comment":{"id":comment,"created_at":stamp,"body":"@shamwari review","author_association":"OWNER",
                   "user":{"id":7,"login":"owner","type":"User"}}}).encode()
    signature=hmac.new(b"synthetic-local-test" if good else b"wrong",body,hashlib.sha256).hexdigest()
    req=urllib.request.Request("http://127.0.0.1:"+port+"/webhook",data=body,
        headers={"content-type":"application/json","x-github-event":"issue_comment",
                 "x-github-delivery":delivery,"x-hub-signature-256":"sha256="+signature})
    try:
        with urllib.request.urlopen(req,timeout=15) as res: return res.status
    except urllib.error.HTTPError as e: return e.code
assert request(1,10,100,good=False)==401
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    codes=list(pool.map(lambda n:request(1,10,100,str(n)),range(8)))
assert codes.count(202)==1 and codes.count(200)==7,codes
assert request(1,10,101)==202
assert request(1,10,102)==200  # per-repo quota
assert request(1,11,103)==202
assert request(1,11,104)==202
assert request(1,12,105)==202
assert request(1,13,106)==200  # per-install quota
assert request(2,10,100)==202  # other installation, independent tenant
assert request(2,10,101,age=86401)==200
assert request(2,10,102,age=-301)==200
print("Concurrent duplicate, repository and installation caps, tenant isolation, stale/future signature checks passed.")
PY
stop
start
python3 - "$PORT" <<'PY'
import datetime, hashlib, hmac, json, sys, urllib.request
stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
body=json.dumps({"action":"created","repository":{"id":10,"full_name":"example/repo"},
 "installation":{"id":1},"issue":{"number":5,"state":"open","pull_request":{"url":"synthetic"}},
 "comment":{"id":100,"created_at":stamp,"body":"@shamwari review","author_association":"OWNER",
 "user":{"id":7,"login":"owner","type":"User"}}}).encode()
signature=hmac.new(b"synthetic-local-test",body,hashlib.sha256).hexdigest()
req=urllib.request.Request("http://127.0.0.1:"+sys.argv[1]+"/webhook",data=body,
 headers={"content-type":"application/json","x-github-event":"issue_comment","x-github-delivery":"new",
 "x-hub-signature-256":"sha256="+signature})
with urllib.request.urlopen(req,timeout=15) as res: assert res.status==200,res.status
print("Persistent duplicate after local Worker restart passed.")
PY

# Remove the binding from this synthetic config only and verify fail-closed.
stop
sed '/^\[\[durable_objects.bindings\]\]/,$d' "$config" >"$WORK/unbound"
cp "$WORK/unbound" "$config"
start
python3 - "$PORT" <<'PYTEST'
import datetime, hashlib, hmac, json, sys, urllib.error, urllib.request
stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
body=json.dumps({"action":"created","repository":{"id":10,"full_name":"example/repo"},
 "installation":{"id":1},"issue":{"number":5,"state":"open","pull_request":{"url":"synthetic"}},
 "comment":{"id":999,"created_at":stamp,"body":"@shamwari review","author_association":"OWNER",
 "user":{"id":7,"login":"owner","type":"User"}}}).encode()
signature=hmac.new(b"synthetic-local-test",body,hashlib.sha256).hexdigest()
req=urllib.request.Request("http://127.0.0.1:"+sys.argv[1]+"/webhook",data=body,
 headers={"content-type":"application/json","x-github-event":"issue_comment",
 "x-hub-signature-256":"sha256="+signature})
try:
    urllib.request.urlopen(req,timeout=15)
    raise AssertionError("unbound ledger accepted a public job")
except urllib.error.HTTPError as e:
    assert e.code==503,e.code
print("Missing ledger binding fails closed.")
PYTEST
