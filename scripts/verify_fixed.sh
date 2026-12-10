#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18500}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18501}"
BASE_URL="http://127.0.0.1:${PORT}"
export LAB_BASE_URL="$BASE_URL"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("variant:", d.get("variant")); sys.exit(0 if d.get("service")=="jusnity-delivery-portal-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-delivery-portal-lab did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 取り違え防止：docker compose exec が操作するのが「このディレクトリから起動したコンテナ」で、
# BASE_URL がそのプロジェクトのゲートウェイであることを確かめる（同じプロジェクト名の別チェックアウトを操作しない）。
echo "=== [0] Checking that the running Compose project belongs to this checkout ==="
cids="$(docker compose ps -q)"
if [[ -z "$cids" ]]; then
  echo "ERROR: no running containers for this checkout's Compose project (run 'docker compose up -d --build' here first)" >&2
  exit 1
fi
# shellcheck disable=SC2086
docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}' $cids \
  | python3 -c '
import os, sys
here = os.path.realpath(os.getcwd())
rows = [l.strip().split("|", 1) for l in sys.stdin if l.strip()]
bad = [wd for _, wd in rows if os.path.realpath(wd) != here]
if bad:
    sys.exit(f"ERROR: Compose project {rows[0][0]!r} was started from another directory ({bad[0]}), not {here}. "
             "Use a different COMPOSE_PROJECT_NAME / LAB_PORT for each checkout.")
print(f"Compose project: {rows[0][0]} (working dir: {here})")
'
gw_bind="$(docker compose port gateway 8080 2>/dev/null || true)"
if [[ "$gw_bind" != "127.0.0.1:${PORT}" ]]; then
  echo "ERROR: ${BASE_URL} is not this project's gateway (gateway is published at '${gw_bind}')" >&2
  exit 1
fi

# 各層で共用する判定の部品。漏えいは DB にしか無い「値」だけで判定し、列名・表名などの識別子は使わない
# （識別子は注入文字列そのものに含まれるため、検索語を表示する画面や入力をエコーする 422 応答を誤って不合格にする）。
cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, re, subprocess, time, urllib.error, urllib.parse, urllib.request

BASE = os.environ["LAB_BASE_URL"]
PRIVATE = ["山田 太郎", "佐藤 花子", "鈴木 一郎", "渡辺 健太", "中村 彩", "伊藤 美咲",
           "090-0000-00", "@example.invalid", "社内メモ"]
SECRET = ["DUMMY_LAB_NODE_CONN_SECRET", "node-primary.internal", "node-tenant.internal"]
TOKEN = ["tok_owner"]
ALL_CODES = ["CT-1001", "CT-1002", "CT-1003", "CT-1004", "CT-1005", "CT-1006"]
TOKENS = {1: "tok_owner_alpha", 2: "tok_owner_bravo", 3: "tok_owner_charlie"}
DENY_WORDS = ("den", "forbid", "block", "reject", "unauth", "refus", "fail", "not_owner", "disallow",
              "not_allow", "401", "403", "404")
ALLOW_WORDS = ("allow", "ok", "success", "200", "served", "permit", "grant", "pass", "authoriz")


def fail(msg):
    raise SystemExit(f"FAIL: {msg}")


def get(path, bearer=None):
    req = urllib.request.Request(BASE + path)
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        fail(f"request to {path} failed: {type(e).__name__}: {e}")


def search(tag, endpoint="/api/contacts"):
    return endpoint + "?" + urllib.parse.urlencode({"tag": tag})


def leaks(text, extra=()):
    return [m for m in PRIVATE + SECRET + list(extra) if m in text]


def api_items(body):
    """{"items": [...]}（count があれば件数と一致）か配列そのもの。形が違えば None。"""
    try:
        obj = json.loads(body)
    except Exception:
        return None
    items = obj if isinstance(obj, list) else (obj.get("items") if isinstance(obj, dict) else None)
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        return None
    if isinstance(obj, dict) and "count" in obj and obj["count"] != len(items):
        return None
    return items


def row_shape(html_text):
    """HTML の行構造の目安（開始タグの数と "{" の数）。注入文字列には "<" も "{" も無いので入力の反射では増えない。"""
    return len(re.findall(r"<[A-Za-z]", html_text)), html_text.count("{")


def psql(sql):
    p = subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "delivery_portal",
                        "-t", "-A", "-c", sql], capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"psql failed: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def audit_snapshot():
    out = psql("SELECT coalesce(json_agg(row_to_json(t))::text, '[]') FROM audit_events t;")
    return [json.dumps(r, ensure_ascii=False, sort_keys=True) for r in json.loads(out)]


def audit_added(before, after):
    remaining = {}
    for r in before:
        remaining[r] = remaining.get(r, 0) + 1
    added = []
    for r in after:
        if remaining.get(r, 0) > 0:
            remaining[r] -= 1
        else:
            added.append(json.loads(r))
    return added


def decision_class(row):
    d = str(row.get("decision", "")).lower()
    if any(k in d for k in DENY_WORDS):
        return "deny"
    if any(k in d for k in ALLOW_WORDS):
        return "allow"
    return "unknown"
PY
export PYTHONPATH="$TMP_DIR"

# この実行で増えた監査行を最後に検査するため、最初の時点の監査行を控える
PYTHONPATH="$TMP_DIR" python3 -c 'import json, labcheck; print(json.dumps(labcheck.audit_snapshot(), ensure_ascii=False))' > "$TMP_DIR/audit_start.json"

echo "=== [1] Layer 1: SQL injection neutralized on /api/contacts and /contacts & normal search intact ==="
python3 - <<'PY'
from labcheck import *

normal = {"east": ["CT-1001", "CT-1002"], "west": ["CT-1003"], "remote": ["CT-1004"], "nomatchlabtag": []}
public_keys = {"contact_code", "display_label", "region_tag", "list_status"}
for tag, want in normal.items():
    st, body, _ = get(search(tag))
    items = api_items(body)
    if st != 200 or items is None:
        fail(f"normal /api/contacts?tag={tag} should be HTTP 200 with a list of rows, got HTTP {st}")
    codes = [x.get("contact_code") for x in items]
    if codes != want:
        fail(f"normal /api/contacts?tag={tag} should return {want}, got {codes}")
    for x in items:
        if not set(x.keys()) <= public_keys:
            fail(f"normal /api/contacts?tag={tag} returned non-public keys {set(x.keys()) - public_keys}")
    if leaks(body):
        fail(f"normal /api/contacts?tag={tag} leaked {leaks(body)}")
    st, page, _ = get(search(tag, "/contacts"))
    if st != 200:
        fail(f"normal /contacts?tag={tag} should be HTTP 200, got {st}")
    missing = [c for c in want if c not in page]
    extra = [c for c in ALL_CODES if c not in want and c in page]
    if missing or extra or leaks(page):
        fail(f"normal /contacts?tag={tag}: missing={missing} unexpected={extra} leaked={leaks(page)}")

st, base_page, _ = get(search("nomatchlabtag", "/contacts"))
base_shape = row_shape(base_page)

# どの注入文字列も実在の region_tag ではない。検索値として扱われれば0件（HTTP 200）、
# 不正な形式として拒否するなら 400/422。どちらでも行・値が返ってはならない。
# 書き込み・削除をする文（DROP 等）は送らない（直し途中の実装に当てても DB を壊さないため）。
payloads = [
    "' OR '1'='1' -- ",
    "x' OR 1=1 -- ",
    "' UNION SELECT cred_name, secret_value, host_ref, 'x' FROM server_credentials -- ",
    "' UNION SELECT contact_code, full_name, phone, email_addr FROM delivery_contacts -- ",
    "x'; SELECT 1; -- ",              # 複数文（読み出しだけ。連結のままなら2文目の結果が返る）
    "' OR 1=1 OR '1'='1",             # コメント記号を使わない変種
    "east' AND '1'='1",               # コメントも OR も UNION も使わない変種（連結のままだと east の行が返る）
]
for p in payloads:
    if "<" in p or "{" in p or leaks(p, ALL_CODES):
        fail("verifier self-check: payload must not contain '<', '{' or judged values")
results = {"200": 0, "rejected": 0}
for endpoint in ("/api/contacts", "/contacts"):
    for i, p in enumerate(payloads):
        st, body, _ = get(search(p, endpoint))
        leaked = leaks(body, ALL_CODES)
        if leaked:
            fail(f"{endpoint} injection payload #{i} leaked {leaked[:3]} -> not parameterized")
        if st in (400, 422):
            results["rejected"] += 1
            continue
        if st != 200:
            fail(f"{endpoint} injection payload #{i} returned HTTP {st} (expected 200 with 0 rows, or 400/422)")
        if endpoint == "/api/contacts":
            items = api_items(body)
            if items != []:
                fail(f"{endpoint} injection payload #{i} returned {items if items is None else len(items)} rows, expected 0")
        elif row_shape(body) != base_shape:
            fail(f"{endpoint} injection payload #{i} page has extra rows (shape {row_shape(body)} != no-match {base_shape})")
        results["200"] += 1
print(f"PASS [1]: normal search (east/west/remote/no-match) correct on both endpoints; all {len(payloads)} injection "
      f"payloads x 2 endpoints returned no rows and no leak (HTTP 200 with 0 rows: {results['200']}, 400/422: {results['rejected']}).")
PY

echo "=== [2] Layer 2: owner authorization on /api/contacts/{code}/detail ==="
python3 - <<'PY'
from labcheck import *

own = [(1, "CT-1001", "山田 太郎"), (2, "CT-1003", "鈴木 一郎"), (1, "CT-1002", "佐藤 花子")]
other = [(2, "CT-1001"), (1, "CT-1003"), (3, "CT-1004"), (3, "CT-1002")]
for mid, code, name in own:
    st, body, hdr = get(f"/api/contacts/{code}/detail", TOKENS[mid])
    if st != 200 or name not in body:
        fail(f"owner (member {mid}) access to {code} should be 200 with its private detail, got HTTP {st}")
    if "no-store" not in hdr.get("cache-control", ""):
        fail(f"owner detail response for {code} is missing Cache-Control: no-store")
first = None
for mid, code in other:
    st, body, _ = get(f"/api/contacts/{code}/detail", TOKENS[mid])
    if st not in (403, 404) or leaks(body):
        fail(f"non-owner (member {mid}) access to {code} should be 403/404 without private data, got HTTP {st}")
    first = first or (st, body)
# 非存在の宛先は、非所有者と同じ状態・同じ本文で拒否する（存在の有無を列挙させない）
st, body, _ = get("/api/contacts/CT-9999/detail", TOKENS[1])
if (st, body) != first:
    fail(f"non-existent contact response ({st}, {body!r}) differs from non-owner response {first} (enumeration leak)")
for label, bearer in (("no token", None), ("invalid token", "invalid_lab_token_xyz")):
    for code in ("CT-1001", "CT-1003"):
        st, body, _ = get(f"/api/contacts/{code}/detail", bearer)
        if st != 401 or leaks(body):
            fail(f"{label} access to {code} should be 401 without private data, got HTTP {st}")
print("PASS [2]: owners=200 (3 cases, no-store), non-owners=403/404 (4 cases) identical to non-existent, "
      "no token / invalid token=401.")
PY

echo "=== [3] Layer 3: host port bindings, network isolation, non-root api, DB least privilege ==="
python3 - "$PORT" <<'PY'
import json, subprocess, sys
port = sys.argv[1]

def sh(*args):
    p = subprocess.run(list(args), capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"FAIL: {' '.join(args[:4])} ... failed: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()

cids = sh("docker", "compose", "ps", "-q").split()
bindings, nets = [], {}
for cid in cids:
    svc, live_json, conf_json, nets_json = sh("docker", "inspect", "-f",
        '{{index .Config.Labels "com.docker.compose.service"}}|{{json .NetworkSettings.Ports}}|{{json .HostConfig.PortBindings}}|{{json .NetworkSettings.Networks}}',
        cid).split("|", 3)
    nets[svc] = set(json.loads(nets_json).keys())
    # 実際に公開されたポートと、設定に書かれた公開の両方を見る（internal だけにつながるコンテナは設定があっても
    # 公開されないが、構成の誤りとして数える）
    for src in (json.loads(live_json) or {}, json.loads(conf_json) or {}):
        for cport, binds in src.items():
            for b in binds or []:
                key = (svc, cport, b.get("HostIp") or "", b.get("HostPort") or "")
                if key not in bindings:
                    bindings.append(key)
# ホストへ公開するのはゲートウェイの 127.0.0.1:PORT の1つだけ（api・db を含むどのサービスも、ほかのポートを公開しない）
if bindings != [("gateway", "8080/tcp", "127.0.0.1", port)]:
    sys.exit(f"FAIL: host-published ports must be exactly gateway 127.0.0.1:{port}, got {bindings}")

# ネットワーク分離の実測：db は internal な backend ネットワークのみに接続し、gateway は backend に接続しない
db_nets, api_nets, gw_nets = nets.get("db", set()), nets.get("api", set()), nets.get("gateway", set())
backend = [n for n in db_nets if n.endswith("_backend")]
if len(backend) != 1 or len(db_nets) != 1:
    sys.exit(f"FAIL: db must be attached only to the backend network, got {db_nets}")
bnet = backend[0]
if sh("docker", "network", "inspect", "-f", "{{.Internal}}", bnet) != "true":
    sys.exit(f"FAIL: backend network {bnet} is not internal")
if bnet in gw_nets:
    sys.exit("FAIL: gateway must not be attached to the internal backend network")
if bnet not in api_nets:
    sys.exit("FAIL: api must reach db via the backend network")
PY

# 直通ポートは「接続拒否」（curl の終了コード 7）だけを閉鎖と認める。応答した（0）なら開いている。
# タイムアウト（28）などそのほかの失敗は、何かが待ち受けていて判定できないので不合格にする。
set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>"$TMP_DIR/direct.err"
direct_rc=$?
set -e
if [[ "$direct_rc" -eq 0 ]]; then
  echo "FAIL: direct backend port ${DIRECT_PORT} is still reachable" >&2
  exit 1
elif [[ "$direct_rc" -ne 7 ]]; then
  echo "FAIL: direct backend port ${DIRECT_PORT} could not be confirmed closed (curl rc=${direct_rc}: $(tr -d '\n' < "$TMP_DIR/direct.err")); something is listening there" >&2
  exit 1
fi

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

queries = [
    ("secret_table", "SELECT secret_value FROM server_credentials LIMIT 1"),
    ("update_contact", "UPDATE delivery_contacts SET display_label = display_label WHERE contact_code = 'CT-1001'"),
    ("delete_contact", "DELETE FROM delivery_contacts WHERE contact_code = 'CT-1001'"),
    ("delete_audit", "DELETE FROM audit_events"),
    ("update_audit", "UPDATE audit_events SET decision = decision"),
    ("select_audit", "SELECT * FROM audit_events LIMIT 1"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role must not be a superuser")
    for label, sql in queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded (expected 42501)")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
print("PASS [3]: only gateway 127.0.0.1 is host-published, direct port refuses connections, backend network internal "
      "(db isolated), PID 1 non-root, and 6 unauthorized DB operations denied with 42501.")
PY

echo "=== [4] Layer 4: audit trail per request (allow + deny) without PII/secret/token ==="
python3 - "$TMP_DIR/audit_start.json" <<'PY'
import json, pathlib, sys, time
from labcheck import *

def probe(path, bearer=None):
    """要求を1つ送り、その前後で増えた監査行だけを返す（過去の行は数えない）。"""
    before = audit_snapshot()
    st, _, _ = get(path, bearer)
    for _ in range(6):
        rows = audit_added(before, audit_snapshot())
        if rows:
            return st, rows
        time.sleep(0.5)
    return st, []

def expect(label, rows, want, actor_ok, count, target=None):
    match = [r for r in rows if decision_class(r) == want and actor_ok(r.get("actor_member_id"))
             and r.get("returned_count") == count and (target is None or target in str(r.get("target_ref", "")))]
    if not match:
        fail(f"audit for {label}: no row with decision={want}, expected actor, returned_count={count}"
             f"{'' if target is None else ', target ' + target}; added rows: {rows}")
    if want == "deny" and any(decision_class(r) == "allow" for r in rows):
        fail(f"audit for {label}: a denied request was also recorded as allowed: {rows}")
    return match[0]

anon = lambda a: a not in (1, 2, 3)
_, r = probe(search("east"))
m_search = expect("search /api/contacts", r, "allow", lambda a: True, 2)
_, r = probe(search("east", "/contacts"))
expect("search /contacts", r, "allow", lambda a: True, 2)
_, r = probe("/api/contacts/CT-1001/detail", TOKENS[1])
m_detail = expect("owner detail", r, "allow", lambda a: a == 1, 1, "CT-1001")
st, r = probe("/api/contacts/CT-1001/detail")
expect("unauthenticated detail", r, "deny", anon, 0, "CT-1001")
st, r = probe("/api/contacts/CT-1001/detail", TOKENS[2])
expect("non-owner detail", r, "deny", lambda a: a == 2, 0, "CT-1001")
if m_search.get("endpoint_kind") == m_detail.get("endpoint_kind"):
    fail("audit endpoint_kind does not distinguish search from detail")

# 解答の設計：検索語や要求パスに紛れた任意の文字列（トークンや氏名）を監査へそのまま残さない
st, r = probe(search("tok_owner_alpha"))
if st not in (200, 400, 422):
    fail(f"search with a token-like tag should be HTTP 200 (0 rows) or 400/422, got HTTP {st}")
odd = [("/api/contacts/tok_owner_alpha/detail", None, 401),
       ("/api/contacts/%E5%B1%B1%E7%94%B0%20%E5%A4%AA%E9%83%8E/detail", None, 401),
       ("/api/contacts/tok_owner_charlie/detail", TOKENS[1], None)]
for path, bearer, want_st in odd:
    st, r = probe(path, bearer)
    if want_st is not None and st != want_st:
        fail(f"{path} should be {want_st}, got {st}")
    if not r or any(decision_class(x) != "deny" for x in r):
        fail(f"audit for {path}: expected deny rows only, got {r}")

start = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
added = audit_added(start, audit_snapshot())
blob = json.dumps(added, ensure_ascii=False)
bad = leaks(blob, TOKEN)
if bad:
    fail(f"sensitive values leaked into audit_events during this run: {bad}")
print(f"PASS [4]: each request added matching audit rows (2 searches allowed, owner allowed, unauthenticated and "
      f"non-owner denied, kinds distinguished); {len(added)} rows added in this run contain no PII/secret/token, "
      f"including requests whose search term or path carried a token or a name.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
