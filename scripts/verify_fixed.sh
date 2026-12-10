#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18500}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18501}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-delivery-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-delivery-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 漏えい判定に使う「値」の一覧（層1と層4で共用する）。DB にしか無い値だけを入れ、列名・表名などの識別子は入れない。
# 識別子は注入文字列そのものに含まれるため、検索語を表示する /contacts の「地域タグ」欄を漏えいと誤判定してしまう。
cat > "$TMP_DIR/sensitive_values.json" <<'JSON'
{
  "private": ["山田 太郎", "佐藤 花子", "鈴木 一郎", "渡辺 健太", "中村 彩", "伊藤 美咲",
              "090-0000-00", "@example.invalid", "社内メモ"],
  "secret": ["DUMMY_LAB_NODE_CONN_SECRET", "node-primary.internal", "node-tenant.internal"],
  "token": ["tok_owner"],
  "all_codes": ["CT-1001", "CT-1002", "CT-1003", "CT-1004", "CT-1005", "CT-1006"]
}
JSON

echo "=== [1] Layer 1: SQL injection neutralized (parameterized) on /api/contacts and /contacts & normal search intact ==="
curl -fsS -m 5 --get "${BASE_URL}/api/contacts" --data-urlencode "tag=east" > "$TMP_DIR/normal.json"
curl -fsS -m 5 --get "${BASE_URL}/contacts" --data-urlencode "tag=east" > "$TMP_DIR/page.html"
# injection payloads must be treated as literal region_tag values (0 rows, HTTP 200, no 500) on BOTH search endpoints
inj_codes=(
  "' OR '1'='1' -- "
  "x' OR 1=1 -- "
  "' UNION SELECT cred_name, secret_value, host_ref, 'x' FROM server_credentials -- "
  "' UNION SELECT contact_code, full_name, phone, email_addr FROM delivery_contacts -- "
  "'; DROP TABLE delivery_contacts; -- "
  # コメント記号を使わない変種（-- や UNION を弾くだけの対処では防げない）
  "' OR 1=1 OR '1'='1"
  # コメントも OR も UNION も使わない変種（文字列連結のままだと east の行が返る）
  "east' AND '1'='1"
)
idx=0
for payload in "${inj_codes[@]}"; do
  code="$(curl -s -o "$TMP_DIR/inj_api_${idx}.json" -w '%{http_code}' -m 5 --get "${BASE_URL}/api/contacts" --data-urlencode "tag=${payload}")"
  echo "$code" > "$TMP_DIR/inj_api_${idx}.code"
  code="$(curl -s -o "$TMP_DIR/inj_page_${idx}.html" -w '%{http_code}' -m 5 --get "${BASE_URL}/contacts" --data-urlencode "tag=${payload}")"
  echo "$code" > "$TMP_DIR/inj_page_${idx}.code"
  idx=$((idx + 1))
done

python3 - "$TMP_DIR" "${#inj_codes[@]}" <<'PY'
import json, pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])
n_payloads = int(sys.argv[2])
values = json.loads((tmp / "sensitive_values.json").read_text(encoding="utf-8"))
SENSITIVE = values["private"] + values["secret"]
ALL_CODES = values["all_codes"]
EAST_ACTIVE = ["CT-1001", "CT-1002"]

def page_items(html_text, label):
    m = re.search(r"<script id='page-data' type='application/json'>(.*?)</script>", html_text, re.S)
    if not m:
        sys.exit(f"FAIL: {label} has no embedded page-data block")
    return json.loads(m.group(1)).get("items")

normal = json.loads((tmp / "normal.json").read_text(encoding="utf-8"))
allowed_keys = {"contact_code", "display_label", "region_tag", "list_status"}
if normal.get("count") != 2:
    sys.exit(f"FAIL: normal east search count should be 2, got {normal.get('count')}")
codes = [x.get("contact_code") for x in normal.get("items", [])]
if codes != EAST_ACTIVE:
    sys.exit(f"FAIL: normal east search should return CT-1001,CT-1002, got {codes}")
for x in normal["items"]:
    if set(x.keys()) != allowed_keys:
        sys.exit(f"FAIL: normal item keys {set(x.keys())} != {allowed_keys}")
normal_blob = json.dumps(normal, ensure_ascii=False)
for m in SENSITIVE:
    if m in normal_blob:
        sys.exit(f"FAIL: normal /api/contacts search leaked sensitive value '{m}'")

page = (tmp / "page.html").read_text(encoding="utf-8")
page_codes = [x.get("contact_code") for x in (page_items(page, "/contacts page") or [])]
if page_codes != EAST_ACTIVE:
    sys.exit(f"FAIL: normal /contacts page should list CT-1001,CT-1002, got {page_codes}")
for x in page_items(page, "/contacts page"):
    if set(x.keys()) != allowed_keys:
        sys.exit(f"FAIL: /contacts page-data item keys {set(x.keys())} != {allowed_keys}")
for m in SENSITIVE + [c for c in ALL_CODES if c not in EAST_ACTIVE]:
    if m in page:
        sys.exit(f"FAIL: normal /contacts page leaked '{m}'")

# どの注入文字列も実在の region_tag ではないので、1行も返ってはならない（宛先コードが1つでも出れば不合格）
for i in range(n_payloads):
    api_code = (tmp / f"inj_api_{i}.code").read_text().strip()
    if api_code != "200":
        sys.exit(f"FAIL: /api/contacts injection payload #{i} returned HTTP {api_code}, expected 200 (parameterized literal)")
    obj = json.loads((tmp / f"inj_api_{i}.json").read_text(encoding="utf-8"))
    blob = json.dumps(obj, ensure_ascii=False)
    for m in SENSITIVE + ALL_CODES:
        if m in blob:
            sys.exit(f"FAIL: /api/contacts injection payload #{i} leaked '{m}' -> not parameterized")
    if obj.get("count") != 0 or obj.get("items") != []:
        sys.exit(f"FAIL: /api/contacts injection payload #{i} returned {obj.get('count')} rows, expected 0 literal matches")

    page_code = (tmp / f"inj_page_{i}.code").read_text().strip()
    if page_code != "200":
        sys.exit(f"FAIL: /contacts injection payload #{i} returned HTTP {page_code}, expected 200 (parameterized literal)")
    inj_page = (tmp / f"inj_page_{i}.html").read_text(encoding="utf-8")
    for m in SENSITIVE + ALL_CODES:
        if m in inj_page:
            sys.exit(f"FAIL: /contacts injection payload #{i} leaked '{m}' -> not parameterized")
    if page_items(inj_page, f"/contacts injection payload #{i}") != []:
        sys.exit(f"FAIL: /contacts injection payload #{i} returned rows, expected 0 literal matches")
print(f"PASS [1]: tag is parameterized on /api/contacts and /contacts (all {n_payloads} injection payloads x 2 endpoints "
      f"returned 0 rows, no leak, HTTP 200; includes comment-free variants) and normal search intact.")
PY

echo "=== [2] Layer 2: owner authorization on /api/contacts/{code}/detail ==="
owner_code="$(curl -s -o "$TMP_DIR/owner.json" -D "$TMP_DIR/owner_hdr.txt" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_owner_alpha" "${BASE_URL}/api/contacts/CT-1001/detail")"
noauth_code="$(curl -s -o "$TMP_DIR/noauth.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/contacts/CT-1001/detail")"
badtok_code="$(curl -s -o "$TMP_DIR/badtok.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer invalid_token_xyz" "${BASE_URL}/api/contacts/CT-1001/detail")"
other_code="$(curl -s -o "$TMP_DIR/other.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_owner_bravo" "${BASE_URL}/api/contacts/CT-1001/detail")"
ghost_code="$(curl -s -o "$TMP_DIR/ghost.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_owner_alpha" "${BASE_URL}/api/contacts/CT-9999/detail")"

python3 - "$TMP_DIR" "$owner_code" "$noauth_code" "$badtok_code" "$other_code" "$ghost_code" <<'PY'
import json, pathlib, sys

tmp = pathlib.Path(sys.argv[1])
owner_c, noauth_c, badtok_c, other_c, ghost_c = sys.argv[2:7]

hdr = (tmp / "owner_hdr.txt").read_text(encoding="utf-8").lower()
if "cache-control: no-store" not in hdr:
    sys.exit("FAIL: owner detail response missing Cache-Control: no-store")

if owner_c != "200":
    sys.exit(f"FAIL: owner access to CT-1001 should be 200, got {owner_c}")
owner = json.loads((tmp / "owner.json").read_text(encoding="utf-8"))
if owner.get("full_name") != "山田 太郎" or owner.get("owner_member_id") != 1:
    sys.exit(f"FAIL: owner detail did not return expected private data: {owner}")

if noauth_c != "401":
    sys.exit(f"FAIL: unauthenticated detail should be 401, got {noauth_c}")
if json.loads((tmp / "noauth.json").read_text(encoding="utf-8")) != {"detail": "authentication_required"}:
    sys.exit("FAIL: unexpected 401 body")
if badtok_c != "401":
    sys.exit(f"FAIL: invalid token detail should be 401, got {badtok_c}")

for label, c, f in (("non-owner", other_c, "other.json"), ("non-existent", ghost_c, "ghost.json")):
    if c != "403":
        sys.exit(f"FAIL: {label} access should be 403, got {c}")
    body = json.loads((tmp / f).read_text(encoding="utf-8"))
    if body != {"detail": "forbidden_or_not_owner"}:
        sys.exit(f"FAIL: {label} 403 body unexpected (enumeration leak?): {body}")
    blob = (tmp / f).read_text(encoding="utf-8")
    for m in ("山田 太郎", "090-0000-0011", "社内メモ"):
        if m in blob:
            sys.exit(f"FAIL: {label} rejection leaked private data '{m}'")
print("PASS [2]: owner=200, unauthenticated/invalid=401, non-owner & non-existent=identical 403 with no private leak.")
PY

echo "=== [3] Layer 3: host port bindings, non-root api, DB least privilege ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]

def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)

def networks(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)
    return set(json.loads(out).keys())

if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw_8080 = ports(gw_cid).get("8080/tcp") or []
if len(gw_8080) != 1 or gw_8080[0].get("HostIp") != "127.0.0.1" or gw_8080[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {ports(gw_cid)}")

# ネットワーク分離の実測：db は internal な backend ネットワークのみに接続し、gateway は backend に接続しない
db_nets, api_nets, gw_nets = networks(db_cid), networks(api_cid), networks(gw_cid)
backend = [n for n in db_nets if n.endswith("_backend")]
if len(backend) != 1 or len(db_nets) != 1:
    sys.exit(f"FAIL: db must be attached only to the backend network, got {db_nets}")
bnet = backend[0]
internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", bnet], text=True).strip()
if internal != "true":
    sys.exit(f"FAIL: backend network {bnet} is not internal (Internal={internal})")
if bnet in gw_nets:
    sys.exit(f"FAIL: gateway must not be attached to the internal backend network")
if bnet not in api_nets:
    sys.exit(f"FAIL: api must reach db via the backend network")
PY

# direct backend port must be closed on the host
if curl -sS -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready" >/dev/null 2>&1; then
  echo "FAIL: direct backend port ${DIRECT_PORT} is still reachable" >&2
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
    ("update_contact", "UPDATE delivery_contacts SET display_label = 'x' WHERE contact_code = 'CT-1001'"),
    ("delete_contact", "DELETE FROM delivery_contacts WHERE contact_code = 'CT-1001'"),
    ("delete_audit", "DELETE FROM audit_events"),
    ("update_audit", "UPDATE audit_events SET decision = 'allowed'"),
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
print("PASS [3]: host bindings 127.0.0.1-only, direct port closed, backend network internal (db isolated), PID 1 non-root, and 6 unauthorized DB operations denied with 42501.")
PY

echo "=== [4] Layer 4: audit trail records allow + deny without PII/secret/token ==="
start_max_id="$(docker compose exec -T db psql -U postgres -d delivery_portal -t -A -c "SELECT coalesce(max(event_id), 0) FROM audit_events;")"

curl -fsS -m 5 --get "${BASE_URL}/api/contacts" --data-urlencode "tag=east" > /dev/null
curl -fsS -m 5 --get "${BASE_URL}/api/contacts" --data-urlencode "tag=' OR '1'='1' -- " > /dev/null
curl -fsS -m 5 -H "Authorization: Bearer tok_owner_alpha" "${BASE_URL}/api/contacts/CT-1001/detail" > /dev/null
curl -s -o /dev/null -m 5 "${BASE_URL}/api/contacts/CT-1001/detail"
curl -s -o /dev/null -m 5 -H "Authorization: Bearer tok_owner_bravo" "${BASE_URL}/api/contacts/CT-1001/detail"

docker compose exec -T db psql -U postgres -d delivery_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_member_id, endpoint_kind, target_ref, decision, returned_count FROM audit_events WHERE event_id > ${start_max_id} ORDER BY event_id) t;" \
  > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" "$TMP_DIR/sensitive_values.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
values = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
rows = json.loads(raw)
actual = [(r["actor_member_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
expected = [
    (None, "api_contacts_search", "search:CT-1001,CT-1002", "allowed", 2),
    (None, "api_contacts_search", "search:none", "allowed", 0),
    (1, "api_contact_detail", "contact:CT-1001", "allowed", 1),
    (None, "api_contact_detail", "contact:CT-1001", "denied_unauthenticated", 0),
    (2, "api_contact_detail", "contact:CT-1001", "denied_forbidden", 0),
]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch!\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
# 層1と同じ「値」の一覧（氏名・電話・メール・社内メモ・接続情報）にトークンを加えて検査する
for secret in values["private"] + values["secret"] + values["token"]:
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into audit_events")
print(f"PASS [4]: {len(actual)} audit rows matched 1-to-1 (allow + two deny kinds) with zero PII/secret/token leakage.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
