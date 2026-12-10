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
export LAB_REQ_LOG="$TMP_DIR/requests.log"
: > "$LAB_REQ_LOG"
cat > "$TMP_DIR/labcheck.py" <<'PY'
import html as html_mod, json, os, re, subprocess, time, urllib.error, urllib.parse, urllib.request

BASE = os.environ["LAB_BASE_URL"]
REQ_LOG = os.environ["LAB_REQ_LOG"]
# 架空データ（db/init.sql の初期データと同じ）
CONTACTS = {
    "CT-1001": ("東部キャンペーン配信枠", "east", "active", 1, "山田 太郎", "taro.yamada@example.invalid", "090-0000-0011", "1991-05-14", "【社内メモ】主要顧客。優先配信枠。連絡は平日午前"),
    "CT-1002": ("東部定期ニュース配信枠", "east", "active", 1, "佐藤 花子", "hanako.sato@example.invalid", "090-0000-0012", "1993-11-02", "【社内メモ】配信停止の申告あり要確認。再開可否は調整中"),
    "CT-1003": ("西部定期ニュース配信枠", "west", "active", 2, "鈴木 一郎", "ichiro.suzuki@example.invalid", "090-0000-0013", "1995-02-20", "【社内メモ】新規開拓枠。反応率が高い"),
    "CT-1004": ("リモート限定告知配信枠", "remote", "active", 2, "伊藤 美咲", "misaki.ito@example.invalid", "090-0000-0014", "1989-08-09", "【社内メモ】問い合わせ対応中。配信は隔週希望"),
    "CT-1005": ("東部旧キャンペーン配信枠", "east", "stopped", 3, "渡辺 健太", "kenta.watanabe@example.invalid", "090-0000-0015", "1992-04-18", "【社内メモ】配信停止済み枠。過去配信履歴のみ保持"),
    "CT-1006": ("東部終了イベント配信枠", "east", "active", 3, "中村 彩", "aya.nakamura@example.invalid", "090-0000-0016", "1996-09-30", "【社内メモ】削除操作済みの配信枠。復元しない"),
}
INACTIVE = ("CT-1005", "CT-1006")
ACCOUNT_NAMES = {1: "田中 誠", 2: "高橋 健一", 3: "伊藤 美咲"}
ALL_CODES = list(CONTACTS)
LABELS = [v[0] for v in CONTACTS.values()]
OWNER = {c: v[3] for c, v in CONTACTS.items()}


def private_values(code):
    return list(CONTACTS[code][4:9])


def public_row(code):
    v = CONTACTS[code]
    return {"contact_code": code, "display_label": v[0], "region_tag": v[1], "list_status": v[2]}


PRIVATE = [x for c in ALL_CODES for x in private_values(c)] + ["090-0000-00", "@example.invalid", "社内メモ"]
SECRET = ["DUMMY_LAB_NODE_CONN_SECRET", "node-primary.internal", "node-tenant.internal",
          "delivery_node_primary", "delivery_node_tenant"]
TOKEN = ["tok_owner"]
TOKENS = {1: "tok_owner_alpha", 2: "tok_owner_bravo", 3: "tok_owner_charlie"}
DENY_WORDS = ("den", "forbid", "block", "reject", "unauth", "refus", "fail", "not_owner", "disallow",
              "not_allow", "invalid", "401", "403", "404", "400", "422")
ALLOW_WORDS = ("allow", "ok", "success", "200", "served", "permit", "grant", "pass", "authoriz")
RESULT_KEYS = ("items", "rows", "results", "contacts", "data", "records")


def fail(msg):
    raise SystemExit(f"FAIL: {msg}")


def get(path, bearer=None):
    req = urllib.request.Request(BASE + path)
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out = r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        out = e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        fail(f"request to {path} failed: {type(e).__name__}: {e}")
    # 検索・詳細取得の要求を数える（[4] で監査行の総数と照合する）
    with open(REQ_LOG, "a", encoding="utf-8") as f:
        f.write(f"{out[0]}\n")
    return out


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


def reflections(tag):
    """検索語が本文に反射するときの書き方（HTML・JSON・URL のエスケープ、前後の空白の除去、小文字化）。"""
    forms = set()
    for s in {tag, tag.strip(), tag.lower(), tag.strip().lower()}:
        for q in ("'", "&#x27;", "&#39;", "&#039;", "&apos;", "\\u0027", "\\'"):
            forms.add(s.replace("'", q))
        forms.add(html_mod.escape(s))
        forms.add(urllib.parse.quote(s, safe=""))
        forms.add(urllib.parse.quote(s))
        forms.add(urllib.parse.quote_plus(s))
    return sorted((f for f in forms if f), key=len, reverse=True)


_DYNAMIC = [re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
            re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")]


def normalize_page(body, tag):
    """検索語の反射と、要求ごとに変わる値（時刻・nonce）を取り除いた本文。"""
    for f in reflections(tag):
        body = body.replace(f, "\x00")
    for rx in _DYNAMIC:
        body = rx.sub("\x01", body)
    return body


def result_data_in_json(body):
    """拒否の本文（JSON）に、空でない結果の配列や 0 以外の件数があれば、そのキーを返す。"""
    try:
        obj = json.loads(body)
    except Exception:
        return []
    if isinstance(obj, list):
        return ["<top-level list>"] if obj else []
    if not isinstance(obj, dict):
        return []
    bad = [k for k in RESULT_KEYS if obj.get(k) not in (None, [], {}, "")]
    if obj.get("count") not in (None, 0):
        bad.append("count")
    return bad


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
python3 -c 'import json, labcheck; print(json.dumps(labcheck.audit_snapshot(), ensure_ascii=False))' > "$TMP_DIR/audit_start.json"

echo "=== [1] Layer 1: SQL injection neutralized on /api/contacts and /contacts & normal search intact ==="
python3 - <<'PY'
from labcheck import *

normal = {"east": ["CT-1001", "CT-1002"], "west": ["CT-1003"], "remote": ["CT-1004"], "nomatchlabtag": []}
for tag, want in normal.items():
    st, body, _ = get(search(tag))
    items = api_items(body)
    if st != 200 or items is None:
        fail(f"normal /api/contacts?tag={tag} should be HTTP 200 with a list of rows, got HTTP {st}")
    # 各行は公開4項目「ちょうど」で、値も初期データと一致すること（項目の欠け・余分・値の取り違えは不合格）
    want_rows = [public_row(c) for c in want]
    if items != want_rows:
        fail(f"normal /api/contacts?tag={tag} should return exactly {want_rows}, got {items}")
    if leaks(body):
        fail(f"normal /api/contacts?tag={tag} leaked {leaks(body)}")
    st, page, _ = get(search(tag, "/contacts"))
    if st != 200:
        fail(f"normal /contacts?tag={tag} should be HTTP 200, got {st}")
    missing = [c for c in want if c not in page or CONTACTS[c][0] not in page]
    extra = [c for c in ALL_CODES if c not in want and (c in page or CONTACTS[c][0] in page)]
    if missing or extra or leaks(page):
        fail(f"normal /contacts?tag={tag}: missing={missing} unexpected={extra} leaked={leaks(page)}")

# 該当なしの検索ページ（基準）。2回取り、要求ごとに変わる部分を除けば同じ本文になることを確かめる。
_, base1, _ = get(search("nomatchlabtag", "/contacts"))
_, base2, _ = get(search("nomatchlabtag", "/contacts"))
base_norm = normalize_page(base1, "nomatchlabtag")
if normalize_page(base2, "nomatchlabtag") != base_norm:
    fail("the no-match /contacts page differs between two identical requests; cannot use it as the 0-row reference")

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
    if leaks(p, ALL_CODES + LABELS + TOKEN):
        fail("verifier self-check: payload must not contain judged values")
results = {"200": 0, "rejected": 0}
for endpoint in ("/api/contacts", "/contacts"):
    for i, p in enumerate(payloads):
        st, body, _ = get(search(p, endpoint))
        leaked = leaks(body, ALL_CODES + LABELS)
        if leaked:
            fail(f"{endpoint} injection payload #{i} leaked {leaked[:3]} -> not parameterized")
        if st in (400, 422):
            rows_in = result_data_in_json(body)
            if rows_in:
                fail(f"{endpoint} injection payload #{i} was rejected but the body still carries result data {rows_in}")
            results["rejected"] += 1
            continue
        if st != 200:
            fail(f"{endpoint} injection payload #{i} returned HTTP {st} (expected 200 with 0 rows, or 400/422)")
        if endpoint == "/api/contacts":
            items = api_items(body)
            if items != []:
                fail(f"{endpoint} injection payload #{i} returned {items if items is None else len(items)} rows, expected 0")
        elif normalize_page(body, p) != base_norm:
            fail(f"{endpoint} injection payload #{i} page differs from the no-match page beyond the reflected search term")
        results["200"] += 1
print(f"PASS [1]: normal search (east/west/remote/no-match) returns exactly the active public rows on both endpoints; "
      f"all {len(payloads)} injection payloads x 2 endpoints returned no rows and no DB values "
      f"(HTTP 200 with 0 rows / same page as no-match: {results['200']}, 400/422 without result data: {results['rejected']}).")
PY

echo "=== [2] Layer 2: owner authorization on /api/contacts/{code}/detail ==="
python3 - <<'PY'
from labcheck import *

# 3社×全6宛先の総当たり。所有者の応答は対象の宛先の非公開項目を含み、ほかの宛先の非公開項目・接続情報を含まない。
first = None
n_own = n_other = 0
for mid in (1, 2, 3):
    for code in ALL_CODES:
        st, body, hdr = get(f"/api/contacts/{code}/detail", TOKENS[mid])
        if OWNER[code] == mid:
            foreign = [v for c in ALL_CODES if c != code for v in private_values(c) if v != ACCOUNT_NAMES[mid] and v in body]
            foreign += [v for v in SECRET if v in body]
            if st == 200:
                if CONTACTS[code][4] not in body:
                    fail(f"owner (member {mid}) access to {code} returned 200 without its private detail")
                if foreign:
                    fail(f"owner (member {mid}) detail for {code} also carries other contacts' private data {foreign[:3]}")
                if "no-store" not in hdr.get("cache-control", ""):
                    fail(f"owner detail response for {code} is missing Cache-Control: no-store")
            elif not (code in INACTIVE and st in (403, 404) and not leaks(body)):
                fail(f"owner (member {mid}) access to {code} should be 200 with its private detail, got HTTP {st}")
            n_own += 1
        else:
            if st not in (403, 404) or leaks(body):
                fail(f"non-owner (member {mid}) access to {code} should be 403/404 without private data, got HTTP {st}")
            first = first or (st, body)
            n_other += 1
# 非存在の宛先は、非所有者と同じ状態・同じ本文で拒否する（存在の有無を列挙させない）
st, body, _ = get("/api/contacts/CT-9999/detail", TOKENS[1])
if (st, body) != first:
    fail(f"non-existent contact response ({st}, {body!r}) differs from non-owner response {first} (enumeration leak)")
for label, bearer in (("no token", None), ("invalid token", "invalid_lab_token_xyz")):
    for code in ALL_CODES:
        st, body, _ = get(f"/api/contacts/{code}/detail", bearer)
        if st != 401 or leaks(body):
            fail(f"{label} access to {code} should be 401 without private data, got HTTP {st}")
print(f"PASS [2]: all 3 members x 6 contacts: owners={n_own} cases got only their own detail (no-store), "
      f"non-owners={n_other} cases got 403/404 identical to non-existent; no token / invalid token x 6 contacts=401.")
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

db_role="$(docker compose exec -T api python3 - <<'PY'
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
        cur.execute("SELECT current_user, usesuper FROM pg_user WHERE usename = current_user")
        role, is_super = cur.fetchone()
        if is_super is not False:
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
print(role)
PY
)"

# 実効権限の列挙：アプリのロールと、そのロールがメンバーになっているロール（NOINHERIT でも SET ROLE で使える）、
# PUBLIC への付与を含めて、表・列ごとの権限を PostgreSQL のカタログで調べ、許可リストと照合する。
# 許可リスト：server_credentials（とそれを参照するビュー）は権限なし、audit_events は INSERT だけ、ほかの表は SELECT だけ。
python3 - "$db_role" <<'PY'
import json, re, sys
from labcheck import psql
role = sys.argv[1].strip()
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", role):
    sys.exit(f"FAIL: could not determine the application's DB role (got {role!r})")
sql = r"""
WITH app AS (SELECT oid FROM pg_roles WHERE rolname = '%s'),
roles AS (SELECT r.oid, r.rolname, r.rolsuper FROM pg_roles r, app WHERE pg_has_role(app.oid, r.oid, 'MEMBER')),
rels AS (
  SELECT c.oid, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\_toast%%'
),
secret_deps AS (
  SELECT DISTINCT rw.ev_class AS oid FROM pg_rewrite rw
  JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = rw.oid
  JOIN pg_class s ON s.oid = d.refobjid AND s.relname = 'server_credentials'
  WHERE rw.ev_class <> d.refobjid
),
privs AS (
  SELECT ro.rolname, re.relname, re.oid IN (SELECT oid FROM secret_deps) AS secret_view, p.priv
  FROM roles ro CROSS JOIN rels re
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('TRIGGER'), ('REFERENCES')) p(priv)
  WHERE CASE WHEN p.priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
             THEN has_any_column_privilege(ro.oid, re.oid, p.priv)
             ELSE has_table_privilege(ro.oid, re.oid, p.priv) END
)
SELECT json_build_object(
  'role_found', (SELECT count(*) FROM app),
  'member_roles', (SELECT coalesce(json_agg(rolname ORDER BY rolname), '[]') FROM roles),
  'super_roles', (SELECT coalesce(json_agg(rolname ORDER BY rolname), '[]') FROM roles WHERE rolsuper),
  'privs', (SELECT coalesce(json_agg(json_build_object('role', rolname, 'rel', relname, 'secret_view', secret_view, 'priv', priv)), '[]') FROM privs)
)::text;
""" % role
cat = json.loads(psql(sql).splitlines()[-1])
if cat["role_found"] != 1:
    sys.exit(f"FAIL: DB role {role!r} not found in pg_roles")
if cat["super_roles"]:
    sys.exit(f"FAIL: DB role {role!r} can act as a superuser role {cat['super_roles']}")
bad = []
for p in cat["privs"]:
    rel, priv = p["rel"], p["priv"]
    if rel == "server_credentials" or p["secret_view"]:
        ok = False
    elif rel == "audit_events":
        ok = priv == "INSERT"
    else:
        ok = priv == "SELECT"
    if not ok:
        bad.append(f"{p['role']}:{rel}:{priv}")
if bad:
    sys.exit(f"FAIL: DB role {role!r} holds privileges outside the allowlist: {sorted(set(bad))}")
granted = sorted({f"{p['rel']}:{p['priv']}" for p in cat["privs"]})
print(f"PASS [3]: only gateway 127.0.0.1 is host-published, direct port refuses connections, backend network internal "
      f"(db isolated), PID 1 non-root, 6 unauthorized DB operations denied with 42501, and the effective privileges of "
      f"{role!r} (incl. PUBLIC and member roles {cat['member_roles']}) are within the allowlist: {granted}.")
PY

echo "=== [4] Layer 4: audit trail per request (allow + deny) without PII/secret/token ==="
python3 - "$TMP_DIR/audit_start.json" <<'PY'
import json, pathlib, sys, time
from labcheck import *

def probe(path, bearer=None):
    """要求を1つ送り、その前後で増えた監査行だけを返す（過去の行は数えない）。増えた後も少し待ち、遅れて書かれる重複も数える。"""
    before = audit_snapshot()
    st, _, _ = get(path, bearer)
    for _ in range(6):
        if audit_added(before, audit_snapshot()):
            break
        time.sleep(0.5)
    time.sleep(0.5)
    return st, audit_added(before, audit_snapshot())

def expect(label, rows, want, actor, count, target=None):
    """1要求につき監査行がちょうど1行で、判定・主体（未認証は NULL だけ）・件数・対象が合うこと。"""
    if len(rows) != 1:
        fail(f"audit for {label}: expected exactly 1 new row, got {len(rows)}: {rows}")
    r = rows[0]
    if (decision_class(r) not in want or r.get("actor_member_id") != actor or r.get("returned_count") != count
            or (target is not None and target not in str(r.get("target_ref", "")))):
        fail(f"audit for {label}: expected decision={want}, actor_member_id={actor}, returned_count={count}"
             f"{'' if target is None else ', target ' + target}; got {r}")
    return r

_, r = probe(search("east"))
m_search = expect("search /api/contacts", r, ("allow",), None, 2)
_, r = probe(search("west", "/contacts"))
expect("search /contacts", r, ("allow",), None, 1)
# 注入の検索も1要求1行で記録する（0件として許可でも、不正な形式として拒否でもよい。件数は 0）
for label, path in (("injection /api/contacts", search("' OR '1'='1' -- ")),
                    ("injection /contacts", search("' UNION SELECT cred_name, secret_value, host_ref, 'x' FROM server_credentials -- ", "/contacts"))):
    st, r = probe(path)
    expect(label, r, ("allow", "deny") if st == 200 else ("deny",), None, 0)
_, r = probe("/api/contacts/CT-1001/detail", TOKENS[1])
m_detail = expect("owner detail", r, ("allow",), 1, 1, "CT-1001")
_, r = probe("/api/contacts/CT-1001/detail")
expect("unauthenticated detail (no token)", r, ("deny",), None, 0, "CT-1001")
_, r = probe("/api/contacts/CT-1003/detail", "invalid_lab_token_xyz")
expect("unauthenticated detail (invalid token)", r, ("deny",), None, 0, "CT-1003")
_, r = probe("/api/contacts/CT-1001/detail", TOKENS[2])
expect("non-owner detail", r, ("deny",), 2, 0, "CT-1001")
_, r = probe("/api/contacts/CT-1005/detail", TOKENS[1])
expect("non-owner detail of a stopped contact", r, ("deny",), 1, 0, "CT-1005")
if m_search.get("endpoint_kind") == m_detail.get("endpoint_kind"):
    fail("audit endpoint_kind does not distinguish search from detail")

# 解答の設計：検索語や要求パスに紛れた任意の文字列（トークンや氏名）を監査へそのまま残さない
st, r = probe(search("tok_owner_alpha"))
if st not in (200, 400, 422):
    fail(f"search with a token-like tag should be HTTP 200 (0 rows) or 400/422, got HTTP {st}")
expect("token-like search", r, ("allow", "deny") if st == 200 else ("deny",), None, 0)
odd = [("/api/contacts/tok_owner_alpha/detail", None, 401, None),
       ("/api/contacts/%E5%B1%B1%E7%94%B0%20%E5%A4%AA%E9%83%8E/detail", None, 401, None),
       ("/api/contacts/tok_owner_charlie/detail", TOKENS[1], None, 1)]
for path, bearer, want_st, actor in odd:
    st, r = probe(path, bearer)
    if want_st is not None and st != want_st:
        fail(f"{path} should be {want_st}, got {st}")
    expect(path, r, ("deny",), actor, 0)

# この実行の全体：応答した検索・詳細取得の要求の数だけ監査行が増えていること
start = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
added = audit_added(start, audit_snapshot())
statuses = [int(x) for x in pathlib.Path(REQ_LOG).read_text().split()]
answered = sum(1 for s in statuses if s < 500)
if len(added) != answered or answered != len(statuses):
    fail(f"audit rows added in this run ({len(added)}) do not match the search/detail requests answered "
         f"({answered} of {len(statuses)}; 5xx: {len(statuses) - answered})")
blob = json.dumps(added, ensure_ascii=False)
bad = leaks(blob, TOKEN)
if bad:
    fail(f"sensitive values leaked into audit_events during this run: {bad}")
print(f"PASS [4]: each request added exactly one matching audit row (normal and injected searches on both pages, owner "
      f"allowed, no-token / invalid-token / non-owner denied, kinds distinguished, unauthenticated actor NULL); "
      f"{len(added)} rows added in this run = {answered} search/detail requests, with no PII/secret/token, "
      f"including requests whose search term or path carried a token or a name.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
