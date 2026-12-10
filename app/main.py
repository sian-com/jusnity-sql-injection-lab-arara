import html
import json
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Delivery List Portal Demo", docs_url=None, redoc_url=None, openapi_url=None)


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def safe_html_json(data) -> str:
    # <script> に埋め込む JSON は < > & を Unicode エスケープする。
    # 値に "</script>" が入っても HTML パーサーがスクリプトの終わりと読まないようにするため
    # （この演習の対象は SQL インジェクションで、意図しない XSS は作らない）。
    return (
        json.dumps(data, ensure_ascii=False, default=json_default)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    presented = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT member_id, account_kind, org_label, contact_name FROM portal_accounts WHERE api_token = %s",
            (presented,),
        )
        member = cur.fetchone()
    if not member:
        raise HTTPException(status_code=401, detail="invalid_token")
    return member


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM delivery_contacts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-delivery-portal-lab", "variant": "vulnerable-main", "contacts_seeded": cnt}


def vulnerable_search(tag: str) -> list[dict]:
    # 脆弱性（SQLインジェクション）：
    # 検索条件 tag を文字列連結でそのまま SQL に埋め込んでいる。
    # プレースホルダを使っていないため、WHERE 句の改変・UNION による他テーブルの読み出しが成立する。
    sql = (
        "SELECT contact_code, display_label, region_tag, list_status "
        "FROM delivery_contacts "
        "WHERE region_tag = '" + tag + "' AND list_status = 'active' AND is_deleted = FALSE "
        "ORDER BY contact_code"
    )
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall()


@app.get("/api/contacts")
def api_contacts(tag: str = ""):
    # 監査ログも記録していない。
    rows = vulnerable_search(tag)
    return {"count": len(rows), "items": rows}


@app.get("/contacts", response_class=HTMLResponse)
def contacts_page(tag: str = "east"):
    rows = vulnerable_search(tag)
    cards = [
        f"<li><strong>{html.escape(str(r.get('contact_code')))}</strong>: "
        f"{html.escape(str(r.get('display_label')))}（{html.escape(str(r.get('region_tag')))}）</li>"
        for r in rows
    ]
    embedded = safe_html_json({"items": rows})
    body = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        "<title>配信枠を探す（デモ）</title></head><body>"
        "<h1>配信枠を探す</h1>"
        f"<p>地域タグ: {html.escape(tag)}</p>"
        f"<ul>{''.join(cards)}</ul>"
        f"<script id='page-data' type='application/json'>{embedded}</script>"
        "</body></html>"
    )
    return HTMLResponse(content=body)


@app.get("/api/contacts/{contact_code}/detail")
def contact_detail(contact_code: str, authorization: Optional[str] = Header(default=None)):
    # 認可制御の欠落：
    # ログイン済み（認証）だけを確認し、その宛先リストを保有する企業（owner_member_id）かどうかを
    # 確認せずに非公開の詳細（氏名・メール・電話・生年月日・社内メモ）を返している。
    _member = authenticate(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT contact_code, display_label, region_tag, list_status, owner_member_id,
                   full_name, email_addr, phone, birth_date, internal_memo
            FROM delivery_contacts
            WHERE contact_code = %s
            """,
            (contact_code,),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="contact_not_found")
    return json.loads(json.dumps(row, ensure_ascii=False, default=json_default))
