import hashlib
import html
import json
import logging
import os
import re
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict

DATABASE_URL = os.environ["DATABASE_URL"]
logger = logging.getLogger("portal_app")
# 宛先コードの形式（架空データは CT- と4桁の数字）。形式に合わない値は DB に問い合わせず、
# 監査にも要求の文字列を残さない（パスに紛れたトークンや個人情報をそのまま記録しないため）。
CONTACT_CODE_RE = re.compile(r"CT-[0-9]{4}")
app = FastAPI(title="Delivery List Portal Demo", docs_url=None, redoc_url=None, openapi_url=None)


class PublicContactOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contact_code: str
    display_label: str
    region_tag: str
    list_status: str


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def safe_html_json(data) -> str:
    return (
        json.dumps(data, ensure_ascii=False, default=json_default)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def record_audit(
    conn: psycopg.Connection,
    actor_member_id: Optional[int],
    endpoint_kind: str,
    target_ref: str,
    decision: str,
    returned_count: int,
) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO audit_events (actor_member_id, endpoint_kind, target_ref, decision, returned_count)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_member_id, endpoint_kind, target_ref[:160], decision, returned_count),
        )
    conn.commit()


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    presented = authorization.removeprefix("Bearer ").strip()
    if not presented or len(presented) > 128:
        return None
    presented_hash = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT member_id, account_kind, org_label, contact_name FROM portal_accounts WHERE api_token_sha256 = %s",
            (presented_hash,),
        )
        return cur.fetchone()


def fetch_public_contacts(conn: psycopg.Connection, tag: str) -> list[dict]:
    # プレースホルダ（パラメータ化クエリ）で tag を扱う。注入文字列は通常の検索値として無害化される。
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT contact_code, display_label, region_tag, list_status
            FROM delivery_contacts
            WHERE region_tag = %s AND list_status = 'active' AND is_deleted = FALSE
            ORDER BY contact_code
            """,
            (tag,),
        )
        rows = cur.fetchall()
    return [PublicContactOut(**r).model_dump() for r in rows]


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM delivery_contacts WHERE is_deleted = FALSE AND list_status = 'active'")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-delivery-portal-lab", "variant": "hardened-solution", "active_contacts": cnt}


@app.get("/api/contacts")
def api_contacts(tag: str = ""):
    with get_conn() as conn:
        items = fetch_public_contacts(conn, tag)
        codes_ref = ",".join(x["contact_code"] for x in items) or "none"
        record_audit(conn, None, "api_contacts_search", f"search:{codes_ref}", "allowed", len(items))
    return {"count": len(items), "items": items}


@app.get("/contacts", response_class=HTMLResponse)
def contacts_page(tag: str = "east"):
    with get_conn() as conn:
        items = fetch_public_contacts(conn, tag)
        codes_ref = ",".join(x["contact_code"] for x in items) or "none"
        record_audit(conn, None, "contacts_page", f"search:{codes_ref}", "allowed", len(items))
    cards = [
        f"<li><strong>{html.escape(r['contact_code'])}</strong>: "
        f"{html.escape(r['display_label'])}（{html.escape(r['region_tag'])}）</li>"
        for r in items
    ]
    embedded = safe_html_json({"items": items})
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
def contact_detail(contact_code: str, response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    code_ok = CONTACT_CODE_RE.fullmatch(contact_code) is not None
    ref = f"contact:{contact_code}" if code_ok else "contact:invalid_format"
    with get_conn() as conn:
        member = authenticate(conn, authorization)
        if not member:
            record_audit(conn, None, "api_contact_detail", ref, "denied_unauthenticated", 0)
            raise HTTPException(status_code=401, detail="authentication_required", headers={"Cache-Control": "no-store"})
        mid = member["member_id"]
        if not code_ok:
            # 形式に合わない値は非存在と同じ 403 で拒否する（存在の有無を区別させない）
            record_audit(conn, mid, "api_contact_detail", ref, "denied_forbidden", 0)
            raise HTTPException(status_code=403, detail="forbidden_or_not_owner", headers={"Cache-Control": "no-store"})
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT contact_code, display_label, region_tag, list_status, owner_member_id,
                       full_name, email_addr, phone, birth_date, internal_memo
                FROM delivery_contacts
                WHERE contact_code = %s AND owner_member_id = %s
                """,
                (contact_code, mid),
            )
            row = cur.fetchone()
        if not row:
            # 非存在と非所有者を同一の 403 で拒否し、存在有無の列挙を防ぐ
            record_audit(conn, mid, "api_contact_detail", ref, "denied_forbidden", 0)
            raise HTTPException(status_code=403, detail="forbidden_or_not_owner", headers={"Cache-Control": "no-store"})
        record_audit(conn, mid, "api_contact_detail", ref, "allowed", 1)
    return json.loads(json.dumps(row, ensure_ascii=False, default=json_default))
