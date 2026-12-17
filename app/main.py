"""
教材用の最小トークン発行・API サーバー（非公式・架空データ・脆弱な main ブランチ）。

- POST /oauth/token はトークン発行のモック（client_credentials と password の2種だけ。応答の形も簡略化）。
  トークンは HS256 で署名した JWT で、発行の記録を access_tokens に残す。
    * password：sub＝利用者の ID、aud＝クライアントの ID、記録の user_id＝利用者の ID
    * client_credentials：利用者がいないので sub＝クライアントの ID、記録の user_id＝NULL
- GET /api/me は利用者用の API（本人のプロフィールと架空のメモを返す）。
- GET /api/machine/user-export はマシン専用の API（クライアントの集計バッチ用。利用者の一覧を返す）。
- POST /api/admin/clients は管理者（利用者）がクライアントを登録する API。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  1. 利用者用の API が、トークンの sub を確かめずに利用者の ID として引く
     （client_credentials のトークンの sub＝クライアントの ID が、同じ値の利用者に化ける）。
  2. 新しく登録するクライアントの ID が、利用者と同じ整数の連番（値の範囲が重なる）。
  3. マシン専用の API が「sub と aud（クライアントの ID）が等しいか」だけでマシンかどうかを決める
     （ID が等しい利用者のトークンを、マシンのトークンと区別できない）。
  4. どの種別の主体として扱ったかを access_audit_logs に記録しない。
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

SERVICE = "jusnity-machine-token-lab"
VARIANT = "vulnerable-main"
DSN = os.environ["DATABASE_URL"]
SIGNING_KEY = os.environ["LAB_TOKEN_SIGNING_KEY"].encode("utf-8")
CLIENT_ID_FORMAT = os.environ.get("LAB_CLIENT_ID_FORMAT", "integer")
ISSUER = "jusnity-lab-token-issuer"
TOKEN_TTL = 3600
GRANT_TYPES = ("password", "client_credentials")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    grant_type: str = Field(max_length=40)
    client_id: str = Field(max_length=80)
    client_secret: str = Field(max_length=200)
    username: str | None = Field(default=None, max_length=80)
    password: str | None = Field(default=None, max_length=200)


class RevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(max_length=4000)
    client_id: str = Field(max_length=80)
    client_secret: str = Field(max_length=200)


class ClientCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    grant_types: list[str] = Field(default_factory=lambda: ["client_credentials"], min_length=1, max_length=2)


def connect():
    return psycopg.connect(DSN, row_factory=dict_row, autocommit=True)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- トークン（JWT HS256）

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_jwt(claims: dict) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(SIGNING_KEY, f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{payload}.{b64url(sig)}"


def verify_jwt(raw: str) -> dict | None:
    """署名・アルゴリズム・期限・発行者を確かめ、クレームを返す（不正なら None）。"""
    parts = raw.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
        sig = b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256" or not isinstance(claims, dict):
        return None
    want = hmac.new(SIGNING_KEY, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(sig, want):
        return None
    if claims.get("iss") != ISSUER or not isinstance(claims.get("exp"), int) or claims["exp"] < int(time.time()):
        return None
    aud = claims.get("aud")
    if not isinstance(claims.get("sub"), str) or not isinstance(claims.get("jti"), str) \
            or not isinstance(aud, list) or not aud or not isinstance(aud[0], str):
        return None
    return claims


def issue_token(conn, client_id: str, user_id: int | None) -> str:
    """トークンを発行する。sub は「利用者の ID、利用者がいなければクライアントの ID」。"""
    jti = secrets.token_hex(16)
    now = int(time.time())
    subject = str(user_id) if user_id is not None else client_id
    claims = {"iss": ISSUER, "sub": subject, "aud": [client_id], "jti": jti, "iat": now, "exp": now + TOKEN_TTL}
    conn.execute(
        "INSERT INTO access_tokens (id, client_id, user_id, expires_at) VALUES (%s, %s, %s, to_timestamp(%s))",
        (jti, client_id, user_id, now + TOKEN_TTL),
    )
    return sign_jwt(claims)


def authenticate_client(conn, client_id: str, client_secret: str):
    client = conn.execute("SELECT id, name, secret_sha256, grant_types FROM clients WHERE id = %s", (client_id,)).fetchone()
    if not client or not hmac.compare_digest(client["secret_sha256"], sha256_hex(client_secret)):
        return None
    return client


def resolve_bearer(conn, authorization: str | None) -> dict:
    """Bearer トークンを確かめ、発行の記録と、sub・aud から取り出した属性を返す。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    claims = verify_jwt(authorization[7:].strip())
    if claims is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    record = conn.execute(
        "SELECT t.id, t.client_id, t.user_id, c.grant_types FROM access_tokens t JOIN clients c ON c.id = t.client_id "
        "WHERE t.id = %s AND NOT t.revoked AND t.expires_at > now()",
        (claims["jti"],),
    ).fetchone()
    if not record or record["client_id"] != claims["aud"][0]:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {
        "claims": claims,
        "record": record,
        # 下にある発行処理と同じく、sub を「利用者の ID」、aud の1つめを「クライアントの ID」として渡す
        "oauth_user_id": claims["sub"],
        "oauth_client_id": claims["aud"][0],
    }


def find_user(conn, user_id) -> dict | None:
    if user_id is None or not re.fullmatch(r"[0-9]{1,9}", str(user_id)):
        return None
    return conn.execute(
        "SELECT id, login, display_name, email, private_note, is_admin FROM users WHERE id = %s", (int(user_id),)
    ).fetchone()


def current_user(conn, authorization: str | None) -> tuple[dict, dict]:
    """利用者用の API の主体を決める。

    欠陥（教材用・層1）：sub（oauth_user_id）が利用者の ID かどうかを確かめずに利用者を引く。
    client_credentials のトークンでは sub にクライアントの ID が入るので、同じ値の利用者に化ける。
    """
    ctx = resolve_bearer(conn, authorization)
    user = find_user(conn, ctx["oauth_user_id"] or None)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return ctx, user


def require_machine_client(conn, authorization: str | None) -> dict:
    """マシン専用の API の主体（クライアント）を確かめる。

    欠陥（教材用・層3）：sub と aud（クライアントの ID）が等しいかだけで「マシンのトークン」と決める。
    ID が等しい利用者（クライアント 2 経由でログインした利用者 2 など）のトークンも通ってしまう。
    """
    ctx = resolve_bearer(conn, authorization)
    if ctx["oauth_user_id"] != ctx["oauth_client_id"]:
        raise HTTPException(status_code=403, detail="client_token_required")
    return ctx


def new_client_id(conn) -> str:
    """新しく登録するクライアントの ID を払い出す。

    欠陥（教材用・層2）：既定（LAB_CLIENT_ID_FORMAT=integer）では、利用者と同じ整数の連番を使う。
    """
    if CLIENT_ID_FORMAT == "uuid":
        return str(uuid.uuid4())
    return str(conn.execute("SELECT nextval('client_int_seq') AS v").fetchone()["v"])


# ---------------------------------------------------------------- エンドポイント

@app.get("/ready")
def ready():
    try:
        with connect() as conn:
            row = conn.execute("SELECT value FROM lab_meta WHERE key = 'seed'").fetchone()
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="db_not_ready")
    return {"service": SERVICE, "variant": VARIANT, "seed": row["value"] if row else None}


@app.post("/oauth/token")
def token_endpoint(req: TokenRequest):
    """トークン発行のモック（教材用。実際の認可サーバーの手順は省いている）。"""
    with connect() as conn:
        client = authenticate_client(conn, req.client_id, req.client_secret)
        if not client:
            raise HTTPException(status_code=401, detail="invalid_client")
        if req.grant_type not in GRANT_TYPES:
            raise HTTPException(status_code=400, detail="unsupported_grant_type")
        if req.grant_type not in client["grant_types"]:
            raise HTTPException(status_code=400, detail="unauthorized_client")
        if req.grant_type == "client_credentials":
            issued = issue_token(conn, client["id"], None)
        else:
            if not req.username or not req.password:
                raise HTTPException(status_code=400, detail="invalid_request")
            user = conn.execute("SELECT id, password_sha256 FROM users WHERE login = %s", (req.username,)).fetchone()
            if not user or not hmac.compare_digest(user["password_sha256"], sha256_hex(req.password)):
                raise HTTPException(status_code=400, detail="invalid_grant")
            issued = issue_token(conn, client["id"], user["id"])
    return {"token_type": "Bearer", "token": issued, "expires_in": TOKEN_TTL}


@app.post("/oauth/revoke")
def revoke(req: RevokeRequest):
    with connect() as conn:
        client = authenticate_client(conn, req.client_id, req.client_secret)
        if not client:
            raise HTTPException(status_code=401, detail="invalid_client")
        claims = verify_jwt(req.token)
        if claims is not None:
            conn.execute("UPDATE access_tokens SET revoked = true WHERE id = %s AND client_id = %s", (claims["jti"], client["id"]))
    return {"revoked": True}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    """利用者用の API：本人のプロフィールと架空のメモを返す。"""
    with connect() as conn:
        _ctx, user = current_user(conn, authorization)
        return {
            "id": user["id"],
            "login": user["login"],
            "display_name": user["display_name"],
            "email": user["email"],
            "private_note": user["private_note"],
        }


@app.get("/api/machine/user-export")
def machine_user_export(authorization: str | None = Header(default=None)):
    """マシン専用の API：夜間の集計バッチが使う利用者の一覧（架空データ）。"""
    with connect() as conn:
        ctx = require_machine_client(conn, authorization)
        rows = conn.execute("SELECT id, login, display_name, email FROM users ORDER BY id").fetchall()
        return {"client_id": ctx["oauth_client_id"], "export_kind": "nightly-user-sync", "users": rows}


@app.post("/api/admin/clients", status_code=201)
def create_client(req: ClientCreate, authorization: str | None = Header(default=None)):
    """管理者がクライアントを登録する。シークレットは登録時に一度だけ返す。"""
    grants = list(dict.fromkeys(req.grant_types))
    if any(g not in GRANT_TYPES for g in grants):
        raise HTTPException(status_code=422, detail="invalid_grant_types")
    with connect() as conn:
        _ctx, user = current_user(conn, authorization)
        if not user["is_admin"]:
            raise HTTPException(status_code=403, detail="admin_required")
        client_id = new_client_id(conn)
        client_secret = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO clients (id, name, secret_sha256, grant_types) VALUES (%s, %s, %s, %s)",
            (client_id, req.name, sha256_hex(client_secret), grants),
        )
    return {"client_id": client_id, "client_secret": client_secret, "name": req.name, "grant_types": grants}
