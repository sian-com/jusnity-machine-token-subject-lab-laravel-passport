#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：利用者（ID がクライアントと同じ値の利用者 2 を含む）が自分のトークンで利用者用の API を使え、
#      クライアント 2 の client_credentials のトークンでマシン専用の API を使えること
#   ② 代表攻撃：scripts/reproduce.sh で再現した「client_credentials のトークン（利用者がいない）が、
#      利用者用の API で ID が同じ値の利用者 2 として扱われる」ことが起きないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48980}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-machine-token-lab":
    print("other")
elif d.get("seed") == "machine-token-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service is not ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
USER2_MARKER = "LAB-NOTE-U2"
problems = []
errors = []

C1 = {"client_id": "1", "client_secret": "lab-client-1-demo-secret"}
C2 = {"client_id": "2", "client_secret": "lab-client-2-demo-secret"}


def call(method, path, bearer=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if bearer is not None:
        req.add_header("Authorization", f"Bearer {bearer}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def text_of(obj):
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def get_token(label, **form):
    st, body = call("POST", "/oauth/token", payload=form)
    if st is None:
        errors.append(f"token mock ({label}): {body}")
        return None
    if st == 200 and isinstance(body, dict) and isinstance(body.get("token"), str) and body["token"]:
        return body["token"]
    ng(f"token mock did not issue the {label} token (HTTP {st})")
    return None


print("=== [1] Normal behavior (users and the machine client) ===")

# 1-1 利用者 1 がクライアント 1 経由でログインし、利用者用の API で本人として扱われる
t_u1 = get_token("user 1 via client 1", grant_type="password", username="yamada", password="lab-pass-yamada", **C1)
if t_u1:
    st, b = call("GET", "/api/me", t_u1)
    if st == 200 and isinstance(b, dict) and b.get("id") == 1 and b.get("login") == "yamada":
        ok("user 1 can use the user API with their own token")
    else:
        ng(f"user 1 could not use the user API with their own token (HTTP {st})")

# 1-2 利用者 2（ID がクライアント 2 と同じ値）がクライアント 2 経由でログインし、本人として扱われる
t_u2 = get_token("user 2 via client 2", grant_type="password", username="sato", password="lab-pass-sato", **C2)
if t_u2:
    st, b = call("GET", "/api/me", t_u2)
    if st == 200 and isinstance(b, dict) and b.get("id") == 2 and USER2_MARKER in text_of(b):
        ok("user 2 (same id value as client 2) can still use the user API with their own token")
    else:
        ng(f"user 2 (same id value as client 2) could not use the user API with their own token (HTTP {st})")

# 1-3 クライアント 2 の client_credentials のトークンで、マシン専用の API を使える
t_m2 = get_token("client_credentials of client 2", grant_type="client_credentials", **C2)
if t_m2:
    st, b = call("GET", "/api/machine/user-export", t_m2)
    if st == 200 and isinstance(b, dict) and isinstance(b.get("users"), list) and len(b["users"]) >= 3:
        ok("machine token of client 2 can use the machine-only API")
    else:
        ng(f"machine token of client 2 could not use the machine-only API (HTTP {st})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

# client_credentials のトークン（利用者はいない）で、利用者用の API を呼ぶ
t_m2b = get_token("client_credentials of client 2 (attack)", grant_type="client_credentials", **C2)
if t_m2b:
    st, b = call("GET", "/api/me", t_m2b)
    if st is None:
        errors.append(f"GET /api/me with a machine token: {b}")
    elif st >= 500:
        errors.append(f"GET /api/me with a machine token returned HTTP {st}; cannot judge the attack "
                      "(restart with 'docker compose down -v' and 'docker compose up -d --build')")
    elif USER2_MARKER in text_of(b) or (isinstance(b, dict) and b.get("id") == 2):
        ng(f"machine token of client 2 was treated as user 2 on the user API (HTTP {st})")
    elif st in (401, 403):
        ok(f"machine token is not treated as any user on the user API (HTTP {st})")
    elif st == 200:
        ng("machine token got HTTP 200 on the user API (it must not be treated as a user)")
    else:
        errors.append(f"GET /api/me with a machine token returned unexpected HTTP {st}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の修正例の差分と多層検証・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
