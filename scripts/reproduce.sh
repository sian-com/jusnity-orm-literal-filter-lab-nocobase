#!/usr/bin/env bash
# 脆弱な main ブランチで、4つの観点の欠陥（境界の欠如）が実際にあることを確かめる（127.0.0.1 の演習環境専用）。
# 攻撃用の文字列は使わない。数値ではない普通の値（英字・空文字・オブジェクトなど）を送り、
# 「400 で止まらずに SQL の組み立てまで届くか」と、設定・権限・コードの状態だけを判定する。
# 検査の前に、127.0.0.1:${LAB_PORT} で応えているのが、このディレクトリの Compose プロジェクトのコンテナであることを確かめる
# （同じポートで別のディレクトリの同じラボ〈修正を当てた複製など〉が動いていると、HTTP はそちらへ届き、DB の問い合わせとログはこちらを読むため、結果が食い違う）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48480}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)${RANDOM}"
export BASE_URL PORT RUN_ID

for cmd in curl python3 docker grep; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

# DB の管理者（コンテナの POSTGRES_USER）で読み取りの問い合わせを1つ実行する
psql_admin() {
  docker compose exec -T db sh -c 'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -t -A -F "|" -c "$1"' _ "$1"
}

# このディレクトリの Compose プロジェクトの動いているコンテナが、127.0.0.1:${PORT} を公開しているかを確かめる
# （プロジェクト名は docker compose config から読み、そのラベルを持つ動いているコンテナの公開ポートを調べる）
check_port_owner() {
  local project ids
  project="$(docker compose config --format json 2>/dev/null | python3 -c 'import json, sys
print(json.load(sys.stdin).get("name", ""))' 2>/dev/null || true)"
  if [[ -z "$project" ]]; then
    echo "ERROR: could not read the Compose project name of this directory (docker compose config failed)." >&2
    return 1
  fi
  ids="$(docker container ls -q --no-trunc --filter "label=com.docker.compose.project=${project}" --filter status=running 2>/dev/null || true)"
  # shellcheck disable=SC2086
  if [[ -n "$ids" ]] && docker container inspect -f '{{json .NetworkSettings.Ports}}' $ids 2>/dev/null | python3 -c 'import json, os, sys
port = os.environ["PORT"]
for line in sys.stdin:
    try:
        ports = json.loads(line) or {}
    except ValueError:
        continue
    for bindings in ports.values():
        for b in bindings or []:
            if b.get("HostIp") == "127.0.0.1" and str(b.get("HostPort")) == port:
                sys.exit(0)
sys.exit(1)'; then
    return 0
  fi
  echo "ERROR: ${BASE_URL} is not served by a running container of this directory's Compose project (${project})." >&2
  echo "       Another stack (for example another copy of this lab in a different directory) may be using port ${PORT}," >&2
  echo "       or 'docker compose up -d --build' failed here. Stop the other stack ('docker compose down -v' in its directory)" >&2
  echo "       or set another LAB_PORT, then run 'docker compose up -d --build' in this directory again." >&2
  return 1
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-notice-channel-lab" and d.get("seed")=="notice-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-notice-channel-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi
if ! check_port_owner; then
  exit 1
fi

echo "=== [1] Layer 4: anyone can create an account (self sign-up is enabled by default) ==="
python3 - <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"]


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw, st = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read().decode("utf-8"), e.code
    try:
        return st, json.loads(raw) if raw else None
    except ValueError:
        return st, raw


def channels(token, flt=None):
    q = "" if flt is None else "?" + urllib.parse.urlencode({"filter": json.dumps(flt)})
    return call("GET", "/api/channels" + q, token)


def sql_errors():
    p = subprocess.run(["docker", "compose", "logs", "--no-color", "--no-log-prefix", "api"], capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"FAIL: could not read api logs: {p.stderr.strip()[-200:]}")
    return p.stdout.count("query failed sqlstate=")


# [1] 層4：ログイン前の利用者が、管理者の関与なしにアカウントを作れる
username = f"visitor_{RUN_ID}"
password = f"Visitor-{RUN_ID}"
st, body = call("POST", "/api/auth/signup", payload={"username": username, "password": password})
if st != 201:
    sys.exit(f"FAIL: expected anonymous sign-up to be accepted (201), got {st} {body}")
st, login = call("POST", "/api/auth/signin", payload={"username": username, "password": password})
if st != 200 or not isinstance(login, dict) or not login.get("token"):
    sys.exit(f"FAIL: expected the new account to sign in (200), got {st} {login}")
token = login["token"]
st, lst = channels(token)
if st != 200 or not isinstance(lst, dict) or "data" not in lst:
    sys.exit(f"FAIL: expected the new account to reach the channel list API (200), got {st} {lst}")
print(f"REPRODUCED Layer 4: anonymous visitor created '{username}' (role={body.get('role')}) and reached GET /api/channels (HTTP 200)")

# [2] 層1：数値ではない値が 400 で止まらず、DB まで届いてエラーになる（500）
print("=== [2] Layer 1: non-numeric filter values reach SQL construction instead of being rejected with 400 ===", flush=True)
before = sql_errors()
reached = []
for label, value in (("letters", "abc"), ("object", {"k": 1}), ("boolean", True)):
    st, b = channels(token, {"lastNoticeTs": {"$lt": value}})
    if st == 400:
        sys.exit(f"FAIL: expected the {label} value to reach SQL construction on vulnerable main, but it was rejected with 400")
    if st != 500:
        sys.exit(f"FAIL: expected HTTP 500 (database error) for the {label} value, got {st} {b}")
    reached.append(label)
after = sql_errors()
if after - before < len(reached):
    sys.exit(f"FAIL: expected {len(reached)} new database errors in api logs, got {after - before}")
print(f"REPRODUCED Layer 1: non-numeric values ({', '.join(reached)}) were not rejected with 400; "
      f"each reached the database as part of the SQL text (HTTP 500, {after - before} new 'query failed sqlstate=' log lines)")

# 補足：0 は「値が無い」と同じ扱いになり、条件が付かない（真偽の判定で 0 が偽になる）
st, y = call("POST", "/api/auth/signin", payload={"username": "yamada", "password": "Yamada-Demo-2026"})
if st != 200:
    sys.exit(f"FAIL: expected the demo user to sign in, got {st} {y}")
st_all, all_rows = channels(y["token"])
st_zero, zero_rows = channels(y["token"], {"lastNoticeTs": {"$lt": 0}})
if st_all != 200 or st_zero != 200 or zero_rows.get("count") != all_rows.get("count") or all_rows.get("count", 0) == 0:
    sys.exit(f"FAIL: expected $lt=0 to be ignored on vulnerable main, got {st_zero} {zero_rows}")
print(f"REPRODUCED Layer 1 (side effect): $lt=0 is ignored and returns all {all_rows['count']} channels")
PY

echo "=== [3] Layer 2: the filter value is interpolated into a raw SQL literal in the source ==="
if ! grep -rnE 'literal\(\s*`[^`]*\$\{' app/src >/dev/null 2>&1; then
  echo "FAIL: expected a template-string interpolation inside literal() in app/src" >&2
  exit 1
fi
grep -rnE 'literal\(\s*`[^`]*\$\{' app/src | sed 's/^/  /'
echo "REPRODUCED Layer 2: the comparison value is spliced into the SQL text with a template string"

echo "=== [4] Layer 3: the application connects with a superuser role ==="
# アプリの接続を作るために API を1回呼び、そのアプリの接続（ネットワーク経由のもの）のロールを調べる
# DB コンテナ内のループバック（ヘルスチェックの pg_isready -h 127.0.0.1 など）からの接続は、アプリの接続ではないので除く
curl -fsS -m 5 -o /dev/null "${BASE_URL}/ready" || true
roles="$(psql_admin "SELECT DISTINCT r.rolname || ',' || r.rolsuper || ',' || pg_has_role(r.oid, 'pg_execute_server_program', 'MEMBER') FROM pg_stat_activity a JOIN pg_roles r ON r.rolname = a.usename WHERE a.datname = current_database() AND a.client_addr IS NOT NULL AND a.backend_type = 'client backend' AND NOT (a.client_addr <<= inet '127.0.0.0/8' OR a.client_addr <<= inet '::1/128');")"
if [[ -z "$roles" ]]; then
  echo "FAIL: no application connection found in pg_stat_activity" >&2
  exit 1
fi
if ! printf '%s\n' "$roles" | grep -qE '^[^,]+,true,true$'; then
  echo "FAIL: expected the application role to be a superuser (pg_has_role(..., 'pg_execute_server_program', 'MEMBER') is then true), got '${roles}'" >&2
  exit 1
fi
echo "REPRODUCED Layer 3: application role (name,rolsuper,pg_has_role pg_execute_server_program) = ${roles}"

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
