#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# HTTP のリクエストと、DB コンテナのログ（docker compose logs db）で、次の2点を確かめる。
#   ① 正常系：ログイン、未ログインの拒否、通知チャネルの一覧、数値（数値の文字列を含む）での絞り込みが壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「数値ではない値を絞り込みの値に渡すと、400 で止まらずに
#      SQL の組み立てまで届く」状態が無くなっていること。具体的には、代表的な数値ではない値（6種）がどれも 400 で拒否され、
#      しかも送っている間に PostgreSQL のエラーのログ（「ERROR:」の行）が1行も増えないこと
#      （DB で起きたエラーを捕まえて 400 に変えるだけの直し方は、値が SQL まで届いているので不合格にする）
# 修正前の脆弱な構成では ② が成立しないため、このスクリプトは失敗（非0終了）する。
# このチェックが見るのは上の2点だけで、ソースに生リテラルへの補間が残っていないか・DB ロールの権限・自己登録の既定は確かめない。
# 攻撃用の文字列は使わない（英字・空文字・オブジェクトなどの普通の値だけを送る）。
# 検査の前に、127.0.0.1:${LAB_PORT} で応えているのが、このディレクトリの Compose プロジェクトのコンテナであることを確かめる
# （同じポートで別のディレクトリの同じラボ〈修正を当てた複製など〉が動いていると、HTTP はそちらへ届き、DB のログはこちらを読むため、結果が食い違う）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48480}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PORT

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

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
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-notice-channel-lab":
    print("other")
elif d.get("seed") == "notice-v1":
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
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
if ! check_port_owner; then
  exit 1
fi
echo "  ready (served by this directory's Compose project)"

if python3 - <<'PY'
import json, os, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
problems = []
errors = []


def call(method, path, token=None, payload=None, raw_auth=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if raw_auth is not None:
        req.add_header("Authorization", raw_auth)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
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


def channels(token, flt=None, raw_filter=None):
    if raw_filter is not None:
        q = "?" + urllib.parse.urlencode({"filter": raw_filter})
    elif flt is not None:
        q = "?" + urllib.parse.urlencode({"filter": json.dumps(flt)})
    else:
        q = ""
    return call("GET", "/api/channels" + q, token)


def ids_of(body):
    if not isinstance(body, dict) or not isinstance(body.get("data"), list):
        return None
    return sorted(r.get("id") for r in body["data"] if isinstance(r, dict))


def db_error_lines():
    # このディレクトリの Compose プロジェクトの db コンテナのログから、PostgreSQL のエラーの行を数える
    try:
        p = subprocess.run(["docker", "compose", "logs", "--no-color", "--no-log-prefix", "db"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"could not read db logs: {e}"
    if p.returncode != 0:
        return None, f"could not read db logs: {(p.stderr or '').strip()[-200:]}"
    return (p.stdout + p.stderr).count("ERROR:"), None


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (sign-in, authentication, channel list, numeric filter) ===")

st, login = call("POST", "/api/auth/signin", payload={"username": "yamada", "password": "Yamada-Demo-2026"})
if st is None:
    errors.append(f"POST /api/auth/signin: {login}")
token = login.get("token") if st == 200 and isinstance(login, dict) else None
if not token:
    ng(f"demo user could not sign in (HTTP {st})")
else:
    ok("demo user can sign in")

    st, b = call("GET", "/api/channels")
    if st == 401:
        ok("channel list without a token is refused (401)")
    else:
        ng(f"channel list without a token should be 401, got HTTP {st}")

    for label, raw_auth in (("an unknown token", "Bearer not-a-valid-token-0000000000"),
                            ("an empty Bearer token", "Bearer "),
                            ("only the word Bearer", "Bearer")):
        st, b = call("GET", "/api/channels", raw_auth=raw_auth)
        if st == 401:
            ok(f"channel list with {label} is refused (401)")
        else:
            ng(f"channel list with {label} should be 401, got HTTP {st}")

    st, b = channels(token)
    all_ids = ids_of(b)
    if st == 200 and all_ids == [11, 12, 13]:
        ok("channel list returns the user's own channels")
    else:
        ng(f"channel list should return channels [11, 12, 13], got HTTP {st} {all_ids}")

    for label, value in (("number", 1767400000000), ("numeric string", "1767400000000")):
        st, b = channels(token, {"lastNoticeTs": {"$lt": value}})
        got = ids_of(b)
        if st == 200 and got == [11, 12]:
            ok(f"filter with a {label} still works")
        else:
            ng(f"filter with a {label} should return [11, 12], got HTTP {st} {got}")

    print("=== [2] Representative attack from scripts/reproduce.sh is blocked (non-numeric values are rejected with 400 before reaching the database) ===")
    db_err_before, err = db_error_lines()
    if err:
        errors.append(err)
    cases = (
        ("letters", "abc"),
        ("empty string", ""),
        ("digits followed by letters", "12abc"),
        ("object", {"k": 1}),
        ("Infinity", "Infinity"),
        ("boolean", True),
    )
    for label, value in cases:
        st, b = channels(token, {"lastNoticeTs": {"$lt": value}})
        if st is None:
            errors.append(f"GET /api/channels ({label}): {b}")
        elif st == 400:
            if ids_of(b):
                ng(f"{label}: rejected with 400 but the response still contains channel data")
            else:
                ok(f"{label} value is rejected with 400")
        elif st >= 500:
            ng(f"{label} value reached the database and failed there (HTTP {st}); it should be rejected with 400 before building SQL")
        else:
            ng(f"{label} value should be rejected with 400, got HTTP {st}")

    if db_err_before is not None:
        # docker compose logs への反映の遅れを見込み、少し待ってから2回数え、多いほうを使う
        time.sleep(1.5)
        after1, err1 = db_error_lines()
        time.sleep(1.0)
        after2, err2 = db_error_lines()
        counts = [c for c in (after1, after2) if c is not None]
        if not counts:
            errors.append(err1 or err2 or "could not read db logs")
        else:
            added = max(counts) - db_err_before
            if added == 0:
                ok("no new database errors while sending the non-numeric values (they were stopped before building SQL)")
            else:
                ng(f"{added} new 'ERROR:' line(s) in the db log while sending the non-numeric values; "
                   "they reached the database (turning a database error into 400 is not enough)")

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
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked before reaching the database)"
  echo "多層検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
