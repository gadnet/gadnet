#!/usr/bin/env bash

set -euo pipefail

trap 'rc=$?; echo "[run-dev-wsl] FAILED at line $LINENO (exit $rc)" >&2' ERR

_stage() { echo "[run-dev-wsl] === STAGE $1: $2 ===" >&2; }

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
VENV=$REPO/.venv-wsl

DEV_REDIS_PORT=6380
DEV_REDIS_PWD='dev-redis-password-for-local-wsl-preview-only-32chars-min'
DEV_REDIS_CONTAINER='gadnet-redis-dev-wsl'

DEV_KEY_STORE_PATH="$HOME/.gadnet/zt-keys"
DEV_DATA_DIR="$HOME/.gadnet/data"
DEV_LOG_DIR="$HOME/.gadnet/logs"
mkdir -p "$DEV_KEY_STORE_PATH" "$DEV_DATA_DIR" "$DEV_LOG_DIR"
chmod 700 "$DEV_KEY_STORE_PATH" "$DEV_DATA_DIR" "$DEV_LOG_DIR"

if [ ! -d "$REPO" ]; then
    echo "[run-dev-wsl] $REPO not visible from WSL. Is the repo on the C: drive?" >&2
    exit 1
fi
cd "$REPO"

_stage 0 "ZT_ENVIRONMENT guard"
if [ "${ZT_ENVIRONMENT:-}" = "production" ]; then
    echo "[run-dev-wsl] ZT_ENVIRONMENT=production refused in dev launcher." >&2
    exit 1
fi
export ZT_ENVIRONMENT=development

echo "== GADNET WSL dev launcher =="
echo "Repo:         $REPO"
echo "WSL distro:   $(. /etc/os-release; echo "$NAME $VERSION_ID") ($(uname -m))"
echo "Environment:  $ZT_ENVIRONMENT"
echo

_stage 0a "preflight: port :7070 free"
holders=""
for i in $(seq 1 10); do
    holders=$(ss -tlnp 2>/dev/null | awk '/:7070 /{print}' \
              | grep -oP 'pid=\K[0-9]+' | sort -u | tr '\n' ' ' || true)
    [ -z "$holders" ] && break
    echo "[run-dev-wsl] :7070 still held by PIDs: $holders (attempt $i/10)" >&2
    sleep 1
done
if [ -n "$holders" ]; then
    echo "[run-dev-wsl] :7070 not released after 10s." >&2
    echo "              Run stop-dev-wsl.ps1, then 'wsl --shutdown' from Windows." >&2
    exit 1
fi

_stage 0b "preflight: docker daemon responsive"
if ! command -v docker >/dev/null 2>&1; then
    echo "[run-dev-wsl] docker not available in WSL." >&2
    echo "              Enable Docker Desktop -> Settings -> Resources -> WSL Integration -> Debian" >&2
    exit 1
fi
if ! timeout 5 docker info >/dev/null 2>&1; then
    echo "[run-dev-wsl] docker daemon not responding within 5s." >&2
    echo "              Open Docker Desktop, confirm WSL integration -> Debian is enabled." >&2
    exit 1
fi

_stage 1 "venv"
if [ ! -x "$VENV/bin/python" ]; then
    echo "[run-dev-wsl] Creating venv at .venv-wsl ..."
    python3 -m venv "$VENV"
else
    echo "[run-dev-wsl] venv exists, reusing"
fi
# shellcheck disable=SC1091
. "$VENV/bin/activate"

_stage 2 "pip install"
echo "[run-dev-wsl] Installing runtime dependencies ..."
python -m pip install --upgrade pip --quiet || true
python -m pip install --quiet -r requirements.txt || {
    echo "[run-dev-wsl] pip install of requirements.txt FAILED -- see error above." >&2
    exit 1
}

python -m pip install --quiet numpy scikit-learn scipy joblib threadpoolctl netifaces || {
    echo "[run-dev-wsl] WARNING: scientific stack install failed -- api/detection/* will not import." >&2
    echo "             Continuing -- admin UI core may still render." >&2
}

_stage 3 "Redis container on :$DEV_REDIS_PORT"

STATE="$(docker ps -a --filter "name=^${DEV_REDIS_CONTAINER}\$" --format '{{.State}}' || true)"
if [ -z "$STATE" ]; then
    echo "[run-dev-wsl] Creating Redis container '$DEV_REDIS_CONTAINER' (redis:8-alpine, :$DEV_REDIS_PORT, requirepass) ..."
    docker run -d --name "$DEV_REDIS_CONTAINER" \
        -p "$DEV_REDIS_PORT":6379 \
        redis:8-alpine \
        redis-server --requirepass "$DEV_REDIS_PWD" >/dev/null
elif [ "$STATE" != "running" ]; then
    echo "[run-dev-wsl] Starting existing container '$DEV_REDIS_CONTAINER' (was $STATE) ..."
    docker start "$DEV_REDIS_CONTAINER" >/dev/null
else
    echo "[run-dev-wsl] Container '$DEV_REDIS_CONTAINER' already running"
fi

echo -n "[run-dev-wsl] Waiting for Redis PONG "
pong_ok=0
for i in $(seq 1 30); do
    if docker exec "$DEV_REDIS_CONTAINER" redis-cli -a "$DEV_REDIS_PWD" PING 2>/dev/null | grep -q '^PONG$'; then
        echo " OK"
        pong_ok=1
        break
    fi
    sleep 1
    echo -n .
done
if [ "$pong_ok" -eq 0 ]; then
    echo
    echo "[run-dev-wsl] Redis container '$DEV_REDIS_CONTAINER' never answered PONG after 30s." >&2
    docker logs --tail 50 "$DEV_REDIS_CONTAINER" >&2 || true
    exit 1
fi

_stage 4 "dev/.env.local + dev secrets"
DEV_ENV_FILE="$REPO/dev/.env.local"
mkdir -p "$(dirname "$DEV_ENV_FILE")"
echo "[run-dev-wsl] Ensuring $DEV_ENV_FILE exists + sourcing dev secrets ..."
if [ -e "$REPO/router/api/.env" ] || [ -L "$REPO/router/api/.env" ]; then
    echo "[run-dev-wsl] Removing legacy $REPO/router/api/.env (moved to dev/.env.local)" >&2
    rm -f "$REPO/router/api/.env"
fi
_secrets_stderr=$(mktemp)
set +e
SECRETS_EXPORTS="$(REPO=$REPO DEV_ENV_FILE="$DEV_ENV_FILE" DEV_REDIS_PORT=$DEV_REDIS_PORT DEV_REDIS_PWD="$DEV_REDIS_PWD" DEV_KEY_STORE_PATH="$DEV_KEY_STORE_PATH" DEV_DATA_DIR="$DEV_DATA_DIR" DEV_LOG_DIR="$DEV_LOG_DIR" PYTHONPATH=$REPO python - 2>"$_secrets_stderr" <<'PY'
import os, shlex
from pathlib import Path
from tests import test_secrets as t

env_path = Path(os.environ["DEV_ENV_FILE"])

if not env_path.exists():
    mapping = {
        "JWT_SECRET_KEY":           t.TEST_JWT_SECRET_KEY,
        "API_SECRET_KEY":           t.TEST_API_SECRET_KEY,
        "ENCRYPTION_KEY":           t.TEST_ENCRYPTION_KEY,
        "ZT_FILE_ENCRYPTION_KEY":   t.TEST_FILE_ENCRYPTION_KEY,
        "ZT_FILE_STORAGE_SALT":     t.TEST_FILE_STORAGE_SALT,
        "ZT_BACKUP_ENCRYPTION_KEY": t.TEST_BACKUP_ENCRYPTION_KEY,
        "ZT_PIN_HMAC_SECRET":       t.TEST_PIN_HMAC_SECRET,
        "ZT_PIN_PEPPER":            t.TEST_PIN_PEPPER,
        "REDIS_HOST":               "127.0.0.1",
        "REDIS_PORT":               os.environ["DEV_REDIS_PORT"],
        "REDIS_PASSWORD":           os.environ["DEV_REDIS_PWD"],
        "ZT_KEY_STORE_PATH":        os.environ["DEV_KEY_STORE_PATH"],
        "ZT_DATA_DIR":              os.environ["DEV_DATA_DIR"],
        "ZT_LOG_DIR":               os.environ["DEV_LOG_DIR"],
        "ZT_ENVIRONMENT":           "development",
        # SEC-HIGH-01 opt-in: makes get_current_user_from_request return the
        # synthetic admin instead of looking it up in Redis. Production refuses
        # this flag in api/auth/dependencies.py.
        "GADNET_TEST_MOCK_ADMIN":   "1",
        "ZT_DEBUG":                 "true",
        "ZT_ENHANCED_WEBAUTHN":     "true",
        "ZT_STRICT_VALIDATION":     "true",
        "ZT_CRYPTO_VERIFICATION":   "true",
        "ZT_ANTI_REPLAY":           "true",
        "ZT_CSRF_PROTECTION":       "true",
        "DATABASE_BACKEND":         "file",
    }
    with open(env_path, "w") as f:
        f.write("# GADNET dev .env -- auto-generated by dev/scripts/run-dev-wsl.sh\n")
        f.write("# DO NOT COMMIT. Secrets are public test fixtures from tests/test_secrets.py\n")
        f.write("# and fail production entropy validation (env_validator._detect_dev_fixture).\n\n")
        for k, v in mapping.items():
            f.write(f"{k}={v}\n")
    os.chmod(env_path, 0o600)

# Read dev/.env.local (whether just-created or pre-existing) and emit exports.
for line in env_path.read_text().splitlines():
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    k, v = line.split("=", 1)
    k = k.strip()
    v = v.strip()
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        v = v[1:-1]
    print(f"export {k}={shlex.quote(v)}")
PY
)"
_secrets_rc=$?
set -e
if [ "$_secrets_rc" -ne 0 ] || [ -z "$SECRETS_EXPORTS" ]; then
    echo "[run-dev-wsl] Stage 4 python heredoc failed (exit $_secrets_rc)." >&2
    if [ -s "$_secrets_stderr" ]; then
        echo "[run-dev-wsl] heredoc stderr:" >&2
        sed 's/^/    /' "$_secrets_stderr" >&2
    fi
    rm -f "$_secrets_stderr"
    exit 1
fi
rm -f "$_secrets_stderr"
eval "$SECRETS_EXPORTS"

export ZT_KEY_STORE_PATH="$DEV_KEY_STORE_PATH"
export ZT_DATA_DIR="$DEV_DATA_DIR"
export ZT_LOG_DIR="$DEV_LOG_DIR"
export GADNET_TEST_MOCK_ADMIN="1"
export ZT_MON_TRAFFIC_ACCT_ENABLED=true
export GADNET_DEV_ENV_FILE="$DEV_ENV_FILE"

_stage 5 "launch uvicorn"
echo
echo "== Starting GADNET admin (WSL dev mode) =="
echo "  Admin UI:       http://127.0.0.1:7070/admin/"
echo "  OpenAPI docs:   http://127.0.0.1:7070/docs"
echo "  Captive probe:  http://127.0.0.1:7070/hotspot-detect.html"
echo
echo "  Dev mode -- keys from tests/test_secrets.py (NOT production)."
echo "  Enhanced rate limiter is BYPASSED in dev (IS_DEVELOPMENT=True);"
echo "  CSRF stays at 2000/min, auth login at 5/min."
echo "  Some Linux-only background tasks (iptables/dnsmasq/lbu) will log"
echo "  warnings; the admin UI itself renders normally."
echo "  Ctrl+C stops uvicorn."
echo

export WATCHFILES_FORCE_POLLING=true

exec python -m uvicorn api.main:app --host 0.0.0.0 --port 7070 --reload --log-level info
