#!/usr/bin/env bash
# Temporary live test of the sign-in from claude.ai, in a GitHub Codespace, fictional data only.
#   url                 print the connector URL (also the API identifier at the IdP)
#   start IDP_DOMAIN    start Postgres + the server, e.g. start my-tenant.eu.auth0.com
#   audit | pending     show the last audit rows / the open requests
#   approve|reject ID   decide a request as "demo-approver"
#   stop                stop everything and delete the database and generated passwords
# Needs no client secret: that one goes only into claude.ai.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
STATE="${MCP_LIVE_DIR:-$HOME/.mcp-live}"
PG=mcp-live-pg
PORT=8000
PY="$STATE/venv/bin/python"

public_url() {
  if [ -n "${MCP_LIVE_URL:-}" ]; then echo "$MCP_LIVE_URL"; return; fi
  : "${CODESPACE_NAME:?run this inside a GitHub Codespace}"
  echo "https://${CODESPACE_NAME}-${PORT}.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}/mcp"
}
sql() { docker exec -i "$PG" psql -v ON_ERROR_STOP=1 -qU postgres -d demo "$@"; }
load_env() { [ -f "$STATE/env" ] || { echo "not started"; exit 1; }; set -a; . "$STATE/env"; set +a; }
stop_server() {
  if [ -f "$STATE/pid" ]; then kill "$(cat "$STATE/pid")" 2>/dev/null || true; rm -f "$STATE/pid"; fi
}

case "${1:-}" in
  url) public_url ;;
  start)
    domain="${2:?usage: live_test.sh start IDP_DOMAIN}"
    domain="${domain#https://}"; domain="${domain%/}"
    [[ "$domain" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "invalid domain"; exit 1; }
    issuer="https://$domain/"; url="$(public_url)"
    mkdir -p "$STATE"
    [ -x "$PY" ] || python3 -m venv "$STATE/venv"
    "$PY" -m pip install -q -r requirements.txt
    "$PY" scripts/check_idp.py "$issuer"
    stop_server; docker rm -f "$PG" >/dev/null 2>&1 || true
    app_pw="$(openssl rand -hex 24)"; ok_pw="$(openssl rand -hex 24)"
    docker run -d --name "$PG" -e POSTGRES_PASSWORD="$(openssl rand -hex 24)" -e POSTGRES_DB=demo \
      -p 127.0.0.1:55432:5432 postgres:16 >/dev/null
    # -h: the image's first start listens on the socket only, then restarts
    for _ in $(seq 60); do
      docker exec "$PG" pg_isready -qh 127.0.0.1 -U postgres -d demo && break; sleep 1
    done
    sql < scripts/roles.sql; sql < gateway/schema.sql; sql < scripts/seed.sql
    printf "ALTER ROLE mcp_app PASSWORD '%s'; ALTER ROLE mcp_approver PASSWORD '%s';" "$app_pw" "$ok_pw" | sql
    cat > "$STATE/env" <<ENV
DATABASE_URL=postgresql://mcp_app:$app_pw@127.0.0.1:55432/demo
APPROVER_DATABASE_URL=postgresql://mcp_approver:$ok_pw@127.0.0.1:55432/demo
OAUTH_ISSUER=$issuer
OAUTH_AUDIENCE=$url
OAUTH_JWKS_URL=${issuer}.well-known/jwks.json
PUBLIC_URL=$url
ALLOWED_HOSTS=localhost
ENV
    load_env
    # the Codespaces relay sends "Host: localhost:8000" for requests to the public address
    nohup "$PY" -m uvicorn gateway.app:app --host 127.0.0.1 --port "$PORT" --no-access-log \
      > "$STATE/server.log" 2>&1 &
    echo $! > "$STATE/pid"
    for _ in $(seq 20); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.5; done
    "$PY" scripts/check_idp.py "$issuer" "http://127.0.0.1:$PORT" "$url" "localhost:$PORT"
    echo "Ready. Connector URL: $url"
    echo "Now make port $PORT public for the duration of the test." ;;
  audit) sql -c "SELECT id, actor, action, outcome FROM audit_log ORDER BY id DESC LIMIT 15" ;;
  pending) load_env; "$PY" -m gateway.approvals list ;;
  approve|reject) load_env; "$PY" -m gateway.approvals "$1" "${2:?request id}" --by demo-approver ;;
  stop)
    stop_server; docker rm -f "$PG" >/dev/null 2>&1 || true; rm -rf "$STATE"
    echo "Stopped and deleted. Set the port back to private and stop the codespace." ;;
  *) sed -n '2,8p' "$0"; exit 1 ;;
esac
