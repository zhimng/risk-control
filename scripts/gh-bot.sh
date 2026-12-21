#!/usr/bin/env bash
set -euo pipefail

# Mints a short-lived (1h) GitHub App installation token and runs `gh` or `git`
# authenticated as the bot, so PRs are authored by the bot and the repo owner
# can use GitHub's native "Approve" button.
#
# Local config (never committed to git):
#   ~/.config/gh-bot/app.pem   (chmod 600, downloaded from GitHub App settings)
#   ~/.config/gh-bot/config    (optional: APP_ID=6326343, INSTALLATION_ID=...)
#
# Usage:
#   ./scripts/gh-bot.sh --token
#   ./scripts/gh-bot.sh --whoami
#   ./scripts/gh-bot.sh issue list --state open --label bug
#   ./scripts/gh-bot.sh pr create --base main --title "..." --body "Fixes #1 ..."
#   ./scripts/gh-bot.sh git push -u origin fix/issue-1-example

CONFIG_DIR="${GH_BOT_CONFIG_DIR:-$HOME/.config/gh-bot}"
CONFIG_FILE="$CONFIG_DIR/config"
KEY_FILE="${GH_BOT_KEY_FILE:-$CONFIG_DIR/app.pem}"
APP_ID="${GH_BOT_APP_ID:-}"
INSTALLATION_ID="${GH_BOT_INSTALLATION_ID:-}"

if [[ -f "$CONFIG_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$CONFIG_FILE"
fi

APP_ID="${APP_ID:-6326343}"

if [[ ! -f "$KEY_FILE" ]]; then
    echo "error: GitHub App private key not found at $KEY_FILE" >&2
    echo "Place your downloaded .pem key at $KEY_FILE and run: chmod 600 $KEY_FILE" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_SLUG="${GH_BOT_REPO:-}"
if [[ -z "$REPO_SLUG" ]]; then
    REMOTE_URL="$(git -C "$ROOT_DIR" remote get-url origin 2>/dev/null || true)"
    if [[ "$REMOTE_URL" =~ github\.com[:/]([^/]+/[^/.]+)(\.git)?$ ]]; then
        REPO_SLUG="${BASH_REMATCH[1]}"
    else
        echo "error: could not detect GitHub owner/repo from git remote origin" >&2
        exit 1
    fi
fi

mint_token() {
    python3 - "$APP_ID" "$KEY_FILE" "$REPO_SLUG" "$INSTALLATION_ID" <<'PY'
import base64
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

app_id, key_file, repo_slug, inst_id = sys.argv[1:5]

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

now = int(time.time())
header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
payload = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
signing_input = f"{header}.{payload}".encode("ascii")

sig = subprocess.run(
    ["/usr/bin/openssl", "dgst", "-sha256", "-sign", key_file],
    input=signing_input,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=True,
).stdout
jwt_token = f"{header}.{payload}.{b64url(sig)}"

def gh_api(method: str, path: str, bearer: str):
    req = urllib.request.Request(
        f"https://api.github.com{path}",
        method=method,
        headers={
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "riskcontrol-gh-bot",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        sys.stderr.write(f"GitHub API {method} {path} failed ({exc.code}): {body}\n")
        sys.exit(1)

if not inst_id:
    inst = gh_api("GET", f"/repos/{repo_slug}/installation", jwt_token)
    inst_id = str(inst["id"])

tok = gh_api("POST", f"/app/installations/{inst_id}/access_tokens", jwt_token)
print(tok["token"])
PY
}

if [[ $# -eq 0 ]]; then
    echo "usage: $0 [--token | --whoami | git <args...> | <gh args...>]" >&2
    exit 1
fi

TOKEN="$(mint_token)"

case "$1" in
    --token)
        printf '%s\n' "$TOKEN"
        ;;
    --whoami)
        python3 - "$APP_ID" "$KEY_FILE" "$REPO_SLUG" <<'PY'
import base64, json, subprocess, sys, time, urllib.request
app_id, key_file, repo_slug = sys.argv[1:4]
b64url = lambda d: base64.urlsafe_b64encode(d).rstrip(b"=").decode("ascii")
now = int(time.time())
h = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
p = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
sig = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", key_file], input=f"{h}.{p}".encode(), stdout=subprocess.PIPE, check=True).stdout
jwt_token = f"{h}.{p}.{b64url(sig)}"
def get(path):
    req = urllib.request.Request(f"https://api.github.com{path}", headers={"Authorization": f"Bearer {jwt_token}", "Accept": "application/vnd.github+json", "User-Agent": "riskcontrol-gh-bot"})
    with urllib.request.urlopen(req, timeout=20) as r: return json.loads(r.read().decode())
app = get("/app")
inst = get(f"/repos/{repo_slug}/installation")
print(f"App: {app['name']} (slug={app['slug']}[bot], id={app['id']})")
print(f"Installation: id={inst['id']} on {repo_slug} (permissions={inst.get('permissions')})")
PY
        ;;
    git)
        shift
        ASKPASS_SCRIPT="$(mktemp /tmp/gh-bot-askpass.XXXXXX)"
        trap 'rm -f "$ASKPASS_SCRIPT"' EXIT
        cat > "$ASKPASS_SCRIPT" <<'ASKPASS'
#!/usr/bin/env sh
case "$1" in
    *Username*) printf '%s\n' "x-access-token" ;;
    *) printf '%s\n' "$GH_BOT_ASKPASS_TOKEN" ;;
esac
ASKPASS
        chmod 700 "$ASKPASS_SCRIPT"
        GH_BOT_ASKPASS_TOKEN="$TOKEN" \
        GIT_ASKPASS="$ASKPASS_SCRIPT" \
        GIT_TERMINAL_PROMPT=0 \
        git -C "$ROOT_DIR" -c credential.helper= "$@"
        ;;
    *)
        GH_BIN="$(command -v gh || echo /opt/homebrew/bin/gh)"
        GH_TOKEN="$TOKEN" "$GH_BIN" "$@"
        ;;
esac
