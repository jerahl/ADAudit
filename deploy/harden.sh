#!/usr/bin/env bash
#
# AD Audit Pro — Linux hardening & deployment script.
#
# By DEFAULT this performs only application-level hardening, which cannot lock
# you out of the box:
#   * creates a dedicated, non-login system user (adauditpro)
#   * installs the app under /opt/adauditpro owned by that user
#   * locks down file permissions (data dir 700, database 600, secrets 600)
#   * installs a sandboxed systemd unit that binds to 127.0.0.1 only
#   * generates a random ingest API key and session-relevant env
#   * bootstraps the first admin account
#
# HOST-level changes that could lock you out are OPT-IN via flags:
#   --firewall        configure ufw to allow only SSH + 80/443
#   --ssh             disable SSH root login and password authentication
#   --auto-updates    enable unattended security upgrades
#   --nginx DOMAIN    install the nginx TLS reverse-proxy vhost for DOMAIN
#
# Other flags:
#   --admin-user NAME     admin username to bootstrap (default: admin)
#   --admin-pass PASS     admin password (default: generated & printed)
#   --app-dir DIR         source directory to install from (default: repo root)
#   --dry-run             print the actions without making changes
#   -h | --help           show this help
#
# Re-running is safe: every step is idempotent.
#
set -euo pipefail

# --------------------------------------------------------------- defaults
APP_USER="adauditpro"
INSTALL_DIR="/opt/adauditpro"
ENV_DIR="/etc/adauditpro"
ENV_FILE="${ENV_DIR}/adauditpro.env"
SERVICE="adauditpro"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DO_FIREWALL=0 DO_SSH=0 DO_UPDATES=0 DO_NGINX=0 DRY_RUN=0
NGINX_DOMAIN="" ADMIN_USER="admin" ADMIN_PASS=""

log()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [[ $DRY_RUN -eq 1 ]]; then echo "    would run: $*"; else eval "$@"; fi; }

usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# --------------------------------------------------------------- arg parse
while [[ $# -gt 0 ]]; do
  case "$1" in
    --firewall) DO_FIREWALL=1 ;;
    --ssh) DO_SSH=1 ;;
    --auto-updates) DO_UPDATES=1 ;;
    --nginx) DO_NGINX=1; NGINX_DOMAIN="${2:?--nginx needs a DOMAIN}"; shift ;;
    --admin-user) ADMIN_USER="${2:?}"; shift ;;
    --admin-pass) ADMIN_PASS="${2:?}"; shift ;;
    --app-dir) SRC_DIR="${2:?}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "Run as root (sudo $0 ...)."
command -v node >/dev/null 2>&1 || die "Node.js not found. Install Node.js 18+ first."
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[[ "$NODE_MAJOR" -ge 18 ]] || die "Node.js 18+ required (found $(node -v))."

log "Source directory: ${SRC_DIR}"
log "Install target:   ${INSTALL_DIR}"
[[ $DRY_RUN -eq 1 ]] && warn "DRY RUN — no changes will be made."

# --------------------------------------------------------------- 1. user
if id "$APP_USER" >/dev/null 2>&1; then
  ok "System user '${APP_USER}' already exists."
else
  log "Creating locked, non-login system user '${APP_USER}'."
  run "useradd --system --home-dir '${INSTALL_DIR}' --shell /usr/sbin/nologin '${APP_USER}'"
fi

# --------------------------------------------------------------- 2. install
log "Installing application files to ${INSTALL_DIR}."
run "mkdir -p '${INSTALL_DIR}'"
# Copy the app but never overwrite the live database.
run "rsync -a --delete --exclude data/ --exclude node_modules/ '${SRC_DIR}/' '${INSTALL_DIR}/'"
run "mkdir -p '${INSTALL_DIR}/data'"

if [[ "$NODE_MAJOR" -lt 22 && ! -d "${INSTALL_DIR}/node_modules/better-sqlite3" ]]; then
  log "Node < 22 detected — installing better-sqlite3 SQLite driver."
  run "cd '${INSTALL_DIR}' && npm install --omit=dev --no-audit --no-fund"
fi

log "Locking down file permissions."
run "chown -R '${APP_USER}:${APP_USER}' '${INSTALL_DIR}'"
run "chmod 750 '${INSTALL_DIR}'"
run "chmod 700 '${INSTALL_DIR}/data'"
run "find '${INSTALL_DIR}/data' -maxdepth 1 -type f -exec chmod 600 {} + 2>/dev/null || true"

# --------------------------------------------------------------- 3. secrets/env
run "mkdir -p '${ENV_DIR}'"
if [[ -f "$ENV_FILE" ]]; then
  ok "Environment file ${ENV_FILE} already exists — leaving it in place."
else
  INGEST_KEY="$(node -e 'console.log(require("crypto").randomBytes(24).toString("hex"))')"
  log "Writing ${ENV_FILE} (root:${APP_USER}, mode 640) with a fresh ingest API key."
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "    would write ${ENV_FILE} with PORT, ADAUDIT_* env"
  else
    umask 077
    cat > "$ENV_FILE" <<EOF
# AD Audit Pro service environment (root:adauditpro, mode 640) — contains the ingest key.
PORT=3000
ADAUDIT_DATA_DIR=${INSTALL_DIR}/data
INGEST_KEY=${INGEST_KEY}
# Behind the bundled nginx TLS proxy: trust forwarded headers and require https.
ADAUDIT_TRUST_PROXY=1
ADAUDIT_REQUIRE_HTTPS=1
# Retention: keep this many days of raw events (0 = keep forever). Rollups used
# by dashboards are kept far longer, so historical charts survive pruning.
ADAUDIT_RETENTION_DAYS=90
ADAUDIT_ROLLUP_RETENTION_DAYS=731
# Page cache in KB (larger = more of the hot indexes stay in RAM).
ADAUDIT_CACHE_KB=131072
EOF
    chown root:"$APP_USER" "$ENV_FILE"
    chmod 640 "$ENV_FILE"
  fi
  ok "Ingest API key generated (stored in ${ENV_FILE})."
fi

# --------------------------------------------------------------- 4. systemd
log "Installing systemd unit /etc/systemd/system/${SERVICE}.service."
run "install -m 644 '${SRC_DIR}/deploy/adauditpro.service' '/etc/systemd/system/${SERVICE}.service'"
run "systemctl daemon-reload"
run "systemctl enable '${SERVICE}'"

# --------------------------------------------------------------- 5. admin bootstrap
if [[ $DRY_RUN -eq 0 ]]; then
  USER_COUNT="$(cd "$INSTALL_DIR" && sudo -u "$APP_USER" ADAUDIT_DATA_DIR="${INSTALL_DIR}/data" \
    node -e 'try{const{countUsers}=require("./server/auth");process.stdout.write(String(countUsers()))}catch(e){process.stdout.write("0")}' 2>/dev/null || echo 0)"
else
  USER_COUNT=0
fi
if [[ "${USER_COUNT:-0}" == "0" ]]; then
  GEN=0
  if [[ -z "$ADMIN_PASS" ]]; then
    ADMIN_PASS="$(node -e 'console.log(require("crypto").randomBytes(14).toString("base64url").slice(0,18))')"
    GEN=1
  fi
  log "Bootstrapping admin account '${ADMIN_USER}'."
  run "cd '${INSTALL_DIR}' && sudo -u '${APP_USER}' ADAUDIT_DATA_DIR='${INSTALL_DIR}/data' node server/useradd.js '${ADMIN_USER}' --admin --password '${ADMIN_PASS}'"
  [[ $GEN -eq 1 && $DRY_RUN -eq 0 ]] && warn "Generated admin password: ${ADMIN_PASS}  (store it now)"
else
  ok "Users already exist — skipping admin bootstrap."
fi

# --------------------------------------------------------------- 6. optional: firewall
if [[ $DO_FIREWALL -eq 1 ]]; then
  if command -v ufw >/dev/null 2>&1; then
    log "Configuring ufw: default deny inbound, allow OpenSSH + 80/443."
    run "ufw --force default deny incoming"
    run "ufw --force default allow outgoing"
    run "ufw allow OpenSSH"
    run "ufw allow 80/tcp"
    run "ufw allow 443/tcp"
    run "ufw --force enable"
    ok "Firewall configured. Note: the app port 3000 is NOT exposed — reach it via the proxy."
  else
    warn "ufw not installed; skipping firewall. Install ufw or configure your firewall manually."
  fi
fi

# --------------------------------------------------------------- 7. optional: SSH
if [[ $DO_SSH -eq 1 ]]; then
  SSHD=/etc/ssh/sshd_config.d/60-adauditpro-hardening.conf
  warn "Hardening SSH: disabling root login and password auth."
  warn "Ensure you have a working SSH KEY before disconnecting, or you may be locked out."
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "    would write ${SSHD} and restart sshd"
  else
    mkdir -p /etc/ssh/sshd_config.d
    cat > "$SSHD" <<'EOF'
# AD Audit Pro hardening
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
EOF
    if sshd -t; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; ok "SSH hardened."
    else rm -f "$SSHD"; warn "sshd config test failed — reverted SSH changes."; fi
  fi
fi

# --------------------------------------------------------------- 8. optional: auto-updates
if [[ $DO_UPDATES -eq 1 ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    log "Enabling unattended security upgrades."
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades"
    run "dpkg-reconfigure -f noninteractive unattended-upgrades || true"
    ok "Unattended upgrades enabled."
  else
    warn "apt-get not found; enable automatic security updates for your distro manually."
  fi
fi

# --------------------------------------------------------------- 9. optional: nginx
if [[ $DO_NGINX -eq 1 ]]; then
  if command -v nginx >/dev/null 2>&1; then
    VHOST="/etc/nginx/sites-available/adauditpro"
    log "Installing nginx vhost for ${NGINX_DOMAIN} at ${VHOST}."
    if [[ $DRY_RUN -eq 1 ]]; then
      echo "    would render ${VHOST} for ${NGINX_DOMAIN} and enable it"
    else
      sed "s/adaudit.example.com/${NGINX_DOMAIN}/g" "${SRC_DIR}/deploy/nginx-adauditpro.conf" > "$VHOST"
      ln -sf "$VHOST" /etc/nginx/sites-enabled/adauditpro
      if nginx -t; then systemctl reload nginx; ok "nginx configured for ${NGINX_DOMAIN}."
      else warn "nginx -t failed. Fix the certificate paths in ${VHOST}, then: nginx -t && systemctl reload nginx"; fi
    fi
    warn "Obtain a TLS certificate (e.g. certbot --nginx -d ${NGINX_DOMAIN}) if you have not already."
  else
    warn "nginx not installed; skipping. Install nginx, then copy deploy/nginx-adauditpro.conf."
  fi
fi

# --------------------------------------------------------------- start
log "Starting the service."
run "systemctl restart '${SERVICE}'"

echo
ok "Done."
echo "  Service:   systemctl status ${SERVICE}"
echo "  Logs:      journalctl -u ${SERVICE} -f"
echo "  Listening: 127.0.0.1:3000 (reach it through the reverse proxy / TLS)"
[[ $DO_NGINX -eq 1 ]] && echo "  URL:       https://${NGINX_DOMAIN}/"
echo "  Ingest key: see ${ENV_FILE} (set it in your collectors as X-Api-Key)"
