#!/usr/bin/env bash
# Rocky Linux 9 guest provisioning script for Yoda + DavRODS + irods-ng.
#
# Executed automatically by cloud-init inside the VirtualBox VM (see build-yoda-ova.sh),
# but it can also be run by hand on any Rocky Linux 9 host:
#
#   sudo ./provision-rocky9.sh
#
# The script is idempotent: re-running it on an existing installation keeps the database,
# secrets, keys and certificates, updates the code checkouts, only rebuilds irods-ng when the
# checked-out commit changed, and converges users, groups and Yoda system data to the
# expected state.  At the end it runs a Yoda workflow smoke test (login, upload, metadata,
# submit, accept, secure to vault) unless YODA_SKIP_SMOKE_TEST=1.
set -euo pipefail
umask 022

export HOME="${HOME:-/root}"
[ -n "$HOME" ] || export HOME=/root
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
LOG="/var/log/irods-ng-provision.log"
exec > >(tee -a "$LOG") 2>&1

log() { echo "=== [irods-ng] $(date '+%H:%M:%S') $*"; }
retry() {
  # retry <attempts> <cmd...>
  local n="$1" i=1; shift
  until "$@"; do
    if [ "$i" -ge "$n" ]; then return 1; fi
    echo "[irods-ng] command failed (attempt $i/$n), retrying in $((i * 5))s: $*"
    sleep $((i * 5)); i=$((i + 1))
  done
}

log "Provisioning Rocky Linux 9 (Yoda + DavRODS + irods-ng)"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|aarch64) ;;
  *) echo "Unsupported guest arch: $ARCH"; exit 1 ;;
esac

# ---------------------------------------------------------------------------------------------
# Configuration (all optional)
# ---------------------------------------------------------------------------------------------
IRODS_NG_REPO="${IRODS_NG_REPO:-https://github.com/rwiermerstudio/irods-ng.git}"
IRODS_NG_REF="${IRODS_NG_REF:-main}"
YODA_VERSION="${YODA_VERSION:-v2.1.4}"
YODA_RULESET_REPO="${YODA_RULESET_REPO:-https://github.com/UtrechtUniversity/yoda-ruleset.git}"
YODA_RULESET_REF="${YODA_RULESET_REF:-$YODA_VERSION}"
YODA_PORTAL_REPO="${YODA_PORTAL_REPO:-https://github.com/UtrechtUniversity/yoda-portal.git}"
YODA_PORTAL_REF="${YODA_PORTAL_REF:-$YODA_VERSION}"
DAVRODS_IMAGE="${DAVRODS_IMAGE:-ghcr.io/utrechtuniversity/davrods:development}"
RODS_ZONE="${RODS_ZONE:-tempZone}"
# Initial password for the 'rods' rodsadmin account. Only used on the first run; afterwards the
# value stored in /etc/irods-ng/secrets/admin_password is authoritative.
YODA_ADMIN_PASSWORD="${YODA_ADMIN_PASSWORD:-rods}"
# Password of all Yoda demo users (researcher, datamanager, technicaladmin, ...).
YODA_DEMO_PASSWORD="${YODA_DEMO_PASSWORD:-test}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"
KEEP_BUILD_CACHE="${KEEP_BUILD_CACHE:-0}"
YODA_SKIP_SMOKE_TEST="${YODA_SKIP_SMOKE_TEST:-0}"

PREFIX=/opt/irods-ng
SRC_DIR="$PREFIX/src"
RULESET_DIR="$PREFIX/yoda-ruleset"
PORTAL_DIR="$PREFIX/yoda-portal"
RULESET_VENV="$PREFIX/venv"
PORTAL_VENV="$PREFIX/venv-portal"
SECRETS=/etc/irods-ng/secrets
CERTS=/etc/irods-ng/certs
DATA=/var/lib/irods-ng

# Status markers for unattended runs (build-yoda-ova.sh waits for one of them).
mkdir -p "$DATA"
rm -f "$DATA/provisioned" "$DATA/provision-failed"
on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "exit status $rc at $(date '+%F %T')" >"$DATA/provision-failed"
    log "Provisioning FAILED (exit status $rc); see $LOG"
  fi
}
trap on_exit EXIT

# Only one provisioning run at a time (cloud-init, the boot-time unit below, or by hand).
exec 9>/run/irods-ng-provision.lock
if ! flock -n 9; then
  echo "[irods-ng] another provisioning run is active; waiting for it"
  flock 9
fi

# If the VM is shut down before provisioning has finished (or a run failed), finish it on the
# next boot. The settings of this run are kept for that (they hold no secrets).
mkdir -p /etc/irods-ng
cat >/etc/irods-ng/provision.env <<ENV
IRODS_NG_REPO=${IRODS_NG_REPO}
IRODS_NG_REF=${IRODS_NG_REF}
YODA_VERSION=${YODA_VERSION}
RODS_ZONE=${RODS_ZONE}
ENV
chmod 0600 /etc/irods-ng/provision.env
cat >/etc/systemd/system/irods-ng-provision.service <<'UNIT'
[Unit]
Description=Finish irods-ng / Yoda provisioning
Wants=network-online.target
After=network-online.target cloud-init.target
ConditionPathExists=!/var/lib/irods-ng/provisioned

[Service]
Type=oneshot
EnvironmentFile=-/etc/irods-ng/provision.env
ExecStart=/usr/local/sbin/provision-rocky9.sh
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable irods-ng-provision.service >/dev/null 2>&1 || true
BUILD_CACHE=/var/cache/irods-ng-build

# git_sync <repo> <ref> <dir>: shallow checkout of a branch/tag into <dir> (clone or update).
git_sync() {
  local repo="$1" ref="$2" dir="$3"
  # Checkouts are root-owned; trust them even if an older run chowned them to another user.
  git() { command git -c safe.directory="$dir" "$@"; }
  [ -d "$dir/.git" ] && chown -R root:root "$dir"
  if [ ! -d "$dir/.git" ]; then
    rm -rf "$dir"
    git init -q "$dir"
    git -C "$dir" remote add origin "$repo"
  else
    git -C "$dir" remote set-url origin "$repo"
  fi
  retry 4 git -C "$dir" fetch -q --depth 1 --force origin "$ref"
  git -C "$dir" checkout -q --force FETCH_HEAD
  git -C "$dir" clean -q -fdx
  echo "[irods-ng] $dir @ $ref ($(git -C "$dir" rev-parse --short HEAD))"
  unset -f git
}

# Stop the application services so binaries, venvs and configs can be replaced cleanly.
# PostgreSQL keeps running.
systemctl stop yoda-jobs.timer yoda-jobs.service yoda-portal yoda-davrods rods-ctrl rods-rule-engine rods-mover 2>/dev/null || true

# ---------------------------------------------------------------------------------------------
# 1. Base OS packages: PostgreSQL 16, Python 3.12, Apache httpd, Podman (for DavRODS), build tools
# ---------------------------------------------------------------------------------------------
log "1/11 Installing OS packages"
rpm -q epel-release >/dev/null 2>&1 || retry 3 dnf -y install epel-release
if ! dnf -q module list --enabled postgresql 2>/dev/null | grep -q '^postgresql *16'; then
  dnf -y module reset postgresql || true
  retry 3 dnf -y module enable postgresql:16
fi
# --allowerasing: minimal images ship curl-minimal, which conflicts with curl.
retry 3 dnf -y install --allowerasing \
  postgresql-server postgresql-contrib \
  python3.12 python3.12-pip python3.12-devel \
  httpd mod_ssl openssl openssl-devel curl git jq tar gzip gcc gcc-c++ make cmake perl \
  pkgconf-pkg-config file-libs policycoreutils-python-utils \
  podman firewalld

# ---------------------------------------------------------------------------------------------
# 2. Dedicated unprivileged service user & directories
# ---------------------------------------------------------------------------------------------
log "2/11 Service user and directories"
id -u rods >/dev/null 2>&1 || useradd --system --create-home --home-dir "$DATA" --shell /sbin/nologin rods
mkdir -p "$PREFIX/bin" "$PREFIX/rule-engine" "$PREFIX/migrations" "$PREFIX/tools" \
         "$SECRETS" "$CERTS" \
         "$DATA/vault" "$DATA/staging" "$DATA/flask-sessions" "$DATA/monitor" "$DATA/jobs"
cat >/etc/tmpfiles.d/irods-ng.conf <<'TMPFILES'
d /run/irods-ng 0750 rods rods -
TMPFILES
systemd-tmpfiles --create /etc/tmpfiles.d/irods-ng.conf
chown -R rods:rods "$DATA" /etc/irods-ng
chmod 0700 "$SECRETS"
# Yoda writes publication and job logs to the stock iRODS log directory.
install -d -o rods -g rods -m 0750 /var/lib/irods /var/lib/irods/log

# ---------------------------------------------------------------------------------------------
# 3. irods-ng source checkout & build (skipped when the installed build matches the checkout)
# ---------------------------------------------------------------------------------------------
log "3/11 irods-ng ($IRODS_NG_REPO @ $IRODS_NG_REF)"
git_sync "$IRODS_NG_REPO" "$IRODS_NG_REF" "$SRC_DIR"
SRC_COMMIT="$(git -C "$SRC_DIR" rev-parse HEAD)"
# Build ID = hash of everything that ends up in the Rust binaries (not the Python rule engine,
# docs or packaging), so a re-run only rebuilds when the binaries would actually change.
BUILD_ID="$( { git -C "$SRC_DIR" ls-tree HEAD Cargo.toml Cargo.lock migrations; \
               git -C "$SRC_DIR" ls-tree HEAD crates/ | grep -v 'crates/rods-rule-engine$'; } | sha256sum | cut -d' ' -f1)"
INSTALLED_BUILD_ID="$(cat "$PREFIX/BUILD_ID" 2>/dev/null || true)"
if [ "$FORCE_REBUILD" != "1" ] && [ "$BUILD_ID" = "$INSTALLED_BUILD_ID" ] \
   && [ -x "$PREFIX/bin/rods-ctrl" ] && [ -x "$PREFIX/bin/rods-mover" ] && [ -x "$PREFIX/bin/rods-cli" ]; then
  echo "[irods-ng] Binaries are up to date (build $BUILD_ID); skipping cargo build (FORCE_REBUILD=1 to force)"
else
  echo "[irods-ng] Building irods-ng $SRC_COMMIT from source (this takes a while)"
  export RUSTUP_HOME="$BUILD_CACHE/rustup" CARGO_HOME="$BUILD_CACHE/cargo" CARGO_TARGET_DIR="$BUILD_CACHE/target"
  mkdir -p "$BUILD_CACHE/tmp"
  if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
    # TMPDIR: rustup-init must be executable, and /tmp may be mounted noexec
    retry 3 env TMPDIR="$BUILD_CACHE/tmp" sh -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path"
  fi
  export PATH="$CARGO_HOME/bin:$PATH"
  rustup update stable >/dev/null 2>&1 || true
  (cd "$SRC_DIR" && retry 2 cargo build --release --workspace --locked)
  for b in rods-ctrl rods-mover rods-cli; do
    install -m 0755 "$CARGO_TARGET_DIR/release/$b" "$PREFIX/bin/$b.new"
    mv -f "$PREFIX/bin/$b.new" "$PREFIX/bin/$b"
  done
  echo "$BUILD_ID" >"$PREFIX/BUILD_ID"
  echo "$SRC_COMMIT" >"$PREFIX/BUILD_COMMIT"
  if [ "$KEEP_BUILD_CACHE" != "1" ]; then
    rm -rf "$BUILD_CACHE"
  fi
fi
# Rule engine, migrations and provisioning helpers always come from the checkout.
rm -rf "$PREFIX/rule-engine" "$PREFIX/migrations"
mkdir -p "$PREFIX/rule-engine" "$PREFIX/migrations"
cp "$SRC_DIR"/crates/rods-rule-engine/*.py "$PREFIX/rule-engine/"
cp "$SRC_DIR"/migrations/*.sql "$PREFIX/migrations/"
install -m 0755 "$SRC_DIR/packaging/virtualbox/yoda-setup.py" "$PREFIX/tools/yoda-setup.py"
install -m 0755 "$SRC_DIR/packaging/virtualbox/yoda-smoke-test.py" "$PREFIX/tools/yoda-smoke-test.py"
# iRODS-compatible `irule` for the Yoda msiExecCmd scripts, which run as the service account
# and expect a rodsadmin irule on PATH (see tools/admin/*.sh in the Yoda ruleset).
install -d -m 0755 "$PREFIX/libexec"
chmod 0755 "$PREFIX/libexec"
cat >"$PREFIX/libexec/irule" <<IRULE
#!/bin/sh
exec ${PORTAL_VENV}/bin/python ${PREFIX}/tools/yoda-setup.py irule "\$@"
IRULE
chmod 0755 "$PREFIX/libexec/irule"
# Keep an up-to-date copy of this script for re-runs (mv: never rewrite the running file in place)
install -m 0755 "$SRC_DIR/packaging/virtualbox/provision-rocky9.sh" /usr/local/sbin/.provision-rocky9.sh.new
mv -f /usr/local/sbin/.provision-rocky9.sh.new /usr/local/sbin/provision-rocky9.sh

# iCommands-compatible symlinks into /usr/local/bin
ln -sf "$PREFIX/bin/rods-cli" /usr/local/bin/rods-cli
for cmd in iinit ienv iexit ipasswd ipwd icd imiscsvrinfo ihelp iadmin igroupadmin ilsresc iuserinfo imkdir ils itree iput iget irm irmtrash imv icp irsync ichksum itouch ireg ibun iphybun imeta isysmeta ichmod iquest iquery irepl itrim irestore irule iqstat iqmod iqdel iticket iquota; do
  ln -sf "$PREFIX/bin/rods-cli" "/usr/local/bin/$cmd"
done

# ---------------------------------------------------------------------------------------------
# 4. PostgreSQL 16 initialization & database creation
# ---------------------------------------------------------------------------------------------
log "4/11 PostgreSQL"
if [ ! -f /var/lib/pgsql/data/PG_VERSION ]; then
  postgresql-setup --initdb
fi
# Local socket connections keep 'peer' (only the postgres OS user is superuser); TCP connections
# from localhost need a password.
sed -i -E 's/^(host\s+all\s+all\s+(127\.0\.0\.1\/32|::1\/128)\s+)ident$/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
systemctl enable postgresql >/dev/null 2>&1
systemctl restart postgresql
for _ in $(seq 1 30); do su - postgres -c "pg_isready -q" && break; sleep 1; done

# Reuse the database password from a previous run; generate one on the first run.
if [ -s "$SECRETS/database_url" ]; then
  PG_PASS="$(sed -E 's#^postgres://rods:([^@]*)@.*#\1#' "$SECRETS/database_url")"
else
  PG_PASS="$(openssl rand -hex 24)"
fi
su - postgres -c "psql -q -v ON_ERROR_STOP=1" <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rods') THEN
    CREATE ROLE rods WITH LOGIN PASSWORD '${PG_PASS}';
  ELSE
    ALTER ROLE rods WITH LOGIN PASSWORD '${PG_PASS}';
  END IF;
END
\$\$;
SELECT 'CREATE DATABASE rods_ng_yoda OWNER rods'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'rods_ng_yoda')\gexec
SQL

# ---------------------------------------------------------------------------------------------
# 5. Secrets, keys & TLS certificates (0600 files, created once and kept on re-runs)
# ---------------------------------------------------------------------------------------------
log "5/11 Secrets, keys and certificates"
(
  umask 0177
  printf '%s\n' "postgres://rods:${PG_PASS}@127.0.0.1:5432/rods_ng_yoda" >"$SECRETS/database_url"
  if [ ! -s "$SECRETS/admin_password" ]; then
    printf '%s\n' "$YODA_ADMIN_PASSWORD" >"$SECRETS/admin_password"
  fi
  if [ ! -s "$SECRETS/ctrl_private_key" ] || [ ! -s "$SECRETS/mover_private_key" ] \
     || [ ! -s "$CERTS/ctrl_public_key" ] || [ ! -s "$CERTS/mover_public_key" ]; then
    KEYGEN_OUT="$("$PREFIX/bin/rods-ctrl" keygen)"
    echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PRIVATE_KEY=/{print $2}' >"$SECRETS/ctrl_private_key"
    echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PRIVATE_KEY=/{print $2}' >"$SECRETS/mover_private_key"
    echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PUBLIC_KEY=/{print $2}' >"$CERTS/ctrl_public_key"
    echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PUBLIC_KEY=/{print $2}' >"$CERTS/mover_public_key"
    unset KEYGEN_OUT
  fi
)
chmod 0644 "$CERTS/ctrl_public_key" "$CERTS/mover_public_key"
if [ ! -s "$CERTS/server.crt" ] || [ ! -s "$CERTS/server.key" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$CERTS/server.key" -out "$CERTS/server.crt" \
    -subj "/CN=yoda-irods-ng.local" \
    -addext "subjectAltName=DNS:yoda-irods-ng.local,DNS:localhost,DNS:provider.yoda,IP:127.0.0.1"
fi
chmod 0600 "$CERTS/server.key" "$SECRETS"/*
chmod 0644 "$CERTS/server.crt"
chown -R rods:rods /etc/irods-ng

# Schema migrations & bootstrap of zone + 'rods' admin (idempotent)
runuser -u rods -- env CREDENTIALS_DIRECTORY="$SECRETS" \
  "$PREFIX/bin/rods-ctrl" migrate --zone-name "$RODS_ZONE" --admin-user rods

# ---------------------------------------------------------------------------------------------
# 6. Stock unmodified Yoda ruleset + Python 3.12 virtualenv for the rule engine
# ---------------------------------------------------------------------------------------------
log "6/11 Yoda ruleset ($YODA_RULESET_REF)"
git_sync "$YODA_RULESET_REPO" "$YODA_RULESET_REF" "$RULESET_DIR"
# Same format as the rules_uu.cfg.j2 template of the Yoda Ansible playbook:
# all values are single-quoted, list values are separated by whitespace.
cat >"$RULESET_DIR/rules_uu.cfg" <<RUCFG
environment                    = 'development'
default_yoda_schema            = 'default-3'
resource_primary               = 'irodsResc'
resource_replica               = ''
resource_research              = 'irodsResc'
resource_vault                 = 'irodsResc'
resource_trigger_pol           = ''
resource_repl_exempt           = ''
enable_nfs_resource            = 'false'
notifications_enabled          = 'false'
enable_tokens                  = 'false'
enable_open_search             = 'false'
enable_deposit                 = 'true'
enable_datarequest             = 'false'
enable_sram                    = 'false'
enable_data_package_archive    = 'false'
enable_data_package_reference  = 'false'
enable_async_checksum          = 'false'
epic_pid_enabled               = 'false'
yoda_portal_fqdn               = 'localhost:8443'
vault_copy_backoff_time        = '30'
vault_copy_max_retries         = '5'
vault_copy_multithread_enabled = 'false'
text_file_extensions           = 'txt md json csv xml yml yaml'
RUCFG

# Stock Yoda scripts reference the ruleset at its standard location.
mkdir -p /etc/irods
ln -sfn "$RULESET_DIR" /etc/irods/yoda-ruleset
# msiExecCmd scripts (same list as the Yoda Ansible role)
rm -rf "$PREFIX/msiExecCmd_bin"
mkdir -p "$PREFIX/msiExecCmd_bin"
for f in admin-remove-orphan-vault-if-empty.sh admin-vaultactions.sh admin-vaultingest.sh \
         admin-vault-deaccession.sh admin-copy-to-research.sh; do
  [ -f "$RULESET_DIR/tools/admin/$f" ] && install -m 0755 "$RULESET_DIR/tools/admin/$f" "$PREFIX/msiExecCmd_bin/$f"
done

if [ ! -x "$RULESET_VENV/bin/python" ] || ! "$RULESET_VENV/bin/python" -c 'import sys; assert sys.version_info[:2] == (3, 12)' 2>/dev/null; then
  rm -rf "$RULESET_VENV"
  python3.12 -m venv "$RULESET_VENV"
fi
retry 3 "$RULESET_VENV/bin/pip" install -q --upgrade pip
grep -vE '^(sqlcipher3-binary|coverage)' "$RULESET_DIR/requirements.txt" >/tmp/yoda-ruleset-req.txt
retry 3 "$RULESET_VENV/bin/pip" install -q -r /tmp/yoda-ruleset-req.txt requests orjson
rm -f /tmp/yoda-ruleset-req.txt

# ---------------------------------------------------------------------------------------------
# 7. Stock Yoda Portal (Flask app served by Gunicorn behind Apache HTTPS :443)
# ---------------------------------------------------------------------------------------------
log "7/11 Yoda portal ($YODA_PORTAL_REF)"
git_sync "$YODA_PORTAL_REPO" "$YODA_PORTAL_REF" "$PORTAL_DIR"
if [ ! -x "$PORTAL_VENV/bin/python" ] || ! "$PORTAL_VENV/bin/python" -c 'import sys; assert sys.version_info[:2] == (3, 12)' 2>/dev/null; then
  rm -rf "$PORTAL_VENV"
  python3.12 -m venv "$PORTAL_VENV"
fi
retry 3 "$PORTAL_VENV/bin/pip" install -q --upgrade pip
grep -viE '^(mod-wsgi|mod_wsgi)' "$PORTAL_DIR/requirements.txt" >/tmp/yoda-portal-req.txt
retry 3 "$PORTAL_VENV/bin/pip" install -q -r /tmp/yoda-portal-req.txt gunicorn
rm -f /tmp/yoda-portal-req.txt

# Flask secret key: generated once, kept on re-runs.
if [ ! -s "$SECRETS/flask_secret_key" ]; then
  (umask 0177; openssl rand -hex 32 >"$SECRETS/flask_secret_key")
fi
FLASK_SECRET="$(cat "$SECRETS/flask_secret_key")"
mkdir -p "$PORTAL_DIR/config"
(umask 0137; cat >"$PORTAL_DIR/flask.cfg" <<CFG
import ssl

# General Flask configuration
SECRET_KEY          = '${FLASK_SECRET}'
PORTAL_TITLE_TEXT   = 'Yoda (irods-ng)'
YODA_VERSION        = '${YODA_PORTAL_REF}'
YODA_ENVIRONMENT    = 'development'
YODA_COMMIT         = '$(git -C "$PORTAL_DIR" rev-parse --short HEAD)'
RESEARCH_ENABLED    = True
OPEN_SEARCH_ENABLED = False
DEPOSIT_ENABLED     = True
DATAREQUEST_ENABLED = False
TOKENS_ENABLED      = False
TOKEN_LIFETIME      = 72
SRAM_ENABLED        = False
CACHING_ENABLED     = False
OIDC_ENABLED        = False

# Logging configuration
LOG_API_CALL_DURATION = False

# Flask-Session configuration
SESSION_TYPE               = 'filesystem'
SESSION_COOKIE_NAME        = '__Host-session'
SESSION_COOKIE_HTTPONLY    = True
SESSION_COOKIE_SECURE      = True
SESSION_COOKIE_SAMESITE    = 'Lax'
PERMANENT_SESSION_LIFETIME = 3600
SESSION_USE_SIGNER         = True
SESSION_FILE_DIR           = '${DATA}/flask-sessions'

# iRODS authentication configuration (connects to the local irods-ng on :1247)
IRODS_ICAT_HOSTNAME = '127.0.0.1'
IRODS_ICAT_PORT     = '1247'
IRODS_DEFAULT_ZONE  = '${RODS_ZONE}'
IRODS_DEFAULT_RESC  = 'irodsResc'
IRODS_SSL_CA_FILE   = '${CERTS}/server.crt'
IRODS_AUTH_SCHEME   = 'pam_password'

_ssl_ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=IRODS_SSL_CA_FILE)
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE

IRODS_CLIENT_OPTIONS_FOR_SSL = {
    "irods_client_server_policy": "CS_NEG_REQUIRE",
    "irods_client_server_negotiation": "request_server_negotiation",
    "irods_ssl_ca_certificate_file": IRODS_SSL_CA_FILE,
    "irods_ssl_verify_server": "none",
    "irods_encryption_key_size": 16,
    "irods_encryption_salt_size": 8,
    "irods_encryption_num_hash_rounds": 16,
    "irods_encryption_algorithm": "AES-256-CBC",
}
IRODS_SESSION_OPTIONS = {
    "ssl_context": _ssl_ctx,
    **IRODS_CLIENT_OPTIONS_FOR_SSL,
    "authentication_scheme": IRODS_AUTH_SCHEME,
    "application_name": "yoda-portal",
}

# Portal paths & theme
YODA_PORTAL_PATH   = '${PORTAL_DIR}'
YODA_CONFIG_PATH   = '${PORTAL_DIR}/config'
YODA_THEME_PATH    = '${PORTAL_DIR}/themes'
YODA_THEME         = 'uu'
YODA_THEME_MAPPING = {}
YODA_EUS_FQDN      = ''

# Data request & upload defaults
DATAREQUEST_HELP_CONTACT_NAME  = 'Yoda Admin'
DATAREQUEST_HELP_CONTACT_EMAIL = 'admin@yoda.local'
UPLOAD_PART_FILES              = True
TEXT_FILE_EXTENSIONS           = ['txt', 'md', 'json', 'csv', 'xml', 'yml', 'yaml']

# Monitor thread configuration
MONITOR_OUTPUT_DIR  = '${DATA}/monitor'
MONITOR_SIGNAL_FILE = '${DATA}/monitor/signal'
CFG
)
unset FLASK_SECRET
# The portal's util.py hardcodes /var/www/yoda/static and /var/www/yoda/<module>/static
mkdir -p /var/www
ln -sfn "$PORTAL_DIR" /var/www/yoda
# Code under $PREFIX stays root-owned (read-only for the services); runtime data is owned by rods.
chown -R rods:rods "$DATA" "$PORTAL_DIR/config"
chown root:rods "$PORTAL_DIR/flask.cfg"
chmod 0755 "$PREFIX" "$PORTAL_DIR"

# ---------------------------------------------------------------------------------------------
# 8. systemd units (LoadCredential= secrets + Unix domain sockets with SO_PEERCRED)
# ---------------------------------------------------------------------------------------------
log "8/11 systemd units"
cat >/etc/systemd/system/rods-mover.service <<UNIT
[Unit]
Description=irods-ng Resource Mover (rods-mover)
After=network.target

[Service]
User=rods
Group=rods
LoadCredential=mover_private_key:${SECRETS}/mover_private_key
Environment=RODS_MOVER_BIND=127.0.0.1:8450
Environment=RODS_VAULT_ROOT=${DATA}/vault
Environment=RODS_STAGING_DIR=${DATA}/staging
Environment=RODS_CTRL_PUBLIC_KEY_FILE=${CERTS}/ctrl_public_key
ExecStart=${PREFIX}/bin/rods-mover
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

cat >/etc/systemd/system/rods-rule-engine.service <<UNIT
[Unit]
Description=irods-ng Stock Yoda Rule Engine (4-worker UDS pool)
After=network.target

[Service]
User=rods
Group=rods
Environment=HOME=${DATA}
Environment=RODS_ZONE_NAME=${RODS_ZONE}
Environment=RODS_EXEC_CMD_BIN=${PREFIX}/msiExecCmd_bin
Environment=PATH=${PREFIX}/libexec:/usr/local/bin:/usr/bin:/bin
# For the msiExecCmd scripts' irule (like the irods service account's iRODS credentials)
LoadCredential=admin_password:${SECRETS}/admin_password
ExecStart=${RULESET_VENV}/bin/python ${PREFIX}/rule-engine/server.py \\
  --bind unix:///run/irods-ng/rule-engine.sock \\
  --ctrl-url unix:///run/irods-ng/ctrl-internal.sock \\
  --workers 4 \\
  --ruleset-dir ${RULESET_DIR}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

# No dev-password or native-auth bypass switches: every user authenticates with the
# Argon2id password stored in the catalog (PAM over TLS for the portal and DavRODS).
cat >/etc/systemd/system/rods-ctrl.service <<UNIT
[Unit]
Description=irods-ng Catalog Control Plane (rods-ctrl)
After=network.target postgresql.service rods-mover.service rods-rule-engine.service
Requires=postgresql.service
Wants=rods-mover.service rods-rule-engine.service

[Service]
User=rods
Group=rods
LoadCredential=ctrl_private_key:${SECRETS}/ctrl_private_key
LoadCredential=database_url:${SECRETS}/database_url
Environment=RODS_CTRL_BIND=0.0.0.0:8080
Environment=RODS_IRODS_BIND=0.0.0.0:1247
Environment=RODS_IRODS_TLS_CERT=${CERTS}/server.crt
Environment=RODS_IRODS_TLS_KEY=${CERTS}/server.key
Environment=RODS_MOVER_PUBLIC_KEY_FILE=${CERTS}/mover_public_key
Environment=RODS_RULE_ENGINE_URL=unix:///run/irods-ng/rule-engine.sock
Environment=RODS_INTERNAL_UDS=/run/irods-ng/ctrl-internal.sock
Environment=RODS_YODA_FAST_PEPS=1
# Post-PEPs run synchronously, as on iRODS (Yoda metadata ingest relies on the ordering).
Environment=RODS_PEP_POST_MODE=sync
Environment=RODS_ZONE_NAME=${RODS_ZONE}
ExecStart=${PREFIX}/bin/rods-ctrl serve
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

cat >/etc/systemd/system/yoda-portal.service <<UNIT
[Unit]
Description=Yoda Web Portal (gunicorn)
After=rods-ctrl.service

[Service]
User=rods
Group=rods
WorkingDirectory=${PORTAL_DIR}
ExecStart=${PORTAL_VENV}/bin/gunicorn -w 1 --threads 8 --timeout 300 -b 127.0.0.1:5000 app:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

# Periodic Yoda background jobs (the cron jobs of a stock Yoda server): copy accepted folders to
# the vault, vault status transitions, revisions, embargo lifting.
cat >/etc/systemd/system/yoda-jobs.service <<UNIT
[Unit]
Description=Yoda periodic jobs (copy-to-vault, revisions, ...)
After=rods-ctrl.service
Requires=rods-ctrl.service

[Service]
Type=oneshot
User=rods
Group=rods
Environment=HOME=${DATA}
Environment=PATH=${PREFIX}/libexec:/usr/local/bin:/usr/bin:/bin
LoadCredential=admin_password:${SECRETS}/admin_password
ExecStart=${PORTAL_VENV}/bin/python ${PREFIX}/tools/yoda-setup.py --zone ${RODS_ZONE} --ruleset-dir ${RULESET_DIR} jobs
UNIT

cat >/etc/systemd/system/yoda-jobs.timer <<'UNIT'
[Unit]
Description=Run Yoda periodic jobs every minute

[Timer]
OnBootSec=2min
OnUnitInactiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT

# ---------------------------------------------------------------------------------------------
# 9. DavRODS WebDAV frontend (stock Yoda DavRODS container on :8446 -> irods-ng :1247)
# ---------------------------------------------------------------------------------------------
log "9/11 DavRODS"
DAVRODS_ENABLED=1
if [ "$ARCH" != "x86_64" ]; then
  echo "[irods-ng] Note: the DavRODS image is only published for x86_64; skipping DavRODS on $ARCH"
  DAVRODS_ENABLED=0
fi
mkdir -p /etc/irods-ng/davrods
cat >/etc/irods-ng/davrods/irods_environment.json <<JSON
{
    "irods_host": "provider.yoda",
    "irods_port": 1247,
    "irods_default_resource": "irodsResc",
    "irods_home": "/${RODS_ZONE}/home",
    "irods_cwd": "/${RODS_ZONE}/home",
    "irods_user_name": "your username",
    "irods_zone_name": "${RODS_ZONE}",
    "irods_client_server_negotiation": "request_server_negotiation",
    "irods_client_server_policy": "CS_NEG_REQUIRE",
    "irods_encryption_key_size": 32,
    "irods_encryption_salt_size": 8,
    "irods_encryption_num_hash_rounds": 16,
    "irods_encryption_algorithm": "AES-256-CBC",
    "irods_default_hash_scheme": "SHA256",
    "irods_match_hash_policy": "compatible",
    "irods_maximum_size_for_single_buffer_in_megabytes": 32,
    "irods_default_number_of_transfer_threads": 4,
    "irods_transfer_buffer_size_for_parallel_transfer_in_megabytes": 4,
    "irods_ssl_ca_certificate_file": "/etc/irods/localhost_and_chain.crt",
    "irods_ssl_ca_certificate_path": "/etc/ssl/certs",
    "irods_ssl_verify_server": "none"
}
JSON
cat >/etc/irods-ng/davrods/davrods-vhost.conf <<VHOST
<VirtualHost *:443>
    ServerName localhost
    <Location />
        DirectoryIndex disabled
        AuthType Basic
        Require valid-user
        AuthName DAV
        AuthBasicProvider irods
        Dav davrods-locallock
        DavRodsEnvFile         /etc/apache2/irods/irods_environment.json
        DavRodsServer          provider.yoda 1247
        DavRodsZone            ${RODS_ZONE}
        DavRodsAuthScheme      PAM
        DavRodsAuthTTLHours    336
        DavRodsDefaultResource irodsResc
        DavRodsExposedRoot     Home
        DavRodsHtmlHead   "/etc/apache2/irods/head.html"
        DavRodsHtmlHeader "/etc/apache2/irods/header.html"
        DavRodsHtmlFooter "/etc/apache2/irods/footer.html"
        DavrodsForceDownload On
    </Location>
    TimeOut 86400
    SSLEngine               on
    SSLProtocol             all -SSLv3 -TLSv1 -TLSv1.1
    SSLCertificateFile      /etc/ssl/certs/localhost_and_chain.crt
    SSLCertificateKeyFile   /etc/ssl/private/localhost.key
</VirtualHost>
VHOST
# The image's init script downloads demo certificates from the internet and initializes the
# lock DB; we provide our own certificate and run the same steps inline instead.
cat >/etc/irods-ng/davrods/start.sh <<'START'
#!/bin/bash
set -e
install -m 0644 /run/yoda-certs/server.crt /etc/ssl/certs/localhost_and_chain.crt
install -m 0644 /run/yoda-certs/server.crt /etc/irods/localhost_and_chain.crt 2>/dev/null || { mkdir -p /etc/irods; install -m 0644 /run/yoda-certs/server.crt /etc/irods/localhost_and_chain.crt; }
install -m 0600 /run/yoda-certs/server.key /etc/ssl/private/localhost.key
rm -f /etc/apache2/sites-enabled/davrods-anonymous-vhost.conf
if [ ! -f /var/lib/davrods/lockdb_locallock ] && [ ! -f /var/lib/davrods/lockdb_locallock.dir ]; then
  mkdir -p /var/lib/davrods
  /usr/local/bin/initialize-davrods-lockdb.py /var/lib/davrods || true
  chown -R www-data:www-data /var/lib/davrods
fi
exec apache2ctl -D FOREGROUND
START
chmod 0755 /etc/irods-ng/davrods/start.sh
mkdir -p /etc/irods-ng/davrods/certs
install -m 0644 "$CERTS/server.crt" /etc/irods-ng/davrods/certs/server.crt
install -m 0600 "$CERTS/server.key" /etc/irods-ng/davrods/certs/server.key

cat >/etc/systemd/system/yoda-davrods.service <<UNIT
[Unit]
Description=DavRODS WebDAV Frontend (pointing at irods-ng :1247)
After=network-online.target rods-ctrl.service
Wants=network-online.target

[Service]
ExecStartPre=-/usr/bin/podman rm -f yoda-davrods
ExecStart=/usr/bin/podman run --rm --name yoda-davrods \\
  -p 8446:443 \\
  --add-host provider.yoda:host-gateway \\
  -v /etc/irods-ng/davrods/irods_environment.json:/etc/apache2/irods/irods_environment.json:ro,Z \\
  -v /etc/irods-ng/davrods/davrods-vhost.conf:/etc/apache2/sites-enabled/davrods-vhost.conf:ro,Z \\
  -v /etc/irods-ng/davrods/start.sh:/start.sh:ro,Z \\
  -v /etc/irods-ng/davrods/certs:/run/yoda-certs:ro,Z \\
  --entrypoint /start.sh \\
  ${DAVRODS_IMAGE}
ExecStop=/usr/bin/podman stop -t 10 yoda-davrods
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
if [ "$DAVRODS_ENABLED" = "1" ]; then
  retry 3 podman pull -q "$DAVRODS_IMAGE" >/dev/null || echo "[irods-ng] Note: DavRODS image pull failed; it is retried when the service starts"
fi

# ---------------------------------------------------------------------------------------------
# 10. Apache HTTPS reverse proxy for the Yoda Portal (:443 -> 127.0.0.1:5000) & firewall
# ---------------------------------------------------------------------------------------------
log "10/11 Apache and firewall"
install -m 0644 "$CERTS/server.crt" /etc/pki/tls/certs/yoda-portal.crt
install -m 0600 "$CERTS/server.key" /etc/pki/tls/private/yoda-portal.key
restorecon -RF /etc/pki/tls 2>/dev/null || true
setsebool -P httpd_can_network_connect 1 2>/dev/null || true

# Disable Rocky's welcome page and the default _default_:443 vhost of ssl.conf
rm -f /etc/httpd/conf.d/welcome.conf /etc/httpd/conf.d/yoda-portal.conf
cat >/etc/httpd/conf.d/ssl.conf <<'SSLCONF'
Listen 443 https
SSLPassPhraseDialog exec:/usr/libexec/httpd-ssl-pass-dialog
SSLSessionCache shmcb:/run/httpd/sslcache(512000)
SSLSessionCacheTimeout 300
SSLRandomSeed startup file:/dev/urandom 256
SSLRandomSeed connect builtin
SSLCryptoDevice builtin
SSLCONF

cat >/etc/httpd/conf.d/00-yoda-portal.conf <<'APACHE'
<VirtualHost *:443>
    ServerName yoda-irods-ng.local
    ServerAlias localhost 127.0.0.1
    SSLEngine on
    SSLCertificateFile /etc/pki/tls/certs/yoda-portal.crt
    SSLCertificateKeyFile /etc/pki/tls/private/yoda-portal.key

    LimitRequestBody 0
    TimeOut 600

    Alias "/static/" "/var/www/yoda/static/"
    <Directory "/var/www/yoda/static/">
        Options FollowSymLinks
        Require all granted
    </Directory>

    AliasMatch "(?i)^/([^/]+)/static/(.*)$" "/var/www/yoda/$1/static/$1/$2"
    <Directory ~ "/var/www/yoda/[^/]+/static/.*">
        Options FollowSymLinks
        Require all granted
    </Directory>

    ProxyPreserveHost On
    ProxyTimeout 600
    RequestHeader set X-Forwarded-Proto "https"
    ProxyPass /static/ !
    ProxyPassMatch "(?i)^/[^/]+/static/" !
    ProxyPass / http://127.0.0.1:5000/
    ProxyPassReverse / http://127.0.0.1:5000/
</VirtualHost>
APACHE
if command -v semanage >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
  semanage fcontext -a -t httpd_sys_content_t "$PORTAL_DIR(/.*)?" 2>/dev/null \
    || semanage fcontext -m -t httpd_sys_content_t "$PORTAL_DIR(/.*)?" 2>/dev/null || true
  restorecon -R "$PORTAL_DIR" 2>/dev/null || true
fi

if systemctl enable --now firewalld >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  for p in 22/tcp 443/tcp 1247/tcp 8080/tcp 8446/tcp; do
    firewall-cmd -q --permanent --add-port="$p" || true
  done
  # Let the DavRODS container (podman bridge) reach irods-ng on the host.
  firewall-cmd -q --permanent --zone=trusted --add-interface=podman0 2>/dev/null || true
  firewall-cmd -q --reload || true
else
  echo "[irods-ng] Note: firewalld is not running; skipping firewall configuration"
fi

# ---------------------------------------------------------------------------------------------
# 11. Start services, bootstrap Yoda (resource, users, groups, system collections) & smoke test
# ---------------------------------------------------------------------------------------------
log "11/11 Starting services and bootstrapping Yoda"
systemctl daemon-reload
systemctl enable rods-mover rods-rule-engine rods-ctrl yoda-portal httpd yoda-jobs.timer >/dev/null 2>&1
systemctl restart rods-mover rods-rule-engine
for _ in $(seq 1 120); do [ -S /run/irods-ng/rule-engine.sock ] && break; sleep 1; done
systemctl restart rods-ctrl
for _ in $(seq 1 60); do curl -sf http://127.0.0.1:8080/healthz >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:8080/healthz >/dev/null || { journalctl -u rods-ctrl -n 50 --no-pager; exit 1; }
systemctl restart yoda-portal httpd
if [ "$DAVRODS_ENABLED" = "1" ]; then
  systemctl enable yoda-davrods >/dev/null 2>&1
  systemctl restart yoda-davrods || true
else
  systemctl disable --now yoda-davrods >/dev/null 2>&1 || true
fi

# Admin session for rods-cli (HTTP API). The password is read from the 0600 secret file via
# stdin, so it never appears on a command line or in the environment.
ADMIN_HOME="$DATA/admin-cli"
mkdir -p "$ADMIN_HOME" && chmod 0700 "$ADMIN_HOME"
iadm() { HOME="$ADMIN_HOME" /usr/local/bin/iadmin "$@"; }
HOME="$ADMIN_HOME" /usr/local/bin/iinit --endpoint http://127.0.0.1:8080 --zone "$RODS_ZONE" --user rods --password-file "$SECRETS/admin_password" >/dev/null

# Default storage resource
if ! iadm lr irodsResc >/dev/null 2>&1; then
  iadm mkresc irodsResc unixfilesystem "127.0.0.1:8450:$DATA/vault"
fi

# Yoda demo users (same accounts as a Yoda development install). Passwords are stored as
# Argon2id hashes in the catalog; re-runs reset them to YODA_DEMO_PASSWORD.
existing_users="$(iadm lu)"
while read -r uname utype; do
  [ -n "$uname" ] || continue
  if ! grep -q "^${uname}#" <<<"$existing_users"; then
    iadm mkuser "$uname" "$YODA_DEMO_PASSWORD" "$utype" >/dev/null
  else
    iadm moduser "$uname" type "$utype" >/dev/null
  fi
  iadm moduser "$uname" password "$YODA_DEMO_PASSWORD" >/dev/null
done <<'USERS'
researcher user
viewer user
groupmanager user
datamanager user
functionaladmingroup user
functionaladmincategory user
functionaladminpriv user
technicaladmin admin
projectmanager user
dacmember user
USERS

# Yoda system data via the stock Yoda rules (group-manager privilege groups, system collections,
# metadata schemas, licenses, terms, research/vault/datamanager groups and their members).
chown -R rods:rods "$DATA"
runuser -u rods -- env CREDENTIALS_DIRECTORY="$SECRETS" HOME="$DATA" \
  "$PORTAL_VENV/bin/python" "$PREFIX/tools/yoda-setup.py" --zone "$RODS_ZONE" --ruleset-dir "$RULESET_DIR" bootstrap

# ACLs of the system collections, as set by the Yoda Ansible role (`ichmod -rM`). Done with
# rods-cli because irods-ng does not apply inherit/recursive ACLs sent over the wire protocol yet.
for c in schemas terms licenses file_formats templates; do
  HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r inherit "/$RODS_ZONE/yoda/$c" >/dev/null
  HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r read public "/$RODS_ZONE/yoda/$c" >/dev/null
done
HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r own priv-admin "/$RODS_ZONE/yoda/file_formats" >/dev/null
# As on a stock iRODS zone, everyone may list the zone and home collections. The Yoda portal's
# Research and Vault pages start at /<zone>/home and report "path not accessible" otherwise.
HOME="$ADMIN_HOME" /usr/local/bin/ichmod read public "/$RODS_ZONE" >/dev/null
HOME="$ADMIN_HOME" /usr/local/bin/ichmod read public "/$RODS_ZONE/home" >/dev/null
# Yoda group homes inherit ACLs (uuPostSudoGroupAdd); converge installs made before irods-ng
# applied msiSudoObjAclSet("recursive", "inherit", ...).
for g in $(HOME="$ADMIN_HOME" /usr/local/bin/iadmin lg | awk '{print $1}' | grep -E '^(research|datamanager)-'); do
  HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r inherit "/$RODS_ZONE/home/$g" >/dev/null
  # Revision store of each research group (acCreateUserZoneCollections), needed for revisions.
  case "$g" in
    research-*)
      store="/$RODS_ZONE/yoda/revisions/$g"
      HOME="$ADMIN_HOME" /usr/local/bin/imkdir -p "$store" 2>/dev/null || true
      HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r own "$g" "$store" >/dev/null
      HOME="$ADMIN_HOME" /usr/local/bin/ichmod -r inherit "$store" >/dev/null
      ;;
  esac
done

systemctl restart yoda-jobs.timer

cat >/etc/motd <<MOTD
======================================================================
  Yoda + DavRODS + irods-ng Appliance (Rocky Linux 9)
======================================================================
  Services (via VirtualBox NAT port-forwarding on the host):
    Yoda Portal (HTTPS):  https://localhost:8443
    DavRODS (WebDAV):     https://localhost:8446
    iRODS Wire (TLS):     localhost:1247  (zone: ${RODS_ZONE})
    rods-ctrl HTTP API:   http://localhost:8080
    SSH:                  ssh -p 2222 yoda@localhost

  Accounts (password '${YODA_DEMO_PASSWORD}' unless noted):
    rods                    rodsadmin (password in /etc/irods-ng/secrets/admin_password)
    technicaladmin          rodsadmin
    functionaladminpriv     manager of priv-group-add/priv-category-add/priv-admin
    groupmanager            manager of research-initial
    researcher              member of research-initial, research-default-3, ...
    viewer                  reader of research-initial
    datamanager             member of datamanager-test-automation

  Check status:
    sudo systemctl status rods-ctrl rods-mover rods-rule-engine yoda-portal yoda-davrods yoda-jobs.timer
  Re-run provisioning (idempotent):
    sudo /usr/local/sbin/provision-rocky9.sh
======================================================================
MOTD

if [ "$YODA_SKIP_SMOKE_TEST" != "1" ]; then
  log "Running Yoda workflow smoke test"
  "$PORTAL_VENV/bin/python" "$PREFIX/tools/yoda-smoke-test.py" \
    --portal https://127.0.0.1 --user researcher --datamanager datamanager \
    --password-file /dev/stdin --davrods "$([ "$DAVRODS_ENABLED" = "1" ] && echo https://127.0.0.1:8446 || echo '')" \
    <<<"$YODA_DEMO_PASSWORD"
fi

touch "$DATA/provisioned"
log "Provisioning COMPLETE"
