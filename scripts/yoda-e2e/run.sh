#!/usr/bin/env bash
# Yoda integration test: unmodified Yoda (yoda-ruleset + yoda-portal) on irods-ng.
#
# Brings up a complete Yoda stack on top of irods-ng without touching any Yoda
# code, provisions it the same way Yoda's own Ansible test role does, and then
# drives the important Yoda workflows through the stock portal:
#
#   rods-ctrl  (native iRODS protocol :1247 over TLS, PAM auth, GenQuery, PEPs)
#   rods-mover (POSIX vault)
#   rods-rule-engine (stock yoda-ruleset, Python rules + IRL .r)
#   yoda-portal (stock Flask app under gunicorn, HTTPS)
#
# Then runs:
#   1. scripts/yoda-e2e/test_yoda_workflows.py  (end-to-end workflow checks)
#   2. optionally Yoda's own pytest-bdd API test suite (YODA_API_SUITE=1)
#
# Requires: release binaries, a reachable PostgreSQL, python3.12 (or PYTHON),
#           git, openssl, curl.
#
# Env:
#   PG_HOST PG_PORT PG_USER PG_PASSWORD PG_DB  PostgreSQL (DB is dropped and recreated
#                                              when RESET_DB=1, the default; needs CREATEDB)
#   BIN                    irods-ng binaries (default target/release)
#   WORK                   runtime dir (default target/yoda-e2e)
#   YODA_SRC               where Yoda checkouts + venvs live (default $WORK/src)
#   YODA_RULESET_REPO/REF  default UtrechtUniversity/yoda-ruleset @ development
#   YODA_PORTAL_REPO/REF   default UtrechtUniversity/yoda-portal  @ development
#   YODA_ANSIBLE_REPO/REF  default UtrechtUniversity/yoda @ development (test data files)
#   YODA_WEB_MOCK_REPO/REF default UtrechtUniversity/yoda-web-mock @ development (DataCite mock)
#   IRODS_PORT PORTAL_PORT CTRL_PORT MOVER_PORT DATACITE_PORT EUS_PORT
#   YODA_API_SUITE=1       also run Yoda's own tests/features/api suite
#   YODA_API_FEATURES      space separated feature files for that suite
#   KEEP_RUNNING=1         leave the stack up after the tests (Ctrl-C to stop)
#   REPORT                 Markdown report path (default $WORK/report.md)
set -euo pipefail
export RUST_BACKTRACE=0

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$REPO/scripts/yoda-e2e"
BIN="${BIN:-$REPO/target/release}"
WORK="${WORK:-$REPO/target/yoda-e2e}"
YODA_SRC="${YODA_SRC:-$WORK/src}"
PYTHON="${PYTHON:-python3.12}"
command -v "$PYTHON" >/dev/null || PYTHON=python3

PG_HOST="${PG_HOST:-127.0.0.1}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-rods}"
PG_PASSWORD="${PG_PASSWORD:-rods_dev_password}"
PG_DB="${PG_DB:-rods_ng_yoda_e2e}"
RESET_DB="${RESET_DB:-1}"

IRODS_PORT="${IRODS_PORT:-1247}"
PORTAL_PORT="${PORTAL_PORT:-8443}"
CTRL_PORT="${CTRL_PORT:-18088}"
MOVER_PORT="${MOVER_PORT:-18450}"
DATACITE_PORT="${DATACITE_PORT:-8444}"
EUS_PORT="${EUS_PORT:-8445}"
ZONE=tempZone
ADMIN_PW="${ADMIN_PW:-rods_e2e_admin}"
TEST_PW=test

YODA_RULESET_REPO="${YODA_RULESET_REPO:-https://github.com/UtrechtUniversity/yoda-ruleset.git}"
YODA_RULESET_REF="${YODA_RULESET_REF:-development}"
YODA_PORTAL_REPO="${YODA_PORTAL_REPO:-https://github.com/UtrechtUniversity/yoda-portal.git}"
YODA_PORTAL_REF="${YODA_PORTAL_REF:-development}"
YODA_ANSIBLE_REPO="${YODA_ANSIBLE_REPO:-https://github.com/UtrechtUniversity/yoda.git}"
YODA_ANSIBLE_REF="${YODA_ANSIBLE_REF:-development}"
YODA_WEB_MOCK_REPO="${YODA_WEB_MOCK_REPO:-https://github.com/UtrechtUniversity/yoda-web-mock.git}"
YODA_WEB_MOCK_REF="${YODA_WEB_MOCK_REF:-development}"
REPORT="${REPORT:-$WORK/report.md}"

log() { printf '\n=== %s\n' "$*"; }

# --- Runtime dirs ------------------------------------------------------------
RT="$WORK/run"
rm -rf "$RT"
mkdir -p "$RT"/{creds,sock,vault,staging,logs,certs,portal-sessions,portal-config,monitor,home,bin,pregenerated,public,public-host-bin}
chmod 0700 "$RT/creds"
mkdir -p "$YODA_SRC"
LOGS="$RT/logs"

PIDS=()
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo "--- logs are in $LOGS"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

wait_port() {
  local port=$1 name=$2 pid=${3:-}
  for _ in $(seq 1 300); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.2
  done
  echo "FAIL: $name did not come up on :$port"
  for f in "$LOGS"/*.log; do echo "--- $f"; tail -40 "$f"; done
  exit 1
}

# --- Stock Yoda sources (unmodified) -----------------------------------------
checkout() {
  local repo=$1 ref=$2 dir=$3
  if [ ! -d "$dir/.git" ]; then
    # A partial directory (e.g. restored from a cache) would make git fall
    # back to the enclosing repository; start from a clean clone instead.
    rm -rf "$dir"
    git clone -q --depth 1 --branch "$ref" "$repo" "$dir" >&2 \
      || { echo "FAIL: cannot clone $repo ($ref)" >&2; return 1; }
  fi
  if [ "$(git -C "$dir" rev-parse --show-toplevel)" != "$(cd "$dir" && pwd -P)" ]; then
    echo "FAIL: $dir is not a git checkout of $repo" >&2
    return 1
  fi
  git -C "$dir" rev-parse --short HEAD
}
log "Fetching stock Yoda sources"
RULESET_REV="$(checkout "$YODA_RULESET_REPO" "$YODA_RULESET_REF" "$YODA_SRC/yoda-ruleset")" || exit 1
PORTAL_REV="$(checkout "$YODA_PORTAL_REPO" "$YODA_PORTAL_REF" "$YODA_SRC/yoda-portal")" || exit 1
ANSIBLE_REV="$(checkout "$YODA_ANSIBLE_REPO" "$YODA_ANSIBLE_REF" "$YODA_SRC/yoda")" || exit 1
WEB_MOCK_REV="$(checkout "$YODA_WEB_MOCK_REPO" "$YODA_WEB_MOCK_REF" "$YODA_SRC/yoda-web-mock")" || exit 1
echo "yoda-ruleset $RULESET_REV, yoda-portal $PORTAL_REV, yoda (ansible) $ANSIBLE_REV, yoda-web-mock $WEB_MOCK_REV"
# Guard: the Yoda code itself must stay unmodified. Configuration files that
# a Yoda deployment generates (rules_uu.cfg, flask.cfg) are untracked.
for d in yoda-ruleset yoda-portal; do
  if [ -n "$(git -C "$YODA_SRC/$d" status --porcelain --untracked-files=no)" ]; then
    echo "FAIL: $YODA_SRC/$d has local modifications; this test needs stock Yoda"
    git -C "$YODA_SRC/$d" status --short
    exit 1
  fi
done

# --- Python environments -------------------------------------------------------
venv() {
  local dir=$1; shift
  if [ ! -x "$dir/bin/python" ]; then
    "$PYTHON" -m venv "$dir"
    "$dir/bin/pip" install -q --upgrade pip
  fi
  "$dir/bin/pip" install -q "$@"
}
log "Installing Python dependencies"
grep -vE '^(sqlcipher3-binary|coverage)' "$YODA_SRC/yoda-ruleset/requirements.txt" >"$RT/ruleset-req.txt"
venv "$YODA_SRC/venv-rules" -r "$RT/ruleset-req.txt"
grep -vE '^(mod-wsgi|mod_wsgi)' "$YODA_SRC/yoda-portal/requirements.txt" >"$RT/portal-req.txt"
venv "$YODA_SRC/venv-portal" -r "$RT/portal-req.txt" gunicorn pyyaml psycopg2-binary \
  pytest==8.4.1 pytest_bdd==8.1.0 deepdiff==8.6.2 tstrings-backport==0.1.5

# --- PostgreSQL ----------------------------------------------------------------
DB_URL="postgres://$PG_USER:$PG_PASSWORD@$PG_HOST:$PG_PORT/$PG_DB"
if [ "$RESET_DB" = 1 ]; then
  log "Recreating database $PG_DB"
  "$YODA_SRC/venv-portal/bin/pip" install -q psycopg2-binary
  "$YODA_SRC/venv-portal/bin/python" - "$PG_HOST" "$PG_PORT" "$PG_USER" "$PG_PASSWORD" "$PG_DB" <<'PY'
import sys, psycopg2
host, port, user, pw, db = sys.argv[1:]
c = psycopg2.connect(host=host, port=port, user=user, password=pw, dbname="postgres")
c.autocommit = True
cur = c.cursor()
cur.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')
# Yoda's tests expect the name ordering of a typical iRODS catalog (en_US collation,
# case-insensitive); a C-collated server would sort "SIPI_..." before "creatures...".
try:
    cur.execute(f'CREATE DATABASE "{db}" TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE \'en-US\' LOCALE \'C.UTF-8\'')
except psycopg2.Error as e:
    print(f"ICU collation unavailable ({e.pgerror or e}); using the server default", flush=True)
    cur.execute(f'CREATE DATABASE "{db}"')
PY
fi

# --- Keys, secrets, TLS ----------------------------------------------------------
KEYGEN_OUT="$("$BIN/rods-ctrl" keygen)"
CTRL_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PUBLIC_KEY=/{print $2}')"
MOVER_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PUBLIC_KEY=/{print $2}')"
(
  umask 0177
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PRIVATE_KEY=/{print $2}' >"$RT/creds/ctrl_private_key"
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PRIVATE_KEY=/{print $2}' >"$RT/creds/mover_private_key"
  printf '%s\n' "$DB_URL" >"$RT/creds/database_url"
  printf '%s\n' "$ADMIN_PW" >"$RT/creds/admin_password"
)
export CREDENTIALS_DIRECTORY="$RT/creds"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -sha256 \
  -keyout "$RT/certs/server.key" -out "$RT/certs/server.crt" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 0600 "$RT/certs/server.key"

log "Migrating catalog"
"$BIN/rods-ctrl" migrate --zone-name "$ZONE" --admin-user rods

# --- Yoda ruleset configuration (what Ansible's rules_uu.cfg.j2 renders) ---------
PREGEN_DIR="$RT/pregenerated"
cat >"$YODA_SRC/yoda-ruleset/rules_uu.cfg" <<CFG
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
enable_deposit                 = 'true'
enable_open_search             = 'false'
enable_datarequest             = 'false'
enable_tokens                  = 'false'
enable_sram                    = 'false'
enable_data_package_archive    = 'false'
enable_data_package_reference  = 'false'
epic_pid_enabled               = 'false'
enable_async_checksum          = 'false'
vault_copy_backoff_time        = '30'
vault_copy_max_retries         = '5'
vault_copy_multithread_enabled = 'true'
text_file_extensions           = 'txt json csv md'
pregenerated_data_dir          = '$PREGEN_DIR'
yoda_portal_fqdn               = 'localhost'
datacite_rest_api_url          = 'https://localhost:$DATACITE_PORT'
datacite_username              = 'PLACEHOLDER'
datacite_password              = 'PLACEHOLDER'
datacite_publisher             = 'Yoda development team'
datacite_tls_verify            = 'false'
eus_api_fqdn                   = 'localhost'
eus_api_port                   = '$EUS_PORT'
eus_api_secret                 = 'PLACEHOLDER'
eus_api_tls_verify             = 'false'
CFG

# --- Services ----------------------------------------------------------------
# Like the iRODS service account on a Yoda server: a home with an iRODS client login
# and iCommands on PATH (Yoda's copy-to-vault/copy-to-research shell out to `irsync`).
# irods-ng provides the iCommands as rods-cli symlinks.
export HOME="$RT/home"
# Same command list as packaging/virtualbox/provision-rocky9.sh.
for cmd in iinit ienv iexit ipasswd ipwd icd imiscsvrinfo ihelp iadmin igroupadmin ilsresc iuserinfo \
           imkdir ils itree iput iget irm irmtrash imv icp irsync ichksum itouch ireg ibun iphybun imeta \
           isysmeta ichmod iquest iquery irepl itrim irestore irule iqstat iqmod iqdel iticket iquota; do
  ln -sf "$BIN/rods-cli" "$RT/bin/$cmd"
done
export PATH="$RT/bin:$PATH"

log "Starting irods-ng (mover, rule engine, ctrl)"
RULE_UDS="$RT/sock/rule-engine.sock"
CTRL_UDS="$RT/sock/ctrl-internal.sock"

RODS_MOVER_BIND="127.0.0.1:$MOVER_PORT" \
RODS_VAULT_ROOT="$RT/vault" \
RODS_STAGING_DIR="$RT/staging" \
RODS_CTRL_PUBLIC_KEY="$CTRL_PUB" \
  "$BIN/rods-mover" >"$LOGS/mover.log" 2>&1 &
PIDS+=($!)

# msiExecCmd scripts, installed like the yoda_rulesets Ansible role does
# (/var/lib/irods/msiExecCmd_bin). They call `irule -F /etc/irods/yoda-ruleset/tools/...`,
# so the ruleset must also be reachable at its installed path.
EXEC_BIN="$RT/msiExecCmd_bin"
mkdir -p "$EXEC_BIN"
for f in admin-remove-orphan-vault-if-empty.sh admin-vaultactions.sh admin-vaultingest.sh \
         admin-vault-deaccession.sh admin-copy-to-research.sh admin-vault-archive.sh; do
  install -m 0755 "$YODA_SRC/yoda-ruleset/tools/admin/$f" "$EXEC_BIN/$f"
done
install -m 0755 "$YODA_SRC/yoda-ruleset/tools/securecopy.sh" "$EXEC_BIN/securecopy.sh"
RULESET_REAL="$(readlink -f "$YODA_SRC/yoda-ruleset")" || exit 1
if [ "$(readlink -f /etc/irods/yoda-ruleset 2>/dev/null)" != "$RULESET_REAL" ]; then
  if [ -e /etc/irods/yoda-ruleset ] && [ ! -L /etc/irods/yoda-ruleset ]; then
    echo "WARN: /etc/irods/yoda-ruleset is another ruleset; vault publication and copy back may fail"
  else
    { mkdir -p /etc/irods && ln -sfn "$RULESET_REAL" /etc/irods/yoda-ruleset; } 2>/dev/null \
      || { sudo -n mkdir -p /etc/irods && sudo -n ln -sfn "$RULESET_REAL" /etc/irods/yoda-ruleset; } 2>/dev/null \
      || echo "WARN: cannot link /etc/irods/yoda-ruleset; vault publication and copy back will fail"
  fi
fi

# An iRODS server has /var/lib/irods/log; Yoda's publication troubleshooting writes
# troubleshoot_publications.log there.
{ mkdir -p /var/lib/irods/log; } 2>/dev/null || { sudo -n mkdir -p /var/lib/irods/log && sudo -n chown "$(id -u)" /var/lib/irods/log; } 2>/dev/null \
  || echo "WARN: cannot create /var/lib/irods/log; publication troubleshooting will fail"
[ -w /var/lib/irods/log ] || echo "WARN: /var/lib/irods/log is not writable; publication troubleshooting will fail"

# Yoda's public server (landing pages, MOAI metadata). securecopy.sh pushes files there
# with `ssh inbox@<public_host> mkdir -p` and `scp`, which on a Yoda development VM
# reach the "combined" host. This test has no SSH server; these stand-ins perform the
# same operations on a local directory ($RT/public stands for the public host's /).
cat >"$RT/public-host-bin/ssh" <<'SH'
#!/usr/bin/env bash
# ssh inbox@host <command...>: run mkdir/chmod under $YODA_PUBLIC_ROOT.
shift
set -- $*
cmd=$1; shift
args=()
for a in "$@"; do case "$a" in /*) args+=("$YODA_PUBLIC_ROOT$a");; *) args+=("$a");; esac; done
case "$cmd" in mkdir|chmod) exec "$cmd" "${args[@]}";; *) echo "public host stand-in: $cmd not supported" >&2; exit 1;; esac
SH
cat >"$RT/public-host-bin/scp" <<'SH'
#!/usr/bin/env bash
# scp <local> inbox@host:<path>
exec cp "$1" "$YODA_PUBLIC_ROOT${2#*:}"
SH
chmod 0755 "$RT/public-host-bin/ssh" "$RT/public-host-bin/scp"

PATH="$RT/public-host-bin:$PATH" YODA_PUBLIC_ROOT="$RT/public" \
RODS_EXEC_CMD_BIN="$EXEC_BIN" \
"$YODA_SRC/venv-rules/bin/python" "$REPO/crates/rods-rule-engine/server.py" \
  --bind "unix://$RULE_UDS" \
  --ctrl-url "unix://$CTRL_UDS" \
  --workers "${RODS_RULE_ENGINE_WORKERS:-4}" \
  --ruleset-dir "$YODA_SRC/yoda-ruleset" >"$LOGS/rule_engine.log" 2>&1 &
RE_PID=$!
PIDS+=($RE_PID)
for _ in $(seq 1 300); do [ -S "$RULE_UDS" ] && break; kill -0 $RE_PID 2>/dev/null || break; sleep 0.1; done
[ -S "$RULE_UDS" ] || { echo "FAIL: rule engine did not start"; tail -50 "$LOGS/rule_engine.log"; exit 1; }

RODS_CTRL_BIND="127.0.0.1:$CTRL_PORT" \
RODS_IRODS_BIND="127.0.0.1:$IRODS_PORT" \
RODS_IRODS_TLS_CERT="$RT/certs/server.crt" \
RODS_IRODS_TLS_KEY="$RT/certs/server.key" \
RODS_MOVER_PUBLIC_KEY="$MOVER_PUB" \
RODS_RULE_ENGINE_URL="unix://$RULE_UDS" \
RODS_INTERNAL_UDS="$CTRL_UDS" \
RODS_ZONE_NAME="$ZONE" \
RODS_ADMIN_USER=rods \
RODS_DB_MAX_CONNS=40 \
RODS_PEP_POST_MODE=sync \
RUST_LOG="${RUST_LOG:-info}" \
  "$BIN/rods-ctrl" serve >"$LOGS/ctrl.log" 2>&1 &
CTRL_PID=$!
PIDS+=($CTRL_PID)
wait_port "$CTRL_PORT" rods-ctrl $CTRL_PID
wait_port "$IRODS_PORT" "rods-ctrl iRODS port" $CTRL_PID

# Storage resource. Registering a mover-backed resource is irods-ng specific
# (it replaces `iadmin mkresc irodsResc unixfilesystem host:/vault`).
"$BIN/rods-cli" iinit --endpoint "http://127.0.0.1:$CTRL_PORT" --zone "$ZONE" --user rods --password "$ADMIN_PW" >/dev/null
"$BIN/rods-cli" iadmin mkresc irodsResc unixfilesystem "127.0.0.1:$MOVER_PORT:$RT/vault" >/dev/null

# --- iRODS client environment (as on a Yoda server: ~/.irods/irods_environment.json)
mkdir -p "$HOME/.irods"
cat >"$HOME/.irods/irods_environment.json" <<EOF
{
  "irods_host": "localhost",
  "irods_port": $IRODS_PORT,
  "irods_user_name": "rods",
  "irods_zone_name": "$ZONE",
  "irods_authentication_scheme": "pam_password",
  "irods_default_resource": "irodsResc",
  "irods_client_server_policy": "CS_NEG_REQUIRE",
  "irods_client_server_negotiation": "request_server_negotiation",
  "irods_ssl_ca_certificate_file": "$RT/certs/server.crt",
  "irods_ssl_verify_server": "hostname",
  "irods_encryption_algorithm": "AES-256-CBC",
  "irods_encryption_key_size": 32,
  "irods_encryption_num_hash_rounds": 16,
  "irods_encryption_salt_size": 8
}
EOF
chmod 0600 "$HOME/.irods/irods_environment.json"

# --- Yoda provisioning (yoda_rulesets + yoda_test Ansible roles, over port 1247) ---
log "Provisioning Yoda (system collections, schemas, test users, groups, data)"
"$YODA_SRC/venv-portal/bin/python" "$HERE/provision.py" \
  --env-file "$HOME/.irods/irods_environment.json" \
  --admin-password "$ADMIN_PW" --test-password "$TEST_PW" \
  --ruleset "$YODA_SRC/yoda-ruleset" --ansible "$YODA_SRC/yoda" --ctrl-url "http://127.0.0.1:$CTRL_PORT" \
  --issues-file "$WORK/provision-issues.json" \
  2>&1 | tee "$LOGS/provision.log"

# yoda_test role, run-revision-job.yml: the stock revision job (irule uuRevisionBatch).
log "Running the revision job (tools/async-data-revision.py)"
"$YODA_SRC/venv-portal/bin/python" "$YODA_SRC/yoda-ruleset/tools/async-data-revision.py" \
  >"$LOGS/revision-job.log" 2>&1 || echo "WARNING: revision job failed (exit $?)"
cat "$LOGS/revision-job.log"

# --- Yoda portal (flask.cfg as rendered by Ansible's flask.cfg.j2) ------------------
log "Starting yoda-portal"
cat >"$YODA_SRC/yoda-portal/flask.cfg" <<EOF
import ssl

SECRET_KEY          = '$(openssl rand -hex 24)'
PORTAL_TITLE_TEXT   = 'Yoda on irods-ng'
YODA_VERSION        = 'development'
YODA_ENVIRONMENT    = 'development'
YODA_COMMIT         = '$PORTAL_REV'
RESEARCH_ENABLED    = True
OPEN_SEARCH_ENABLED = False
DEPOSIT_ENABLED     = True
DATAREQUEST_ENABLED = False
TOKENS_ENABLED      = False
TOKEN_LIFETIME      = 72
SRAM_ENABLED        = False
CACHING_ENABLED     = False
LOG_API_CALL_DURATION = False

SESSION_TYPE                = 'filesystem'
SESSION_COOKIE_NAME         = '__Host-session'
SESSION_COOKIE_HTTPONLY     = True
SESSION_COOKIE_SECURE       = True
SESSION_COOKIE_SAMESITE     = 'Strict'
PERMANENT_SESSION_LIFETIME  = 3600
SESSION_USE_SIGNER          = True
SESSION_FILE_DIR            = '$RT/portal-sessions'

IRODS_ICAT_HOSTNAME = 'localhost'
IRODS_ICAT_PORT     = '$IRODS_PORT'
IRODS_DEFAULT_ZONE  = '$ZONE'
IRODS_DEFAULT_RESC  = 'irodsResc'
IRODS_SSL_CA_FILE   = '$RT/certs/server.crt'
IRODS_AUTH_SCHEME   = 'pam_password'
IRODS_CLIENT_OPTIONS_FOR_SSL = {
    "irods_client_server_policy": "CS_NEG_REQUIRE",
    "irods_client_server_negotiation": "request_server_negotiation",
    "irods_ssl_ca_certificate_file": IRODS_SSL_CA_FILE,
    "irods_ssl_verify_server": "hostname",
    "irods_encryption_key_size": 16,
    "irods_encryption_salt_size": 8,
    "irods_encryption_num_hash_rounds": 16,
    "irods_encryption_algorithm": "AES-256-CBC"
}
IRODS_SESSION_OPTIONS = {
    'ssl_context' : ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=IRODS_SSL_CA_FILE,
        capath=None,
        cadata=None,
    ),
    **IRODS_CLIENT_OPTIONS_FOR_SSL,
    'authentication_scheme': IRODS_AUTH_SCHEME,
    'application_name': 'yoda-portal'
}

YODA_PORTAL_PATH = '$YODA_SRC/yoda-portal'
YODA_CONFIG_PATH = '$RT/portal-config'
YODA_THEME_PATH = '$YODA_SRC/yoda-portal/themes'
YODA_THEME = 'uu'
YODA_THEME_MAPPING = {}
YODA_EUS_FQDN = ''
DATAREQUEST_HELP_CONTACT_NAME  = 'Yoda'
DATAREQUEST_HELP_CONTACT_EMAIL = 'yoda@example.org'
UPLOAD_PART_FILES              = True
TEXT_FILE_EXTENSIONS = ['txt', 'json', 'csv', 'md']
MONITOR_OUTPUT_DIR = '$RT/monitor'
MONITOR_SIGNAL_FILE = '$RT/monitor/show-tech.sig'
EOF

(
  cd "$YODA_SRC/yoda-portal"
  exec "$YODA_SRC/venv-portal/bin/gunicorn" -w 1 --threads 16 --timeout 300 --keep-alive 120 \
    --certfile "$RT/certs/server.crt" --keyfile "$RT/certs/server.key" \
    -b "127.0.0.1:$PORTAL_PORT" app:app
) >"$LOGS/portal.log" 2>&1 &
PORTAL_PID=$!
PIDS+=($PORTAL_PID)
wait_port "$PORTAL_PORT" yoda-portal $PORTAL_PID

PORTAL_URL="https://localhost:$PORTAL_PORT"

# DataCite: the stock Yoda web mock, as the yoda_web_mock_datacite role deploys it.
(
  cd "$YODA_SRC/yoda-web-mock"
  MOCK_TYPE=datacite LOGFILE="$LOGS/mock-datacite.log" \
  exec "$YODA_SRC/venv-portal/bin/gunicorn" -w 1 --threads 4 \
    --certfile "$RT/certs/server.crt" --keyfile "$RT/certs/server.key" \
    -b "127.0.0.1:$DATACITE_PORT" "yoda_web_mock.app:create_app()"
) >"$LOGS/datacite-mock.log" 2>&1 &
PIDS+=($!)
wait_port "$DATACITE_PORT" datacite-mock

# External User Service API: a stand-in (scripts/yoda-e2e/eus_mock.py) that accepts
# user provisioning requests like the real service.
"$YODA_SRC/venv-portal/bin/gunicorn" -w 1 --chdir "$HERE" \
  --certfile "$RT/certs/server.crt" --keyfile "$RT/certs/server.key" \
  -b "127.0.0.1:$EUS_PORT" eus_mock:app >"$LOGS/eus-mock.log" 2>&1 &
PIDS+=($!)
wait_port "$EUS_PORT" eus-mock
cat >"$RT/environment.json" <<EOF
{
  "url": "$PORTAL_URL",
  "zone_name": "$ZONE",
  "roles": {
$(for r in researcher viewer groupmanager datamanager functionaladmingroup functionaladmincategory functionaladminpriv technicaladmin projectmanager dacmember; do
    printf '    "%s": {"username": "%s", "password": "%s"},\n' "$r" "$r" "$TEST_PW"
  done | sed '$ s/,$//')
  }
}
EOF

# --- Tests -----------------------------------------------------------------
RC=0
log "Running Yoda workflow tests"
YODA_E2E_CA="$RT/certs/server.crt" "$YODA_SRC/venv-portal/bin/python" "$HERE/test_yoda_workflows.py" \
  --portal "$PORTAL_URL" --env-file "$HOME/.irods/irods_environment.json" \
  --password "$TEST_PW" --admin-password "$ADMIN_PW" \
  --ruleset "$YODA_SRC/yoda-ruleset" --report "$REPORT" \
  --provision-issues "$WORK/provision-issues.json" --admin-env "$HOME/.irods/irods_environment.json" \
  --log-dir "$LOGS" || RC=$?

if [ "${YODA_API_SUITE:-0}" = 1 ]; then
  log "Running Yoda's own API test suite (yoda-ruleset/tests/features/api)"
  # Yoda's API tests are pytest-bdd step modules (step_defs/api/test_api_<feature>.py).
  # Alphabetical, as pytest collects them in Yoda CI (later features use data that
  # earlier ones create). Deposit, datarequest, tokens, archive, notifications and deaccession need services
  # this stack does not run (DataCite, mail, SRAM, archive); they are skipped here.
  FEATURES="${YODA_API_FEATURES:-browse fileviewer folder group meta meta_form ping provenance research resources revisions schema search settings vault}"
  TESTS=()
  for f in $FEATURES; do TESTS+=("step_defs/api/test_api_$f.py"); done
  # Yoda's Ansible installs copy-to-vault.r and process-publication.r as cron jobs
  # (every minute); the suite's "folder secured" and "published" scenarios depend on them.
  "$YODA_SRC/venv-portal/bin/python" "$HERE/cron.py" --env-file "$HOME/.irods/irods_environment.json" \
    --password "$ADMIN_PW" --ruleset "$YODA_SRC/yoda-ruleset" --interval 20 copy-to-vault.r process-publication.r \
    >"$LOGS/cron.log" 2>&1 &
  CRON_PID=$!
  PIDS+=($CRON_PID)
  API_RC=0
  (cd "$YODA_SRC/yoda-ruleset/tests" && \
    timeout "${YODA_API_SUITE_TIMEOUT:-2400}" "$YODA_SRC/venv-portal/bin/python" -m pytest -p no:cacheprovider \
      --skip-ui --environment="$RT/environment.json" -o junit_family=xunit2 \
      --junitxml "$WORK/yoda-api-suite.xml" -q -rfE "${TESTS[@]}") \
    2>&1 | tee "$LOGS/yoda-api-suite.log" || API_RC=$?
  kill "$CRON_PID" 2>/dev/null || true
  # Yoda writes its troubleshooting / job logs to /var/lib/irods/log; keep them with ours.
  cp /var/lib/irods/log/*.log "$LOGS/" 2>/dev/null || true
  if [ "$API_RC" != 0 ]; then
    echo "FAIL: Yoda's API suite exited with $API_RC"
    if [ -f /var/lib/irods/log/troubleshoot_publications.log ]; then
      echo "--- /var/lib/irods/log/troubleshoot_publications.log (tail)"
      tail -20 /var/lib/irods/log/troubleshoot_publications.log
    fi
    echo "--- rule engine: troubleshooting messages"
    grep -E "check_[a-z_]+:|troubleshoot" "$LOGS/rule_engine.log" | tail -20 || true
    [ "$RC" = 0 ] && RC=$API_RC
  fi
  "$YODA_SRC/venv-portal/bin/python" "$HERE/junit_summary.py" "$WORK/yoda-api-suite.xml" >>"$REPORT" || true
fi

if [ "${KEEP_RUNNING:-0}" = 1 ]; then
  echo "Stack is up: portal $PORTAL_URL, iRODS localhost:$IRODS_PORT. Ctrl-C to stop."
  wait
fi
exit $RC
