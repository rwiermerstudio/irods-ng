#!/usr/bin/env bash
# Rocky Linux 9 guest provisioning script for Yoda + DavRODS + irods-ng.
# Executed automatically by cloud-init inside the VirtualBox VM.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
LOG="/var/log/irods-ng-provision.log"
exec > >(tee -a "$LOG") 2>&1

echo "=== [irods-ng] Provisioning Rocky Linux 9 (Yoda + DavRODS + irods-ng) ==="

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  RODS_ARCH="x86_64" ;;
  aarch64) RODS_ARCH="arm64" ;;
  *) echo "Unsupported guest arch: $ARCH"; exit 1 ;;
esac

IRODS_NG_REPO="${IRODS_NG_REPO:-https://github.com/rwiermerstudio/irods-ng.git}"
IRODS_NG_REF="${IRODS_NG_REF:-main}"
YODA_RULESET_REPO="${YODA_RULESET_REPO:-https://github.com/UtrechtUniversity/yoda-ruleset.git}"
YODA_PORTAL_REPO="${YODA_PORTAL_REPO:-https://github.com/UtrechtUniversity/yoda-portal.git}"
DAVRODS_IMAGE="${DAVRODS_IMAGE:-ghcr.io/utrechtuniversity/davrods:development}"

# Stop any running services from a previous provisioning run so binaries/secrets can be replaced cleanly
systemctl stop rods-ctrl rods-mover rods-rule-engine yoda-portal yoda-davrods httpd 2>/dev/null || true

# 1. Base OS packages: PostgreSQL 16, Python 3.12, Apache httpd, Podman (for DavRODS), build tools
dnf -y install epel-release
dnf -y module enable postgresql:16 || true
dnf -y install \
  postgresql-server postgresql-contrib \
  python3.12 python3.12-pip python3.12-devel \
  httpd mod_ssl openssl curl git jq tar gcc pkgconf-pkg-config \
  podman firewalld

# 2. Dedicated unprivileged service user & directories
id -u rods >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/irods-ng --shell /sbin/nologin rods
mkdir -p /opt/irods-ng/bin /opt/irods-ng/rule-engine /opt/irods-ng/migrations \
         /etc/irods-ng/secrets /etc/irods-ng/certs \
         /var/lib/irods-ng/vault /var/lib/irods-ng/staging /run/irods-ng
chmod 0700 /etc/irods-ng/secrets
chown -R rods:rods /var/lib/irods-ng /run/irods-ng /etc/irods-ng

# 3. Install irods-ng binaries (prefer GitHub Release tarball; fallback to source build)
TARBALL_URL="https://github.com/rwiermerstudio/irods-ng/releases/latest/download/irods-ng-linux-${RODS_ARCH}.tar.gz"
if curl -fsSL "$TARBALL_URL" -o /tmp/irods-ng.tar.gz 2>/dev/null; then
  echo "[irods-ng] Installing prebuilt release tarball for linux-${RODS_ARCH}"
  tar -xzf /tmp/irods-ng.tar.gz -C /tmp
  STAGE="/tmp/irods-ng-linux-${RODS_ARCH}"
  install -m 0755 "$STAGE/bin/rods-ctrl" /opt/irods-ng/bin/rods-ctrl
  install -m 0755 "$STAGE/bin/rods-mover" /opt/irods-ng/bin/rods-mover
  install -m 0755 "$STAGE/bin/rods-cli" /opt/irods-ng/bin/rods-cli
  cp -r "$STAGE/share/rods-rule-engine/"*.py /opt/irods-ng/rule-engine/
  cp -r "$STAGE/share/migrations/"*.sql /opt/irods-ng/migrations/
  rm -rf /tmp/irods-ng.tar.gz "$STAGE"
else
  echo "[irods-ng] No release tarball found; building from source ($IRODS_NG_REPO @ $IRODS_NG_REF)"
  rm -rf /root/.rustup /root/.cargo /tmp/irods-ng-src
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  export PATH="/root/.cargo/bin:$PATH"
  git clone --depth 1 --branch "$IRODS_NG_REF" "$IRODS_NG_REPO" /tmp/irods-ng-src
  (cd /tmp/irods-ng-src && cargo build --release --workspace --locked)
  install -m 0755 /tmp/irods-ng-src/target/release/rods-ctrl /opt/irods-ng/bin/rods-ctrl
  install -m 0755 /tmp/irods-ng-src/target/release/rods-mover /opt/irods-ng/bin/rods-mover
  install -m 0755 /tmp/irods-ng-src/target/release/rods-cli /opt/irods-ng/bin/rods-cli
  cp /tmp/irods-ng-src/crates/rods-rule-engine/*.py /opt/irods-ng/rule-engine/
  cp /tmp/irods-ng-src/migrations/*.sql /opt/irods-ng/migrations/
  rm -rf /tmp/irods-ng-src /root/.cargo /root/.rustup
fi

# Install iCommands-compatible symlinks into /usr/local/bin
ln -sf /opt/irods-ng/bin/rods-cli /usr/local/bin/rods-cli
for cmd in iinit ienv iexit ipasswd ipwd icd imiscsvrinfo ihelp iadmin igroupadmin ilsresc iuserinfo imkdir ils itree iput iget irm irmtrash imv icp irsync ichksum itouch ireg ibun iphybun imeta isysmeta ichmod iquest iquery irepl itrim irestore irule iqstat iqmod iqdel iticket iquota; do
  ln -sf /opt/irods-ng/bin/rods-cli "/usr/local/bin/$cmd"
done

# 4. PostgreSQL 16 initialization & database creation
if [ ! -f /var/lib/pgsql/data/PG_VERSION ]; then
  postgresql-setup --initdb
fi
sed -i 's/ident$/scram-sha-256/g; s/peer$/trust/g' /var/lib/pgsql/data/pg_hba.conf
systemctl enable --now postgresql

PG_PASS="$(openssl rand -hex 24)"
ADMIN_PASS="${YODA_ADMIN_PASSWORD:-rods}"
su - postgres -c "psql -v ON_ERROR_STOP=1" <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rods') THEN
    CREATE ROLE rods WITH LOGIN PASSWORD '${PG_PASS}';
  ELSE
    ALTER ROLE rods WITH PASSWORD '${PG_PASS}';
  END IF;
END
\$\$;
SELECT 'CREATE DATABASE rods_ng_yoda OWNER rods'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'rods_ng_yoda')\gexec
SQL

# 5. Generate Ed25519 keys & self-signed TLS certs strictly in 0600 files (zero env-var secrets)
KEYGEN_OUT="$(/opt/irods-ng/bin/rods-ctrl keygen)"
CTRL_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PUBLIC_KEY=/{print $2}')"
MOVER_PUB="$(echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PUBLIC_KEY=/{print $2}')"
(
  umask 0177
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_CTRL_PRIVATE_KEY=/{print $2}' >/etc/irods-ng/secrets/ctrl_private_key
  echo "$KEYGEN_OUT" | awk -F= '/^RODS_MOVER_PRIVATE_KEY=/{print $2}' >/etc/irods-ng/secrets/mover_private_key
  printf '%s\n' "postgres://rods:${PG_PASS}@127.0.0.1:5432/rods_ng_yoda" >/etc/irods-ng/secrets/database_url
  printf '%s\n' "${ADMIN_PASS}" >/etc/irods-ng/secrets/admin_password
)
printf '%s\n' "$CTRL_PUB" >/etc/irods-ng/certs/ctrl_public_key
printf '%s\n' "$MOVER_PUB" >/etc/irods-ng/certs/mover_public_key
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout /etc/irods-ng/certs/server.key \
  -out /etc/irods-ng/certs/server.crt \
  -subj "/CN=yoda-irods-ng.local" \
  -addext "subjectAltName=DNS:yoda-irods-ng.local,DNS:localhost,IP:127.0.0.1"
chmod 0600 /etc/irods-ng/certs/server.key /etc/irods-ng/secrets/*
chown -R rods:rods /etc/irods-ng

# Run initial schema migration & bootstrap
CREDENTIALS_DIRECTORY=/etc/irods-ng/secrets \
  /opt/irods-ng/bin/rods-ctrl migrate --zone-name tempZone --admin-user rods

# 6. Install stock unmodified Yoda ruleset + Python 3.12 virtualenv
rm -rf /opt/irods-ng/yoda-ruleset /opt/irods-ng/venv
git clone --depth 1 "$YODA_RULESET_REPO" /opt/irods-ng/yoda-ruleset
cat >/opt/irods-ng/yoda-ruleset/rules_uu.cfg <<'RUCFG'
environment                    = 'development'
default_yoda_schema            = 'default-3'
resource_primary               = ['irodsResc']
resource_replica               = ['irodsResc']
resource_research              = ['irodsResc']
resource_vault                 = ['irodsResc']
resource_trigger_pol           = []
resource_repl_exempt           = []
enable_nfs_resource            = 'false'
notifications_enabled          = 'false'
enable_tokens                  = 'false'
enable_open_search             = 'false'
enable_deposit                 = 'true'
enable_datarequest             = 'false'
enable_sram                    = 'false'
enable_data_package_archive    = 'false'
enable_data_package_download   = 'false'
enable_landingpage_publication = 'false'
RUCFG
python3.12 -m venv /opt/irods-ng/venv
/opt/irods-ng/venv/bin/pip install --upgrade pip
/opt/irods-ng/venv/bin/pip install requests orjson jsonschema lxml python-irodsclient flask gunicorn
if [ -f /opt/irods-ng/yoda-ruleset/requirements.txt ]; then
  grep -vE '^(sqlcipher3-binary|coverage)' /opt/irods-ng/yoda-ruleset/requirements.txt >/tmp/yoda-ruleset-req.txt
  /opt/irods-ng/venv/bin/pip install -r /tmp/yoda-ruleset-req.txt
  rm -f /tmp/yoda-ruleset-req.txt
fi

# 7. Install stock Yoda Portal (Flask app served via Gunicorn behind Apache HTTPS :443)
rm -rf /opt/irods-ng/yoda-portal
git clone --depth 1 "$YODA_PORTAL_REPO" /opt/irods-ng/yoda-portal
if [ -f /opt/irods-ng/yoda-portal/requirements.txt ]; then
  grep -vE '^(mod-wsgi|mod_wsgi)' /opt/irods-ng/yoda-portal/requirements.txt >/tmp/yoda-portal-req.txt
  /opt/irods-ng/venv/bin/pip install -r /tmp/yoda-portal-req.txt
  rm -f /tmp/yoda-portal-req.txt
fi
mkdir -p /var/lib/irods-ng/flask-sessions /var/lib/irods-ng/monitor /opt/irods-ng/yoda-portal/config
cat >/opt/irods-ng/yoda-portal/flask.cfg <<'CFG'
import ssl

# General Flask configuration
SECRET_KEY          = "yoda-vm-dev-secret-change-in-production"
PORTAL_TITLE_TEXT   = "Yoda (irods-ng)"
YODA_VERSION        = "2.0"
YODA_ENVIRONMENT    = "development"
YODA_COMMIT         = "irods-ng-vm"
RESEARCH_ENABLED    = True
OPEN_SEARCH_ENABLED = False
DEPOSIT_ENABLED     = False
DATAREQUEST_ENABLED = False
TOKENS_ENABLED      = False
TOKEN_LIFETIME      = 72
SRAM_ENABLED        = False
CACHING_ENABLED     = False
OIDC_ENABLED        = False

# Logging configuration
LOG_API_CALL_DURATION = False

# Flask-Session configuration
SESSION_TYPE               = "filesystem"
SESSION_COOKIE_NAME        = "yoda_session"
SESSION_COOKIE_HTTPONLY    = True
SESSION_COOKIE_SECURE      = True
SESSION_COOKIE_SAMESITE    = "Lax"
PERMANENT_SESSION_LIFETIME = 3600
SESSION_USE_SIGNER         = True
SESSION_FILE_DIR           = "/var/lib/irods-ng/flask-sessions"

# iRODS authentication configuration (connects to local irods-ng :1247)
IRODS_ICAT_HOSTNAME = "127.0.0.1"
IRODS_ICAT_PORT     = "1247"
IRODS_DEFAULT_ZONE  = "tempZone"
IRODS_DEFAULT_RESC  = "irodsResc"
IRODS_SSL_CA_FILE   = "/etc/irods-ng/certs/server.crt"
IRODS_AUTH_SCHEME   = "pam_password"

_ssl_ctx = ssl.create_default_context(
    purpose=ssl.Purpose.SERVER_AUTH,
    cafile=IRODS_SSL_CA_FILE,
)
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
YODA_PORTAL_PATH   = "/opt/irods-ng/yoda-portal"
YODA_CONFIG_PATH   = "/opt/irods-ng/yoda-portal/config"
YODA_THEME_PATH    = "/opt/irods-ng/yoda-portal/themes"
YODA_THEME         = "uu"
YODA_THEME_MAPPING = {}
YODA_EUS_FQDN      = ""

# Data request & upload defaults
DATAREQUEST_HELP_CONTACT_NAME  = "Yoda Admin"
DATAREQUEST_HELP_CONTACT_EMAIL = "admin@yoda.local"
UPLOAD_PART_FILES              = True
TEXT_FILE_EXTENSIONS           = ["txt", "md", "json", "csv", "xml", "yml", "yaml"]

# Monitor thread configuration
MONITOR_OUTPUT_DIR  = "/var/lib/irods-ng/monitor"
MONITOR_SIGNAL_FILE = "/var/lib/irods-ng/monitor/signal"
CFG
chown -R rods:rods /opt/irods-ng /var/lib/irods-ng
# Yoda Portal util.py hardcodes /var/www/yoda/static and /var/www/yoda/<module>/static
mkdir -p /var/www
ln -sfn /opt/irods-ng/yoda-portal /var/www/yoda
chmod o+rx /opt/irods-ng /opt/irods-ng/yoda-portal

# 8. Hardened systemd units (LoadCredential= + bidirectional UDS SO_PEERCRED)
cat >/etc/systemd/system/rods-mover.service <<'UNIT'
[Unit]
Description=irods-ng Resource Mover (rods-mover)
After=network.target

[Service]
User=rods
Group=rods
LoadCredential=mover_private_key:/etc/irods-ng/secrets/mover_private_key
Environment=RODS_MOVER_BIND=127.0.0.1:8450
Environment=RODS_VAULT_ROOT=/var/lib/irods-ng/vault
Environment=RODS_STAGING_DIR=/var/lib/irods-ng/staging
Environment=RODS_CTRL_PUBLIC_KEY_FILE=/etc/irods-ng/certs/ctrl_public_key
ExecStart=/opt/irods-ng/bin/rods-mover
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

# Manage /run/irods-ng via tmpfiles.d so restarting either service never wipes the other's socket
cat >/etc/tmpfiles.d/irods-ng.conf <<'TMPFILES'
d /run/irods-ng 0750 rods rods -
TMPFILES
systemd-tmpfiles --create /etc/tmpfiles.d/irods-ng.conf

cat >/etc/systemd/system/rods-rule-engine.service <<'UNIT'
[Unit]
Description=irods-ng Stock Yoda Rule Engine (4-worker UDS pool)
After=network.target

[Service]
User=rods
Group=rods
ExecStart=/opt/irods-ng/venv/bin/python /opt/irods-ng/rule-engine/server.py \
  --bind unix:///run/irods-ng/rule-engine.sock \
  --ctrl-url unix:///run/irods-ng/ctrl-internal.sock \
  --workers 4 \
  --ruleset-dir /opt/irods-ng/yoda-ruleset
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

cat >/etc/systemd/system/rods-ctrl.service <<'UNIT'
[Unit]
Description=irods-ng Catalog Control Plane (rods-ctrl)
After=network.target postgresql.service rods-mover.service rods-rule-engine.service
Requires=postgresql.service

[Service]
User=rods
Group=rods
LoadCredential=ctrl_private_key:/etc/irods-ng/secrets/ctrl_private_key
LoadCredential=database_url:/etc/irods-ng/secrets/database_url
Environment=RODS_CTRL_BIND=0.0.0.0:8080
Environment=RODS_IRODS_BIND=0.0.0.0:1247
Environment=RODS_IRODS_TLS_CERT=/etc/irods-ng/certs/server.crt
Environment=RODS_IRODS_TLS_KEY=/etc/irods-ng/certs/server.key
Environment=RODS_MOVER_PUBLIC_KEY_FILE=/etc/irods-ng/certs/mover_public_key
Environment=RODS_RULE_ENGINE_URL=unix:///run/irods-ng/rule-engine.sock
Environment=RODS_INTERNAL_UDS=/run/irods-ng/ctrl-internal.sock
Environment=RODS_YODA_FAST_PEPS=1
Environment=RODS_ZONE_NAME=tempZone
ExecStart=/opt/irods-ng/bin/rods-ctrl serve
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

cat >/etc/systemd/system/yoda-portal.service <<'UNIT'
[Unit]
Description=Yoda Web Portal (gunicorn)
After=rods-ctrl.service

[Service]
User=rods
Group=rods
WorkingDirectory=/opt/irods-ng/yoda-portal
ExecStart=/opt/irods-ng/venv/bin/gunicorn -w 1 --threads 8 -b 127.0.0.1:5000 app:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

# 9. DavRODS WebDAV frontend (containerized via Podman on :8446 -> rods-ctrl :1247)
cat >/etc/systemd/system/yoda-davrods.service <<UNIT
[Unit]
Description=DavRODS WebDAV Frontend (pointing at irods-ng :1247)
After=network-online.target rods-ctrl.service
Wants=network-online.target

[Service]
ExecStartPre=-/usr/bin/podman rm -f yoda-davrods
ExecStart=/usr/bin/podman run --rm --name yoda-davrods \
  --network=host \
  -e DAVRODS_IRODS_HOST=127.0.0.1 \
  -e DAVRODS_IRODS_PORT=1247 \
  -e DAVRODS_IRODS_ZONE=tempZone \
  ${DAVRODS_IMAGE}
ExecStop=/usr/bin/podman stop -t 10 yoda-davrods
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

# Pre-pull DavRODS image if network permits (non-fatal if offline/arch-specific)
podman pull "$DAVRODS_IMAGE" || echo "[irods-ng] Note: DavRODS image pull deferred to first boot"

# 10. Apache HTTPS reverse proxy for Yoda Portal (:443 -> 127.0.0.1:5000)
install -m 0644 /etc/irods-ng/certs/server.crt /etc/pki/tls/certs/yoda-portal.crt
install -m 0600 /etc/irods-ng/certs/server.key /etc/pki/tls/private/yoda-portal.key
restorecon -RF /etc/pki/tls 2>/dev/null || true
setsebool -P httpd_can_network_connect 1 || true

# Disable Rocky default welcome page & default _default_:443 vhost in ssl.conf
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
    RequestHeader set X-Forwarded-Proto "https"
    ProxyPass /static/ !
    ProxyPassMatch "(?i)^/[^/]+/static/" !
    ProxyPass / http://127.0.0.1:5000/
    ProxyPassReverse / http://127.0.0.1:5000/
</VirtualHost>
APACHE
chcon -R -t httpd_sys_content_t /opt/irods-ng/yoda-portal/static 2>/dev/null || true

# Firewalld rules
systemctl enable --now firewalld || true
for p in 22/tcp 443/tcp 1247/tcp 8080/tcp 8446/tcp; do
  firewall-cmd --permanent --add-port="$p" || true
done
firewall-cmd --reload || true

# Enable & restart all services so newly rotated credentials/configs are loaded
systemctl daemon-reload
systemctl enable rods-mover rods-rule-engine rods-ctrl yoda-portal httpd yoda-davrods
systemctl restart rods-mover rods-rule-engine rods-ctrl yoda-portal httpd
systemctl restart yoda-davrods || true

# 11. Bootstrap default irodsResc, Yoda system collections, metadata schemas & demo researcher
sleep 3
/usr/local/bin/rods-cli iinit --endpoint http://127.0.0.1:8080 --zone tempZone --user rods --password-file /etc/irods-ng/secrets/admin_password || true
/usr/local/bin/iadmin mkresc irodsResc unixfilesystem 127.0.0.1:8450:/var/lib/irods-ng/vault || true
/usr/local/bin/iadmin mkgroup public || true
/usr/local/bin/iadmin mkgroup rodsadmin || true
for pgrp in priv-admin priv-category-add priv-group-add; do
  /usr/local/bin/iadmin mkgroup "$pgrp" || true
  /usr/local/bin/imeta add -u "$pgrp" manager "rods#tempZone" "" || true
  /usr/local/bin/imeta add -u "$pgrp" category "System" "" || true
  /usr/local/bin/imeta add -u "$pgrp" subcategory "Privileges" "" || true
  /usr/local/bin/imeta add -u "$pgrp" description "." "" || true
done
/usr/local/bin/iadmin mkgroup datamanager-test-automation || true
/usr/local/bin/imeta add -u datamanager-test-automation category "test-automation" "" || true
/usr/local/bin/imeta add -u datamanager-test-automation subcategory "Datamanager" "" || true
/usr/local/bin/imeta add -u datamanager-test-automation description "." "" || true
/usr/local/bin/iadmin atg rodsadmin rods || true
/usr/local/bin/iadmin atg priv-admin rods || true
/usr/local/bin/iadmin atg priv-category-add rods || true
/usr/local/bin/iadmin atg priv-group-add rods || true
/usr/local/bin/iadmin mkuser technicaladmin test admin || true
/usr/local/bin/iadmin atg public technicaladmin || true
/usr/local/bin/iadmin atg rodsadmin technicaladmin || true
/usr/local/bin/iadmin atg priv-admin technicaladmin || true
/usr/local/bin/iadmin atg priv-category-add technicaladmin || true
/usr/local/bin/iadmin atg priv-group-add technicaladmin || true
/usr/local/bin/iadmin mkuser datamanager test groupadmin || true
/usr/local/bin/iadmin atg public datamanager || true
/usr/local/bin/iadmin atg priv-category-add datamanager || true
/usr/local/bin/iadmin atg priv-group-add datamanager || true
/usr/local/bin/iadmin atg datamanager-test-automation datamanager || true
/usr/local/bin/iadmin mkuser researcher test user || true
/usr/local/bin/iadmin atg public rods || true
/usr/local/bin/iadmin atg public researcher || true
/usr/local/bin/iadmin mkgroup research-initial || true
/usr/local/bin/iadmin mkgroup vault-initial || true
/usr/local/bin/imeta add -u research-initial category test-automation "" || true
/usr/local/bin/imeta add -u research-initial subcategory initial "" || true
/usr/local/bin/imeta add -u vault-initial category test-automation "" || true
/usr/local/bin/iadmin atg research-initial researcher || true
/usr/local/bin/imkdir -p /tempZone/home/research-initial /tempZone/home/vault-initial /tempZone/yoda/schemas /tempZone/yoda/revisions /tempZone/yoda/flags || true
/usr/local/bin/ichmod -r inherit /tempZone/home/research-initial || true
/usr/local/bin/ichmod -r own research-initial /tempZone/home/research-initial || true
/usr/local/bin/ichmod -r read research-initial /tempZone/home/vault-initial || true

# Upload Yoda metadata schemas into /tempZone/yoda/schemas and mark user-selectable schemas
for sdir in /opt/irods-ng/yoda-ruleset/schemas/*/; do
  [ -d "$sdir" ] || continue
  sname="$(basename "$sdir")"
  /usr/local/bin/imkdir -p "/tempZone/yoda/schemas/${sname}" || true
  for f in "$sdir"*; do
    [ -f "$f" ] || continue
    /usr/local/bin/iput "$f" "/tempZone/yoda/schemas/${sname}/$(basename "$f")" || true
  done
  case "$sname" in
    default-3|default-2|core-2|dag-0|epos-msl-1|hptlab-1|teclab-1|vollmer-0)
      /usr/local/bin/imeta add -C "/tempZone/yoda/schemas/${sname}" org_schema_user_selectable True "" || true
      ;;
  esac
done
/usr/local/bin/ichmod -r read public /tempZone/yoda/schemas || true
/usr/local/bin/ichmod -r read researcher /tempZone/yoda/schemas || true

cat >/etc/motd <<'MOTD'
======================================================================
  Yoda + DavRODS + irods-ng Appliance (Rocky Linux 9)
======================================================================
  Services (via VirtualBox NAT port-forwarding on macOS host):
    Yoda Portal (HTTPS):  https://localhost:8443
    DavRODS (WebDAV):     https://localhost:8446
    iRODS Wire (TLS):     localhost:1247  (zone: tempZone)
    rods-ctrl HTTP API:   http://localhost:8080
    SSH:                  ssh -p 2222 yoda@localhost

  Default dev accounts (Argon2 hashes in the catalog; change with
  sudo -u rods CREDENTIALS_DIRECTORY=/etc/irods-ng/secrets \
    /opt/irods-ng/bin/rods-ctrl set-password --user <name>   # reads stdin):
    rods / rods (or $YODA_ADMIN_PASSWORD at provisioning)    (rodsadmin)
    technicaladmin / test      (rodsadmin + priv-admin + priv-category-add; can create groups)
    datamanager / test         (groupadmin + priv-category-add + datamanager-test-automation)
    researcher / test          (member of research-initial)

  Check status:
    sudo systemctl status rods-ctrl rods-mover rods-rule-engine yoda-portal yoda-davrods
======================================================================
MOTD

touch /var/lib/irods-ng/provisioned
echo "=== [irods-ng] Provisioning COMPLETE ==="
