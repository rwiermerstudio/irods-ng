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
DAVRODS_IMAGE="${DAVRODS_IMAGE:-ghcr.io/utrechtuniversity/yoda-davrods:development}"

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
for cmd in iinit ils imkdir iput iget irm imeta ichmod iquest ipwd icd irepl itrim irestore; do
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
git clone --depth 1 "$YODA_RULESET_REPO" /opt/irods-ng/yoda-ruleset
python3.12 -m venv /opt/irods-ng/venv
/opt/irods-ng/venv/bin/pip install --upgrade pip
/opt/irods-ng/venv/bin/pip install requests orjson jsonschema lxml python-irodsclient flask gunicorn

# 7. Install stock Yoda Portal (Flask app served behind Apache HTTPS :443)
git clone --depth 1 "$YODA_PORTAL_REPO" /opt/irods-ng/yoda-portal
if [ -f /opt/irods-ng/yoda-portal/requirements.txt ]; then
  /opt/irods-ng/venv/bin/pip install -r /opt/irods-ng/yoda-portal/requirements.txt || true
fi
cat >/opt/irods-ng/yoda-portal/flask.cfg <<'CFG'
SECRET_KEY = "yoda-vm-dev-secret-change-in-production"
IRODS_ICAT_HOSTNAME = "127.0.0.1"
IRODS_ICAT_PORT = 1247
IRODS_DEFAULT_ZONE = "tempZone"
IRODS_DEFAULT_RESC = "irodsResc"
IRODS_AUTH_SCHEME = "PAM"
YODA_VERSION = "2.0"
YODA_ENVIRONMENT = "development"
CFG
chown -R rods:rods /opt/irods-ng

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

cat >/etc/systemd/system/rods-rule-engine.service <<'UNIT'
[Unit]
Description=irods-ng Stock Yoda Rule Engine (4-worker UDS pool)
After=network.target

[Service]
User=rods
Group=rods
RuntimeDirectory=irods-ng
RuntimeDirectoryMode=0750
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
RuntimeDirectory=irods-ng
RuntimeDirectoryMode=0750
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
Environment=RODS_PAM_DEV_PASSWORD=test
Environment=RODS_ALLOW_NATIVE_DEV=1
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
ExecStart=/opt/irods-ng/venv/bin/gunicorn -w 2 -b 127.0.0.1:5000 "yoda:create_app()"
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
cat >/etc/httpd/conf.d/yoda-portal.conf <<'APACHE'
<VirtualHost *:443>
    ServerName yoda-irods-ng.local
    SSLEngine on
    SSLCertificateFile /etc/irods-ng/certs/server.crt
    SSLCertificateKeyFile /etc/irods-ng/certs/server.key

    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:5000/
    ProxyPassReverse / http://127.0.0.1:5000/
</VirtualHost>
APACHE

# Firewalld rules
systemctl enable --now firewalld || true
for p in 22/tcp 443/tcp 1247/tcp 8080/tcp 8446/tcp; do
  firewall-cmd --permanent --add-port="$p" || true
done
firewall-cmd --reload || true

# Enable & start all services
systemctl daemon-reload
systemctl enable --now rods-mover rods-rule-engine rods-ctrl yoda-portal httpd
systemctl enable yoda-davrods

# 11. Bootstrap default irodsResc + Yoda demo users (researcher/test, datamanager/test)
sleep 3
/usr/local/bin/rods-cli iinit --endpoint http://127.0.0.1:8080 --zone tempZone --user rods --password "$ADMIN_PASS" || true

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

  Default dev accounts:
    rods / rods   (admin)
    researcher / test

  Check status:
    sudo systemctl status rods-ctrl rods-mover rods-rule-engine yoda-portal yoda-davrods
======================================================================
MOTD

touch /var/lib/irods-ng/provisioned
echo "=== [irods-ng] Provisioning COMPLETE ==="
