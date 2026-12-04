#!/usr/bin/env bash
# yoda-provider entrypoint: configuration is a function of /etc/yoda (yoda.yml + secrets + tls)
# and the database. The container keeps no state of its own except the vault volume.
set -euo pipefail
log() { echo "[yoda-provider] $*"; }
# Health = server answers AND the zone is at the packaged version (marker written below).
READY=/run/yoda-provider.ready
rm -f "$READY"

log "validating and rendering /etc/yoda/yoda.yml"
yoda-admin config validate
yoda-admin config render --component ruleset
chown irods:irods /etc/yoda/generated/ruleset/rules_uu.cfg

# The TLS key is mounted root-only; iRODS runs as irods and needs its own copy.
install -d -o irods -g irods -m 0700 /etc/irods/tls
for f in provider.crt provider.key dhparams.pem; do
  [ -f "/etc/yoda/tls/$f" ] && install -o irods -g irods -m 0600 "/etc/yoda/tls/$f" /etc/irods/tls/
done
python3 /usr/lib/yoda/provider/provider-config.py /etc/irods/setup_provider.json

if [ "${YODA_ROLE:-provider}" = jobs ]; then
  # Same image, second role: the scheduled jobs, as the iRODS service account, against the provider.
  python3 - <<'PY'
import json, os
s = json.load(open("/etc/irods/setup_provider.json"))
os.makedirs("/var/lib/irods/.irods", exist_ok=True)
json.dump(s["service_account_environment"], open("/var/lib/irods/.irods/irods_environment.json", "w"), indent=4)
PY
  rm -f /etc/irods/setup_provider.json; chown -R irods:irods /var/lib/irods/.irods
  install -d -o irods -g irods /var/log/yoda/jobs
  ADMIN_PW="$(python3 -c 'import sys; sys.path.insert(0,"/usr/lib/yoda/admin"); from yoda_admin import secrets; print(secrets.read("irods_admin_password"))')"
  log "jobs: waiting for the provider"
  until su irods -s /bin/bash -c "printf '%s\n' '$ADMIN_PW' | iinit" >/dev/null 2>&1; do sleep 5; done
  unset ADMIN_PW
  touch "$READY"
  exec su irods -s /bin/bash -c "exec yoda-admin jobs scheduler"
fi
export PGPASSWORD="$(python3 -c 'import json;print(json.load(open("/etc/irods/setup_provider.json"))["server_config"]["plugin_configuration"]["database"]["password"])')"
DBH=$(python3 -c 'import json;d=json.load(open("/etc/irods/setup_provider.json"))["server_config"]["plugin_configuration"]["database"];print(d["host"],d["port"],d["username"],d["name"])')
read -r DB_HOST DB_PORT DB_USER DB_NAME <<<"$DBH"

log "waiting for PostgreSQL at $DB_HOST:$DB_PORT"
for i in $(seq 1 120); do
  psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c 'select 1' >/dev/null 2>&1 && break
  sleep 1
done

if psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -tAc "select 1 from r_zone_main limit 1" 2>/dev/null | grep -q 1; then
  log "catalog exists: writing server_config.json and the service account environment"
  python3 - <<'PY'
import json, os, pwd
s = json.load(open("/etc/irods/setup_provider.json"))
with open("/etc/irods/server_config.json", "w") as fh:
    json.dump(s["server_config"], fh, indent=4)
os.makedirs("/var/lib/irods/.irods", exist_ok=True)
with open("/var/lib/irods/.irods/irods_environment.json", "w") as fh:
    json.dump(s["service_account_environment"], fh, indent=4)
db = s["server_config"]["plugin_configuration"]["database"]
# The ODBC data source setup_irods.py writes on first setup.
with open("/var/lib/irods/.odbc.ini", "w") as fh:
    fh.write("[iRODS Catalog]\nDriver=PostgreSQL\nDescription=iRODS Catalog\nTrace=No\n"
             f"Database={db['name']}\nServername={db['host']}\nPort={db['port']}\n"
             "ReadOnly=No\nConnSettings=\n")
PY
chown irods:irods /var/lib/irods/.odbc.ini
  # Files setup_irods.py copies on first setup; without core.dvm the rule language
  # cannot read session variables (RE_UNABLE_TO_READ_SESSION_VAR).
  for f in core.dvm core.fnm; do
    [ -e "/etc/irods/$f" ] || install -o irods -g irods -m 0644 "/var/lib/irods/packaging/$f.template" "/etc/irods/$f"
  done
else
  log "empty catalog: running setup_irods.py (first start of this zone)"
  python3 /var/lib/irods/scripts/setup_irods.py --json_configuration_file=/etc/irods/setup_provider.json
  # setup_irods.py starts the server; stop it, the entrypoint runs it in the foreground below.
  su irods -s /bin/bash -c "irodsServer --help" >/dev/null 2>&1 || true
  pkill -u irods irodsServer || true; sleep 3
fi
rm -f /etc/irods/setup_provider.json
chown -R irods:irods /etc/irods /var/lib/irods/.irods

log "hooking the Yoda ruleset into iRODS"
/usr/sbin/yoda-ruleset-enable
chown -h irods:irods /etc/irods/* || true

install -d -o irods -g irods /var/run/irods /var/lib/irods/log
chown irods:irods /var/lib/irods && find /var/lib/irods -path /var/lib/irods/Vault -prune -o -exec chown -h irods:irods {} +
log "starting iRODS"
su irods -s /bin/bash -c "exec irodsServer --stdout" &
SERVER=$!
trap 'kill -TERM $SERVER; wait $SERVER' TERM INT

ADMIN_PW="$(yoda-admin secrets list >/dev/null; python3 -c 'import sys; sys.path.insert(0,"/usr/lib/yoda/admin"); from yoda_admin import secrets; print(secrets.read("irods_admin_password"))')"
for i in $(seq 1 60); do
  su irods -s /bin/bash -c "printf '%s\n' '$ADMIN_PW' | iinit" >/dev/null 2>&1 && break
  sleep 2
done
unset ADMIN_PW PGPASSWORD

if [ "${YODA_ZONE_UPGRADE:-1}" = 1 ]; then
  log "yoda-admin zone upgrade"
  if su irods -s /bin/bash -c "yoda-admin zone upgrade --wait 120"; then touch "$READY"
  else log "zone upgrade failed; see above (the server keeps running, the container reports unhealthy)"; fi
else
  touch "$READY"
fi
log "ready"
wait $SERVER
