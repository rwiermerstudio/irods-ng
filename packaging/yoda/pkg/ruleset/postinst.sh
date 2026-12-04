#!/bin/sh
set -e
install -d -o irods -g irods -m 0750 /var/lib/yoda/ruleset /var/lib/yoda/ruleset/pregenerated /var/log/yoda/jobs 2>/dev/null \
  || install -d -m 0750 /var/lib/yoda/ruleset /var/lib/yoda/ruleset/pregenerated /var/log/yoda/jobs
if /usr/bin/yoda-admin config validate >/dev/null; then
  /usr/bin/yoda-admin config render --component ruleset
else
  echo "yoda-ruleset: /etc/yoda/yoda.yml is not valid; fix it and run 'yoda-admin config render'" >&2
fi
/usr/sbin/yoda-ruleset-enable || true
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  # New iRODS agents load the new rules; restart the scheduler so it uses the new tools.
  systemctl try-restart yoda-jobs.service || true
fi
echo "yoda-ruleset installed. Next: 'sudo -u irods yoda-admin zone upgrade' (first install and every upgrade)."
exit 0
