#!/bin/sh
set -e
install -d -m 0755 /etc/yoda/yoda.d /etc/yoda/generated /var/lib/yoda /var/log/yoda
install -d -m 0700 /etc/yoda/secrets
# Generate the secrets Yoda can create itself (never overwrites existing ones).
/usr/bin/yoda-admin secrets init >/dev/null
exit 0
