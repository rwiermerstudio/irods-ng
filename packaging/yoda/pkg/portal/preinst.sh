#!/bin/sh
set -e
getent group yoda-portal >/dev/null || groupadd --system yoda-portal
getent passwd yoda-portal >/dev/null || useradd --system --gid yoda-portal --home-dir /var/lib/yoda/portal \
  --shell /usr/sbin/nologin yoda-portal
exit 0
