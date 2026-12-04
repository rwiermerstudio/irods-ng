#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl stop yoda-portal.service 2>/dev/null || true; fi
exit 0
