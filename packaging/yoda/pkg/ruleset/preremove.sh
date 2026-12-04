#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl stop yoda-jobs.service 2>/dev/null || true; fi
exit 0
