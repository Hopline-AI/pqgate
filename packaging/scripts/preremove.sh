#!/bin/sh
set -e

# deb: remove (or upgrade, deconfigure, failed-upgrade). rpm: 0 on erase, 1 on upgrade.
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac

if [ -d /run/systemd/system ]; then
	systemctl stop pqgate.service || true
fi
if command -v systemctl >/dev/null; then
	systemctl disable --quiet pqgate.service || true
fi
