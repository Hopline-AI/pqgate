#!/bin/sh
set -e

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

# deb only: purge also drops the logs. The pqgate user stays, as Debian policy suggests.
if [ "$1" = purge ]; then
	rm -rf /var/log/pqgate
fi
