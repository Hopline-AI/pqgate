#!/bin/sh
set -e

# deb: configure [old-version]. rpm: 1 on install, 2 on upgrade.
case "$1" in
configure | 1 | 2) ;;
*) exit 0 ;;
esac

if ! getent group pqgate >/dev/null; then
	groupadd --system pqgate
fi
if ! getent passwd pqgate >/dev/null; then
	nologin=/usr/sbin/nologin
	[ -x "$nologin" ] || nologin=/sbin/nologin
	useradd --system --gid pqgate --no-create-home --home-dir /nonexistent \
		--shell "$nologin" --comment pqgate pqgate
fi

chown root:pqgate /etc/pqgate /etc/pqgate/pqgate.yaml
chmod 0750 /etc/pqgate
chmod 0640 /etc/pqgate/pqgate.yaml
chown pqgate:pqgate /var/log/pqgate
chmod 0750 /var/log/pqgate

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi

# Fresh install only, not upgrades.
if [ "$1" = 1 ] || { [ "$1" = configure ] && [ -z "$2" ]; }; then
	cat <<'EOF'

pqgate is installed but not running. Next:
  1. Edit /etc/pqgate/pqgate.yaml and put your certificates in /etc/pqgate.
  2. pqgate check -config /etc/pqgate/pqgate.yaml
  3. systemctl enable --now pqgate

EOF
fi
