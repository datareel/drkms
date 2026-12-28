#!/bin/bash
# drkms install from the Linux binaries package (dry run by default).
#   ./install_drkms.sh              shows what it would do
#   sudo ./install_drkms.sh --install
# Installs drkms, drkmsctl and drkms-get in /usr/local/bin, the drkms user
# and group, /etc/drkms (a commented drkms.conf if there is none),
# /var/lib/drkms, /var/log/drkms and drkms_server.service in
# /etc/systemd/system with a drop-in for /usr/local/bin. It does not
# enable or start the service, open a firewall port or run drkmsctl init.
# It also writes /etc/sysctl.d/90-drkms.conf to reserve ports
# 52073-52074 (in the ephemeral range). DRKMS_BUILD=<folder> chooses the
# build. On RHEL use the RPM instead.
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd)
DO=echo; [ "${1:-}" = --install ] && DO=
if [ -z "${DRKMS_BUILD:-}" ]; then
  m=$(sed -n 's/.* release \([0-9]*\).*/\1/p' /etc/redhat-release 2>/dev/null || true)
  case "$m" in 10) DRKMS_BUILD=rhel10 ;; 9) DRKMS_BUILD=rhel9 ;; *) DRKMS_BUILD=rhel8_openssl35 ;; esac
fi
B=$H/$DRKMS_BUILD
[ -f $B/drkms ] || { echo "no build folder $B" >&2; exit 1; }
(cd $B && sha256sum -c --quiet sha256sum.txt) || { echo "sha256 check of $B failed" >&2; exit 1; }
echo "build: $DRKMS_BUILD"
if rpm -q drkms >/dev/null 2>&1; then echo "the drkms RPM is installed; upgrade it with the RPM instead" >&2; exit 1; fi
if [ -n "$DO" ]; then echo "dry run, nothing changes; run with --install as root to install:"; else
  [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }; fi
$DO getent group drkms >/dev/null || $DO groupadd -r drkms
id drkms >/dev/null 2>&1 || $DO useradd -r -g drkms -d /var/lib/drkms -s /sbin/nologin -c "drkms key server" drkms
$DO install -m 755 $B/drkms $B/drkmsctl $B/drkms-get /usr/local/bin/
$DO install -d -m 755 /etc/drkms /etc/drkms/operators
if [ ! -f /etc/drkms/drkms.conf ]; then $DO install -m 640 -o root -g drkms $H/etc/drkms.conf /etc/drkms/drkms.conf
else echo "keeping /etc/drkms/drkms.conf"; fi
$DO install -d -m 700 -o drkms -g drkms /var/lib/drkms /var/log/drkms
if [ ! -f /etc/sysctl.d/90-drkms.conf ]; then $DO install -D -m 644 $H/etc/sysctl-90-drkms.conf /etc/sysctl.d/90-drkms.conf
else echo "keeping /etc/sysctl.d/90-drkms.conf"; fi
cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)
case ",$cur," in *,52073-52074,*) ;; *) $DO sysctl -q -w net.ipv4.ip_local_reserved_ports="${cur:+$cur,}52073-52074" || true ;; esac
$DO install -D -m 644 $H/etc/drkms_server.service /etc/systemd/system/drkms_server.service
$DO install -d /etc/systemd/system/drkms_server.service.d
if [ -n "$DO" ]; then echo "write /etc/systemd/system/drkms_server.service.d/local.conf (ExecStart=/usr/local/bin/drkms)"
else printf '[Service]\nExecStart=\nExecStart=/usr/local/bin/drkms -c /etc/drkms/drkms.conf\n' > /etc/systemd/system/drkms_server.service.d/local.conf; fi
command -v restorecon >/dev/null && $DO restorecon -R /usr/local/bin /etc/drkms /var/lib/drkms /var/log/drkms || true
$DO systemctl daemon-reload || true
echo "Next: certificates and drkms.conf, drkmsctl init, then systemctl enable --now drkms_server (docs/README.txt)"
