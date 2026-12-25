#!/bin/sh
# Set up and start the Moley service (user, group, units). Whoever ran the
# install through sudo may control it; others join the moley group.
set -e
# The profile is for AppArmor 4, the first that can restrict what it allows.
if [ -f /etc/apparmor.d/moley-ui ] && [ -f /etc/apparmor.d/abi/4.0 ]; then
  apparmor_parser --replace /etc/apparmor.d/moley-ui || true
fi
/usr/bin/moley service install || echo "moley: the service didn't start; see: journalctl -u moley" >&2
exit 0
