#!/usr/bin/env bash
set -euo pipefail
# Create identifiable test entries on this node without attempting remote logins.
for n in 1 2 3 4 5; do
  logger -p authpriv.info -t sshd -- "Failed password for invalid user cs2-test from 192.0.2.44 port 22222 ssh2 (fixture $n)"
done
sudo journalctl SYSLOG_IDENTIFIER=sshd --since '1 minute ago' --no-pager | grep 'cs2-test'
