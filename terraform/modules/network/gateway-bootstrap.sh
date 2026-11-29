#!/bin/bash
set -eu
cat >/etc/sysctl.d/90-cs2-routing.conf <<'EOF'
net.ipv4.ip_forward = 1
EOF
sysctl -p /etc/sysctl.d/90-cs2-routing.conf
cat >/usr/local/sbin/cs2-nat <<'EOF'
#!/bin/bash
set -eu
wan=$(ip -4 route show default | awk 'NR==1 {print $5}')
for source in 10.72.10.0/24 10.72.20.0/24; do
  iptables -t nat -C POSTROUTING -s "$source" ! -d 10.72.0.0/15 -o "$wan" -j MASQUERADE ||
    iptables -t nat -A POSTROUTING -s "$source" ! -d 10.72.0.0/15 -o "$wan" -j MASQUERADE
done
EOF
chmod 755 /usr/local/sbin/cs2-nat
cat >/etc/systemd/system/cs2-nat.service <<'EOF'
[Unit]
Description=CS2 private subnet egress
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/cs2-nat
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now cs2-nat
