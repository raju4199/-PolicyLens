#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'Run with sudo bash install.sh VM_IPV4'; exit 1; }
ip=${1:-}
node_path=$(command -v node) || { echo 'Install Node.js 24 system-wide first.'; exit 1; }
"$node_path" -e "if(+process.versions.node.split('.')[0]<24||require('node:net').isIP(process.argv[1])!==4||['0.0.0.0','255.255.255.255'].includes(process.argv[1]))process.exit(1);require('node:sqlite')" "$ip" || { echo 'Use Node.js 24+ and a specific VM IPv4 address.'; exit 1; }
command -v openssl >/dev/null
command -v systemctl >/dev/null
id policylens >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/policylens --shell /usr/sbin/nologin policylens
app=/opt/policylens
data=/var/lib/policylens
etc=/etc/policylens
install -d -m 755 "$app"
install -d -m 700 -o policylens -g policylens "$data"
install -d -m 750 -g policylens "$etc"
install -m 644 chat-core.js chat-gateway.cjs chat-ui.js chat.css stream.cjs live.js policy-context.js fleet.js device-setup.js collector.cjs insights.js overview.js telemetry.js insights.css index.html analysis-worker.js app.js engine.js sets.js public-catalog.js device.js fortigate.js library.js governance.js profiles.js review.js views.js audit.js audit.css portal.js workspace.js workflows.js workspace.css operations.cjs portal.css server.cjs DEPLOY.md README.md USER_GUIDE.md OPERATIONS.md CHAT.md sample.csv baseline.csv "$app/"
if [[ ! -f "$etc/server.crt" && ! -f "$etc/server.key" ]]; then
  umask 077
  openssl req -x509 -nodes -newkey rsa:3072 -days 365 -subj "/CN=$ip" -addext "subjectAltName=IP:$ip" -keyout "$etc/server.key" -out "$etc/server.crt"
fi
openssl x509 -in "$etc/server.crt" -noout -fingerprint -sha256
chown root:policylens "$etc/server.key" "$etc/server.crt"
chmod 640 "$etc/server.key" "$etc/server.crt"
runuser -u policylens -- "$node_path" --version
if [[ ! -f "$data/portal.sqlite" ]]; then
  runuser -u policylens -- env POLICYLENS_DATA="$data" "$node_path" "$app/server.cjs" add-user admin
fi
cat > /etc/systemd/system/policylens.service <<UNIT
[Unit]
Description=PolicyLens firewall audit portal
After=network-online.target
Wants=network-online.target
[Service]
User=policylens
Group=policylens
WorkingDirectory=$app
Environment=POLICYLENS_DATA=$data
Environment=HOST_IP=$ip
Environment=PORT=8834
Environment=TLS_CERT=$etc/server.crt
Environment=TLS_KEY=$etc/server.key
ExecStart=$node_path $app/server.cjs
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$data
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/policylens.service
systemctl daemon-reload
systemctl enable policylens
systemctl restart policylens
sleep 2
systemctl is-active --quiet policylens || { journalctl -u policylens -n 15 --no-pager; exit 1; }
echo "Open https://$ip:8834 on your management network."
