#!/bin/sh
# Run as root inside a dedicated Debian LXC or VM. Keeps existing config and keys.
set -eu
cd "$(dirname "$0")"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported CPU" >&2; exit 1 ;;
esac
bin="homelabos-agent-linux-$arch"
if [ ! -f "$bin" ]; then
  echo "Download the $bin release and SHA256SUMS beside this installer." >&2
  exit 1
fi
grep "  $bin\$" SHA256SUMS | sha256sum -c -
user=homelabos-agent
getent passwd "$user" >/dev/null || useradd -r -U -d /var/lib/$user -s /usr/sbin/nologin "$user"
install -d -m 0750 -o root -g "$user" /etc/$user
install -d -m 0700 -o "$user" -g "$user" /var/lib/$user
install -m 0755 "$bin" /usr/local/bin/$user
install -m 0644 "$user.service" /etc/systemd/system/
if [ ! -f /etc/$user/agent.json ]; then
  printf '%s\n' '{"name":"management","core":"REPLACE-PI-ADDRESS:8443"}' > /etc/$user/agent.json
  chown root:$user /etc/$user/agent.json
  chmod 0640 /etc/$user/agent.json
fi
systemctl daemon-reload
echo "Edit /etc/$user/agent.json, then run as root"
echo "  runuser -u $user -- /usr/local/bin/$user pair"
echo "  systemctl enable --now $user"
