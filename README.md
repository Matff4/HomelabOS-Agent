# HomelabOS Agent

This collector is optional. For [direct PVE monitoring](https://github.com/Matff4/HomelabOS/blob/master/docs/PVE.md), install Proxmox VE 2 and enter a read-only token on the Pi. Its widgets no longer consume collector reports.

For outbound collection on core 1.5+, first install **Agents** from the Pi marketplace. It adds pairing, revocation, report storage in memory and the TLS listener. Core 1.4 had these built in. The collector can run in one management LXC or VM. It listens for no commands. The PVE collector below remains available for legacy deployments.

## Prepare a Debian LXC

Start with an unprivileged Debian container, 1 vCPU, 512 MiB RAM, 4 GiB disk, working DNS, synchronized time and a stable IP. Enable automatic start. Permit outbound TCP to the Pi on 8443 and your PVE host on 8006. Restrict the Pi's 8443 listener to the management network. The dashboard on port 8000 and VNC should only be accessible to trusted administrators.

Run as root inside the container. These commands download release v0.1.0 and verify the binary against the published checksums. Inspect the installer before running it.

```sh
apt-get update
apt-get install -y ca-certificates curl
mkdir -p /root/hos-install && cd /root/hos-install
base=https://github.com/Matff4/HomelabOS-Agent/releases/download/v0.1.0
for file in install.sh homelabos-agent.service SHA256SUMS homelabos-agent-linux-$(dpkg --print-architecture); do
  curl -fLSs "$base/$file" -o "$file" || exit 1
done
sha256sum --ignore-missing -c SHA256SUMS && sh install.sh
```

The installer creates a dedicated unprivileged account and preserves any existing identity and configuration. It does not start the service before pairing.

## Pair

Edit `/etc/homelabos-agent/agent.json`. Use the address reachable from the LXC.

```json
{"name":"Rack A","core":"172.16.8.183:8443"}
```

Open **Dashboard Settings → Agents → Pair agent** on the Pi. For copy and paste from a workstation, forward the console using an authorized Pi SSH account with `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 USER@PI` and open http://127.0.0.1:8000/ locally. Only the local console can manage agents or view PVE data. Keep the enrollment code private.

```sh
runuser -u homelabos-agent -- /usr/local/bin/homelabos-agent pair
runuser -u homelabos-agent -- /usr/local/bin/homelabos-agent once
systemctl enable --now homelabos-agent
```

Paste the code at the prompt. The code pins the server certificate and carries a single-use random secret. It expires in five minutes. Enrollment creates a P-256 private key locally and obtains a two-year client certificate. Reports use mutual TLS 1.3. Revoke the agent in Dashboard Settings to reject further reports. To re-pair, stop the service, revoke its old identity, move `/var/lib/homelabos-agent/identity.json` aside securely and repeat enrollment. Do not clone a paired identity. The Pi keeps its CA and registry in data/agents outside dashboard backups. Losing these files requires re-pairing.

## Add Proxmox VE

1. In Datacenter → Permissions create a dedicated user such as `homelabos@pve` and a privilege-separated token named `monitor`. A custom read-only role with Sys.Audit, VM.Audit and Datastore.Audit covers the resources requested. Grant it to **both** the user and token on the monitored paths with propagation. For the entire cluster use / and review its scope. No SSH or management rights are needed.
2. Place the token **secret only** in `/etc/homelabos-agent/pve.token`. Keep it out of command history. For the default PVE CA copy only the public `/etc/pve/pve-root-ca.pem` from a trusted source into `/etc/homelabos-agent/pve-ca.pem`. Verify its fingerprint out of band. Use the certificate's DNS name. Omit ca_file for a publicly trusted certificate.
3. Edit the existing configuration. The agent has no inbound web interface.

```json
{
  "name": "Rack A",
  "core": "172.16.8.183:8443",
  "pve": {
    "url": "https://pve01.example.lan:8006",
    "token_id": "homelabos@pve!monitor",
    "token_file": "/etc/homelabos-agent/pve.token",
    "ca_file": "/etc/homelabos-agent/pve-ca.pem"
  }
}
```

```sh
chown root:homelabos-agent /etc/homelabos-agent/agent.json /etc/homelabos-agent/pve.token
chmod 640 /etc/homelabos-agent/agent.json /etc/homelabos-agent/pve.token
runuser -u homelabos-agent -- /usr/local/bin/homelabos-agent once
systemctl restart homelabos-agent
journalctl -u homelabos-agent -n 20
```

Only the legacy 1.x Proxmox VE widgets on core 1.4 use these reports. Data reflects token visibility. Reports expire after 60 seconds. If the configured PVE endpoint goes down, the agent reports a connection error. Use another endpoint from the same cluster if needed. Other platforms are planned.

## Build and test

Go 1.23 or newer. No external modules. Run `go test ./...` and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o homelabos-agent .`. The HomelabOS core repository contains the cross-language integration test. Set AGENT_BIN to the absolute path of a native build.
