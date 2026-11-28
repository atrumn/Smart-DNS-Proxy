English | [Русский](README.ru.md)

# Smart DNS Proxy

A lightweight **Smart DNS + transparent L4 SNI Proxy (`DNS + SNI proxy`)** solution for **Debian / Ubuntu** VPS servers, featuring a Compal RXM-G1–inspired Web Admin Panel, XML-based domain grouping (`domains.xml`), 24-hour per-group traffic analytics, and an `nftables` IP whitelist with automatic TTL expiration and one-click dynamic IP authorization links.

## Architecture

- **Smart DNS (`dnsmasq`)**: Resolves domains defined in `domains.xml` to your VPS public IPv4 address (`port 53`, plus optional alternate DNS port `5353` redirected via `nftables`), while forwarding all other DNS queries to your configured upstream resolvers (`1.1.1.1` / `8.8.8.8`).
- **Transparent SNI Proxy (`nginx` `stream` + `ssl_preread`)**: Inspects the TLS ClientHello SNI hostname on port `443` and proxies TLS traffic strictly for allowed domains without MITM or SSL termination. Non-listed SNI hostnames are rejected.
- **Firewall & Dynamic Whitelist (`nftables`)**: Isolates rules in an independent `table inet smart_sni`. Access to DNS (`53`, `5353`) and SNI (`443`) is allowed **only** for IPv4 addresses/CIDRs present in `@smart_sni_whitelist`. Active clients automatically renew their TTL on DNS/SNI activity; inactive clients are reaped after `whitelist_ttl_minutes`.
- **Web Admin Panel (`app/server.py`)**: Zero-dependency Python HTTP server managing `domains.xml`, whitelist IPs, ports, credentials, and real-time 24h logs.

## Web Panel Features

1. **Statistics**: Trailing 24-hour traffic counters (`RX`, `TX`, total bytes), interactive SVG **Donut Chart** grouped by `domains.xml` categories, hourly traffic chart, and top requested SNI hosts.
2. **Whitelist**: Live list of authorized IPv4 addresses/CIDRs with last activity timestamp and remaining TTL, manual add (`+`) and remove (`-`) actions, and quick access to the IP authorization link.
3. **Domains**: Full management of `domains.xml` groups — edit domains and colors per group, create/delete groups, and import/export raw `domains.xml`. Includes 4 default groups (`OpenAI / ChatGPT`, `Discord`, `Anthropic / Claude`, `Google AI / Gemini`).
4. **Settings**: Per-section save controls for:
   - Web panel admin username & password (PBKDF2-SHA256 hashed);
   - VPS IPv4, DNS port (`53`), alternate DNS port (`5353`), SNI port (`443`), and Upstream DNS 1/2;
   - Dynamic IP authorization URL path (with token regeneration & one-click copy) and Whitelist TTL (in minutes, default `1440` = 24 hours).

## Requirements

- **OS**: Debian 11 / 12+ or Ubuntu 22.04 / 24.04 / 26.04+ with `systemd`
- **Privileges**: `root` access (`sudo`)
- **Open ports** (default):
  - `53/udp`, `53/tcp` — Primary Smart DNS
  - `5353/udp`, `5353/tcp` — Alternate Smart DNS (optional, redirected to `:53`)
  - `443/tcp` — Transparent TLS SNI Proxy
  - `8080/tcp` — Web Admin Panel & Dynamic IP Auth URL (configurable)

## One-Command Installation

Run on a fresh or existing Debian / Ubuntu VPS as `root`:

```sh
wget -qO install.sh https://raw.githubusercontent.com/atrumn/Smart-DNS-Proxy/main/install.sh && sudo sh install.sh
```

The installer will ask you to confirm (or press `Enter` for defaults):
- **Admin login** (default: `admin`)
- **Admin password** (default: random 6-character alphanumeric password)
- **Web panel port** (default: `8080`)
- **Server public IPv4** (default: auto-detected)

After completion, it prints your Web Panel URL, credentials, DNS/SNI ports, and unique **IP Auth URL**.

### Non-Interactive Installation

```sh
wget -qO install.sh https://raw.githubusercontent.com/atrumn/Smart-DNS-Proxy/main/install.sh && \
sudo NONINTERACTIVE=1 PANEL_USER=admin PANEL_PASSWORD=MyPass1 PANEL_PORT=8080 sh install.sh
```

### Updating & Uninstalling

Re-running `sudo sh install.sh` updates the application code in `/opt/smart-sni` while preserving your existing `/etc/smart-sni/domains.xml`, `/etc/smart-sni/whitelist.json`, and port/auth-token settings.

To uninstall:

```sh
# Keep /etc/smart-sni configs and /var/log/smart-sni logs:
sudo sh install.sh --uninstall

# Remove everything including configs and logs:
sudo sh install.sh --uninstall --purge
```

## Usage Guide

### 1. Authorize Your Client IP
Clients are **not** whitelisted automatically just by sending DNS packets — `nftables` drops unauthorized DNS/SNI traffic. Authorize a client IP in one of two ways:
- **Dynamic IP Auth URL** (recommended for dynamic ISP IPs): Open the **IP Auth URL** (`http://<VPS_IP>:8080/auth/<token>`) from the device or browser on the target network. It displays a confirmation page showing the authorized IP and TTL (`Ваш IP <ip> авторизован`) or `Недействительный токен` if the token is wrong/revoked. Calling the URL with `?format=json` or `Accept: application/json` returns JSON for scripts/cron/routers.
- **Manual Whitelist**: Log in to the Web Panel -> **Whitelist** -> click `+` to add a static IPv4 or CIDR subnet (e.g. `203.0.113.50` or `198.51.100.0/24`).

### 2. Configure DNS on Your Router or Device
Set the primary DNS server on your router (recommended) or client OS to your VPS IPv4 address (`port 53`, or `5353` if port 53 is intercepted by your ISP). Leave secondary DNS empty or avoid mixing with non-Smart DNS servers so queries for proxied domains always resolve via Smart DNS.

### 3. Manage Domain Groups (`domains.xml`)
Open **Domains** in the Web Panel to add or remove hostnames inside groups. Subdomains are matched automatically (e.g., `openai.com` matches `api.openai.com`). Changes immediately regenerate `dnsmasq` and `nginx` configs and reload services.

### 4. Local Demo / Frontend Preview
You can preview the Web Panel locally on macOS/Linux without touching system firewalls:

```sh
python3 app/server.py --demo --host 127.0.0.1 --port 8088 --data-dir /tmp/smart-sni-demo
```

## Service Management

```sh
systemctl status smart-sni-panel dnsmasq nginx
journalctl -u smart-sni-panel -f
nft list table inet smart_sni
```

## License

This project is licensed under the [MIT License](LICENSE).
