#!/bin/sh
# POSIX sh installer for Smart DNS Proxy (Debian / Ubuntu)
set -eu

REPO_OWNER="${REPO_OWNER:-atrumn}"
REPO_NAME="${REPO_NAME:-Smart-DNS-Proxy}"
REPO_REF="${REPO_REF:-main}"
REPO_TARBALL_URL="${REPO_TARBALL_URL:-https://github.com/${REPO_OWNER}/${REPO_NAME}/archive/refs/heads/${REPO_REF}.tar.gz}"

APP_DST="/opt/smart-sni"
ETC_DST="/etc/smart-sni"
LOG_DST="/var/log/smart-sni"
TMP_DIR=""

log() {
    printf '[install] %s\n' "$*"
}

warn() {
    printf '[install] WARN: %s\n' "$*" >&2
}

err() {
    printf '[install] ERROR: %s\n' "$*" >&2
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT INT TERM

usage() {
    cat <<'EOF'
Smart DNS Proxy Installer (Debian / Ubuntu)

Usage:
  sudo sh install.sh [OPTIONS]

Options:
  -h, --help      Show this help message and exit
  --uninstall     Stop services and remove installed binaries/unit/configs (keeps /etc/smart-sni)
  --purge         Used with --uninstall to also delete /etc/smart-sni and /var/log/smart-sni

Environment variables (optional, useful with NONINTERACTIVE=1):
  NONINTERACTIVE=1          Skip interactive prompts and use defaults/env values
  PANEL_USER=<user>         Web panel admin username (default: admin)
  PANEL_PASSWORD=<pass>     Web panel admin password (default: random 6-char)
  PANEL_PORT=<port>         Web panel HTTP port (default: 8080)
  VPS_IPV4=<ip>             Public IPv4 returned by Smart DNS (default: auto-detected)
  REPO_REF=<branch|tag>     GitHub branch or tag to download when run standalone (default: main)
EOF
}

ACTION="install"
PURGE=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --uninstall)
            ACTION="uninstall"
            ;;
        --purge)
            PURGE=1
            ;;
        *)
            err "Unknown option: $1"
            usage >&2
            exit 1
            ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    err "Please run as root (e.g. sudo sh install.sh)"
    exit 1
fi

is_valid_ipv4() {
    printf '%s' "$1" | awk -F. '
        NF != 4 { exit 1 }
        {
            for (i = 1; i <= 4; i++) {
                if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
                if (length($i) > 1 && substr($i, 1, 1) == "0") exit 1
            }
        }
    '
}

is_private_ipv4() {
    case "$1" in
        10.*|127.*|192.168.*|169.254.*|0.*)
            return 0
            ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
            return 0
            ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

detect_public_ip() {
    route_ip=""
    if command -v ip >/dev/null 2>&1; then
        route_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") { print $(i+1); exit }}' || true)"
    fi

    if [ -n "$route_ip" ] && is_valid_ipv4 "$route_ip" && ! is_private_ipv4 "$route_ip"; then
        printf '%s\n' "$route_ip"
        return 0
    fi

    for url in "https://api.ipify.org" "https://ifconfig.me/ip"; do
        ext_ip=""
        if command -v curl >/dev/null 2>&1; then
            ext_ip="$(curl -4 -fsSL --connect-timeout 4 --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
        elif command -v wget >/dev/null 2>&1; then
            ext_ip="$(wget -4 -qO- --timeout=4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
        fi
        if [ -n "$ext_ip" ] && is_valid_ipv4 "$ext_ip"; then
            printf '%s\n' "$ext_ip"
            return 0
        fi
    done

    if [ -n "$route_ip" ] && is_valid_ipv4 "$route_ip"; then
        printf '%s\n' "$route_ip"
        return 0
    fi
    return 0
}

gen_password_6() {
    u="$(dd if=/dev/urandom bs=256 count=1 2>/dev/null | LC_ALL=C tr -dc 'A-Z' | cut -c1)"
    l="$(dd if=/dev/urandom bs=256 count=1 2>/dev/null | LC_ALL=C tr -dc 'a-z' | cut -c1)"
    d="$(dd if=/dev/urandom bs=256 count=1 2>/dev/null | LC_ALL=C tr -dc '0-9' | cut -c1)"
    r="$(dd if=/dev/urandom bs=256 count=1 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c1-3)"
    printf '%s%s%s%s' "$u" "$l" "$d" "$r" | fold -w1 | shuf | tr -d '\n'
}

prompt_read() {
    pr_prompt="$1"
    pr_default="$2"
    pr_val=""
    printf '%s [%s]: ' "$pr_prompt" "$pr_default" >&2
    if [ -t 0 ]; then
        if ! IFS= read -r pr_val; then
            pr_val=""
        fi
    elif (exec < /dev/tty) 2>/dev/null; then
        if ! IFS= read -r pr_val < /dev/tty; then
            pr_val=""
        fi
    fi
    if [ -n "$pr_val" ]; then
        printf '%s' "$pr_val"
    else
        printf '%s' "$pr_default"
    fi
}

is_valid_panel_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    if [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
        return 1
    fi
    case "$1" in
        53|5353|443) return 1 ;;
    esac
    return 0
}

remove_exact_line() {
    rl_line="$1"
    rl_file="$2"
    if [ -f "$rl_file" ] && grep -Fqx "$rl_line" "$rl_file"; then
        rl_tmp="$(mktemp)"
        grep -Fvx "$rl_line" "$rl_file" > "$rl_tmp" || true
        mv "$rl_tmp" "$rl_file"
    fi
}

do_uninstall() {
    log "Stopping and disabling smart-sni-panel..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop smart-sni-panel 2>/dev/null || true
        systemctl disable smart-sni-panel 2>/dev/null || true
    fi

    rm -f /etc/systemd/system/smart-sni-panel.service
    rm -f /etc/logrotate.d/smart-sni
    rm -f /etc/dnsmasq.d/smart-sni.conf
    rm -f /etc/nginx/smart-sni-stream.conf /etc/nginx/smart-sni-domains.map
    rm -f /etc/systemd/resolved.conf.d/smart-sni-no-stub.conf
    rm -rf "$APP_DST"

    remove_exact_line 'include /etc/nginx/smart-sni-stream.conf;' /etc/nginx/nginx.conf
    remove_exact_line 'include "/etc/smart-sni/smart-sni.nft"' /etc/nftables.conf
    remove_exact_line '/var/log/smart-sni/dnsmasq.log rw,' /etc/apparmor.d/local/usr.sbin.dnsmasq

    if command -v nft >/dev/null 2>&1; then
        nft delete table inet smart_sni 2>/dev/null || true
    fi
    if [ -f /etc/apparmor.d/usr.sbin.dnsmasq ] && command -v apparmor_parser >/dev/null 2>&1; then
        apparmor_parser -r /etc/apparmor.d/usr.sbin.dnsmasq 2>/dev/null || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        systemctl restart systemd-resolved 2>/dev/null || true
        systemctl restart dnsmasq 2>/dev/null || true
        systemctl restart nginx 2>/dev/null || true
    fi

    if [ "$PURGE" -eq 1 ]; then
        log "Purging /etc/smart-sni and /var/log/smart-sni..."
        rm -rf "$ETC_DST" "$LOG_DST"
    else
        log "Kept $ETC_DST and $LOG_DST (pass --purge to remove them)."
    fi
    log "Smart DNS Proxy uninstalled."
}

if [ "$ACTION" = "uninstall" ]; then
    do_uninstall
    exit 0
fi

if ! command -v apt-get >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
    err "This installer requires Debian or Ubuntu with apt-get and systemd."
    exit 1
fi

log "Installing system packages (nginx, libnginx-mod-stream, dnsmasq, nftables, python3)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y nginx libnginx-mod-stream dnsmasq nftables python3 curl wget ca-certificates tar openssl logrotate

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
SRC_DIR=""

if [ -f "${SCRIPT_DIR}/app/server.py" ] && [ -f "${SCRIPT_DIR}/config/domains.xml" ] && [ -f "${SCRIPT_DIR}/systemd/smart-sni-panel.service" ]; then
    SRC_DIR="$SCRIPT_DIR"
else
    log "Downloading Smart DNS Proxy sources from GitHub (${REPO_OWNER}/${REPO_NAME}@${REPO_REF})..."
    TMP_DIR="$(mktemp -d)"
    TARBALL="${TMP_DIR}/smart-dns-proxy.tar.gz"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$REPO_TARBALL_URL" -o "$TARBALL"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TARBALL" "$REPO_TARBALL_URL"
    else
        err "Neither curl nor wget is available to download repository sources."
        exit 1
    fi
    tar -xzf "$TARBALL" -C "$TMP_DIR"
    for candidate in "$TMP_DIR"/*; do
        if [ -f "${candidate}/app/server.py" ] && [ -f "${candidate}/config/domains.xml" ]; then
            SRC_DIR="$candidate"
            break
        fi
    done
    if [ -z "$SRC_DIR" ]; then
        err "Failed to locate project files inside downloaded archive."
        exit 1
    fi
fi

DEFAULT_USER="${PANEL_USER:-admin}"
DEFAULT_PASS="${PANEL_PASSWORD:-$(gen_password_6)}"
DEFAULT_PORT="${PANEL_PORT:-8080}"
AUTO_IP="$(detect_public_ip)"
DEFAULT_VPS_IP="${VPS_IPV4:-${AUTO_IP:-203.0.113.10}}"

CAN_PROMPT=0
if [ "${NONINTERACTIVE:-0}" != "1" ]; then
    if [ -t 0 ] || (exec < /dev/tty) 2>/dev/null; then
        CAN_PROMPT=1
    fi
fi

if [ "$CAN_PROMPT" -eq 1 ]; then
    printf '\n=== Smart DNS proxy Setup ===\n' >&2
    PANEL_USER="$(prompt_read "Admin login" "$DEFAULT_USER")"
    PANEL_PASSWORD="$(prompt_read "Admin password" "$DEFAULT_PASS")"
    while true; do
        PANEL_PORT="$(prompt_read "Web panel port" "$DEFAULT_PORT")"
        if is_valid_panel_port "$PANEL_PORT"; then
            break
        fi
        warn "Enter a valid port (1-65535, excluding 53, 5353, 443)."
    done
    while true; do
        VPS_IPV4="$(prompt_read "Server public IPv4" "$DEFAULT_VPS_IP")"
        if is_valid_ipv4 "$VPS_IPV4"; then
            break
        fi
        warn "Enter a valid IPv4 address."
    done
else
    PANEL_USER="$DEFAULT_USER"
    PANEL_PASSWORD="$DEFAULT_PASS"
    PANEL_PORT="$DEFAULT_PORT"
    VPS_IPV4="$DEFAULT_VPS_IP"
    if ! is_valid_panel_port "$PANEL_PORT"; then
        err "Invalid PANEL_PORT: $PANEL_PORT"
        exit 1
    fi
    if ! is_valid_ipv4 "$VPS_IPV4"; then
        err "Invalid VPS_IPV4: $VPS_IPV4"
        exit 1
    fi
fi

# Free port 53 if Ubuntu systemd-resolved stub listener occupies it
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    log "Disabling systemd-resolved DNSStubListener on port 53..."
    mkdir -p /etc/systemd/resolved.conf.d
    cat > /etc/systemd/resolved.conf.d/smart-sni-no-stub.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
    systemctl restart systemd-resolved || true
    if [ -L /etc/resolv.conf ]; then
        RESOLV_TARGET="$(readlink -f /etc/resolv.conf 2>/dev/null || true)"
        case "$RESOLV_TARGET" in
            *stub-resolv.conf*)
                ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf || true
                ;;
        esac
    fi
fi

mkdir -p "$APP_DST" "$ETC_DST" "$LOG_DST" /etc/nginx /etc/dnsmasq.d
rm -rf "${APP_DST}/app"
cp -R "${SRC_DIR}/app" "${APP_DST}/app"
chmod +x "${APP_DST}/app/server.py" "${APP_DST}/app/sync_engine.py"

mkdir -p "${APP_DST}/config"
cp "${SRC_DIR}/config/domains.xml" "${APP_DST}/config/domains.xml"

if [ ! -f "${ETC_DST}/domains.xml" ]; then
    cp "${SRC_DIR}/config/domains.xml" "${ETC_DST}/domains.xml"
fi

log "Initializing web panel settings..."
PANEL_USER="$PANEL_USER" PANEL_PASSWORD="$PANEL_PASSWORD" PANEL_PORT="$PANEL_PORT" VPS_IPV4="$VPS_IPV4" \
python3 - <<'PY'
import json, os, secrets, sys
from pathlib import Path

sys.path.insert(0, "/opt/smart-sni/app")
import sync_engine

etc_dir = Path("/etc/smart-sni")
settings_path = etc_dir / "settings.json"
wl_path = etc_dir / "whitelist.json"

user = os.environ["PANEL_USER"]
password = os.environ["PANEL_PASSWORD"]
port = int(os.environ["PANEL_PORT"])
vps_ip = os.environ["VPS_IPV4"]

if settings_path.exists():
    s = json.loads(settings_path.read_text(encoding="utf-8"))
else:
    s = {
        "dns_port": 53,
        "alt_dns_port": "5353",
        "sni_port": 443,
        "upstream_dns_1": "1.1.1.1",
        "upstream_dns_2": "8.8.8.8",
        "auth_url_path": f"/auth/{secrets.token_hex(12)}",
        "whitelist_ttl_minutes": 1440,
    }

s["admin_user"] = user
s["admin_password_hash"] = sync_engine.hash_password(password)
s["panel_port"] = port
s["vps_ipv4"] = vps_ip

settings_path.write_text(json.dumps(s, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
os.chmod(settings_path, 0o600)

if not wl_path.exists():
    wl_path.write_text("[]\n", encoding="utf-8")
PY

chmod 775 "$LOG_DST"
touch "${LOG_DST}/dnsmasq.log" "${LOG_DST}/sni-stream.log"
if id -u dnsmasq >/dev/null 2>&1; then
    chown dnsmasq:adm "${LOG_DST}/dnsmasq.log" 2>/dev/null || chown dnsmasq "${LOG_DST}/dnsmasq.log" || true
fi
if id -u www-data >/dev/null 2>&1; then
    chown www-data:adm "${LOG_DST}/sni-stream.log" 2>/dev/null || chown www-data "${LOG_DST}/sni-stream.log" || true
fi
chmod 664 "${LOG_DST}/dnsmasq.log" "${LOG_DST}/sni-stream.log"

if [ -f /etc/apparmor.d/usr.sbin.dnsmasq ]; then
    mkdir -p /etc/apparmor.d/local
    touch /etc/apparmor.d/local/usr.sbin.dnsmasq
    if ! grep -Fq '/var/log/smart-sni/dnsmasq.log' /etc/apparmor.d/local/usr.sbin.dnsmasq; then
        printf '/var/log/smart-sni/dnsmasq.log rw,\n' >> /etc/apparmor.d/local/usr.sbin.dnsmasq
        if command -v apparmor_parser >/dev/null 2>&1; then
            apparmor_parser -r /etc/apparmor.d/usr.sbin.dnsmasq || true
        fi
    fi
fi

if [ -f /etc/nftables.conf ] && ! grep -Fq '/etc/smart-sni/smart-sni.nft' /etc/nftables.conf; then
    printf '\ninclude "/etc/smart-sni/smart-sni.nft"\n' >> /etc/nftables.conf
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow "${PANEL_PORT}/tcp" >/dev/null || true
    ufw allow 53 >/dev/null || true
    ufw allow 5353 >/dev/null || true
    ufw allow 443/tcp >/dev/null || true
fi

if [ -f /etc/nginx/nginx.conf ] && ! grep -Fq '/etc/nginx/smart-sni-stream.conf' /etc/nginx/nginx.conf; then
    log "Adding /etc/nginx/smart-sni-stream.conf include to /etc/nginx/nginx.conf..."
    printf '\ninclude /etc/nginx/smart-sni-stream.conf;\n' >> /etc/nginx/nginx.conf
fi

cp "${SRC_DIR}/config/logrotate.smart-sni" /etc/logrotate.d/smart-sni
cp "${SRC_DIR}/systemd/smart-sni-panel.service" /etc/systemd/system/smart-sni-panel.service
chmod 644 /etc/logrotate.d/smart-sni /etc/systemd/system/smart-sni-panel.service

python3 "${APP_DST}/app/server.py" --sync-only --data-dir "$ETC_DST" --log-dir "$LOG_DST"

systemctl daemon-reload
systemctl enable dnsmasq nginx nftables smart-sni-panel
systemctl restart dnsmasq nginx smart-sni-panel

AUTH_URL_PATH="$(python3 -c 'import json; print(json.load(open("/etc/smart-sni/settings.json"))["auth_url_path"])')"

printf '\n==========================================================\n'
printf 'Smart DNS proxy installed successfully!\n'
printf '==========================================================\n'
printf 'Web Panel    : http://%s:%s\n' "$VPS_IPV4" "$PANEL_PORT"
printf 'Login        : %s\n' "$PANEL_USER"
printf 'Password     : %s\n' "$PANEL_PASSWORD"
printf 'DNS (53)     : %s:53 (UDP/TCP)\n' "$VPS_IPV4"
printf 'Alt DNS      : %s:5353 (UDP/TCP -> :53)\n' "$VPS_IPV4"
printf 'SNI Proxy    : %s:443 (TCP)\n' "$VPS_IPV4"
printf 'IP Auth URL  : http://%s:%s%s\n' "$VPS_IPV4" "$PANEL_PORT" "$AUTH_URL_PATH"
printf '==========================================================\n'
