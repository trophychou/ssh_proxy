#!/bin/bash
# SSH Proxy - One-click installer for Ubuntu/Debian
set -e

echo "========================================"
echo " SSH Proxy Installer v1.0.0"
echo "========================================"

# Install dependencies
echo "[1/5] Installing dependencies..."
sudo apt update
sudo apt install -y build-essential pkg-config \
    libssh-dev libevent-dev libmicrohttpd-dev \
    libjansson-dev libcurl4-openssl-dev libssl-dev

# Build
echo "[2/5] Building..."
cd "$(dirname "$0")/.."
make clean && make all

# Install binaries
echo "[3/5] Installing binaries..."
sudo cp bin/ssh_proxy_main /usr/local/sbin/
sudo cp bin/ssh_proxy_web  /usr/local/sbin/

# Config
echo "[4/5] Setting up config..."
sudo mkdir -p /etc/ssh_proxy
if [ ! -f /etc/ssh_proxy/ssh_proxy.conf ]; then
    sudo cp config/ssh_proxy.conf /etc/ssh_proxy/
fi
if [ ! -f /etc/ssh_proxy/filter_rules.conf ]; then
    sudo cp config/filter_rules.conf /etc/ssh_proxy/
fi
if [ ! -f /etc/ssh_proxy/backends.conf ]; then
    sudo cp config/backends.conf /etc/ssh_proxy/
fi
sudo mkdir -p /usr/local/share/ssh_proxy/web
sudo cp -r web/* /usr/local/share/ssh_proxy/web/

# SSH keys
echo "[5/5] Generating SSH host keys..."
sudo mkdir -p /etc/ssh_proxy
if [ ! -f /etc/ssh_proxy/ssh_host_rsa_key ]; then
    sudo ssh-keygen -t rsa -f /etc/ssh_proxy/ssh_host_rsa_key -N "" -q
fi
if [ ! -f /etc/ssh_proxy/ssh_host_ecdsa_key ]; then
    sudo ssh-keygen -t ecdsa -f /etc/ssh_proxy/ssh_host_ecdsa_key -N "" -q
fi
if [ ! -f /etc/ssh_proxy/ssh_host_ed25519_key ]; then
    sudo ssh-keygen -t ed25519 -f /etc/ssh_proxy/ssh_host_ed25519_key -N "" -q
fi
sudo chmod 644 /etc/ssh_proxy/ssh_host_*_key

# Create runtime directories
sudo mkdir -p /var/log/ssh_proxy /var/run/ssh_proxy
sudo chmod 755 /var/log/ssh_proxy /var/run/ssh_proxy

echo ""
echo "========================================"
echo " Installation Complete!"
echo "========================================"
echo ""
echo "Edit config before starting:"
echo "  sudo nano /etc/ssh_proxy/ssh_proxy.conf"
echo "  sudo nano /etc/ssh_proxy/backends.conf"
echo ""
echo "Start proxy:"
echo "  sudo ssh_proxy_main -c /etc/ssh_proxy/ssh_proxy.conf"
echo ""
echo "Start web UI:"
echo "  ssh_proxy_web -c /etc/ssh_proxy/ssh_proxy.conf"
echo ""
echo "Then open: http://$(hostname -I | awk '{print $1}'):8080"
