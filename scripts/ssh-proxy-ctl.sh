#!/bin/bash
# SSH Proxy control script

CONFIG="/etc/ssh_proxy/ssh_proxy.conf"
WEB_PORT=8080

case "$1" in
  start)
    echo "Starting SSH Proxy..."
    sudo ssh_proxy_main -c "$CONFIG" &
    sleep 1
    ssh_proxy_web -c "$CONFIG" &
    echo "Proxy started (port 2222), Web UI (port $WEB_PORT)"
    ;;
  stop)
    echo "Stopping SSH Proxy..."
    sudo pkill ssh_proxy_main 2>/dev/null
    pkill ssh_proxy_web 2>/dev/null
    echo "Stopped"
    ;;
  restart)
    $0 stop
    sleep 1
    $0 start
    ;;
  status)
    echo "Proxy daemon: $(pgrep -c ssh_proxy_main || echo 0) running"
    echo "Web server:   $(pgrep -c ssh_proxy_web || echo 0) running"
    echo "Web UI:       http://$(hostname -I | awk '{print $1}'):$WEB_PORT"
    ;;
  install-service)
    sudo cp "$(dirname "$0")/ssh-proxy.service" /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable ssh-proxy
    echo "Service installed. Start with: sudo systemctl start ssh-proxy"
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|install-service}"
    exit 1
    ;;
esac
