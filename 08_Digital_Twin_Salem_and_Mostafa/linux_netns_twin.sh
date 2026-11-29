#!/usr/bin/env bash
# Auto-Generated Linux Kernel Network Namespace Digital Twin (`linux_netns_twin.sh`)
# Recreates the discovered network using native Linux `ip netns`, `veth`, `bridge`, and `tc netem`.
# Usage:
#   sudo bash linux_netns_twin.sh up       # Spin up the virtual network & services
#   sudo bash linux_netns_twin.sh status   # Check namespaces and listening ports
#   sudo bash linux_netns_twin.sh down     # Cleanly tear down all virtual namespaces
set -e

ACTION="${1:-up}"
BR_NAME="br_nettwin"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

teardown_twin() {
    echo "[*] Tearing down Linux Network Namespace Digital Twin..."
    ip netns pids twin_h1 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del twin_h1 2>/dev/null || true
    ip link del veth_b1 2>/dev/null || true
    ip netns pids twin_h2 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del twin_h2 2>/dev/null || true
    ip link del veth_b2 2>/dev/null || true
    ip netns pids twin_h3 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del twin_h3 2>/dev/null || true
    ip link del veth_b3 2>/dev/null || true
    ip netns pids twin_h4 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del twin_h4 2>/dev/null || true
    ip link del veth_b4 2>/dev/null || true
    ip netns pids twin_h5 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del twin_h5 2>/dev/null || true
    ip link del veth_b5 2>/dev/null || true
    ip link set "$BR_NAME" down 2>/dev/null || true
    ip link del "$BR_NAME" type bridge 2>/dev/null || true
    echo "[+] Teardown complete."
}

if [ "$ACTION" = "down" ]; then
    teardown_twin
    exit 0
fi

if [ "$ACTION" = "status" ]; then
    echo "=== Active Twin Network Namespaces ==="
    ip netns list | grep twin_ || echo 'No twin namespaces active.'
    exit 0
fi

teardown_twin >/dev/null 2>&1 || true
echo "[*] Creating virtual L2 switch bridge: $BR_NAME"
ip link add name "$BR_NAME" type bridge
ip link set "$BR_NAME" up

echo "[+] Provisioning twin_h1 -> 192.168.50.1/24 (core-gw.corp.local) | Role=router | Risk=MEDIUM"
ip netns add twin_h1
ip link add veth_h1 type veth peer name veth_b1
ip link set veth_h1 netns twin_h1
ip link set veth_b1 master "$BR_NAME"
ip link set veth_b1 up
ip netns exec twin_h1 ip link set lo up
ip netns exec twin_h1 ip link set veth_h1 address 00:1a:2b:aa:bb:01
ip netns exec twin_h1 ip addr add 192.168.50.1/24 dev veth_h1
ip netns exec twin_h1 ip link set veth_h1 up
ip netns exec twin_h1 tc qdisc add dev veth_h1 root netem delay 0.8ms 2>/dev/null || true
ip netns exec twin_h1 sysctl -wq net.ipv4.ip_forward=1 || true
ip netns exec twin_h1 env TWIN_HOSTNAME='core-gw.corp.local' TWIN_BIND_IP='192.168.50.1' python3 "$SCRIPT_DIR/twin_service_emulator.py" '[{"port": 22, "protocol": "tcp", "service": "ssh", "state": "open", "banner": "SSH-2.0-Cisco-1.25"}, {"port": 53, "protocol": "tcp", "service": "dns", "state": "open", "banner": "dnsmasq-2.89"}, {"port": 80, "protocol": "tcp", "service": "http", "state": "open", "banner": "HTTP/1.1 200 OK (Cisco IOS WebUI)"}]' >/tmp/twin_h1_services.log 2>&1 &

echo "[+] Provisioning twin_h2 -> 192.168.50.10/24 (web-prod-01.corp.local) | Role=web_server | Risk=HIGH"
ip netns add twin_h2
ip link add veth_h2 type veth peer name veth_b2
ip link set veth_h2 netns twin_h2
ip link set veth_b2 master "$BR_NAME"
ip link set veth_b2 up
ip netns exec twin_h2 ip link set lo up
ip netns exec twin_h2 ip link set veth_h2 address 00:50:56:c0:00:10
ip netns exec twin_h2 ip addr add 192.168.50.10/24 dev veth_h2
ip netns exec twin_h2 ip link set veth_h2 up
ip netns exec twin_h2 tc qdisc add dev veth_h2 root netem delay 1.4ms 2>/dev/null || true
ip netns exec twin_h2 ip route add default via 192.168.50.1 2>/dev/null || true
ip netns exec twin_h2 env TWIN_HOSTNAME='web-prod-01.corp.local' TWIN_BIND_IP='192.168.50.10' python3 "$SCRIPT_DIR/twin_service_emulator.py" '[{"port": 21, "protocol": "tcp", "service": "ftp", "state": "open", "banner": "220 (vsFTPd 2.3.4)"}, {"port": 22, "protocol": "tcp", "service": "ssh", "state": "open", "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}, {"port": 80, "protocol": "tcp", "service": "http", "state": "open", "banner": "HTTP/1.1 200 OK Server: Apache/2.4.49 (Ubuntu)"}, {"port": 443, "protocol": "tcp", "service": "https", "state": "open", "banner": "TLS (TLSv1.3) HTTP/1.1 200 OK"}]' >/tmp/twin_h2_services.log 2>&1 &

echo "[+] Provisioning twin_h3 -> 192.168.50.20/24 (db-master-01.corp.local) | Role=database_server | Risk=HIGH"
ip netns add twin_h3
ip link add veth_h3 type veth peer name veth_b3
ip link set veth_h3 netns twin_h3
ip link set veth_b3 master "$BR_NAME"
ip link set veth_b3 up
ip netns exec twin_h3 ip link set lo up
ip netns exec twin_h3 ip link set veth_h3 address 00:50:56:c0:00:20
ip netns exec twin_h3 ip addr add 192.168.50.20/24 dev veth_h3
ip netns exec twin_h3 ip link set veth_h3 up
ip netns exec twin_h3 tc qdisc add dev veth_h3 root netem delay 1.9ms 2>/dev/null || true
ip netns exec twin_h3 ip route add default via 192.168.50.1 2>/dev/null || true
ip netns exec twin_h3 env TWIN_HOSTNAME='db-master-01.corp.local' TWIN_BIND_IP='192.168.50.20' python3 "$SCRIPT_DIR/twin_service_emulator.py" '[{"port": 22, "protocol": "tcp", "service": "ssh", "state": "open", "banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2"}, {"port": 3306, "protocol": "tcp", "service": "mysql", "state": "open", "banner": "5.7.42-0ubuntu0.18.04.1-log MySQL"}, {"port": 6379, "protocol": "tcp", "service": "redis", "state": "open", "banner": "-ERR operation not permitted (Redis 6.0.16)"}]' >/tmp/twin_h3_services.log 2>&1 &

echo "[+] Provisioning twin_h4 -> 192.168.50.35/24 (win-filesvr.corp.local) | Role=server_or_host | Risk=HIGH"
ip netns add twin_h4
ip link add veth_h4 type veth peer name veth_b4
ip link set veth_h4 netns twin_h4
ip link set veth_b4 master "$BR_NAME"
ip link set veth_b4 up
ip netns exec twin_h4 ip link set lo up
ip netns exec twin_h4 ip link set veth_h4 address 00:15:5d:01:02:35
ip netns exec twin_h4 ip addr add 192.168.50.35/24 dev veth_h4
ip netns exec twin_h4 ip link set veth_h4 up
ip netns exec twin_h4 tc qdisc add dev veth_h4 root netem delay 2.3ms 2>/dev/null || true
ip netns exec twin_h4 ip route add default via 192.168.50.1 2>/dev/null || true
ip netns exec twin_h4 env TWIN_HOSTNAME='win-filesvr.corp.local' TWIN_BIND_IP='192.168.50.35' python3 "$SCRIPT_DIR/twin_service_emulator.py" '[{"port": 135, "protocol": "tcp", "service": "msrpc", "state": "open", "banner": "Microsoft EPMAP RPC"}, {"port": 139, "protocol": "tcp", "service": "netbios-ssn", "state": "open", "banner": "Windows NetBIOS"}, {"port": 445, "protocol": "tcp", "service": "microsoft-ds", "state": "open", "banner": "Windows Server 2019 SMBv2/v3"}, {"port": 3389, "protocol": "tcp", "service": "rdp", "state": "open", "banner": "Microsoft Terminal Services RDP"}]' >/tmp/twin_h4_services.log 2>&1 &

echo "[+] Provisioning twin_h5 -> 192.168.50.50/24 (legacy-iot-cam.corp.local) | Role=workstation | Risk=HIGH"
ip netns add twin_h5
ip link add veth_h5 type veth peer name veth_b5
ip link set veth_h5 netns twin_h5
ip link set veth_b5 master "$BR_NAME"
ip link set veth_b5 up
ip netns exec twin_h5 ip link set lo up
ip netns exec twin_h5 ip link set veth_h5 address b8:27:eb:45:12:50
ip netns exec twin_h5 ip addr add 192.168.50.50/24 dev veth_h5
ip netns exec twin_h5 ip link set veth_h5 up
ip netns exec twin_h5 tc qdisc add dev veth_h5 root netem delay 4.7ms 2>/dev/null || true
ip netns exec twin_h5 ip route add default via 192.168.50.1 2>/dev/null || true
ip netns exec twin_h5 env TWIN_HOSTNAME='legacy-iot-cam.corp.local' TWIN_BIND_IP='192.168.50.50' python3 "$SCRIPT_DIR/twin_service_emulator.py" '[{"port": 23, "protocol": "tcp", "service": "telnet", "state": "open", "banner": "BusyBox v1.31.1 Telnetd login:"}, {"port": 8080, "protocol": "tcp", "service": "http-proxy", "state": "open", "banner": "HTTP/1.0 200 OK GoAhead-Webs"}]' >/tmp/twin_h5_services.log 2>&1 &

echo "========================================================================"
echo "  LINUX NETNS DIGITAL TWIN IS LIVE!"
echo "  Test connectivity or scan from inside node 1:"
echo "    sudo ip netns exec twin_h1 ping -c 2 192.168.50.50"
echo "  Stop the simulation at any time with:"
echo "    sudo bash linux_netns_twin.sh down"
echo "========================================================================"
