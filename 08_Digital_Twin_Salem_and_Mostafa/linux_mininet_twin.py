"""
Choice 2: Linux / Kali VM Native Network Digital Twin (`linux_mininet_twin.py`)

Independently takes a discovered `network_blueprint.json` (or triggers an automatic
live network scan via `network_discovery.py`) and builds a complete Linux-native
Virtualized Network Emulation in two standalone formats:

1. `mininet_topology_runner.py`:
   A complete, executable Mininet Python topology script (`Mininet` + `TCLink` + `OVSSwitch`)
   that recreates every discovered host with its exact IP, MAC address, link latency (`ms`),
   default route, `iptables` firewall posture, and live TCP service/banner daemons inside
   each virtual host.
2. `linux_netns_twin.sh`:
   A zero-dependency Linux Kernel Network Namespace (`ip netns` + `veth` + Linux bridge + `tc netem`)
   deployment and teardown script that works out-of-the-box on any Ubuntu/Debian/Kali VM
   even if Mininet is not installed.
"""

import argparse
import ipaddress
import json
import os
import subprocess
import sys
from typing import Any, Dict, List

import network_discovery


def build_mininet_runner_script(blueprint: Dict[str, Any]) -> str:
    """
    Generate an executable Mininet Python script (`mininet_topology_runner.py`)
    that spins up the exact discovered network topology, link latencies, MACs, IPs,
    firewall rules, and emulated open TCP services.
    """
    blueprint_json_str = json.dumps(blueprint, indent=4)

    script = f'''#!/usr/bin/env python3
"""
Auto-Generated Mininet Network Digital Twin Runner (`mininet_topology_runner.py`)
Run on Linux / Kali VM with root privileges:
    sudo python3 mininet_topology_runner.py
"""

import json
import os
import sys
import time

BLUEPRINT = {blueprint_json_str}


def start_mininet_twin():
    try:
        from mininet.net import Mininet
        from mininet.node import Controller, OVSSwitch, Node
        from mininet.link import TCLink
        from mininet.cli import CLI
        from mininet.log import setLogLevel, info
    except ImportError:
        print("[!] Mininet Python library not found on this system.")
        print("    Install on Ubuntu/Kali with: sudo apt-get install -y mininet openvswitch-switch")
        print("    Or run the generated `sudo bash linux_netns_twin.sh up` script instead (requires zero packages)!")
        sys.exit(1)

    setLogLevel("info")
    env = BLUEPRINT.get("environment", {{}})
    subnet_cidr = env.get("subnet_cidr", "192.168.50.0/24")
    prefix_len = subnet_cidr.split("/")[-1] if "/" in subnet_cidr else "24"
    gateway_ip = env.get("gateway_ip", "192.168.50.1")

    info("*** Initializing Automated Mininet Digital Twin\\n")
    net = Mininet(controller=Controller, link=TCLink, switch=OVSSwitch, build=False)

    info("*** Adding OpenFlow Controller & Core LAN Switch (s1)\\n")
    c0 = net.addController("c0")
    s1 = net.addSwitch("s1")

    mn_hosts = {{}}
    nodes = BLUEPRINT.get("nodes", [])

    info(f"*** Creating {{len(nodes)}} Twin Nodes with matching IPs, MACs & Latencies\\n")
    for idx, node in enumerate(nodes, start=1):
        mn_name = f"h{{idx}}"
        ip_cidr = f"{{node['ip']}}/{{prefix_len}}"
        mac = node.get("mac", "unknown")
        if not mac or mac == "unknown" or len(mac) != 17:
            mac = f"00:16:3e:00:00:{{idx:02x}}"

        h = net.addHost(mn_name, ip=ip_cidr, mac=mac)
        mn_hosts[node["id"]] = (h, node)

        # Configure TCLink with discovered RTT latency
        delay_ms = max(0.2, float(node.get("latency_ms", 1.0)) / 2.0)
        net.addLink(h, s1, delay=f"{{delay_ms:.2f}}ms")
        info(f"    [+] {{mn_name}} -> {{node['ip']}} ({{node['hostname']}}) | MAC={{mac}} | Role={{node['role']}} | Delay={{delay_ms:.2f}}ms\\n")

    info("*** Starting Mininet Virtual Network\\n")
    net.build()
    c0.start()
    s1.start([c0])

    emulator_path = os.path.abspath("twin_service_emulator.py")

    info("*** Configuring Routing, Firewall Posture & Emulated Services inside each Host\\n")
    for node_id, (h, node) in mn_hosts.items():
        ip = node["ip"]
        role = node.get("role", "workstation")
        open_ports = node.get("open_ports", [])

        # Enable IPv4 forwarding on router/gateway nodes
        if role == "router" or ip == gateway_ip:
            h.cmd("sysctl -w net.ipv4.ip_forward=1")
        else:
            h.cmd(f"ip route add default via {{gateway_ip}} || true")

        # Apply iptables firewall posture matching discovered exposure
        if open_ports:
            allowed = ",".join(str(p["port"]) for p in open_ports)
            h.cmd("iptables -F")
            h.cmd("iptables -A INPUT -i lo -j ACCEPT")
            h.cmd("iptables -A INPUT -p icmp -j ACCEPT")
            h.cmd("iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT")
            h.cmd(f"iptables -A INPUT -p tcp -m multiport --dports {{allowed}} -j ACCEPT")
            h.cmd("iptables -A INPUT -p tcp -j REJECT --reject-with tcp-rst")

        # Start multi-port service banner daemon inside the Mininet host namespace
        if open_ports and os.path.exists(emulator_path):
            ports_arg = json.dumps(open_ports).replace("'", "")
            h.cmd(
                f"TWIN_HOSTNAME='{{node['hostname']}}' TWIN_BIND_IP='{{ip}}' "
                f"python3 '{{emulator_path}}' '{{ports_arg}}' >/tmp/twin_{{node_id}}.log 2>&1 &"
            )
            info(f"    [*] Started {{len(open_ports)}} emulated TCP service(s) on {{h.name}} ({{ip}})\\n")

    info("\\n========================================================================\\n")
    info("  MININET NETWORK DIGITAL TWIN IS ACTIVE!\\n")
    info("  Try commands in the prompt below:\\n")
    info("    mininet> nodes\\n")
    info("    mininet> pingall\\n")
    info("    mininet> h1 nmap -sV " + (nodes[-1]["ip"] if nodes else gateway_ip) + "\\n")
    info("========================================================================\\n")
    CLI(net)
    info("*** Stopping Mininet Digital Twin\\n")
    net.stop()


if __name__ == "__main__":
    start_mininet_twin()
'''
    return script


def build_netns_shell_script(blueprint: Dict[str, Any]) -> str:
    """
    Generate a zero-dependency Linux Kernel Network Namespaces (`ip netns`) + `veth`
    + `tc netem` shell script (`linux_netns_twin.sh`) so the user can spin up the
    exact virtualized network on ANY Linux VM even without installing Mininet.
    """
    env = blueprint.get("environment", {})
    subnet_cidr = env.get("subnet_cidr", "192.168.50.0/24")
    prefix_len = subnet_cidr.split("/")[-1] if "/" in subnet_cidr else "24"
    gateway_ip = env.get("gateway_ip", "192.168.50.1")
    nodes: List[Dict[str, Any]] = blueprint.get("nodes", [])

    lines: List[str] = [
        "#!/usr/bin/env bash",
        "# Auto-Generated Linux Kernel Network Namespace Digital Twin (`linux_netns_twin.sh`)",
        "# Recreates the discovered network using native Linux `ip netns`, `veth`, `bridge`, and `tc netem`.",
        "# Usage:",
        "#   sudo bash linux_netns_twin.sh up       # Spin up the virtual network & services",
        "#   sudo bash linux_netns_twin.sh status   # Check namespaces and listening ports",
        "#   sudo bash linux_netns_twin.sh down     # Cleanly tear down all virtual namespaces",
        "set -e",
        "",
        'ACTION="${1:-up}"',
        'BR_NAME="br_nettwin"',
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        "",
        "teardown_twin() {",
        '    echo "[*] Tearing down Linux Network Namespace Digital Twin..."',
    ]

    for idx, node in enumerate(nodes, start=1):
        ns_name = f"twin_h{idx}"
        veth_br = f"veth_b{idx}"
        lines.append(f'    ip netns pids {ns_name} 2>/dev/null | xargs -r kill -9 2>/dev/null || true')
        lines.append(f'    ip netns del {ns_name} 2>/dev/null || true')
        lines.append(f'    ip link del {veth_br} 2>/dev/null || true')

    lines.extend(
        [
            '    ip link set "$BR_NAME" down 2>/dev/null || true',
            '    ip link del "$BR_NAME" type bridge 2>/dev/null || true',
            '    echo "[+] Teardown complete."',
            "}",
            "",
            'if [ "$ACTION" = "down" ]; then',
            "    teardown_twin",
            "    exit 0",
            "fi",
            "",
            'if [ "$ACTION" = "status" ]; then',
            '    echo "=== Active Twin Network Namespaces ==="',
            "    ip netns list | grep twin_ || echo 'No twin namespaces active.'",
            "    exit 0",
            "fi",
            "",
            "teardown_twin >/dev/null 2>&1 || true",
            'echo "[*] Creating virtual L2 switch bridge: $BR_NAME"',
            'ip link add name "$BR_NAME" type bridge',
            'ip link set "$BR_NAME" up',
            "",
        ]
    )

    for idx, node in enumerate(nodes, start=1):
        ns_name = f"twin_h{idx}"
        veth_host = f"veth_h{idx}"
        veth_br = f"veth_b{idx}"
        ip = node["ip"]
        mac = node.get("mac", "unknown")
        if not mac or mac == "unknown" or len(mac) != 17:
            mac = f"00:16:3e:10:00:{idx:02x}"
        delay_ms = max(0.2, float(node.get("latency_ms", 1.0)))
        ports_json = json.dumps(node.get("open_ports", [])).replace("'", "")

        lines.extend(
            [
                f'echo "[+] Provisioning {ns_name} -> {ip}/{prefix_len} ({node.get("hostname", "")}) | Role={node.get("role", "")} | Risk={node.get("security", {}).get("risk_level", "LOW")}"',
                f"ip netns add {ns_name}",
                f"ip link add {veth_host} type veth peer name {veth_br}",
                f"ip link set {veth_host} netns {ns_name}",
                f'ip link set {veth_br} master "$BR_NAME"',
                f"ip link set {veth_br} up",
                f"ip netns exec {ns_name} ip link set lo up",
                f"ip netns exec {ns_name} ip link set {veth_host} address {mac.lower()}",
                f"ip netns exec {ns_name} ip addr add {ip}/{prefix_len} dev {veth_host}",
                f"ip netns exec {ns_name} ip link set {veth_host} up",
                f"ip netns exec {ns_name} tc qdisc add dev {veth_host} root netem delay {delay_ms:.1f}ms 2>/dev/null || true",
            ]
        )

        if ip != gateway_ip:
            lines.append(f"ip netns exec {ns_name} ip route add default via {gateway_ip} 2>/dev/null || true")
        else:
            lines.append(f"ip netns exec {ns_name} sysctl -wq net.ipv4.ip_forward=1 || true")

        if node.get("open_ports"):
            lines.append(
                f"ip netns exec {ns_name} env TWIN_HOSTNAME='{node.get('hostname', ns_name)}' "
                f"TWIN_BIND_IP='{ip}' python3 \"$SCRIPT_DIR/twin_service_emulator.py\" '{ports_json}' "
                f">/tmp/{ns_name}_services.log 2>&1 &"
            )
        lines.append("")

    lines.extend(
        [
            'echo "========================================================================"',
            'echo "  LINUX NETNS DIGITAL TWIN IS LIVE!"',
            'echo "  Test connectivity or scan from inside node 1:"',
            f'echo "    sudo ip netns exec twin_h1 ping -c 2 {nodes[-1]["ip"] if nodes else gateway_ip}"',
            'echo "  Stop the simulation at any time with:"',
            'echo "    sudo bash linux_netns_twin.sh down"',
            'echo "========================================================================"',
        ]
    )

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Linux / Kali VM Native Mininet & Network Namespace Digital Twin Generator"
    )
    parser.add_argument(
        "--blueprint",
        type=str,
        default="network_blueprint.json",
        help="Path to network_blueprint.json (if missing, runs auto-discovery first)",
    )
    parser.add_argument(
        "--scan-now",
        action="store_true",
        help="Force a fresh live network scan before generating the Linux Mininet/NetNS Twin",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate using the 5-node enterprise demo network blueprint",
    )
    parser.add_argument(
        "--subnet",
        type=str,
        default=None,
        help="Optional subnet CIDR to scan when --scan-now is used",
    )
    parser.add_argument(
        "--run-mininet",
        action="store_true",
        help="Immediately launch the generated Mininet topology (requires Linux root + Mininet)",
    )
    parser.add_argument(
        "--run-netns",
        action="store_true",
        help="Immediately launch the generated Linux NetNS topology (`sudo bash linux_netns_twin.sh up`)",
    )
    args = parser.parse_args()

    print("=" * 74)
    print("  LINUX / KALI VM NETWORK DIGITAL TWIN (MININET + KERNEL NETNS ENGINE)")
    print("=" * 74)

    bp_path = os.path.abspath(args.blueprint)
    if args.demo:
        print("[*] Generating 5-node Enterprise Demo Network Blueprint...")
        blueprint = network_discovery.generate_demo_blueprint()
        with open(bp_path, "w", encoding="utf-8") as f:
            json.dump(blueprint, f, indent=2)
    elif args.scan_now or not os.path.exists(bp_path):
        print("[*] Running automated live network discovery...")
        blueprint = network_discovery.discover_live_network(target_cidr=args.subnet)
        with open(bp_path, "w", encoding="utf-8") as f:
            json.dump(blueprint, f, indent=2)
    else:
        print(f"[*] Loading existing network blueprint: {bp_path}")
        with open(bp_path, "r", encoding="utf-8") as f:
            blueprint = json.load(f)

    # Ensure twin_service_emulator.py is also present for the Linux hosts
    from windows_docker_twin import TWIN_EMULATOR_SCRIPT

    emulator_path = os.path.abspath("twin_service_emulator.py")
    with open(emulator_path, "w", encoding="utf-8") as f:
        f.write(TWIN_EMULATOR_SCRIPT)
    print(f"[+] Wrote service daemon script      : {emulator_path}")

    # 1. Write Mininet topology runner script
    mininet_code = build_mininet_runner_script(blueprint)
    mininet_path = os.path.abspath("mininet_topology_runner.py")
    with open(mininet_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(mininet_code)
    print(f"[+] Wrote Mininet Digital Twin script: {mininet_path}")

    # 2. Write Linux Kernel NetNS script
    netns_code = build_netns_shell_script(blueprint)
    netns_path = os.path.abspath("linux_netns_twin.sh")
    with open(netns_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(netns_code)
    print(f"[+] Wrote Linux NetNS Twin script    : {netns_path}")

    if args.run_mininet:
        print("[*] Launching Mininet Digital Twin (`sudo python3 mininet_topology_runner.py`)...")
        subprocess.run(["sudo", "python3", mininet_path])
    elif args.run_netns:
        print("[*] Launching Linux Kernel NetNS Twin (`sudo bash linux_netns_twin.sh up`)...")
        subprocess.run(["sudo", "bash", netns_path, "up"])


if __name__ == "__main__":
    main()
