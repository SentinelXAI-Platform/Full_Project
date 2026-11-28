#!/usr/bin/env python3
"""
Auto-Generated Mininet Network Digital Twin Runner (`mininet_topology_runner.py`)
Loads `network_blueprint.json` and spins up the exact discovered network inside Mininet.
Run on Linux / Kali VM with root privileges:
    sudo python3 mininet_topology_runner.py
"""

import json
import os
import sys


def start_mininet_twin(blueprint_path: str = "network_blueprint.json"):
    if not os.path.exists(blueprint_path):
        print(f"[!] Blueprint file not found: {blueprint_path}. Run `python3 linux_mininet_twin.py --scan-now` first.")
        sys.exit(1)

    with open(blueprint_path, "r", encoding="utf-8") as f:
        blueprint = json.load(f)

    try:
        from mininet.net import Mininet
        from mininet.node import Controller, OVSSwitch
        from mininet.link import TCLink
        from mininet.cli import CLI
        from mininet.log import setLogLevel, info
    except ImportError:
        print("[!] Mininet Python library not found on this system.")
        print("    Install on Ubuntu/Kali with: sudo apt-get install -y mininet openvswitch-switch")
        print("    Or run the generated `sudo bash linux_netns_twin.sh up` script instead (requires zero packages)!")
        sys.exit(1)

    setLogLevel("info")
    env = blueprint.get("environment", {})
    subnet_cidr = env.get("subnet_cidr", "192.168.50.0/24")
    prefix_len = subnet_cidr.split("/")[-1] if "/" in subnet_cidr else "24"
    gateway_ip = env.get("gateway_ip", "192.168.50.1")

    info("*** Initializing Automated Mininet Digital Twin\n")
    net = Mininet(controller=Controller, link=TCLink, switch=OVSSwitch, build=False)

    info("*** Adding OpenFlow Controller & Core LAN Switch (s1)\n")
    c0 = net.addController("c0")
    s1 = net.addSwitch("s1")

    mn_hosts = {}
    nodes = blueprint.get("nodes", [])

    info(f"*** Creating {len(nodes)} Twin Nodes with matching IPs, MACs & Latencies\n")
    for idx, node in enumerate(nodes, start=1):
        mn_name = f"h{idx}"
        ip_cidr = f"{node['ip']}/{prefix_len}"
        mac = node.get("mac", "unknown")
        if not mac or mac == "unknown" or len(mac) != 17:
            mac = f"00:16:3e:00:00:{idx:02x}"

        h = net.addHost(mn_name, ip=ip_cidr, mac=mac)
        mn_hosts[node["id"]] = (h, node)

        delay_ms = max(0.2, float(node.get("latency_ms", 1.0)) / 2.0)
        net.addLink(h, s1, delay=f"{delay_ms:.2f}ms")
        info(
            f"    [+] {mn_name} -> {node['ip']} ({node['hostname']}) | MAC={mac} "
            f"| Role={node['role']} | Delay={delay_ms:.2f}ms\n"
        )

    info("*** Starting Mininet Virtual Network\n")
    net.build()
    c0.start()
    s1.start([c0])

    emulator_path = os.path.abspath("twin_service_emulator.py")

    info("*** Configuring Routing, Firewall Posture & Emulated Services inside each Host\n")
    for node_id, (h, node) in mn_hosts.items():
        ip = node["ip"]
        role = node.get("role", "workstation")
        open_ports = node.get("open_ports", [])

        if role == "router" or ip == gateway_ip:
            h.cmd("sysctl -w net.ipv4.ip_forward=1")
        else:
            h.cmd(f"ip route add default via {gateway_ip} || true")

        if open_ports:
            allowed = ",".join(str(p["port"]) for p in open_ports)
            h.cmd("iptables -F")
            h.cmd("iptables -A INPUT -i lo -j ACCEPT")
            h.cmd("iptables -A INPUT -p icmp -j ACCEPT")
            h.cmd("iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT")
            h.cmd(f"iptables -A INPUT -p tcp -m multiport --dports {allowed} -j ACCEPT")
            h.cmd("iptables -A INPUT -p tcp -j REJECT --reject-with tcp-rst")

        if open_ports and os.path.exists(emulator_path):
            ports_arg = json.dumps(open_ports).replace("'", "")
            h.cmd(
                f"TWIN_HOSTNAME='{node['hostname']}' TWIN_BIND_IP='{ip}' "
                f"python3 '{emulator_path}' '{ports_arg}' >/tmp/twin_{node_id}.log 2>&1 &"
            )
            info(f"    [*] Started {len(open_ports)} emulated TCP service(s) on {h.name} ({ip})\n")

    info("\n========================================================================\n")
    info("  MININET NETWORK DIGITAL TWIN IS ACTIVE!\n")
    info("  Try commands in the prompt below:\n")
    info("    mininet> nodes\n")
    info("    mininet> pingall\n")
    info("    mininet> h1 nmap -sV " + (nodes[-1]["ip"] if nodes else gateway_ip) + "\n")
    info("========================================================================\n")
    CLI(net)
    info("*** Stopping Mininet Digital Twin\n")
    net.stop()


if __name__ == "__main__":
    bp = sys.argv[1] if len(sys.argv) > 1 else "network_blueprint.json"
    start_mininet_twin(bp)
