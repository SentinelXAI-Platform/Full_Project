# Automated Network Digital Twin System

This system automatically scans any network it is connected to, discovers active hosts, topology, open TCP ports, service banners, OS fingerprints, firewall posture, and CVE attack surfaces, and then **automatically generates a virtualized simulation (Digital Twin)** of that exact network.

As requested, the architecture is split into **independent files** supporting both **Windows / Cross-Platform (Docker + Interactive Web Simulator)** and **Linux / Kali VM (Mininet + Kernel Network Namespaces)**.

---

## Project Architecture & Independent Files

1. **[network_discovery.py](file:///d:/graduation_project/Mostafa's_part/network_discovery.py)** — **Automated Network Discovery & Profiling Engine**
   - Auto-detects the active network interface, subnet CIDR, and default gateway on both Windows and Linux.
   - Performs parallel ICMP sweeps, ARP cache harvesting, MAC vendor OUI lookup, TCP port scanning, live banner grabbing (HTTP, TLS, SSH, FTP, SMB, RDP, MySQL, Redis, etc.), TTL/banner OS fingerprinting, firewall posture classification, and CVE security risk scoring.
   - Outputs a standardized [network_blueprint.json](file:///d:/graduation_project/Mostafa's_part/network_blueprint.json).

2. **[windows_docker_twin.py](file:///d:/graduation_project/Mostafa's_part/windows_docker_twin.py)** — **Choice 1: Windows / Cross-Platform Digital Twin (Docker + Web Simulator)**
   - Reads `network_blueprint.json` (or triggers a live scan directly with `--scan-now`).
   - Auto-generates `docker-compose.twin.yml` and `twin_service_emulator.py` to spin up lightweight containers with matching IP addresses, hostnames, and live emulated TCP ports/banners.
   - Auto-generates an interactive HTML5/Canvas simulator (`network_twin_dashboard.html`) where you can inspect nodes, view CVEs, and simulate ICMP pings, port scans, exploit paths, and link failures.

3. **[linux_mininet_twin.py](file:///d:/graduation_project/Mostafa's_part/linux_mininet_twin.py)** — **Choice 2: Linux / Kali VM Native Digital Twin (Mininet + NetNS)**
   - Reads `network_blueprint.json` (or triggers a live scan directly with `--scan-now`).
   - Auto-generates `mininet_topology_runner.py` (full Mininet Python script with `OVSSwitch`, `TCLink` link latency emulation, `iptables` firewall posture rules, MAC spoofing, and live service daemons).
   - Also auto-generates `linux_netns_twin.sh` (a zero-dependency Linux Kernel `ip netns` + `veth` + `tc netem` virtual network script that runs on any Linux VM even without Mininet installed).

---

## Quick Start Usage

### Step 1: Discover the Live Network (or Generate a Demo Blueprint)
```bash
# Automatically detect and scan the current connected network:
python network_discovery.py

# Or scan a specific subnet CIDR:
python network_discovery.py --subnet 192.168.1.0/24

# Or generate a realistic 5-node enterprise network blueprint (Router, Web, DB, Windows SMB, IoT):
python network_discovery.py --demo
```

---

### Step 2A: Run on Windows / Cross-Platform (`windows_docker_twin.py`)
```bash
# Scan live network (or use existing blueprint) + generate Docker Compose & Interactive Web UI:
python windows_docker_twin.py --scan-now

# Or build from the 5-node demo network and open the Interactive Web Simulator:
python windows_docker_twin.py --demo --serve-ui

# Automatically deploy the cloned network into Docker containers:
python windows_docker_twin.py --deploy

# Tear down the Docker Digital Twin containers when finished:
python windows_docker_twin.py --teardown
```

---

### Step 2B: Run on Linux / Kali VM (`linux_mininet_twin.py`)
```bash
# Scan live network and generate both Mininet and Linux NetNS scripts:
python3 linux_mininet_twin.py --scan-now

# Option A: Launch the Mininet Digital Twin (with interactive Mininet CLI):
sudo python3 mininet_topology_runner.py

# Option B: Launch the zero-dependency Linux Kernel Network Namespace Digital Twin:
sudo bash linux_netns_twin.sh up

# Check status or tear down the Linux NetNS Digital Twin:
sudo bash linux_netns_twin.sh status
sudo bash linux_netns_twin.sh down
```
