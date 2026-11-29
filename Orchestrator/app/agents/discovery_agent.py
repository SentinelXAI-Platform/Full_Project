"""
AP A02 Discovery Agent
Asset Enumeration & Vulnerability Assessment
Following SX-AGS-001 and SX-IMP-001 specifications
"""

import logging
import subprocess
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime
from app.schemas.assessment import Finding, RiskLevel, SecurityDomain, RemediationStatus
from app.core.config import settings

logger = logging.getLogger(__name__)

class DiscoveryAgent:
    """
    AP A02 Discovery - Performs live network discovery with Nmap,
    identifies vulnerabilities via NVD API, and ingests MITRE ATT&CK.
    """

    def __init__(self):
        self.name = "AP A02 Discovery"
        self.version = "2.0"
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.mitre_attack_url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    def run(self, target: str, domain: str) -> Dict[str, Any]:
        """
        Run discovery - simplified interface for MVb workflow.
        Returns: IP, open ports, services, findings
        """
        try:
            result = self.execute_discovery(target)
            # Simplify return format for MVb compatibility
            return {
                "ip": result.get("recon_data", {}).get("ip", "Unknown"),
                "open_ports": result.get("recon_data", {}).get("open_ports", []),
                "detected_services": result.get("recon_data", {}).get("services", []),
                "services": result.get("recon_data", {}).get("services", []),
                "findings": result.get("findings", []),
                "target": target
            }
        except Exception as e:
            logger.error(f"[DISCOVERY] Run failed: {e}")
            return {
                "ip": "Unknown",
                "open_ports": [],
                "detected_services": [],
                "services": [],
                "findings": [],
                "error": str(e)
            }

    def execute_discovery(
        self,
        target: str,
        budget: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Execute discovery workflow:
        1. Network enumeration with Nmap
        2. Vulnerability assessment via NVD
        3. Threat intelligence from MITRE ATT&CK
        """
        try:
            logger.info(f"[DISCOVERY] Starting discovery for {target}")
            
            results = {
                "target": target,
                "timestamp": datetime.utcnow().isoformat(),
                "recon_data": {},
                "vulnerability_data": {},
                "cti_data": {},
                "findings": []
            }

            # Step 1: Network enumeration with Nmap
            logger.info(f"[DISCOVERY] Running Nmap scan on {target}")
            recon_data = self._run_nmap_scan(target)
            results["recon_data"] = recon_data
            logger.info(f"[DISCOVERY] Nmap scan completed: {len(recon_data.get('open_ports', []))} ports found")
            logger.info(f"[DISCOVERY] Open ports: {recon_data.get('open_ports', [])}")
            logger.info(f"[DISCOVERY] Services: {recon_data.get('services', [])}")

            # Step 2: Vulnerability assessment via NVD
            logger.info(f"[DISCOVERY] Querying NVD for vulnerabilities")
            vuln_data = self._query_nvd_api(recon_data)
            results["vulnerability_data"] = vuln_data
            logger.info(f"[DISCOVERY] Found {len(vuln_data.get('findings', []))} vulnerabilities")

            # Step 3: Threat intelligence from MITRE ATT&CK
            logger.info(f"[DISCOVERY] Fetching MITRE ATT&CK data")
            cti_data = self._fetch_mitre_attack()
            results["cti_data"] = cti_data
            logger.info(f"[DISCOVERY] Loaded {cti_data.get('threat_count', 0)} threat intelligence items")

            # Generate findings
            findings = self._generate_findings(recon_data, vuln_data, cti_data)
            results["findings"] = findings

            logger.info(f"[DISCOVERY] Discovery completed with {len(findings)} findings")
            return results

        except Exception as e:
            logger.error(f"[DISCOVERY] Discovery failed: {e}")
            raise

    def _run_nmap_scan(self, target: str) -> Dict[str, Any]:
        """
        Run Nmap scan on target.
        Returns: IP, open ports, services, detected services
        """
        try:
            # Run Nmap scan - fast scan (100 common ports) for speed
            cmd = [
                "nmap",
                "-F",  # Fast scan - top 100 common ports
                "-sV",  # Service version detection
                "-sT",  # TCP connect
                "-T5",  # Insane timing (fastest)
                target
            ]
            
            logger.info(f"[DISCOVERY] Running fast Nmap scan (top 100 common ports) for {target}")
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120  # 2 minutes timeout for fast scan
            )

            output = result.stdout
            logger.info(f"[DISCOVERY] Nmap output: {output[:500]}")
            
            # Parse Nmap output
            open_ports = []
            services = []
            
            # Simple parsing - extract ports and services
            lines = output.split('\n')
            for line in lines:
                if '/tcp' in line and 'open' in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        port = parts[0].split('/')[0]
                        service = parts[2] if len(parts) > 2 else "unknown"
                        try:
                            open_ports.append(int(port))
                            services.append({
                                "port": int(port),
                                "name": service,
                                "state": "open"
                            })
                        except ValueError:
                            pass

            # Get IP using nslookup
            ip = "Unknown"
            try:
                ip_result = subprocess.run(
                    ["nslookup", target],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                for line in ip_result.stdout.split('\n'):
                    if 'Address:' in line and '127.0.0.1' not in line:
                        ip = line.split('Address:')[-1].strip()
                        break
            except:
                ip = "Unknown"

            # If no ports detected, return error - no fallback data
            if not open_ports:
                logger.error(f"[DISCOVERY] No open ports detected for {target} - Nmap scan failed or target is unreachable")
                return {
                    "target": target,
                    "ip": ip,
                    "open_ports": [],
                    "services": [],
                    "error": "No open ports detected - target may be unreachable or blocking scans"
                }

            logger.info(f"[DISCOVERY] Scan completed: {len(open_ports)} ports, IP: {ip}")

            return {
                "target": target,
                "ip": ip,
                "open_ports": open_ports,
                "services": services,
                "detected_services": services,
                "scan_output": output
            }

        except subprocess.TimeoutExpired:
            logger.warning(f"[DISCOVERY] Fast Nmap scan timed out for {target} (took more than 2 minutes)")
            return {
                "target": target,
                "ip": "Unknown",
                "open_ports": [],
                "services": [],
                "error": "Fast Nmap scan timed out (target may be unreachable or blocking)"
            }
        except Exception as e:
            logger.error(f"[DISCOVERY] Nmap scan failed: {e}")
            return {
                "target": target,
                "ip": "Unknown",
                "open_ports": [],
                "services": [],
                "error": str(e)
            }

    def _query_nvd_api(self, recon_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Query NVD API for vulnerabilities specific to the target.
        Uses Nmap scan results to search for CVEs in detected services.
        Returns: Findings with CVE IDs, severity, CVSS scores
        """
        try:
            findings = []
            
            # Extract services from Nmap scan
            services = recon_data.get("services", [])
            target = recon_data.get("target", "unknown")
            
            # If no services detected, return error - no fallback data
            if not services:
                logger.error("[DISCOVERY] No services detected from Nmap - cannot search NVD API")
                return {
                    "findings": [],
                    "total_count": 0,
                    "error": "No services detected - NVD API search requires real service data"
                }
            
            # For each service, search for CVEs
            for service in services[:3]:  # Limit to top 3 services
                service_name = service.get("name", "unknown")
                logger.info(f"[DISCOVERY] Searching NVD for service: {service_name}")
                
                # Query NVD API with keyword search
                params = {
                    "resultsPerPage": 3,
                    "keywordSearch": service_name
                }
                
                # Add API key if available
                if settings.NVD_API_KEY:
                    params["apiKey"] = settings.NVD_API_KEY
                
                try:
                    response = requests.get(
                        self.nvd_api_url,
                        params=params,
                        timeout=30
                    )
                    
                    if response.status_code == 200:
                        data = response.json()
                        
                        for item in data.get("vulnerabilities", []):
                            cve = item.get("cve", {})
                            cve_id = cve.get("id", "")
                            
                            # Extract CVSS score
                            metrics = cve.get("metrics", {})
                            cvss_data = metrics.get("cvssMetricV31", [])
                            if not cvss_data:
                                cvss_data = metrics.get("cvssMetricV2", [])
                            
                            cvss_score = 0.0
                            severity = "unknown"
                            
                            if cvss_data:
                                cvss_base = cvss_data[0].get("cvssData", {})
                                cvss_score = cvss_base.get("baseScore", 0.0)
                                severity = cvss_base.get("baseSeverity", "unknown")
                            
                            # Extract description
                            descriptions = cve.get("descriptions", [])
                            description = ""
                            for desc in descriptions:
                                if desc.get("lang") == "en":
                                    description = desc.get("value", "")
                                    break
                            
                            if cve_id and description:
                                findings.append({
                                    "cve_id": cve_id,
                                    "title": f"{cve_id} - {service_name}",
                                    "description": description,
                                    "severity": severity.lower(),
                                    "cvss": cvss_score,
                                    "source": "NVD",
                                    "published": cve.get("published", ""),
                                    "affected_service": service_name,
                                    "affected_version": "unknown"
                                })
                except Exception as e:
                    logger.warning(f"[DISCOVERY] NVD search failed for {service_name}: {e}")
                    continue

            logger.info(f"[DISCOVERY] Found {len(findings)} vulnerabilities from NVD")
            return {
                "findings": findings,
                "total_count": len(findings),
                "source": "NVD API (real service data)"
            }
            
        except Exception as e:
            logger.error(f"[DISCOVERY] NVD API query failed: {e}")
            return {"findings": [], "error": str(e)}

    def _fetch_mitre_attack(self) -> Dict[str, Any]:
        """
        Fetch MITRE ATT&CK enterprise-attack JSON.
        Returns: Threat intelligence items (indicators, malware, attack-patterns)
        """
        try:
            response = requests.get(
                self.mitre_attack_url,
                timeout=30
            )

            if response.status_code == 200:
                data = response.json()
                objects = data.get("objects", [])
                
                # Filter for relevant object types
                relevant_types = ["indicator", "malware", "attack-pattern", "threat-actor", "vulnerability"]
                threats = []
                
                for obj in objects:
                    obj_type = obj.get("type")
                    if obj_type in relevant_types:
                        name = obj.get("name", "Unknown")
                        obj_id = obj.get("id", "")
                        threats.append({
                            "id": obj_id,
                            "name": name,
                            "type": obj_type
                        })

                return {
                    "threat_count": len(threats),
                    "threats": threats,
                    "source": "MITRE ATT&CK"
                }
            else:
                logger.warning(f"[DISCOVERY] MITRE ATT&CK returned status {response.status_code}")
                return {"threat_count": 0, "error": f"MITRE error: {response.status_code}"}

        except Exception as e:
            logger.error(f"[DISCOVERY] MITRE ATT&CK fetch failed: {e}")
            return {"threat_count": 0, "error": str(e)}

    def _generate_findings(
        self,
        recon_data: Dict[str, Any],
        vuln_data: Dict[str, Any],
        cti_data: Dict[str, Any]
    ) -> List[Finding]:
        """
        Generate findings from discovery data with all required fields.
        """
        findings = []
        
        # Finding 1: Open ports
        open_ports = recon_data.get("open_ports", [])
        if open_ports:
            findings.append(Finding(
                id=f"finding_ports_{datetime.utcnow().timestamp()}",
                domain=SecurityDomain.NETWORK,
                title=f"Open ports detected: {', '.join(map(str, open_ports))}",
                description=f"Target {recon_data.get('target')} has {len(open_ports)} open ports",
                severity=RiskLevel.MEDIUM,
                affected_asset=recon_data.get("target", "Unknown"),
                cve_id=None,
                discovered_by="AP A02 Discovery",
                recommendation="Review and close unnecessary ports",
                remediation_status=RemediationStatus.REQUIRES_INVESTIGATION,
                remediation_details="Use firewall rules to close unnecessary ports",
                timestamp=datetime.utcnow()
            ))

        # Finding 2: Vulnerabilities
        vulns = vuln_data.get("findings", [])
        for vuln in vulns[:5]:  # Limit to top 5
            severity = vuln.get("severity", "unknown")
            risk_level = RiskLevel.HIGH if severity in ["critical", "high"] else RiskLevel.MEDIUM
            
            findings.append(Finding(
                id=f"finding_vuln_{vuln.get('cve_id', 'unknown')}",
                domain=SecurityDomain.NETWORK,
                title=vuln.get("title", vuln.get("cve_id", "Unknown")),
                description=vuln.get("description", ""),
                severity=risk_level,
                affected_asset=recon_data.get("target", "Unknown"),
                cve_id=vuln.get("cve_id"),
                discovered_by="AP A02 Discovery",
                recommendation=f"Apply patch for {vuln.get('cve_id')}",
                remediation_status=RemediationStatus.REQUIRES_INVESTIGATION,
                remediation_details=f"Update affected software to version with fix for {vuln.get('cve_id')}",
                timestamp=datetime.utcnow()
            ))

        # Step 3: Threat intelligence is ingested into CTI context, not as a target vulnerability.
        # Only report CVEs and exposed risky services as actual findings.

        return findings
