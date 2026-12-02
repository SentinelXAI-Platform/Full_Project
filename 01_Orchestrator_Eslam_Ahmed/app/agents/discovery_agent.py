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

    def run(
        self,
        target: str,
        domain: str = "web_app",
        profile: str = "web",
        auth_config: Optional[Dict[str, Any]] = None,
        runtime_headers: Optional[Dict[str, str]] = None,
        auth_sessions: Optional[List[Dict[str, Any]]] = None,
        on_event: Optional[Any] = None,
        on_tool_result: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Run comprehensive discovery:
        Executes all 50 discovery tools, passive/active enumeration, CT Cloudflare unmasking,
        DNS/Subdomain/Takeover checks, Deep Crawl, and Multi-Role Authenticated Discovery.
        Falls back to fast scanner if full engine encounters network boundaries.
        """
        try:
            logger.info(f"[DISCOVERY] Running comprehensive discovery on {target} (Profile: {profile})")
            from app.agents.discovery_runner import (
                run_discovery_for_platform_detailed,
                run_authenticated_discovery_for_platform_detailed,
                run_multi_role_authenticated_discovery_for_platform_detailed,
            )

            result_contract = None
            details = {}

            if auth_sessions and len(auth_sessions) > 0:
                logger.info(f"[DISCOVERY] Executing multi-role authenticated discovery ({len(auth_sessions)} roles)")
                result_contract, details = run_multi_role_authenticated_discovery_for_platform_detailed(
                    target=target, profile=profile, sessions=auth_sessions, on_event=on_event, on_tool_result=on_tool_result
                )
            elif auth_config and runtime_headers:
                logger.info(f"[DISCOVERY] Executing single-session authenticated discovery")
                result_contract, details = run_authenticated_discovery_for_platform_detailed(
                    target=target, profile=profile, auth_config=auth_config, runtime_headers=runtime_headers, on_event=on_event, on_tool_result=on_tool_result
                )
            else:
                result_contract, details = run_discovery_for_platform_detailed(
                    target=target, profile=profile, on_event=on_event, on_tool_result=on_tool_result
                )

            # Extract detailed outputs
            services = details.get("services", [])
            web_inv = details.get("web_inventory") or {}
            endpoints = details.get("endpoints") or (web_inv.get("endpoints", []) if isinstance(web_inv, dict) else [])
            artifacts = details.get("artifacts", {})
            subdomains = details.get("subdomains", [])
            technologies = details.get("technologies", [])
            origin_candidates = details.get("origin_candidates", [])
            front_end_cdn = details.get("front_end_cdn", [])
            front_end_ips = details.get("front_end_ips", [])
            dns_records = details.get("dns_records", {})
            historical_urls = details.get("historical_urls", [])
            takeover = artifacts.get("takeover_candidates", [])
            access_matrix = artifacts.get("access_matrix", [])
            cross_role_diff = artifacts.get("cross_role_diff", [])

            # Reconstruct open_ports list
            open_ports = []
            for s in services:
                if isinstance(s, dict) and s.get("port") is not None:
                    open_ports.append(s["port"])
                elif hasattr(s, "port") and getattr(s, "port") is not None:
                    open_ports.append(s.port)

            # Generate security findings from discovery artifacts
            findings: List[Finding] = []
            seen_titles: set[str] = set()

            def _add_finding(finding_obj: Finding) -> None:
                key = finding_obj.title.strip().lower()
                if key not in seen_titles:
                    seen_titles.add(key)
                    findings.append(finding_obj)

            # 1. Takeover findings
            for idx, cand in enumerate(takeover):
                if isinstance(cand, dict):
                    c_sub = cand.get("hostname") or cand.get("subdomain") or target
                    c_prov = cand.get("provider") or "Unknown"
                    c_cname = cand.get("cname_target") or ""
                else:
                    c_sub = getattr(cand, "hostname", None) or getattr(cand, "subdomain", None) or str(cand)
                    c_prov = getattr(cand, "provider", "Unknown")
                    c_cname = getattr(cand, "cname_target", "")
                _add_finding(Finding(
                    id=f"finding_takeover_{idx}_{int(datetime.utcnow().timestamp())}",
                    domain=SecurityDomain.NETWORK,
                    title=f"Subdomain Takeover Candidate: {c_sub}",
                    description=f"Dangling CNAME record ({c_cname or 'unclaimed'}) identified for {c_sub} pointing to {c_prov}.",
                    severity=RiskLevel.CRITICAL,
                    affected_asset=str(c_sub),
                    discovered_by="Discovery Subdomain Takeover Engine",
                    recommendation=f"Claim the resource on {c_prov} or remove the dangling DNS record for {c_sub}.",
                    remediation_status=RemediationStatus.REQUIRES_IMMEDIATE_ACTION,
                    remediation_details=f"Remove dangling DNS entry or claim host in {c_prov}",
                    timestamp=datetime.utcnow()
                ))

            # 2. Cross-role authorization / IDOR findings
            for idx, diff in enumerate(cross_role_diff):
                ep = diff.get("endpoint") if isinstance(diff, dict) else getattr(diff, "endpoint", "")
                m = diff.get("method") if isinstance(diff, dict) else getattr(diff, "method", "GET")
                lower = diff.get("lower_privilege_label") if isinstance(diff, dict) else getattr(diff, "lower_privilege_label", "user")
                higher = diff.get("higher_privilege_label") if isinstance(diff, dict) else getattr(diff, "higher_privilege_label", "admin")
                _add_finding(Finding(
                    id=f"finding_cross_role_{idx}_{int(datetime.utcnow().timestamp())}",
                    domain=SecurityDomain.WEB_APP,
                    title=f"Cross-Role Authorization Anomaly on {m} {ep}",
                    description=f"Lower-privileged role '{lower}' accessed or received an unexpected response for endpoint '{m} {ep}' associated with '{higher}'.",
                    severity=RiskLevel.HIGH,
                    affected_asset=target,
                    discovered_by="Multi-Role Access Matrix Analyzer",
                    recommendation="Enforce strict server-side role-based access control (RBAC) and object ownership checks.",
                    remediation_status=RemediationStatus.REQUIRES_IMMEDIATE_ACTION,
                    remediation_details="Implement server-side authorization middleware verifying role and resource ownership.",
                    timestamp=datetime.utcnow()
                ))

            # 3. CDN origin IP exposure candidates
            if front_end_cdn and origin_candidates:
                direct_hosts = [
                    f"{c.get('hostname')} ({', '.join(c.get('ips') or [])})"
                    for c in origin_candidates
                    if isinstance(c, dict) and c.get("ips") and not c.get("cdn")
                ]
                if direct_hosts:
                    _add_finding(Finding(
                        id=f"finding_origin_exposure_{int(datetime.utcnow().timestamp())}",
                        domain=SecurityDomain.NETWORK,
                        title=f"Potential Origin IP Exposure Behind {', '.join(front_end_cdn)}",
                        description=f"DNS/CT correlation found subdomains resolving outside CDN ranges: {'; '.join(direct_hosts[:5])}",
                        severity=RiskLevel.MEDIUM,
                        affected_asset=target,
                        discovered_by="Origin Discovery Engine",
                        recommendation="Restrict direct origin server firewall rules to allow traffic only from verified CDN IP ranges.",
                        remediation_status=RemediationStatus.REQUIRES_INVESTIGATION,
                        remediation_details="Restrict HTTP/HTTPS ingress on origin hosts to CDN IP allowlists.",
                        timestamp=datetime.utcnow()
                    ))

            # 4. Real findings emitted by Discovery tools (headers, TLS, CORS, email auth)
            sev_map = {
                "critical": RiskLevel.CRITICAL,
                "high": RiskLevel.HIGH,
                "medium": RiskLevel.MEDIUM,
                "low": RiskLevel.LOW,
                "info": RiskLevel.INFO,
            }
            for idx, item in enumerate(details.get("findings", []) or []):
                if isinstance(item, dict):
                    raw_title = str(item.get("title") or item.get("summary") or "").strip()
                    if not raw_title:
                        continue
                    raw_sev = str(item.get("severity") or "medium").strip().lower()
                    _add_finding(Finding(
                        id=f"finding_disc_{idx}_{int(datetime.utcnow().timestamp())}",
                        domain=SecurityDomain.WEB_APP if any(k in raw_title.lower() for k in ("header", "cors", "cookie", "http", "graphql", "csp", "hsts", "tls")) else SecurityDomain.NETWORK,
                        title=raw_title,
                        description=str(item.get("description") or item.get("detail") or raw_title),
                        severity=sev_map.get(raw_sev, RiskLevel.MEDIUM),
                        affected_asset=str(item.get("target") or target),
                        discovered_by=str(item.get("tool") or "Discovery Security Sensor"),
                        recommendation=str(item.get("recommendation") or "Apply hardening configuration based on observation evidence."),
                        remediation_status=RemediationStatus.REQUIRES_INVESTIGATION,
                        remediation_details=str(item.get("recommendation") or "Harden detected configuration."),
                        timestamp=datetime.utcnow(),
                    ))

            # 5. Open ports finding
            if open_ports:
                _add_finding(Finding(
                    id=f"finding_ports_{int(datetime.utcnow().timestamp())}",
                    domain=SecurityDomain.NETWORK,
                    title=f"Open ports detected: {', '.join(map(str, sorted(set(open_ports))))}",
                    description=f"Target {target} exposes {len(set(open_ports))} reachable network service port(s).",
                    severity=RiskLevel.MEDIUM,
                    affected_asset=target,
                    discovered_by="Network Port Discovery",
                    recommendation="Review and close unnecessary public ports using host/perimeter firewall rules.",
                    remediation_status=RemediationStatus.REQUIRES_INVESTIGATION,
                    remediation_details="Use firewall rules to close unnecessary ports",
                    timestamp=datetime.utcnow()
                ))

            return {
                "ip": target,
                "open_ports": sorted(set(open_ports)),
                "detected_services": services,
                "services": services,
                "endpoints": endpoints,
                "technologies": technologies,
                "subdomains": subdomains,
                "origin_candidates": origin_candidates,
                "front_end_cdn": front_end_cdn,
                "front_end_ips": front_end_ips,
                "dns_records": dns_records,
                "historical_urls": historical_urls,
                "sitemap_urls": details.get("sitemap_urls", []),
                "sitemap_files": details.get("sitemap_files", []),
                "tool_runs": details.get("tool_runs", []),
                "takeover_candidates": takeover,
                "access_matrix": access_matrix,
                "cross_role_diff": cross_role_diff,
                "findings": findings,
                "target": target,
                "discovery_contract": result_contract,
                "web_inventory": web_inv,
                "tool_results": details.get("results", {}),
                "executed": details.get("executed", []),
                "events": details.get("events", []),
                "errors": details.get("errors", []),
                "coverage_gaps": details.get("coverage_gaps", []),
            }

        except Exception as e:
            logger.warning(f"[DISCOVERY] Full engine run warning: {e}; engaging fallback scanner")
            # Fallback to direct nmap scanner
            try:
                result = self.execute_discovery(target)
                return {
                    "ip": result.get("recon_data", {}).get("ip", "Unknown"),
                    "open_ports": result.get("recon_data", {}).get("open_ports", []),
                    "detected_services": result.get("recon_data", {}).get("services", []),
                    "services": result.get("recon_data", {}).get("services", []),
                    "endpoints": [],
                    "technologies": [],
                    "subdomains": [],
                    "findings": result.get("findings", []),
                    "target": target
                }
            except Exception as fe:
                logger.error(f"[DISCOVERY] Fallback also failed: {fe}")
                return {
                    "ip": "Unknown",
                    "open_ports": [],
                    "detected_services": [],
                    "services": [],
                    "endpoints": [],
                    "findings": [],
                    "error": str(fe)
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
