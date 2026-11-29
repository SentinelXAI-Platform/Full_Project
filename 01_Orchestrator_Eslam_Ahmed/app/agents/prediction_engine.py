import logging
from typing import Dict, Any, List
from datetime import datetime
import random

logger = logging.getLogger("sentinelx.prediction")


class PredictionEngineAgent:
    """
    Prediction Engine - Lateral Movement & Blast Radius Predictor
    Calculates probable lateral movement pathways and future attack escalation probabilities.
    """

    def __init__(self):
        self.agent_id = "prediction_engine"
        self.name = "Prediction Engine 🔮"
        self.prediction_models = self._initialize_prediction_models()
        self.historical_data = []

    def _initialize_prediction_models(self) -> Dict[str, Any]:
        """Initialize prediction models for attack forecasting."""
        return {
            "lateral_movement": {
                "accuracy": 0.75,
                "factors": ["network_topology", "user_permissions", "service_dependencies"],
                "confidence_threshold": 0.6
            },
            "privilege_escalation": {
                "accuracy": 0.68,
                "factors": ["vulnerability_exploitability", "configuration_weaknesses", "user_behavior"],
                "confidence_threshold": 0.5
            },
            "data_exfiltration": {
                "accuracy": 0.82,
                "factors": ["data_sensitivity", "access_patterns", "network_connections"],
                "confidence_threshold": 0.7
            },
            "persistence_mechanisms": {
                "accuracy": 0.71,
                "factors": ["system_configuration", "user_accounts", "scheduled_tasks"],
                "confidence_threshold": 0.6
            }
        }

    def predict_movement(self, target: str, digital_twin_data: Dict[str, Any]) -> Dict[str, Any]:
        """Predict lateral movement pathways and attack escalation."""
        try:
            prediction_result = {
                "target": target,
                "timestamp": datetime.utcnow().isoformat(),
                "status": "completed",
                "next_target": None,
                "probability": 0.0,
                "predicted_pathway": [],
                "attack_escalation": {},
                "risk_factors": [],
                "mitigation_opportunities": []
            }

            # Analyze digital twin data for prediction
            if digital_twin_data:
                # Predict next target
                next_target_prediction = self._predict_next_target(digital_twin_data)
                prediction_result["next_target"] = next_target_prediction["target"]
                prediction_result["probability"] = next_target_prediction["probability"]

                # Predict attack pathway
                predicted_pathway = self._predict_attack_pathway(digital_twin_data)
                prediction_result["predicted_pathway"] = predicted_pathway

                # Predict attack escalation
                attack_escalation = self._predict_attack_escalation(digital_twin_data)
                prediction_result["attack_escalation"] = attack_escalation

                # Identify risk factors
                risk_factors = self._identify_risk_factors(digital_twin_data)
                prediction_result["risk_factors"] = risk_factors

                # Identify mitigation opportunities
                mitigation_opportunities = self._identify_mitigation_opportunities(digital_twin_data)
                prediction_result["mitigation_opportunities"] = mitigation_opportunities

            # Store prediction for historical analysis
            self.historical_data.append(prediction_result)

            logger.info(f"Movement prediction completed for {target}: Next target {prediction_result['next_target']} with {prediction_result['probability']:.1f}% probability")
            return prediction_result

        except Exception as e:
            logger.error(f"Movement prediction failed for {target}: {e}")
            return {
                "target": target,
                "status": "error",
                "error": str(e),
                "next_target": "Unknown",
                "probability": 0.0
            }

    def _predict_next_target(self, digital_twin_data: Dict[str, Any]) -> Dict[str, Any]:
        """Predict the next likely target in the attack chain."""
        try:
            assets = digital_twin_data.get("assets", [])
            connections = digital_twin_data.get("connections", [])
            vulnerabilities = digital_twin_data.get("vulnerabilities", [])

            # Calculate target attractiveness scores
            target_scores = {}

            for asset in assets:
                asset_id = asset["id"]
                score = 0.0

                # Factor 1: Criticality
                if asset.get("criticality") == "critical":
                    score += 0.4
                elif asset.get("criticality") == "high":
                    score += 0.3

                # Factor 2: Connection count (more connections = more attractive)
                connection_count = len([c for c in connections if c["from"] == asset_id or c["to"] == asset_id])
                score += min(connection_count * 0.05, 0.3)

                # Factor 3: Vulnerability count
                vuln_count = len([v for v in vulnerabilities if v.get("asset_id") == asset_id])
                score += min(vuln_count * 0.1, 0.3)

                target_scores[asset_id] = score

            # Select highest scoring target
            if target_scores:
                next_target_id = max(target_scores, key=target_scores.get)
                next_asset = next((a for a in assets if a["id"] == next_target_id), None)

                if next_asset:
                    probability = target_scores[next_target_id] * 100
                    return {
                        "target": next_asset.get("name", "Unknown"),
                        "target_id": next_target_id,
                        "probability": min(probability, 95.0),  # Cap at 95%
                        "confidence": "high" if probability > 70 else "medium"
                    }

            # Default prediction
            return {
                "target": "Database Server",
                "probability": 45.0,
                "confidence": "low"
            }

        except Exception as e:
            logger.error(f"Next target prediction failed: {e}")
            return {
                "target": "Unknown",
                "probability": 0.0,
                "confidence": "unknown"
            }

    def _predict_attack_pathway(self, digital_twin_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Predict the likely attack pathway."""
        try:
            # Common attack stages
            attack_stages = [
                {"stage": "reconnaissance", "probability": 0.9},
                {"stage": "initial_access", "probability": 0.8},
                {"stage": "privilege_escalation", "probability": 0.7},
                {"stage": "lateral_movement", "probability": 0.6},
                {"stage": "data_exfiltration", "probability": 0.5},
                {"stage": "persistence", "probability": 0.4}
            ]

            attack_pathway = [dict(stage) for stage in attack_stages]

            # Adjust probabilities based on digital twin data
            vulnerabilities = digital_twin_data.get("vulnerabilities", [])
            critical_vulns = len([v for v in vulnerabilities if v.get("severity") == "critical"])

            if critical_vulns > 2:
                # Higher probability of privilege escalation
                for stage in attack_pathway:
                    if stage["stage"] == "privilege_escalation":
                        stage["probability"] = min(stage["probability"] + 0.2, 0.95)

            return attack_pathway

        except Exception as e:
            logger.error(f"Attack pathway prediction failed: {e}")
            return []

    def _predict_attack_escalation(self, digital_twin_data: Dict[str, Any]) -> Dict[str, Any]:
        """Predict how the attack might escalate."""
        try:
            escalation_prediction = {
                "current_stage": "initial_compromise",
                "likely_escalation_path": [],
                "time_to_escalation": "unknown",
                "impact_assessment": {}
            }

            # Predict escalation stages
            escalation_stages = [
                {"stage": "privilege_escalation", "timeframe": "2-4 hours", "probability": 0.7},
                {"stage": "lateral_movement", "timeframe": "4-8 hours", "probability": 0.6},
                {"stage": "data_access", "timeframe": "8-12 hours", "probability": 0.5},
                {"stage": "exfiltration", "timeframe": "12-24 hours", "probability": 0.4}
            ]

            escalation_prediction["likely_escalation_path"] = escalation_stages

            # Assess potential impact
            critical_assets = [a for a in digital_twin_data.get("assets", []) if a.get("criticality") == "critical"]
            escalation_prediction["impact_assessment"] = {
                "critical_assets_at_risk": len(critical_assets),
                "potential_data_loss": "high" if len(critical_assets) > 2 else "medium",
                "operational_impact": "significant" if len(critical_assets) > 1 else "moderate"
            }

            return escalation_prediction

        except Exception as e:
            logger.error(f"Attack escalation prediction failed: {e}")
            return {}

    def _identify_risk_factors(self, digital_twin_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Identify risk factors that could facilitate attack progression."""
        risk_factors = []

        try:
            vulnerabilities = digital_twin_data.get("vulnerabilities", [])
            security_controls = digital_twin_data.get("security_controls", [])

            # Identify high-risk vulnerabilities
            critical_vulns = [v for v in vulnerabilities if v.get("severity") == "critical"]
            for vuln in critical_vulns:
                risk_factors.append({
                    "type": "critical_vulnerability",
                    "description": f"Critical vulnerability: {vuln.get('description', 'Unknown')}",
                    "severity": "critical"
                })

            # Identify weak security controls
            weak_controls = [c for c in security_controls if c.get("effectiveness", 0) < 0.5]
            for control in weak_controls:
                risk_factors.append({
                    "type": "weak_security_control",
                    "description": f"Weak {control.get('type')} control (effectiveness: {control.get('effectiveness', 0)})",
                    "severity": "high"
                })

            # Identify network topology risks
            connections = digital_twin_data.get("connections", [])
            if len(connections) > 20:  # High connectivity
                risk_factors.append({
                    "type": "network_topology",
                    "description": "High network connectivity increases lateral movement risk",
                    "severity": "medium"
                })

            return risk_factors[:5]  # Limit to 5 risk factors

        except Exception as e:
            logger.error(f"Risk factor identification failed: {e}")
            return []

    def _identify_mitigation_opportunities(self, digital_twin_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Identify opportunities to mitigate predicted attacks."""
        mitigation_opportunities = []

        try:
            assets = digital_twin_data.get("assets", [])
            connections = digital_twin_data.get("connections", [])

            # Identify segmentation opportunities
            high_connectivity_assets = []
            for asset in assets:
                asset_id = asset["id"]
                connection_count = len([c for c in connections if c["from"] == asset_id or c["to"] == asset_id])
                if connection_count > 5:
                    high_connectivity_assets.append(asset)

            for asset in high_connectivity_assets:
                mitigation_opportunities.append({
                    "type": "network_segmentation",
                    "target": asset["name"],
                    "description": f"Implement network segmentation for {asset['name']} to reduce lateral movement risk",
                    "priority": "high"
                })

            # Identify patch opportunities
            vulnerabilities = digital_twin_data.get("vulnerabilities", [])
            patchable_vulns = [v for v in vulnerabilities if v.get("severity") in ["critical", "high"]]
            for vuln in patchable_vulns[:3]:  # Limit to top 3
                mitigation_opportunities.append({
                    "type": "security_patch",
                    "target": vuln.get("asset_id", "Unknown"),
                    "description": f"Apply security patch for {vuln.get('description', 'Unknown')}",
                    "priority": "critical" if vuln.get("severity") == "critical" else "high"
                })

            return mitigation_opportunities[:5]  # Limit to 5 opportunities

        except Exception as e:
            logger.error(f"Mitigation opportunity identification failed: {e}")
            return []

    def calculate_blast_radius(self, target: str, attack_vector: str) -> Dict[str, Any]:
        """Calculate the potential blast radius of an attack."""
        try:
            blast_radius = {
                "target": target,
                "attack_vector": attack_vector,
                "timestamp": datetime.utcnow().isoformat(),
                "directly_affected": [],
                "indirectly_affected": [],
                "potential_impact": {},
                "containment_recommendations": []
            }

            # Simulate blast radius calculation
            # In production, this would use actual network topology

            # Directly affected assets
            directly_affected = [
                {"asset": "Primary Database", "impact": "data_access", "probability": 0.9},
                {"asset": "Application Server", "impact": "service_disruption", "probability": 0.8}
            ]
            blast_radius["directly_affected"] = directly_affected

            # Indirectly affected assets
            indirectly_affected = [
                {"asset": "Backup Server", "impact": "data_corruption", "probability": 0.4},
                {"asset": "File Server", "impact": "lateral_movement", "probability": 0.3},
                {"asset": "Mail Server", "impact": "credential_theft", "probability": 0.2}
            ]
            blast_radius["indirectly_affected"] = indirectly_affected

            # Potential impact assessment
            blast_radius["potential_impact"] = {
                "data_impact": "high",
                "operational_impact": "medium",
                "financial_impact": "medium",
                "reputation_impact": "medium"
            }

            # Containment recommendations
            blast_radius["containment_recommendations"] = [
                "Isolate affected systems immediately",
                "Implement network segmentation",
                "Deploy additional monitoring",
                "Prepare incident response team"
            ]

            return blast_radius

        except Exception as e:
            logger.error(f"Blast radius calculation failed: {e}")
            return {
                "target": target,
                "status": "error",
                "error": str(e)
            }


# Global instance
prediction_engine_instance = PredictionEngineAgent()