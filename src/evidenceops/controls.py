"""
Control registry mapping evidence to SOC 2 / ISO 27001 control IDs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class Control:
    id: str
    framework: str  # "SOC2" | "ISO27001" | "BOTH"
    title: str
    description: str
    evidence_types: List[str] = field(default_factory=list)


class ControlRegistry:
    """Minimal but realistic control catalogue for evidence mapping."""

    def __init__(self) -> None:
        self._controls: Dict[str, Control] = {}
        self._seed()

    def _seed(self) -> None:
        seeds = [
            Control("CC6.1", "SOC2", "Logical Access Security", "The entity implements logical access security software, infrastructure, and architectures over protected information assets.", ["access_log", "config", "policy"]),
            Control("CC6.2", "SOC2", "Access Control Changes", "Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users.", ["access_request", "approval", "identity"]),
            Control("CC6.3", "SOC2", "Access Removal", "The entity removes access to protected information assets when appropriate.", ["access_removal", "offboarding"]),
            Control("CC7.1", "SOC2", "System Monitoring", "To meet its objectives, the entity uses detection and monitoring procedures to identify changes to configurations.", ["monitoring_log", "alert", "config_change"]),
            Control("CC7.2", "SOC2", "Anomaly Detection", "The entity monitors system components and the operation of those components for anomalies.", ["siem", "anomaly", "log"]),
            Control("A.5.1", "ISO27001", "Policies for information security", "A set of policies for information security shall be defined, approved by management, published and communicated.", ["policy", "approval", "distribution"]),
            Control("A.8.2", "ISO27001", "Privileged access rights", "The allocation and use of privileged access rights shall be restricted and controlled.", ["privileged_access", "access_log", "review"]),
            Control("A.8.9", "ISO27001", "Configuration management", "Configurations, including security configurations, of hardware, software, services and networks shall be established, documented, implemented, monitored and reviewed.", ["config", "baseline", "change"]),
            Control("A.8.15", "ISO27001", "Logging", "Logs that record activities, exceptions, faults and other relevant events shall be produced, stored, protected and analysed.", ["log", "log_retention", "integrity"]),
            Control("A.8.16", "ISO27001", "Monitoring activities", "Networks, systems and applications shall be monitored for anomalous behaviour and appropriate actions taken.", ["monitoring", "alert", "response"]),
            Control("A.5.10", "ISO27001", "Acceptable use of information and other associated assets", "Rules for the acceptable use and procedures for handling information and other associated assets shall be identified, documented and implemented.", ["policy", "acknowledgment"]),
            Control("CC8.1", "SOC2", "Change Management", "The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes.", ["change_request", "approval", "test_result", "deployment"]),
        ]
        for c in seeds:
            self._controls[c.id] = c

    def get(self, control_id: str) -> Optional[Control]:
        return self._controls.get(control_id)

    def list_all(self) -> List[Control]:
        return list(self._controls.values())

    def by_framework(self, framework: str) -> List[Control]:
        return [c for c in self._controls.values() if c.framework in (framework, "BOTH")]

    def map_evidence_type(self, evidence_type: str) -> List[Control]:
        return [c for c in self._controls.values() if evidence_type in c.evidence_types]
