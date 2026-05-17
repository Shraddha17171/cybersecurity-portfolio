from abc import ABC, abstractmethod
from typing import List, Dict, Any

class BaseAuditor(ABC):
    def __init__(self):
        self.findings = []
        
    @abstractmethod
    def audit(self) -> List[Dict[str, Any]]:
        pass
        
    def add_finding(self, check_id: str, category: str, description: str, status: str, 
                    severity: str, current_value: str, expected_value: str, cis_id: str, 
                    remediation_command: str):
        self.findings.append({
            'check_id': check_id,
            'category': category,
            'description': description,
            'status': status,
            'severity': severity,
            'current_value': current_value,
            'expected_value': expected_value,
            'cis_id': cis_id,
            'remediation_command': remediation_command
        })
