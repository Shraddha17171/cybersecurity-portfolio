from abc import ABC, abstractmethod
from typing import List, Dict, Any

class BaseScanner(ABC):
    """
    Abstract base class for all scanner modules.
    """
    
    def __init__(self, target_url: str):
        self.target_url = target_url
        self.results = []
    
    @abstractmethod
    def scan(self, **kwargs) -> List[Dict[str, Any]]:
        """
        Execute the scan.
        Returns a list of vulnerability dictionaries.
        """
        pass
    
    def log_finding(self, vuln_type: str, severity: str, endpoint: str, 
                    method: str = 'GET', parameter: str = None, 
                    payload: str = None, snippet: str = None, 
                    remediation: str = None):
        """
        Standardized method to record a vulnerability finding.
        """
        self.results.append({
            'vuln_type': vuln_type,
            'severity': severity,
            'endpoint': endpoint,
            'method': method,
            'parameter': parameter,
            'payload_used': payload,
            'response_snippet': snippet,
            'remediation': remediation
        })
