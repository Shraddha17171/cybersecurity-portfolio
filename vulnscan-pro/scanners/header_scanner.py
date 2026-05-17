import requests
from .base_scanner import BaseScanner

class HeaderScanner(BaseScanner):
    def scan(self) -> list:
        try:
            response = requests.get(self.target_url, timeout=10)
            headers = [h.lower() for h in response.headers.keys()]
            
            checks = [
                {'name': 'content-security-policy', 'severity': 'CRITICAL', 'remediation': 'Implement CSP to mitigate XSS and data injection attacks.'},
                {'name': 'x-frame-options', 'severity': 'HIGH', 'remediation': 'Set X-Frame-Options to DENY or SAMEORIGIN to prevent Clickjacking.'},
                {'name': 'strict-transport-security', 'severity': 'HIGH', 'remediation': 'Enable HSTS to force secure connections over HTTPS.'},
                {'name': 'x-content-type-options', 'severity': 'MEDIUM', 'remediation': 'Set X-Content-Type-Options to nosniff to prevent MIME-sniffing.'},
                {'name': 'referrer-policy', 'severity': 'LOW', 'remediation': 'Set a strict Referrer-Policy to protect sensitive info in URLs.'}
            ]
            
            for check in checks:
                if check['name'] not in headers:
                    self.log_finding(
                        vuln_type="Missing Security Header",
                        severity=check['severity'],
                        endpoint=self.target_url,
                        parameter=check['name'],
                        remediation=check['remediation']
                    )
                    
        except requests.RequestException:
            pass
            
        return self.results
