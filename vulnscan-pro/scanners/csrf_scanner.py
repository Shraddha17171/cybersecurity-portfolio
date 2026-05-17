import requests
from .base_scanner import BaseScanner

class CSRFScanner(BaseScanner):
    def scan(self, pages: list) -> list:
        for page in pages:
            for form in page.forms:
                method = form.get('method', 'get').lower()
                if method == 'post':
                    # Check for CSRF tokens
                    has_token = False
                    token_names = ['csrf', 'token', '_token', 'csrf_token', 'authenticity_token']
                    
                    for input_field in form.get('inputs', []):
                        name = input_field.get('name', '').lower()
                        if any(token in name for token in token_names) or input_field.get('type') == 'hidden':
                            has_token = True
                            break
                            
                    if not has_token:
                        self.log_finding(
                            vuln_type="Missing CSRF Token",
                            severity="MEDIUM",
                            endpoint=page.url,
                            method="POST",
                            parameter="form",
                            remediation="Implement Anti-CSRF tokens for all state-changing POST requests."
                        )
        return self.results
