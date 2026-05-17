import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlencode, urlparse, parse_qs
from .base_scanner import BaseScanner
import os

class XSSScanner(BaseScanner):
    def __init__(self, target_url: str):
        super().__init__(target_url)
        self.payloads = self._load_payloads()
        
    def _load_payloads(self):
        payloads_path = os.path.join(os.path.dirname(__file__), '..', 'payloads', 'xss_payloads.txt')
        try:
            with open(payloads_path, 'r') as f:
                return [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            # Fallback basic payloads
            return ["<script>alert('XSS')</script>", "\"><svg/onload=alert(1)>", "javascript:alert(1)"]
            
    def scan_url(self, url: str):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return
            
        for payload in self.payloads:
            for param in params:
                test_params = params.copy()
                test_params[param] = payload
                
                query_string = urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query_string}"
                
                try:
                    response = requests.get(test_url, timeout=10)
                    if payload in response.text:
                        self.log_finding(
                            vuln_type="Reflected XSS",
                            severity="HIGH",
                            endpoint=parsed.path,
                            method="GET",
                            parameter=param,
                            payload=payload,
                            snippet=f"...{response.text[response.text.find(payload)-20:response.text.find(payload)+50]}...",
                            remediation="Implement context-aware output encoding and sanitize all user input."
                        )
                        break # Found vuln for this param, move to next
                except requests.RequestException:
                    pass

    def scan_forms(self, url: str, forms: list):
        for form in forms:
            action = form.get('action')
            method = form.get('method', 'get').lower()
            target_url = urljoin(url, action)
            
            for payload in self.payloads:
                data = {}
                for input_field in form.get('inputs', []):
                    if input_field['type'] != 'submit':
                        data[input_field['name']] = payload
                        
                try:
                    if method == 'post':
                        response = requests.post(target_url, data=data, timeout=10)
                    else:
                        response = requests.get(target_url, params=data, timeout=10)
                        
                    if payload in response.text:
                        self.log_finding(
                            vuln_type="Stored/Reflected XSS via Form",
                            severity="HIGH",
                            endpoint=target_url,
                            method=method.upper(),
                            parameter="form_fields",
                            payload=payload,
                            snippet=f"...{response.text[response.text.find(payload)-20:response.text.find(payload)+50]}...",
                            remediation="Implement context-aware output encoding and sanitize all user input."
                        )
                        break
                except requests.RequestException:
                    pass

    def scan(self, pages: list) -> list:
        for page in pages:
            self.scan_url(page.url)
            self.scan_forms(page.url, page.forms)
        return self.results
