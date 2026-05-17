import requests
from urllib.parse import urljoin, urlparse, urlencode, parse_qs
from .base_scanner import BaseScanner
import os

class SQLiScanner(BaseScanner):
    def __init__(self, target_url: str):
        super().__init__(target_url)
        self.payloads = self._load_payloads()
        self.error_signatures = [
            "you have an error in your sql syntax",
            "warning: mysql",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "ora-01756",
            "sqlite3::query"
        ]
        
    def _load_payloads(self):
        payloads_path = os.path.join(os.path.dirname(__file__), '..', 'payloads', 'sqli_payloads.txt')
        try:
            with open(payloads_path, 'r') as f:
                return [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            return ["'", "\"", "1' OR '1'='1", "1\" OR \"1\"=\"1", "';--"]
            
    def _check_response(self, response_text: str) -> bool:
        lower_text = response_text.lower()
        for error in self.error_signatures:
            if error in lower_text:
                return True
        return False
            
    def scan_url(self, url: str):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return
            
        for payload in self.payloads:
            for param in params:
                test_params = params.copy()
                test_params[param] = test_params[param][0] + payload
                
                query_string = urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query_string}"
                
                try:
                    response = requests.get(test_url, timeout=10)
                    if self._check_response(response.text):
                        self.log_finding(
                            vuln_type="SQL Injection",
                            severity="CRITICAL",
                            endpoint=parsed.path,
                            method="GET",
                            parameter=param,
                            payload=payload,
                            remediation="Use parameterized queries (Prepared Statements) for all database access."
                        )
                        break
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
                        
                    if self._check_response(response.text):
                        self.log_finding(
                            vuln_type="SQL Injection via Form",
                            severity="CRITICAL",
                            endpoint=target_url,
                            method=method.upper(),
                            parameter="form_fields",
                            payload=payload,
                            remediation="Use parameterized queries (Prepared Statements) for all database access."
                        )
                        break
                except requests.RequestException:
                    pass

    def scan(self, pages: list) -> list:
        for page in pages:
            self.scan_url(page.url)
            self.scan_forms(page.url, page.forms)
        return self.results
