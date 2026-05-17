import threading
from app.extensions import db, socketio
from app.scanner.models import Scan, Vulnerability, ScanLog
from scanners.crawler import Crawler
from scanners.xss_scanner import XSSScanner
from scanners.sqli_scanner import SQLiScanner
from scanners.header_scanner import HeaderScanner
from scanners.csrf_scanner import CSRFScanner
from datetime import datetime
from flask import current_app

class ScanManager:
    def start_scan(self, scan_id: str, target_url: str):
        app = current_app._get_current_object()
        thread = threading.Thread(target=self._run_scan, args=(app, scan_id, target_url))
        thread.daemon = True
        thread.start()

    def _run_scan(self, app, scan_id: str, target_url: str):
        with app.app_context():
            scan = Scan.query.get(scan_id)
            if not scan:
                return
                
            scan.status = 'running'
            db.session.commit()
            
            self._log(scan_id, 'INFO', f"Starting scan for {target_url}")
            
            try:
                # 1. Crawl
                self._log(scan_id, 'INFO', "Starting crawler...")
                crawler = Crawler(target_url, depth_limit=scan.depth_limit)
                pages = crawler.crawl()
                scan.total_urls_crawled = len(pages)
                db.session.commit()
                self._log(scan_id, 'INFO', f"Crawled {len(pages)} pages.")
                
                all_findings = []
                
                # 2. XSS
                self._log(scan_id, 'INFO', "Running XSS Scanner...")
                xss = XSSScanner(target_url)
                all_findings.extend(xss.scan(pages))
                
                # 3. SQLi
                self._log(scan_id, 'INFO', "Running SQLi Scanner...")
                sqli = SQLiScanner(target_url)
                all_findings.extend(sqli.scan(pages))
                
                # 4. Headers
                self._log(scan_id, 'INFO', "Running Security Headers Scanner...")
                headers = HeaderScanner(target_url)
                all_findings.extend(headers.scan())
                
                # 5. CSRF
                self._log(scan_id, 'INFO', "Running CSRF Scanner...")
                csrf = CSRFScanner(target_url)
                all_findings.extend(csrf.scan(pages))
                
                # Save findings
                for finding in all_findings:
                    vuln = Vulnerability(
                        scan_id=scan_id,
                        vuln_type=finding['vuln_type'],
                        severity=finding['severity'],
                        endpoint=finding['endpoint'],
                        method=finding['method'],
                        parameter=finding['parameter'],
                        payload_used=finding['payload_used'],
                        response_snippet=finding['response_snippet'],
                        remediation=finding['remediation']
                    )
                    db.session.add(vuln)
                
                scan.total_vulns_found = len(all_findings)
                scan.status = 'complete'
                scan.completed_at = datetime.utcnow()
                db.session.commit()
                self._log(scan_id, 'INFO', "Scan completed successfully.")
                
                socketio.emit('scan_complete', {'scan_id': scan_id}, room=scan_id)
                
            except Exception as e:
                db.session.rollback()
                scan = Scan.query.get(scan_id)
                scan.status = 'failed'
                db.session.commit()
                self._log(scan_id, 'ERROR', f"Scan failed: {str(e)}")

    def _log(self, scan_id: str, level: str, message: str):
        log = ScanLog(scan_id=scan_id, level=level, message=message)
        db.session.add(log)
        db.session.commit()
        socketio.emit('scan_log', {'level': level, 'message': message}, room=scan_id)
