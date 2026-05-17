from app.extensions import db
from datetime import datetime

class Scan(db.Model):
    __tablename__ = 'scans'
    id = db.Column(db.String(36), primary_key=True) # UUID
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    target_url = db.Column(db.String(2048), nullable=False)
    scan_type = db.Column(db.String(20), default='full') # full/quick/custom
    status = db.Column(db.String(20), default='queued') # queued/running/complete/failed
    depth_limit = db.Column(db.Integer, default=3)
    thread_count = db.Column(db.Integer, default=5)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    total_urls_crawled = db.Column(db.Integer, default=0)
    total_vulns_found = db.Column(db.Integer, default=0)
    
    user = db.relationship('User', backref=db.backref('scans', lazy=True))

class Vulnerability(db.Model):
    __tablename__ = 'vulnerabilities'
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.String(36), db.ForeignKey('scans.id'), nullable=False)
    vuln_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False) # Critical/High/Medium/Low/Info
    endpoint = db.Column(db.String(2048), nullable=False)
    method = db.Column(db.String(10), default='GET')
    parameter = db.Column(db.String(255))
    payload_used = db.Column(db.Text)
    response_snippet = db.Column(db.Text)
    cvss_score = db.Column(db.Float)
    remediation = db.Column(db.Text)
    is_false_positive = db.Column(db.Boolean, default=False)
    confirmed_at = db.Column(db.DateTime)

    scan = db.relationship('Scan', backref=db.backref('vulnerabilities', lazy=True, cascade='all, delete-orphan'))

class Report(db.Model):
    __tablename__ = 'reports'
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.String(36), db.ForeignKey('scans.id'), nullable=False)
    format = db.Column(db.String(10), nullable=False) # PDF/HTML/JSON
    file_path = db.Column(db.String(1024), nullable=False)
    generated_at = db.Column(db.DateTime, default=datetime.utcnow)
    file_size_bytes = db.Column(db.Integer)
    
    scan = db.relationship('Scan', backref=db.backref('reports', lazy=True, cascade='all, delete-orphan'))

class ScanLog(db.Model):
    __tablename__ = 'scan_logs'
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.String(36), db.ForeignKey('scans.id'), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    level = db.Column(db.String(10), default='INFO') # INFO/WARNING/ERROR
    message = db.Column(db.Text, nullable=False)

    scan = db.relationship('Scan', backref=db.backref('logs', lazy=True, cascade='all, delete-orphan'))
