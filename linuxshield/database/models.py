from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class Audit(db.Model):
    __tablename__ = 'audits'
    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    score = db.Column(db.Integer)
    grade = db.Column(db.String(1))
    status = db.Column(db.String(20), default='running') # running/complete/failed
    
class Finding(db.Model):
    __tablename__ = 'findings'
    id = db.Column(db.Integer, primary_key=True)
    audit_id = db.Column(db.Integer, db.ForeignKey('audits.id'), nullable=False)
    check_id = db.Column(db.String(50))
    category = db.Column(db.String(50))
    description = db.Column(db.String(255))
    status = db.Column(db.String(20)) # PASS/FAIL/WARNING
    severity = db.Column(db.String(20)) # CRITICAL/HIGH/MEDIUM/LOW/INFO
    current_value = db.Column(db.String(255))
    expected_value = db.Column(db.String(255))
    cis_id = db.Column(db.String(50))
    remediation_command = db.Column(db.Text)
    
    audit = db.relationship('Audit', backref=db.backref('findings', lazy=True, cascade='all, delete-orphan'))
