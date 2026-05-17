from flask import Blueprint, jsonify
from flask_login import login_required
from app.scanner.models import Scan, Vulnerability

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')

@api_bp.route('/scans')
@login_required
def list_scans():
    scans = Scan.query.order_by(Scan.started_at.desc()).all()
    return jsonify([{
        'id': s.id,
        'target': s.target_url,
        'status': s.status,
        'started_at': s.started_at.isoformat() if s.started_at else None
    } for s in scans])

@api_bp.route('/scans/<scan_id>/status')
@login_required
def scan_status(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return jsonify({
        'status': scan.status,
        'crawled': scan.total_urls_crawled,
        'vulns': scan.total_vulns_found
    })
