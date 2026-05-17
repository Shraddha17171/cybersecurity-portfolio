from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from app.scanner.models import Scan, Vulnerability
from app.scanner.manager import ScanManager
from app.extensions import db
import uuid

scanner_bp = Blueprint('scanner', __name__, url_prefix='/scan')

@scanner_bp.route('/new', methods=['GET', 'POST'])
@login_required
def new_scan():
    if request.method == 'POST':
        target_url = request.form.get('target_url')
        scan_type = request.form.get('scan_type', 'full')
        
        if not target_url:
            flash('Target URL is required.', 'danger')
            return redirect(url_for('scanner.new_scan'))
            
        scan_id = str(uuid.uuid4())
        scan = Scan(
            id=scan_id,
            user_id=current_user.id,
            target_url=target_url,
            scan_type=scan_type,
            status='queued'
        )
        db.session.add(scan)
        db.session.commit()
        
        # Start scan async (using a simple thread for now)
        manager = ScanManager()
        manager.start_scan(scan_id, target_url)
        
        return redirect(url_for('scanner.scan_live', scan_id=scan_id))
        
    return render_template('scanner/new_scan.html')

@scanner_bp.route('/live/<scan_id>')
@login_required
def scan_live(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return render_template('scanner/scan_live.html', scan=scan)

@scanner_bp.route('/results/<scan_id>')
@login_required
def scan_results(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    vulns = Vulnerability.query.filter_by(scan_id=scan_id).order_by(
        db.case(
            {'CRITICAL': 1, 'HIGH': 2, 'MEDIUM': 3, 'LOW': 4, 'INFO': 5},
            value=Vulnerability.severity
        )
    ).all()
    return render_template('scanner/scan_results.html', scan=scan, vulns=vulns)

@scanner_bp.route('/vuln/<int:vuln_id>')
@login_required
def vuln_detail(vuln_id):
    vuln = Vulnerability.query.get_or_404(vuln_id)
    return render_template('scanner/vuln_detail.html', vuln=vuln)
