from flask import Blueprint, render_template
from flask_login import login_required, current_user
from app.scanner.models import Scan, Vulnerability

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/')
@login_required
def index():
    scans = Scan.query.order_by(Scan.started_at.desc()).limit(5).all()
    total_scans = Scan.query.count()
    total_vulns = Vulnerability.query.count()
    critical_vulns = Vulnerability.query.filter_by(severity='CRITICAL').count()
    active_scans = Scan.query.filter_by(status='running').count()
    
    return render_template('dashboard/index.html', 
                           scans=scans,
                           total_scans=total_scans,
                           total_vulns=total_vulns,
                           critical_vulns=critical_vulns,
                           active_scans=active_scans)

@dashboard_bp.route('/history')
@login_required
def history():
    scans = Scan.query.order_by(Scan.started_at.desc()).all()
    return render_template('dashboard/history.html', scans=scans)
