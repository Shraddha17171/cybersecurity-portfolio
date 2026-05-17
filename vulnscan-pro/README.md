# 🛡️ VulnScan Pro — Web Application Vulnerability Scanner

> Educational security scanner for detecting OWASP Top 10 vulnerabilities on intentionally vulnerable applications.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Educational](https://img.shields.io/badge/Purpose-Educational-orange)

## ⚠️ Ethical Use Notice
This tool is strictly for educational and defensive purposes. Do not use this tool on any system or application without explicit written permission from the owner. The developers assume no liability for misuse.

## ✨ Features
* Real-time scan monitoring via Socket.IO
* Automated crawling and form discovery
* XSS (Cross-Site Scripting) Detection
* SQL Injection Detection
* Missing Security Header Analysis
* CSRF Weakness Identification
* Modern Dark Cyber Theme Dashboard

## 🚀 Quick Start

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Run the application:
   ```bash
   python run.py
   ```

3. Login with default credentials:
   - Username: `admin`
   - Password: `admin123`

## 🗂️ Project Structure
* `app/` - Flask Blueprints and logic
* `scanners/` - Vulnerability detection modules
* `templates/` - Jinja2 UI templates
* `database/` - SQLite Models

## 📄 License
MIT License
