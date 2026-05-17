import os
from .base_auditor import BaseAuditor

class SSHAuditor(BaseAuditor):
    def audit(self):
        # In a real environment we would parse /etc/ssh/sshd_config
        # Here we simulate the logic for educational/portfolio purposes
        config = {
            'PermitRootLogin': 'yes', # intentionally vulnerable default for demo
            'PasswordAuthentication': 'yes',
            'Protocol': '2',
            'MaxAuthTries': '6',
            'PermitEmptyPasswords': 'no'
        }
        
        # CHECK-SSH-001
        if config.get('PermitRootLogin') != 'no':
            self.add_finding("CHECK-SSH-001", "SSH", "Root login should be disabled", "FAIL", "HIGH", 
                             config.get('PermitRootLogin'), "no", "CIS 5.2.8", "sed -i 's/PermitRootLogin.*/PermitRootLogin no/g' /etc/ssh/sshd_config")
        else:
            self.add_finding("CHECK-SSH-001", "SSH", "Root login is disabled", "PASS", "INFO", "no", "no", "CIS 5.2.8", "")
            
        # CHECK-SSH-002
        if config.get('PasswordAuthentication') != 'no':
            self.add_finding("CHECK-SSH-002", "SSH", "Password authentication should be disabled", "FAIL", "HIGH", 
                             config.get('PasswordAuthentication'), "no", "CIS 5.2.11", "sed -i 's/PasswordAuthentication.*/PasswordAuthentication no/g' /etc/ssh/sshd_config")
                             
        return self.findings
