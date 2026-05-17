import click
from auditors.ssh_auditor import SSHAuditor
# from scoring.scorer import calculate_score

@click.group()
def cli():
    """LinuxShield Security Auditor CLI"""
    pass

@cli.command()
@click.option('--output', default='text', help='Output format (text/json/pdf)')
def audit(output):
    """Run a full security audit"""
    click.echo("Starting LinuxShield Security Audit...")
    
    ssh = SSHAuditor()
    findings = ssh.audit()
    
    failed = len([f for f in findings if f['status'] == 'FAIL'])
    passed = len([f for f in findings if f['status'] == 'PASS'])
    
    click.echo(f"\nAudit Complete. Passed: {passed}, Failed: {failed}")
    
    for f in findings:
        if f['status'] == 'FAIL':
            click.secho(f"[{f['severity']}] {f['check_id']} - {f['description']} (Expected: {f['expected_value']}, Found: {f['current_value']})", fg='red')
            click.secho(f"   Remediation: {f['remediation_command']}", fg='yellow')

if __name__ == '__main__':
    cli()
