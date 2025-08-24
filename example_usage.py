#!/usr/bin/env python3
"""
Example usage of the AI Code Security Auditor
"""

import os
import sys
from pathlib import Path
from security_auditor import AICodeSecurityAuditor
from rich.console import Console

console = Console()


def demonstrate_single_file_audit():
    """Demonstrate auditing a single file"""
    console.print("\n[bold cyan]=== Single File Audit Demo ===[/bold cyan]\n")
    
    auditor = AICodeSecurityAuditor()
    
    # Audit the vulnerable test file
    test_file = "test_vulnerable_code.py"
    if os.path.exists(test_file):
        vulnerabilities = auditor.audit_file(test_file)
        
        console.print(f"\n[bold]Found {len(vulnerabilities)} vulnerabilities in {test_file}[/bold]\n")
        
        # Group by severity
        by_severity = {}
        for vuln in vulnerabilities:
            if vuln.severity not in by_severity:
                by_severity[vuln.severity] = []
            by_severity[vuln.severity].append(vuln)
        
        # Display summary
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            if severity in by_severity:
                console.print(f"[bold]{severity}:[/bold] {len(by_severity[severity])} vulnerabilities")
                for vuln in by_severity[severity][:3]:  # Show first 3
                    console.print(f"  • Line {vuln.line_number}: {vuln.category} - {vuln.description[:60]}...")
    else:
        console.print(f"[red]Test file {test_file} not found[/red]")


def demonstrate_directory_audit():
    """Demonstrate auditing an entire directory"""
    console.print("\n[bold cyan]=== Directory Audit Demo ===[/bold cyan]\n")
    
    auditor = AICodeSecurityAuditor()
    
    # Audit current directory
    results = auditor.audit_directory(".", extensions=['.py'])
    
    # Display results
    console.print(f"\n[bold]Audit Complete![/bold]")
    console.print(f"Files scanned: {results['files_scanned']}")
    console.print(f"Total vulnerabilities: {results['total_vulnerabilities']}")
    console.print(f"Risk score: {results['summary']['risk_score']}/100")
    console.print(f"Risk level: {results['summary']['risk_level']}")


def demonstrate_custom_patterns():
    """Demonstrate adding custom security patterns"""
    console.print("\n[bold cyan]=== Custom Pattern Demo ===[/bold cyan]\n")
    
    # Create a custom pattern matcher
    from security_auditor import SecurityPatternMatcher
    
    matcher = SecurityPatternMatcher()
    
    # Add custom patterns
    matcher.patterns['custom_api_keys'] = {
        'patterns': [
            r'(?i)stripe[_-]?key\s*=\s*["\']sk_[a-zA-Z0-9]{32}["\']',
            r'(?i)sendgrid[_-]?key\s*=\s*["\']SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9]{43}["\']',
        ],
        'severity': 'CRITICAL',
        'category': 'API Key Exposure',
        'cwe_id': 'CWE-798'
    }
    
    # Test with sample code
    sample_code = '''
    # Payment processing config
    STRIPE_KEY = "sk_test_FAKEKEYFORTESTING123456789"
    SENDGRID_KEY = "SG.FAKEKEY123.THISISFAKEFORTESTING123456789"
    '''
    
    vulnerabilities = matcher.scan_code(sample_code, "config.py")
    
    console.print(f"Found {len(vulnerabilities)} custom pattern matches")
    for vuln in vulnerabilities:
        console.print(f"  • {vuln.category}: {vuln.description}")


def demonstrate_report_generation():
    """Demonstrate different report formats"""
    console.print("\n[bold cyan]=== Report Generation Demo ===[/bold cyan]\n")
    
    auditor = AICodeSecurityAuditor()
    
    # Quick scan for demo
    test_file = "test_vulnerable_code.py"
    if os.path.exists(test_file):
        vulnerabilities = auditor.audit_file(test_file)
        
        # Create results structure
        results = {
            'scan_timestamp': '2024-01-20T10:00:00',
            'directory': '.',
            'files_scanned': 1,
            'total_vulnerabilities': len(vulnerabilities),
            'vulnerabilities_by_severity': {
                'CRITICAL': sum(1 for v in vulnerabilities if v.severity == 'CRITICAL'),
                'HIGH': sum(1 for v in vulnerabilities if v.severity == 'HIGH'),
                'MEDIUM': sum(1 for v in vulnerabilities if v.severity == 'MEDIUM'),
                'LOW': sum(1 for v in vulnerabilities if v.severity == 'LOW')
            },
            'vulnerabilities_by_file': {test_file: vulnerabilities},
            'summary': auditor._generate_summary({
                'total_vulnerabilities': len(vulnerabilities),
                'vulnerabilities_by_severity': {
                    'CRITICAL': sum(1 for v in vulnerabilities if v.severity == 'CRITICAL'),
                    'HIGH': sum(1 for v in vulnerabilities if v.severity == 'HIGH'),
                    'MEDIUM': sum(1 for v in vulnerabilities if v.severity == 'MEDIUM'),
                    'LOW': sum(1 for v in vulnerabilities if v.severity == 'LOW')
                },
                'vulnerabilities_by_file': {test_file: vulnerabilities}
            })
        }
        
        # Generate different report formats
        console.print("[bold]Generating reports in different formats...[/bold]")
        
        # JSON report
        json_report = auditor.generate_report(results, 'json')
        with open('demo_report.json', 'w') as f:
            f.write(json_report)
        console.print("  ✅ JSON report saved to demo_report.json")
        
        # HTML report
        html_report = auditor.generate_report(results, 'html')
        with open('demo_report.html', 'w', encoding='utf-8') as f:
            f.write(html_report)
        console.print("  ✅ HTML report saved to demo_report.html")
        
        # Markdown report
        md_report = auditor.generate_report(results, 'markdown')
        with open('demo_report.md', 'w', encoding='utf-8') as f:
            f.write(md_report)
        console.print("  ✅ Markdown report saved to demo_report.md")


def main():
    """Run all demonstrations"""
    console.print("[bold magenta]🔒 AI Code Security Auditor - Demo Suite[/bold magenta]")
    console.print("="*50)
    
    # Check for API keys
    has_openai = bool(os.getenv('OPENAI_API_KEY'))
    has_anthropic = bool(os.getenv('ANTHROPIC_API_KEY'))
    
    if has_openai or has_anthropic:
        console.print("[green]✅ API keys detected - Full analysis available[/green]")
    else:
        console.print("[yellow]⚠️  No API keys found - Running in pattern-only mode[/yellow]")
        console.print("Set OPENAI_API_KEY or ANTHROPIC_API_KEY for AI-powered analysis")
    
    # Run demonstrations
    demonstrate_single_file_audit()
    demonstrate_directory_audit()
    demonstrate_custom_patterns()
    demonstrate_report_generation()
    
    console.print("\n[bold green]✨ Demo complete! Check the generated report files.[/bold green]")


if __name__ == "__main__":
    main()
