"""
Report Generator for ROCKED v2.0
Generate HTML reports from workspace findings and analysis results.
"""

import json
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    """Structure for a security finding."""
    title: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    affected_component: str
    recommendation: str
    evidence: Optional[str] = None
    cve: Optional[str] = None
    tags: List[str] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = []


class ReportGenerator:
    """Generate comprehensive HTML security reports."""

    SEVERITY_COLORS = {
        'CRITICAL': '#d32f2f',
        'HIGH': '#f57c00',
        'MEDIUM': '#fbc02d',
        'LOW': '#388e3c'
    }

    SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}

    def __init__(self, title: str = "Security Assessment Report"):
        """
        Initialize ReportGenerator.

        Args:
            title: Report title
        """
        self.title = title
        self.findings: List[Finding] = []
        self.metadata: Dict[str, Any] = {
            'created_date': datetime.now().isoformat(),
            'tool': 'ROCKED v2.0',
            'version': '1.0'
        }
        self.executive_summary = ""
        self.scope = ""
        self.methodology = ""

    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the report."""
        self.findings.append(finding)

    def add_findings(self, findings: List[Finding]) -> None:
        """Add multiple findings to the report."""
        self.findings.extend(findings)

    def set_executive_summary(self, summary: str) -> None:
        """Set executive summary."""
        self.executive_summary = summary

    def set_scope(self, scope: str) -> None:
        """Set assessment scope."""
        self.scope = scope

    def set_methodology(self, methodology: str) -> None:
        """Set assessment methodology."""
        self.methodology = methodology

    def set_metadata(self, key: str, value: Any) -> None:
        """Set metadata field."""
        self.metadata[key] = value

    def get_statistics(self) -> Dict[str, Any]:
        """Get report statistics."""
        stats = {
            'total_findings': len(self.findings),
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'by_component': {},
            'by_tag': {}
        }

        for finding in self.findings:
            severity = finding.severity
            if severity in stats:
                stats[severity] += 1

            # Count by component
            component = finding.affected_component
            stats['by_component'][component] = stats['by_component'].get(component, 0) + 1

            # Count by tag
            for tag in finding.tags:
                stats['by_tag'][tag] = stats['by_tag'].get(tag, 0) + 1

        return stats

    def _generate_css(self) -> str:
        """Generate CSS styles for HTML report."""
        return """
        <style>
            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }

            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                line-height: 1.6;
                color: #333;
                background-color: #f5f5f5;
            }

            .container {
                max-width: 1200px;
                margin: 0 auto;
                padding: 20px;
                background-color: white;
            }

            header {
                border-bottom: 3px solid #1976d2;
                padding-bottom: 20px;
                margin-bottom: 30px;
            }

            h1 {
                color: #1976d2;
                font-size: 2.5em;
                margin-bottom: 10px;
            }

            h2 {
                color: #1976d2;
                font-size: 1.8em;
                margin-top: 30px;
                margin-bottom: 15px;
                border-left: 4px solid #1976d2;
                padding-left: 15px;
            }

            h3 {
                color: #424242;
                font-size: 1.3em;
                margin-top: 20px;
                margin-bottom: 10px;
            }

            .metadata {
                background-color: #f5f5f5;
                padding: 15px;
                border-radius: 5px;
                margin-bottom: 20px;
                font-size: 0.9em;
            }

            .metadata-item {
                display: inline-block;
                margin-right: 30px;
                margin-bottom: 10px;
            }

            .metadata-item strong {
                color: #1976d2;
            }

            .stats {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 20px;
                margin-bottom: 30px;
            }

            .stat-card {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 20px;
                border-radius: 8px;
                text-align: center;
            }

            .stat-card.critical {
                background: linear-gradient(135deg, #d32f2f 0%, #b71c1c 100%);
            }

            .stat-card.high {
                background: linear-gradient(135deg, #f57c00 0%, #e65100 100%);
            }

            .stat-card.medium {
                background: linear-gradient(135deg, #fbc02d 0%, #f57f17 100%);
            }

            .stat-card.low {
                background: linear-gradient(135deg, #388e3c 0%, #1b5e20 100%);
            }

            .stat-number {
                font-size: 2.5em;
                font-weight: bold;
                margin-bottom: 10px;
            }

            .stat-label {
                font-size: 1em;
                opacity: 0.9;
            }

            .finding {
                border-left: 4px solid #ddd;
                padding: 15px;
                margin-bottom: 20px;
                background-color: #fafafa;
                border-radius: 4px;
            }

            .finding.critical {
                border-left-color: #d32f2f;
                background-color: #ffebee;
            }

            .finding.high {
                border-left-color: #f57c00;
                background-color: #fff3e0;
            }

            .finding.medium {
                border-left-color: #fbc02d;
                background-color: #fffde7;
            }

            .finding.low {
                border-left-color: #388e3c;
                background-color: #f1f8e9;
            }

            .finding-header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 10px;
            }

            .finding-title {
                font-size: 1.2em;
                font-weight: bold;
                color: #333;
            }

            .severity-badge {
                display: inline-block;
                padding: 4px 12px;
                border-radius: 12px;
                font-size: 0.85em;
                font-weight: bold;
                color: white;
            }

            .severity-badge.critical {
                background-color: #d32f2f;
            }

            .severity-badge.high {
                background-color: #f57c00;
            }

            .severity-badge.medium {
                background-color: #fbc02d;
                color: #333;
            }

            .severity-badge.low {
                background-color: #388e3c;
            }

            .finding-content {
                margin: 10px 0;
            }

            .finding-field {
                margin: 8px 0;
            }

            .finding-field-label {
                font-weight: bold;
                color: #1976d2;
                display: inline-block;
                width: 150px;
            }

            .tag {
                display: inline-block;
                background-color: #e0e0e0;
                color: #333;
                padding: 4px 8px;
                border-radius: 4px;
                font-size: 0.85em;
                margin-right: 5px;
                margin-bottom: 5px;
            }

            .tag.vulnerability {
                background-color: #e1f5fe;
                color: #0277bd;
            }

            .tag.misconfiguration {
                background-color: #fff3e0;
                color: #e65100;
            }

            .tag.crypto {
                background-color: #f3e5f5;
                color: #6a1b9a;
            }

            .section {
                margin-bottom: 40px;
            }

            .toc {
                background-color: #f5f5f5;
                padding: 20px;
                border-radius: 5px;
                margin-bottom: 30px;
            }

            .toc ul {
                list-style: none;
                padding-left: 0;
            }

            .toc li {
                margin-bottom: 8px;
            }

            .toc a {
                color: #1976d2;
                text-decoration: none;
            }

            .toc a:hover {
                text-decoration: underline;
            }

            footer {
                border-top: 2px solid #eee;
                padding-top: 20px;
                margin-top: 40px;
                text-align: center;
                color: #999;
                font-size: 0.9em;
            }

            .chart-container {
                margin: 20px 0;
                padding: 15px;
                background-color: #fafafa;
                border-radius: 5px;
            }

            table {
                width: 100%;
                border-collapse: collapse;
                margin: 15px 0;
            }

            table th {
                background-color: #1976d2;
                color: white;
                padding: 12px;
                text-align: left;
            }

            table td {
                padding: 10px 12px;
                border-bottom: 1px solid #ddd;
            }

            table tr:hover {
                background-color: #f5f5f5;
            }

            .page-break {
                page-break-after: always;
                margin: 40px 0;
                border-top: 2px dashed #ccc;
                padding-top: 40px;
            }
        </style>
        """

    def _generate_header(self) -> str:
        """Generate HTML header section."""
        stats = self.get_statistics()
        created_date = self.metadata.get('created_date', 'Unknown')

        return f"""
        <header>
            <h1>{self.title}</h1>
            <p style="color: #666; margin-top: 5px;">Generated on {created_date}</p>
            <div class="metadata">
                <div class="metadata-item"><strong>Tool:</strong> {self.metadata.get('tool', 'N/A')}</div>
                <div class="metadata-item"><strong>Version:</strong> {self.metadata.get('version', 'N/A')}</div>
                <div class="metadata-item"><strong>Total Findings:</strong> {stats['total_findings']}</div>
            </div>
        </header>
        """

    def _generate_statistics_section(self) -> str:
        """Generate statistics section with cards."""
        stats = self.get_statistics()

        html = '<div class="stats">'
        html += f'<div class="stat-card critical"><div class="stat-number">{stats["critical"]}</div><div class="stat-label">Critical</div></div>'
        html += f'<div class="stat-card high"><div class="stat-number">{stats["high"]}</div><div class="stat-label">High</div></div>'
        html += f'<div class="stat-card medium"><div class="stat-number">{stats["medium"]}</div><div class="stat-label">Medium</div></div>'
        html += f'<div class="stat-card low"><div class="stat-number">{stats["low"]}</div><div class="stat-label">Low</div></div>'
        html += '</div>'

        return html

    def _generate_executive_summary(self) -> str:
        """Generate executive summary section."""
        if not self.executive_summary:
            return ""

        return f"""
        <div class="section">
            <h2>Executive Summary</h2>
            <p>{self.executive_summary}</p>
        </div>
        """

    def _generate_scope_section(self) -> str:
        """Generate scope section."""
        if not self.scope:
            return ""

        return f"""
        <div class="section">
            <h2>Scope</h2>
            <p>{self.scope}</p>
        </div>
        """

    def _generate_methodology_section(self) -> str:
        """Generate methodology section."""
        if not self.methodology:
            return ""

        return f"""
        <div class="section">
            <h2>Methodology</h2>
            <p>{self.methodology}</p>
        </div>
        """

    def _generate_findings_section(self) -> str:
        """Generate findings section."""
        # Sort findings by severity
        sorted_findings = sorted(self.findings, key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99))

        html = '<div class="section"><h2>Detailed Findings</h2>'

        for finding in sorted_findings:
            severity_lower = finding.severity.lower()
            html += f'<div class="finding {severity_lower}">'
            html += '<div class="finding-header">'
            html += f'<div class="finding-title">{finding.title}</div>'
            html += f'<span class="severity-badge {severity_lower}">{finding.severity}</span>'
            html += '</div>'

            html += '<div class="finding-content">'

            html += f'<div class="finding-field">'
            html += f'<span class="finding-field-label">Description:</span>'
            html += f'<span>{finding.description}</span>'
            html += '</div>'

            html += f'<div class="finding-field">'
            html += f'<span class="finding-field-label">Component:</span>'
            html += f'<span>{finding.affected_component}</span>'
            html += '</div>'

            html += f'<div class="finding-field">'
            html += f'<span class="finding-field-label">Recommendation:</span>'
            html += f'<span>{finding.recommendation}</span>'
            html += '</div>'

            if finding.evidence:
                html += f'<div class="finding-field">'
                html += f'<span class="finding-field-label">Evidence:</span>'
                html += f'<code style="background-color: #f5f5f5; padding: 5px; border-radius: 3px; font-size: 0.9em;">{finding.evidence}</code>'
                html += '</div>'

            if finding.cve:
                html += f'<div class="finding-field">'
                html += f'<span class="finding-field-label">CVE:</span>'
                html += f'<span><a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name={finding.cve}" target="_blank">{finding.cve}</a></span>'
                html += '</div>'

            if finding.tags:
                html += '<div class="finding-field">'
                html += '<span class="finding-field-label">Tags:</span>'
                for tag in finding.tags:
                    html += f'<span class="tag {tag.lower().replace(" ", "-")}">{tag}</span>'
                html += '</div>'

            html += '</div>'
            html += '</div>'

        html += '</div>'
        return html

    def _generate_summary_table(self) -> str:
        """Generate findings summary table."""
        sorted_findings = sorted(self.findings, key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99))

        html = '<div class="section"><h2>Findings Summary</h2>'
        html += '<table>'
        html += '<thead><tr><th>Title</th><th>Severity</th><th>Component</th><th>Tags</th></tr></thead>'
        html += '<tbody>'

        for finding in sorted_findings:
            tags = ', '.join(finding.tags) if finding.tags else 'N/A'
            html += f'<tr>'
            html += f'<td>{finding.title}</td>'
            html += f'<td><span class="severity-badge {finding.severity.lower()}">{finding.severity}</span></td>'
            html += f'<td>{finding.affected_component}</td>'
            html += f'<td>{tags}</td>'
            html += f'</tr>'

        html += '</tbody>'
        html += '</table>'
        html += '</div>'
        return html

    def _generate_footer(self) -> str:
        """Generate footer section."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return f"""
        <footer>
            <p>This report was generated by ROCKED v2.0 on {now}</p>
            <p>For security issues, contact your security team immediately.</p>
        </footer>
        """

    def generate_html_report(self) -> str:
        """Generate complete HTML report."""
        html = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Security Assessment Report</title>
        </head>
        <body>
        """

        html += self._generate_css()

        html += '<div class="container">'

        # Header
        html += self._generate_header()

        # Statistics
        html += self._generate_statistics_section()

        # Executive Summary
        html += self._generate_executive_summary()

        # Scope
        html += self._generate_scope_section()

        # Methodology
        html += self._generate_methodology_section()

        # Summary Table
        html += self._generate_summary_table()

        # Detailed Findings
        html += self._generate_findings_section()

        # Footer
        html += self._generate_footer()

        html += '</div>'
        html += '</body></html>'

        return html

    def save_report(self, filepath: str) -> bool:
        """
        Save report to HTML file.

        Args:
            filepath: Path to save the report

        Returns:
            True if successful, False otherwise
        """
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(self.generate_html_report())
            return True
        except Exception:
            return False

    def export_json(self) -> str:
        """Export findings as JSON."""
        data = {
            'title': self.title,
            'metadata': self.metadata,
            'executive_summary': self.executive_summary,
            'scope': self.scope,
            'methodology': self.methodology,
            'statistics': self.get_statistics(),
            'findings': [
                {
                    'title': f.title,
                    'severity': f.severity,
                    'description': f.description,
                    'affected_component': f.affected_component,
                    'recommendation': f.recommendation,
                    'evidence': f.evidence,
                    'cve': f.cve,
                    'tags': f.tags
                } for f in self.findings
            ]
        }
        return json.dumps(data, indent=2)

    def export_csv(self) -> str:
        """Export findings as CSV."""
        import csv
        from io import StringIO

        output = StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow(['Title', 'Severity', 'Component', 'Description', 'Recommendation', 'Evidence', 'CVE', 'Tags'])

        # Data
        for finding in self.findings:
            writer.writerow([
                finding.title,
                finding.severity,
                finding.affected_component,
                finding.description,
                finding.recommendation,
                finding.evidence or '',
                finding.cve or '',
                ','.join(finding.tags) if finding.tags else ''
            ])

        return output.getvalue()

    def get_findings_by_severity(self, severity: str) -> List[Finding]:
        """Get all findings of specific severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_findings_by_component(self, component: str) -> List[Finding]:
        """Get all findings for specific component."""
        return [f for f in self.findings if f.affected_component == component]

    def get_findings_by_tag(self, tag: str) -> List[Finding]:
        """Get all findings with specific tag."""
        return [f for f in self.findings if tag in f.tags]
