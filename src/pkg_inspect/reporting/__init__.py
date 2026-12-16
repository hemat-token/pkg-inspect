"""Report generation for pkg-inspect."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..models import Project, Ecosystem, Severity, HealthStatus
from ..analyzers import UpdateType


class ReportGenerator:
    """Generate reports in various formats."""

    def __init__(self):
        pass

    def generate_markdown(self, project: Project, scan_data: dict, check_data: dict | None = None) -> str:
        """Generate Markdown report."""
        lines = []

        # Header
        lines.append(f"# pkg-inspect Report: {project.name}")
        lines.append("")
        lines.append(f"**Project ID:** {project.id}")
        lines.append(f"**Path:** {project.path}")
        lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Ecosystems:** {', '.join(e.value for e in project.ecosystems) if project.ecosystems else 'None detected'}")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        deps = scan_data.get("dependencies", [])
        lines.append(f"- **Total Dependencies:** {len(deps)}")
        if check_data:
            outdated = check_data.get("outdated", [])
            lines.append(f"- **Outdated:** {len(outdated)}")
            vulns = check_data.get("vulnerabilities", [])
            lines.append(f"- **Vulnerabilities:** {len(vulns)}")
            if vulns:
                critical = sum(1 for v in vulns if v.get("severity") == "critical")
                high = sum(1 for v in vulns if v.get("severity") == "high")
                if critical:
                    lines.append(f"  - 🔴 Critical: {critical}")
                if high:
                    lines.append(f"  - 🟠 High: {high}")
        lines.append("")

        # Dependencies by ecosystem
        if deps:
            lines.append("## Dependencies")
            lines.append("")

            by_ecosystem: dict[str, list[dict]] = {}
            for dep in deps:
                eco = dep.get("ecosystem", "unknown")
                by_ecosystem.setdefault(eco, []).append(dep)

            for eco, eco_deps in sorted(by_ecosystem.items()):
                lines.append(f"### {eco.title()}")
                lines.append("")
                lines.append("| Name | Version | Constraint | Type | Source |")
                lines.append("|------|---------|------------|------|--------|")
                for dep in sorted(eco_deps, key=lambda d: d["name"].lower()):
                    name = dep["name"]
                    version = dep.get("version") or dep.get("version_constraint") or "-"
                    constraint = dep.get("version_constraint") or "-"
                    dep_type = dep.get("type", "direct")
                    source = dep.get("source_file", "-")
                    lines.append(f"| {name} | {version} | {constraint} | {dep_type} | {source} |")
                lines.append("")

        # Outdated
        if check_data and check_data.get("outdated"):
            lines.append("## Outdated Dependencies")
            lines.append("")
            lines.append("| Package | Ecosystem | Current | Latest | Update Type |")
            lines.append("|---------|-----------|---------|--------|-------------|")
            for item in check_data["outdated"]:
                lines.append(f"| {item['name']} | {item['ecosystem']} | {item['current']} | {item['latest']} | {item['update_type']} |")
            lines.append("")

        # Vulnerabilities
        if check_data and check_data.get("vulnerabilities"):
            lines.append("## Security Vulnerabilities")
            lines.append("")
            for vuln in check_data["vulnerabilities"]:
                severity = vuln.get("severity", "unknown").upper()
                badge = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
                lines.append(f"### {badge} {vuln.get('id', 'Unknown')} ({severity})")
                lines.append("")
                lines.append(f"**Package:** {vuln.get('package', 'Unknown')}")
                lines.append(f"**Affected:** {', '.join(vuln.get('affected_versions', ['Unknown']))}")
                if vuln.get("patched_versions"):
                    lines.append(f"**Fixed in:** {', '.join(vuln['patched_versions'])}")
                if vuln.get("advisory_url"):
                    lines.append(f"**Advisory:** {vuln['advisory_url']}")
                if vuln.get("description"):
                    lines.append(f"**Description:** {vuln['description']}")
                lines.append("")

        # Health
        if check_data and check_data.get("health"):
            lines.append("## Package Health")
            lines.append("")
            for eco, health in check_data["health"].items():
                status = health.get("status", "unknown")
                badge = {
                    "healthy": "🟢", "active": "🟢", "low_activity": "🟡",
                    "potentially_abandoned": "🟠", "archived": "🔴",
                    "deprecated": "🔴", "unknown": "⚪"
                }.get(status, "⚪")
                lines.append(f"### {badge} {eco.title()}: {status.replace('_', ' ').title()}")
                lines.append("")
                if health.get("factors"):
                    for factor, desc in health["factors"].items():
                        lines.append(f"- **{factor.replace('_', ' ').title()}:** {desc}")
                if health.get("recommendations"):
                    lines.append("")
                    lines.append("**Recommendations:**")
                    for rec in health["recommendations"]:
                        lines.append(f"- {rec}")
                lines.append("")

        # Footer
        lines.append("---")
        lines.append(f"*Generated by pkg-inspect v0.1.0 on {datetime.now().isoformat()}*")

        return "\n".join(lines)

    def generate_json(self, project: Project, scan_data: dict, check_data: dict | None = None) -> str:
        """Generate JSON report."""
        report = {
            "project": {
                "id": project.id,
                "name": project.name,
                "path": project.path,
                "ecosystems": [e.value for e in project.ecosystems],
                "last_scan": project.last_scan.isoformat() if project.last_scan else None,
                "last_check": project.last_check.isoformat() if project.last_check else None,
            },
            "generated_at": datetime.now().isoformat(),
            "scan": scan_data,
            "check": check_data or {},
        }
        return json.dumps(report, indent=2, default=str)

    def generate_html(self, project: Project, scan_data: dict, check_data: dict | None = None) -> str:
        """Generate HTML report."""
        md = self.generate_markdown(project, scan_data, check_data)
        # Simple markdown to HTML conversion
        html = self._markdown_to_html(md)
        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>pkg-inspect Report: {project.name}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; }}
        table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
        th, td {{ border: 1px solid #ddd; padding: 0.5rem; text-align: left; }}
        th {{ background-color: #f5f5f5; }}
        tr:nth-child(even) {{ background-color: #fafafa; }}
        h1, h2, h3 {{ color: #333; }}
        .badge {{ display: inline-block; padding: 0.2rem 0.5rem; border-radius: 0.25rem; font-size: 0.85em; }}
        .critical {{ background: #fee; color: #c00; }}
        .high {{ background: #ffe8cc; color: #c60; }}
        .medium {{ background: #fff8cc; color: #960; }}
        .low {{ background: #e8f8e8; color: #060; }}
        .unknown {{ background: #f0f0f0; color: #666; }}
        code {{ background: #f5f5f5; padding: 0.1rem 0.3rem; border-radius: 0.25rem; }}
        pre {{ background: #f5f5f5; padding: 1rem; border-radius: 0.25rem; overflow-x: auto; }}
    </style>
</head>
<body>
{html}
</body>
</html>"""

    def _markdown_to_html(self, md: str) -> str:
        """Simple markdown to HTML conversion."""
        import re
        html = md

        # Headers
        html = re.sub(r'^### (.*?)$', r'<h3>\1</h3>', html, flags=re.MULTILINE)
        html = re.sub(r'^## (.*?)$', r'<h2>\1</h2>', html, flags=re.MULTILINE)
        html = re.sub(r'^# (.*?)$', r'<h1>\1</h1>', html, flags=re.MULTILINE)

        # Bold
        html = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', html)

        # Italic
        html = re.sub(r'\*(.*?)\*', r'<em>\1</em>', html)

        # Code
        html = re.sub(r'`(.*?)`', r'<code>\1</code>', html)

        # Lists
        html = re.sub(r'^- (.*?)$', r'<li>\1</li>', html, flags=re.MULTILINE)
        html = re.sub(r'(<li>.*</li>\n)+', lambda m: '<ul>\n' + m.group(0) + '</ul>\n', html)

        # Tables (very basic)
        lines = html.split('\n')
        in_table = False
        new_lines = []
        for line in lines:
            if line.startswith('|') and '|' in line[1:]:
                if not in_table:
                    new_lines.append('<table>')
                    in_table = True
                cells = [c.strip() for c in line.split('|')[1:-1]]
                if all(c.startswith('-') for c in cells):
                    continue  # Skip separator row
                tag = 'th' if not in_table or len(new_lines) == new_lines.index('<table>') + 1 else 'td'
                new_lines.append('<tr>' + ''.join(f'<{tag}>{c}</{tag}>' for c in cells) + '</tr>')
            else:
                if in_table:
                    new_lines.append('</table>')
                    in_table = False
                new_lines.append(line)
        if in_table:
            new_lines.append('</table>')

        # Paragraphs
        html = '\n'.join(new_lines)
        html = re.sub(r'\n\n+', '\n\n', html)
        paragraphs = html.split('\n\n')
        html = '\n\n'.join(f'<p>{p}</p>' if p and not p.startswith('<') else p for p in paragraphs)

        return html

    def save_report(self, content: str, format: str, output_path: Path) -> None:
        """Save report to file."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")