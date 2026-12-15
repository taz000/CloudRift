"""CloudRift CLI - Multi-cloud security scanner and attack surface analyzer."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console

from cloudrift import __version__
from cloudrift.output.terminal import TerminalOutput

console = Console()
terminal = TerminalOutput(console=console)


def _load_config(config_path: str | None) -> dict[str, Any]:
    """Load a YAML configuration file.

    Args:
        config_path: Path to the YAML config, or None to return defaults.

    Returns:
        A dictionary of configuration values.
    """
    if config_path is None:
        return {}
    path = Path(config_path)
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Config file not found: {path}")
        sys.exit(1)
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        console.print(f"[bold red]Error:[/bold red] Invalid YAML config: {exc}")
        sys.exit(1)


def _write_output(data: Any, output_path: str | None, fmt: str) -> None:
    """Write scan results to the specified output file in the given format.

    Args:
        data: The ScanResult object to export.
        output_path: Destination file path, or None to skip file output.
        fmt: Output format (json, csv, md, html).
    """
    if output_path is None:
        return

    filepath = Path(output_path)

    if fmt == "json":
        from cloudrift.output.json_out import JsonOutput
        JsonOutput().export(data, filepath)
    elif fmt == "csv":
        from cloudrift.output.csv_out import CsvOutput
        CsvOutput().export(data, filepath)
    elif fmt == "md":
        from cloudrift.output.report import MarkdownReport
        MarkdownReport().export(data, filepath)
    elif fmt == "html":
        from cloudrift.output.html_report import HtmlReport
        HtmlReport().export(data, filepath)
    else:
        console.print(f"[bold red]Error:[/bold red] Unknown format: {fmt}")
        sys.exit(1)

    console.print(f"[green]Output written to:[/green] {filepath}")


def _resolve_severity(severity: str) -> Any:
    """Resolve a severity string to the Severity enum.

    Args:
        severity: Severity name (case-insensitive).

    Returns:
        A Severity enum member.
    """
    from cloudrift.core.models import Severity
    try:
        return Severity.from_string(severity)
    except ValueError:
        console.print(
            f"[bold red]Error:[/bold red] Invalid severity '{severity}'. "
            f"Valid options: {', '.join(s.name for s in Severity)}"
        )
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group()
@click.version_option(version=__version__, prog_name="CloudRift")
def cli() -> None:
    """CloudRift - Multi-cloud security scanner and attack surface analyzer.

    Identify misconfigurations, privilege escalation paths, public exposure,
    and secrets across AWS, Azure, and GCP environments.
    """
    terminal.display_banner()


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


@cli.command()
@click.option(
    "--provider", "-p",
    type=click.Choice(["aws", "azure", "gcp"], case_sensitive=False),
    required=True,
    help="Cloud provider to scan.",
)
@click.option("--profile", default=None, help="Cloud provider profile/credential name.")
@click.option("--region", "-r", multiple=True, help="Region(s) to scan. Repeatable.")
@click.option(
    "--services", "-s", multiple=True,
    help="Service(s) to scan (e.g., s3, iam, ec2). Repeatable.",
)
@click.option("--config", "-c", "config_path", default=None, help="Path to YAML config file.")
@click.option(
    "--severity", default="INFO",
    help="Minimum severity to report (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
)
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["json", "csv", "md", "html"], case_sensitive=False),
    default="json",
    help="Output format.",
)
@click.option("--stealth", is_flag=True, default=False, help="Enable stealth mode (rate limiting, jitter).")
@click.option("--skip", multiple=True, help="Rule ID(s) to skip. Repeatable.")
def scan(
    provider: str,
    profile: str | None,
    region: tuple[str, ...],
    services: tuple[str, ...],
    config_path: str | None,
    severity: str,
    output: str | None,
    fmt: str,
    stealth: bool,
    skip: tuple[str, ...],
) -> None:
    """Run a security scan against a cloud provider.

    Scans cloud infrastructure for misconfigurations, insecure defaults,
    and security anti-patterns using CloudRift's rule engine.
    """
    config = _load_config(config_path)
    min_severity = _resolve_severity(severity)

    scan_config: dict[str, Any] = {
        "provider": provider.lower(),
        "profile": profile or config.get("profile"),
        "regions": list(region) or config.get("regions", []),
        "services": list(services) or config.get("services", []),
        "stealth": stealth or config.get("stealth", False),
        "skip_rules": list(skip) or config.get("skip_rules", []),
    }

    console.print(f"[bold cyan]Scanning {provider.upper()}...[/bold cyan]")
    console.print(f"  Profile: {scan_config['profile'] or 'default'}")
    console.print(f"  Regions: {', '.join(scan_config['regions']) or 'all'}")
    console.print(f"  Services: {', '.join(scan_config['services']) or 'all'}")
    if stealth:
        console.print("  [yellow]Stealth mode enabled[/yellow]")
    console.print()

    try:
        from cloudrift.core.engine import ScanEngine

        engine = ScanEngine(config=scan_config)

        with terminal.display_progress(f"Scanning {provider.upper()} infrastructure") as progress:
            scan_result = engine.run()

        terminal.display_summary(scan_result)
        terminal.display_findings(scan_result.findings, min_severity=min_severity)

        if output:
            _write_output(scan_result, output, fmt)

    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] Scan engine not available. "
            "Ensure cloudrift.core.engine is installed."
        )
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Scan failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# recon
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("target")
@click.option(
    "--type", "-t", "recon_type",
    type=click.Choice(["dns", "subdomain", "port", "web", "full"], case_sensitive=False),
    default="full",
    help="Type of reconnaissance to perform.",
)
@click.option("--wordlist", "-w", default=None, help="Path to wordlist for subdomain enumeration.")
@click.option("--domain", "-d", default=None, help="Root domain for scope filtering.")
@click.option("--fingerprint", is_flag=True, default=False, help="Enable service fingerprinting.")
def recon(
    target: str,
    recon_type: str,
    wordlist: str | None,
    domain: str | None,
    fingerprint: bool,
) -> None:
    """Perform reconnaissance against a target.

    TARGET is the hostname, IP address, or CIDR range to scan.
    Discovers subdomains, open ports, DNS records, and web technologies.
    """
    console.print(f"[bold cyan]Recon target:[/bold cyan] {target}")
    console.print(f"  Type: {recon_type}")
    if wordlist:
        wl_path = Path(wordlist)
        if not wl_path.exists():
            console.print(f"[bold red]Error:[/bold red] Wordlist not found: {wl_path}")
            sys.exit(1)
        console.print(f"  Wordlist: {wl_path}")
    if domain:
        console.print(f"  Domain scope: {domain}")
    if fingerprint:
        console.print("  [yellow]Fingerprinting enabled[/yellow]")
    console.print()

    try:
        from cloudrift.recon.engine import ReconEngine

        recon_config: dict[str, Any] = {
            "target": target,
            "type": recon_type.lower(),
            "wordlist": wordlist,
            "domain": domain,
            "fingerprint": fingerprint,
        }

        engine = ReconEngine(config=recon_config)

        with terminal.display_progress(f"Reconnaissance on {target}") as progress:
            results = engine.run()

        console.print(f"\n[bold green]Recon complete.[/bold green]")
        if hasattr(results, "findings"):
            terminal.display_findings(results.findings)
        else:
            console.print(json.dumps(results, indent=2, default=str))

    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] Recon engine not available. "
            "Ensure cloudrift.recon.engine is installed."
        )
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Recon failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# privesc
# ---------------------------------------------------------------------------


@cli.command()
@click.option(
    "--provider", "-p",
    type=click.Choice(["aws", "azure", "gcp"], case_sensitive=False),
    required=True,
    help="Cloud provider to analyze.",
)
@click.option("--profile", default=None, help="Cloud provider profile/credential name.")
@click.option("--user", "-u", default=None, help="Specific IAM user/principal to analyze.")
@click.option("--deep", is_flag=True, default=False, help="Enable deep analysis (slower, more thorough).")
@click.option("--output", "-o", default=None, help="Output file path.")
def privesc(
    provider: str,
    profile: str | None,
    user: str | None,
    deep: bool,
    output: str | None,
) -> None:
    """Analyze privilege escalation paths in cloud IAM.

    Discovers IAM misconfigurations that could allow an attacker to
    escalate privileges within the cloud environment.
    """
    console.print(f"[bold cyan]Privilege Escalation Analysis - {provider.upper()}[/bold cyan]")
    console.print(f"  Profile: {profile or 'default'}")
    if user:
        console.print(f"  Target user: {user}")
    if deep:
        console.print("  [yellow]Deep analysis enabled[/yellow]")
    console.print()

    try:
        from cloudrift.analyzers.privesc import PrivescAnalyzer

        analyzer = PrivescAnalyzer(
            provider=provider.lower(),
            profile=profile,
        )

        with terminal.display_progress("Analyzing IAM privilege escalation paths") as progress:
            paths = analyzer.analyze(user=user, deep=deep)

        terminal.display_privesc_paths(paths)

        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(paths, indent=2, default=str),
                encoding="utf-8",
            )
            console.print(f"[green]Output written to:[/green] {out_path}")

    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] Privesc analyzer not available. "
            "Ensure cloudrift.analyzers.privesc is installed."
        )
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Privesc analysis failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# exposure
# ---------------------------------------------------------------------------


@cli.command()
@click.option(
    "--provider", "-p",
    type=click.Choice(["aws", "azure", "gcp"], case_sensitive=False),
    required=True,
    help="Cloud provider to analyze.",
)
@click.option("--profile", default=None, help="Cloud provider profile/credential name.")
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["json", "csv", "md", "html"], case_sensitive=False),
    default="json",
    help="Output format.",
)
def exposure(
    provider: str,
    profile: str | None,
    output: str | None,
    fmt: str,
) -> None:
    """Discover publicly exposed cloud resources.

    Identifies storage buckets, databases, APIs, and other resources
    that are publicly accessible or have overly permissive network policies.
    """
    console.print(f"[bold cyan]Public Exposure Analysis - {provider.upper()}[/bold cyan]")
    console.print(f"  Profile: {profile or 'default'}")
    console.print()

    try:
        from cloudrift.analyzers.exposure import ExposureAnalyzer

        analyzer = ExposureAnalyzer(
            provider=provider.lower(),
            profile=profile,
        )

        with terminal.display_progress("Scanning for publicly exposed resources") as progress:
            resources = analyzer.analyze()

        terminal.display_exposure(resources)

        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(resources, indent=2, default=str),
                encoding="utf-8",
            )
            console.print(f"[green]Output written to:[/green] {out_path}")

    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] Exposure analyzer not available. "
            "Ensure cloudrift.analyzers.exposure is installed."
        )
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Exposure analysis failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# secrets
# ---------------------------------------------------------------------------


@cli.command()
@click.option(
    "--provider", "-p",
    type=click.Choice(["aws", "azure", "gcp"], case_sensitive=False),
    required=True,
    help="Cloud provider to scan.",
)
@click.option("--profile", default=None, help="Cloud provider profile/credential name.")
@click.option("--deep", is_flag=True, default=False, help="Deep scan including code repos and Lambda code.")
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["json", "csv", "md", "html"], case_sensitive=False),
    default="json",
    help="Output format.",
)
def secrets(
    provider: str,
    profile: str | None,
    deep: bool,
    output: str | None,
    fmt: str,
) -> None:
    """Scan for exposed secrets and credentials.

    Searches environment variables, configuration parameters, code
    artifacts, and cloud metadata for hardcoded secrets, API keys,
    and credentials.
    """
    console.print(f"[bold cyan]Secrets Scan - {provider.upper()}[/bold cyan]")
    console.print(f"  Profile: {profile or 'default'}")
    if deep:
        console.print("  [yellow]Deep scan enabled[/yellow]")
    console.print()

    try:
        from cloudrift.analyzers.secrets import SecretsAnalyzer

        analyzer = SecretsAnalyzer(
            provider=provider.lower(),
            profile=profile,
        )

        with terminal.display_progress("Scanning for exposed secrets") as progress:
            scan_result = analyzer.analyze(deep=deep)

        terminal.display_summary(scan_result)
        terminal.display_findings(scan_result.findings)

        if output:
            _write_output(scan_result, output, fmt)

    except ImportError:
        console.print(
            "[bold red]Error:[/bold red] Secrets analyzer not available. "
            "Ensure cloudrift.analyzers.secrets is installed."
        )
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Secrets scan failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("scan_results", type=click.Path(exists=True))
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["md", "html"], case_sensitive=False),
    default="md",
    help="Report format.",
)
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option("--title", default="CloudRift Security Assessment", help="Report title.")
@click.option(
    "--compliance", multiple=True,
    help="Compliance framework(s) to map (e.g., CIS, PCI-DSS, SOC2). Repeatable.",
)
def report(
    scan_results: str,
    fmt: str,
    output: str | None,
    title: str,
    compliance: tuple[str, ...],
) -> None:
    """Generate a report from scan results.

    SCAN_RESULTS is a path to a JSON file containing previous scan output.
    """
    results_path = Path(scan_results)
    console.print(f"[bold cyan]Generating {fmt.upper()} report...[/bold cyan]")
    console.print(f"  Source: {results_path}")
    console.print(f"  Title: {title}")
    if compliance:
        console.print(f"  Compliance: {', '.join(compliance)}")
    console.print()

    try:
        raw_data = json.loads(results_path.read_text(encoding="utf-8"))

        from cloudrift.core.models import ScanResult
        scan_result = ScanResult.from_dict(raw_data)

        compliance_list = list(compliance) if compliance else None

        if fmt == "md":
            from cloudrift.output.report import MarkdownReport
            generator = MarkdownReport()
        else:
            from cloudrift.output.html_report import HtmlReport
            generator = HtmlReport()  # type: ignore[assignment]

        content = generator.generate(
            scan_result,
            title=title,
            compliance_frameworks=compliance_list,
        )

        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(content, encoding="utf-8")
            console.print(f"[green]Report written to:[/green] {out_path}")
        else:
            console.print(content)

    except json.JSONDecodeError as exc:
        console.print(f"[bold red]Error:[/bold red] Invalid JSON in {results_path}: {exc}")
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Report generation failed:[/bold red] {exc}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("scan1", type=click.Path(exists=True))
@click.argument("scan2", type=click.Path(exists=True))
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["json", "md", "html"], case_sensitive=False),
    default="json",
    help="Output format.",
)
def diff(
    scan1: str,
    scan2: str,
    output: str | None,
    fmt: str,
) -> None:
    """Compare two scan results and show differences.

    SCAN1 is the baseline (older) scan result JSON file.
    SCAN2 is the current (newer) scan result JSON file.
    """
    console.print("[bold cyan]Comparing scan results...[/bold cyan]")
    console.print(f"  Baseline: {scan1}")
    console.print(f"  Current:  {scan2}")
    console.print()

    try:
        raw1 = json.loads(Path(scan1).read_text(encoding="utf-8"))
        raw2 = json.loads(Path(scan2).read_text(encoding="utf-8"))

        from cloudrift.core.models import ScanResult
        result1 = ScanResult.from_dict(raw1)
        result2 = ScanResult.from_dict(raw2)

        # Build lookup by finding ID
        ids1 = {f.id: f for f in result1.findings}
        ids2 = {f.id: f for f in result2.findings}

        new_findings = [f for fid, f in ids2.items() if fid not in ids1]
        resolved_findings = [f for fid, f in ids1.items() if fid not in ids2]
        changed_findings = [
            ids2[fid]
            for fid in ids1
            if fid in ids2 and ids1[fid].severity != ids2[fid].severity
        ]

        terminal.display_diff(new_findings, resolved_findings, changed_findings)

        if output:
            diff_data = {
                "baseline": scan1,
                "current": scan2,
                "new_count": len(new_findings),
                "resolved_count": len(resolved_findings),
                "changed_count": len(changed_findings),
                "new": [
                    {"id": f.id, "title": f.title, "severity": f.severity.name}
                    for f in new_findings
                ],
                "resolved": [
                    {"id": f.id, "title": f.title, "severity": f.severity.name}
                    for f in resolved_findings
                ],
                "changed": [
                    {"id": f.id, "title": f.title, "severity": f.severity.name}
                    for f in changed_findings
                ],
            }

            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(diff_data, indent=2, default=str),
                encoding="utf-8",
            )
            console.print(f"[green]Diff output written to:[/green] {out_path}")

    except json.JSONDecodeError as exc:
        console.print(f"[bold red]Error:[/bold red] Invalid JSON input: {exc}")
        sys.exit(1)
    except Exception as exc:
        console.print(f"[bold red]Diff failed:[/bold red] {exc}")
        sys.exit(1)


def main() -> None:
    """Entry point for the CloudRift CLI."""
    cli()


if __name__ == "__main__":
    main()
