"""Rich plain-text renderer and JSON serializer for cooked scan reports."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cooked.engine import ScanReport

VERDICT_STYLES = {
    "CHILL": ("bold green", "green", "Machine chill. Zero KEV hits, no urgent fires."),
    "WARM": ("bold yellow", "yellow", "Mild heat. Patch or reboot recommended."),
    "COOKED": ("bold red", "red", "COOKED! Active KEV / Critical exposure detected."),
}

SEV_COLORS = {
    "Critical": "bold red",
    "High": "red",
    "Medium": "yellow",
    "Low": "cyan",
    "Unknown": "dim",
}


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    """Convert ScanReport into a JSON-serializable dictionary."""
    return {
        "hostname": report.hostname,
        "running_kernel": report.running_kernel,
        "installed_kernels": report.installed_kernels,
        "kernel_mismatch": report.kernel_mismatch,
        "pkg_count": report.pkg_count,
        "kev_catalog_ver": report.kev_catalog_ver,
        "verdict": report.verdict,
        "score": report.score,
        "score_delta": report.score_delta,
        "stale_cache": report.stale_cache,
        "exposed_ports": [list(p) for p in report.exposed_ports],
        "failed_units": list(report.failed_units),
        "qkk_issues": list(report.qkk_issues),
        "stale_libs": [list(s) for s in report.stale_libs],
        "findings": [asdict(f) for f in report.findings],
    }


def _format_epss(epss: float | None) -> Text:
    if epss is None:
        return Text("-", style="dim")
    pct = epss * 100.0
    label = f"{pct:.1f}%"
    if epss >= 0.5:
        return Text(label, style="bold red")
    if epss >= 0.1:
        return Text(label, style="yellow")
    return Text(label, style="dim")


def render_plain(console: Console, report: ScanReport, limit: int = 15) -> None:
    """Render a compact SOC Minimalist report fitted for 80-100 col terminals."""
    badge_style, border_style, quip = VERDICT_STYLES.get(
        report.verdict, ("bold white", "white", "")
    )
    kev_hits = sum(1 for f in report.findings if f.kev_cves)
    kernel_state = "REBOOT" if report.kernel_mismatch else "synced"

    header = Text()
    header.append(f"VERDICT: {report.verdict} ", style=badge_style)
    header.append(f"({report.score}/100)", style="bold white")
    if report.score_delta is not None:
        delta_style = "green" if report.score_delta > 0 else ("red" if report.score_delta < 0 else "dim")
        header.append(f" [{report.score_delta:+d}]", style=delta_style)
    if report.stale_cache:
        header.append(" [STALE CACHE]", style="bold yellow")
    header.append(f" • {quip}\n", style="dim white")
    header.append(
        f"Host: {report.hostname} | Kernel: {report.running_kernel} ({kernel_state}) | "
        f"Pkgs: {report.pkg_count} | KEV: {kev_hits} ({report.kev_catalog_ver})",
        style="cyan",
    )
    console.print(
        Panel(
            header,
            title="[bold]COOKED? // ARCH SOC RADAR[/bold]",
            border_style=border_style,
            padding=(0, 1),
        )
    )

    if report.findings:
        limit = max(0, limit)
        shown = min(limit, len(report.findings))
        table = Table(
            title=f"Matched Arch CVEs ({len(report.findings)} total, top {shown})",
            box=box.SIMPLE_HEAVY,
            expand=True,
            pad_edge=False,
            padding=(0, 1),
        )
        table.add_column("Pkg", style="bold white", no_wrap=True, max_width=16, overflow="ellipsis")
        table.add_column("Sev", no_wrap=True, max_width=8)
        table.add_column("EPSS", justify="right", no_wrap=True, width=6)
        table.add_column("Installed → Fixed", style="dim", max_width=24, overflow="fold")
        table.add_column("CVEs / KEV", overflow="fold")

        for f in report.findings[:limit]:
            sev_txt = Text(f.severity, style=SEV_COLORS.get(f.severity, "white"))
            epss_txt = _format_epss(f.epss)
            ver_txt = f"{f.installed} → {f.fixed or 'unfixed'}"
            if f.repo_sync:
                ver_txt += " [SYNCED]"
            cve_str = ", ".join(f.cves[:2]) + (f" (+{len(f.cves) - 2})" if len(f.cves) > 2 else "")
            if f.kev_cves:
                cve_str = f"[bold red][KEV:{','.join(f.kev_cves)}][/bold red] {cve_str}"
            if f.is_new:
                cve_str = f"[bold magenta][NEW][/bold magenta] {cve_str}"
            table.add_row(f.package, sev_txt, epss_txt, ver_txt, cve_str)
        console.print(table)
    else:
        console.print("[green]✓[/green] Zero vulnerable packages matched in Arch Security Tracker.")

    extras = Table(box=box.MINIMAL, expand=True, show_header=False, pad_edge=False)
    extras.add_column("Check", style="bold cyan", width=16, no_wrap=True)
    extras.add_column("Result", overflow="fold")

    if report.exposed_ports:
        ports_str = ", ".join(
            f"{proto}:{addr} ({proc})" for proto, addr, proc in report.exposed_ports
        )
        extras.add_row("Exposed Sockets", f"[yellow]{ports_str}[/yellow]")
    else:
        extras.add_row("Exposed Sockets", "[green]None (loopback only)[/green]")

    if report.failed_units:
        extras.add_row("Failed Units", f"[red]{', '.join(report.failed_units)}[/red]")
    else:
        extras.add_row("Failed Units", "[green]0 failed[/green]")

    if report.qkk_issues:
        extras.add_row(
            "Integrity (-Qkk)",
            f"[red]{len(report.qkk_issues)} warnings (run pacman -Qkk)[/red]",
        )

    if report.stale_libs:
        samples = ", ".join(f"{proc}:{lib}" for proc, lib in report.stale_libs[:3])
        more = f" (+{len(report.stale_libs) - 3})" if len(report.stale_libs) > 3 else ""
        extras.add_row("Stale Libs", f"[yellow]{len(report.stale_libs)} deleted .so ({samples}{more})[/yellow]")
    else:
        extras.add_row("Stale Libs", "[green]0 stale[/green]")

    console.print(extras)
