"""Interactive SOC Minimalist curses TUI for cooked."""

from __future__ import annotations

import curses
import os
from typing import Any

from cooked.engine import (
    Finding,
    ScanReport,
    append_ignore_entry,
    compute_verdict,
    copy_to_clipboard,
    export_markdown,
    run_scan,
)

# Color pair IDs
CP_GREEN = 1
CP_YELLOW = 2
CP_RED = 3
CP_CYAN = 4

FILTER_MODES = ("ALL", "PATCHABLE", "HIGH+")


def _filter_findings(findings: list[Finding], mode: str, query: str) -> list[Finding]:
    """Filter findings by mode (ALL | PATCHABLE | HIGH+) and case-insensitive query."""
    if mode == "PATCHABLE":
        filtered = [f for f in findings if f.fixed is not None]
    elif mode == "HIGH+":
        filtered = [f for f in findings if f.kev_cves or f.severity in ("Critical", "High")]
    else:
        filtered = list(findings)

    q = query.strip().lower()
    if not q:
        return filtered

    return [
        f
        for f in filtered
        if q in f.package.lower()
        or q in f.avg.lower()
        or any(q in c.lower() for c in f.cves)
        or any(q in c.lower() for c in f.kev_cves)
    ]


def _safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    """Write text safely without ever raising curses.error on small/resized terminals."""
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x < 0 or x >= max_x:
        return
    avail = max_x - x
    if y == max_y - 1:
        avail -= 1  # avoid bottom-right cell scroll error
    if avail <= 0:
        return
    clipped = text[:avail]
    try:
        win.addstr(y, x, clipped, attr)
    except curses.error:
        pass


def _clip(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text.ljust(width)
    if width == 1:
        return text[:1]
    return text[: width - 1] + "…"


def _init_colors() -> None:
    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    curses.init_pair(CP_GREEN, curses.COLOR_GREEN, bg)
    curses.init_pair(CP_YELLOW, curses.COLOR_YELLOW, bg)
    curses.init_pair(CP_RED, curses.COLOR_RED, bg)
    curses.init_pair(CP_CYAN, curses.COLOR_CYAN, bg)


def _verdict_attr(verdict: str) -> int:
    if verdict == "CHILL":
        return curses.color_pair(CP_GREEN) | curses.A_BOLD
    if verdict == "WARM":
        return curses.color_pair(CP_YELLOW) | curses.A_BOLD
    return curses.color_pair(CP_RED) | curses.A_BOLD


def _sev_attr(sev: str, has_kev: bool) -> int:
    if has_kev or sev == "Critical":
        return curses.color_pair(CP_RED) | curses.A_BOLD
    if sev == "High":
        return curses.color_pair(CP_RED)
    if sev == "Medium":
        return curses.color_pair(CP_YELLOW)
    if sev == "Low":
        return curses.color_pair(CP_CYAN)
    return curses.A_DIM


def _draw_header(win: Any, report: ScanReport, width: int) -> int:
    """Draw 4-line compact SOC header; returns next available row index."""
    kev_hits = sum(1 for f in report.findings if f.kev_cves)
    patchable = sum(1 for f in report.findings if f.fixed)
    k_state = "REBOOT" if report.kernel_mismatch else "synced"

    # Line 0: Title + Verdict badge
    title = "COOKED? // ARCH SOC RADAR"
    stale_tag = " [STALE CACHE]" if report.stale_cache else ""
    delta_tag = f" {report.score_delta:+d}" if report.score_delta is not None else ""
    badge = f" [{report.verdict} {report.score}/100{delta_tag}] "
    _safe_addstr(win, 0, 0, title, curses.A_BOLD | curses.color_pair(CP_CYAN))
    if stale_tag:
        _safe_addstr(win, 0, len(title), stale_tag, curses.A_BOLD | curses.color_pair(CP_YELLOW))
    badge_x = min(len(title) + len(stale_tag) + 2, max(0, width - len(badge) - 1))
    _safe_addstr(win, 0, badge_x, badge, _verdict_attr(report.verdict) | curses.A_REVERSE)

    # Line 1: Host, kernel, packages, KEV
    meta1 = (
        f"Host: {report.hostname} | Kernel: {report.running_kernel} ({k_state}) | "
        f"Pkgs: {report.pkg_count} | KEV: {kev_hits}"
    )
    _safe_addstr(win, 1, 0, meta1, curses.color_pair(CP_CYAN))

    # Line 2: Findings & host checks summary
    meta2 = (
        f"Findings: {len(report.findings)} (patchable: {patchable}) | "
        f"Exposed: {len(report.exposed_ports)} | Failed units: {len(report.failed_units)}"
    )
    if report.qkk_issues:
        meta2 += f" | Qkk: {len(report.qkk_issues)}"
    if report.stale_libs:
        meta2 += f" | Stale: {len(report.stale_libs)}"
    _safe_addstr(win, 2, 0, meta2, curses.A_DIM)

    # Line 3: Rule
    _safe_addstr(win, 3, 0, "─" * max(0, width - 1), curses.A_DIM)
    return 4


def _draw_zero_findings(win: Any, report: ScanReport, top_y: int, bottom_y: int) -> None:
    y = top_y
    if y >= bottom_y:
        return
    _safe_addstr(
        win,
        y,
        0,
        "✓ Zero vulnerable packages matched in Arch Security Tracker.",
        curses.color_pair(CP_GREEN) | curses.A_BOLD,
    )
    y += 2
    if y < bottom_y:
        _safe_addstr(win, y, 0, "Host Checks:", curses.A_BOLD | curses.color_pair(CP_CYAN))
        y += 1

    if y < bottom_y:
        if report.exposed_ports:
            ports = ", ".join(f"{p}:{a}({proc})" for p, a, proc in report.exposed_ports)
            _safe_addstr(win, y, 2, f"Exposed Sockets : {ports}", curses.color_pair(CP_YELLOW))
        else:
            _safe_addstr(
                win, y, 2, "Exposed Sockets : None (loopback only)", curses.color_pair(CP_GREEN)
            )
        y += 1

    if y < bottom_y:
        if report.failed_units:
            units = ", ".join(report.failed_units)
            _safe_addstr(win, y, 2, f"Failed Units    : {units}", curses.color_pair(CP_RED))
        else:
            _safe_addstr(win, y, 2, "Failed Units    : 0 failed", curses.color_pair(CP_GREEN))
        y += 1

    if y < bottom_y and report.qkk_issues:
        _safe_addstr(
            win,
            y,
            2,
            f"Integrity (-Qkk): {len(report.qkk_issues)} warnings",
            curses.color_pair(CP_RED),
        )
        y += 1

    if y < bottom_y:
        if report.stale_libs:
            samples = ", ".join(f"{p}:{l}" for p, l in report.stale_libs[:2])
            _safe_addstr(
                win,
                y,
                2,
                f"Stale Libs      : {len(report.stale_libs)} ({samples})",
                curses.color_pair(CP_YELLOW),
            )
        else:
            _safe_addstr(win, y, 2, "Stale Libs      : 0 stale", curses.color_pair(CP_GREEN))


def _col_widths(width: int) -> tuple[int, int, int, int, int]:
    pkg_w = 15 if width < 92 else 18
    sev_w = 8
    epss_w = 6
    stat_w = 15 if width < 92 else 18
    fixed_cols = pkg_w + sev_w + epss_w + stat_w + 4  # 4 spaces between 5 columns
    cve_w = max(8, width - fixed_cols - 1)
    return pkg_w, sev_w, epss_w, stat_w, cve_w


def _format_row(f: Finding, width: int) -> str:
    """Format a single findings row fitted to terminal width (80+ cols)."""
    pkg_w, sev_w, epss_w, stat_w, cve_w = _col_widths(width)

    epss_str = f"{f.epss * 100:.1f}%" if f.epss is not None else "-"
    status_str = f"{f.fixed} [S]" if (f.fixed and f.repo_sync) else (f.fixed if f.fixed else "unfixed")
    cve_part = ", ".join(f.cves[:2]) + (f" (+{len(f.cves) - 2})" if len(f.cves) > 2 else "")
    if f.kev_cves:
        cve_part = f"[KEV] {cve_part}"
    if f.is_new:
        cve_part = f"[NEW] {cve_part}"

    return (
        f"{_clip(f.package, pkg_w)} "
        f"{_clip(f.severity, sev_w)} "
        f"{epss_str.rjust(epss_w)} "
        f"{_clip(status_str, stat_w)} "
        f"{_clip(cve_part, cve_w)}"
    )


def _draw_table_header(
    win: Any,
    y: int,
    width: int,
    filter_mode: str = "ALL",
    query: str = "",
    visible_count: int = 0,
    total_count: int = 0,
) -> None:
    pkg_w, sev_w, epss_w, stat_w, cve_w = _col_widths(width)
    badge = f"[{filter_mode}]"
    if query.strip():
        badge += f" /{query.strip()}"
    if total_count:
        badge += f" ({visible_count}/{total_count})"

    hdr = (
        f"{_clip('Pkg', pkg_w)} "
        f"{_clip('Sev', sev_w)} "
        f"{'EPSS'.rjust(epss_w)} "
        f"{_clip('Status/Fixed', stat_w)} "
        f"{_clip(f'KEV/CVEs {badge}', cve_w)}"
    )
    _safe_addstr(win, y, 0, hdr, curses.A_BOLD | curses.A_UNDERLINE)


def _draw_host_pane(
    win: Any, report: ScanReport, deep: bool, top_y: int, bottom_y: int, width: int
) -> None:
    if top_y >= bottom_y:
        return
    y = top_y
    _safe_addstr(win, y, 0, "HOST POSTURE", curses.A_BOLD | curses.color_pair(CP_CYAN))
    y += 1

    sync_label = "REBOOT REQUIRED" if report.kernel_mismatch else "synced"
    sync_attr = (
        curses.color_pair(CP_YELLOW) | curses.A_BOLD
        if report.kernel_mismatch
        else curses.color_pair(CP_GREEN)
    )
    kernels_str = (
        ", ".join(f"{k}={v}" for k, v in report.installed_kernels.items()) or "none detected"
    )

    lines: list[tuple[str, int]] = [
        (f"Running Kernel   : {report.running_kernel} ({sync_label})", sync_attr),
        (f"Installed Kernels: {kernels_str}", 0),
    ]

    if report.exposed_ports:
        lines.append((f"Exposed Ports    : {len(report.exposed_ports)} listening", curses.color_pair(CP_YELLOW)))
        for proto, addr, proc in report.exposed_ports:
            lines.append((f"  {proto} {addr} ({proc})", curses.color_pair(CP_YELLOW)))
    else:
        lines.append(("Exposed Ports    : None (loopback only)", curses.color_pair(CP_GREEN)))

    if report.failed_units:
        lines.append((f"Failed Units     : {', '.join(report.failed_units)}", curses.color_pair(CP_RED)))
    else:
        lines.append(("Failed Units     : 0 failed", curses.color_pair(CP_GREEN)))

    if report.qkk_issues:
        lines.append((f"Integrity (-Qkk) : {len(report.qkk_issues)} warnings", curses.color_pair(CP_RED)))
        for issue in report.qkk_issues:
            lines.append((f"  {issue}", curses.color_pair(CP_RED)))
    else:
        qkk_text = "0 warnings" if deep else "not run (use --deep)"
        qkk_attr = curses.color_pair(CP_GREEN) if deep else curses.A_DIM
        lines.append((f"Integrity (-Qkk) : {qkk_text}", qkk_attr))

    if report.stale_libs:
        lines.append((f"Stale Libs (.so) : {len(report.stale_libs)} deleted in /proc", curses.color_pair(CP_YELLOW)))
        for proc, lib in report.stale_libs[:4]:
            lines.append((f"  {proc} -> {lib}", curses.color_pair(CP_YELLOW)))
    else:
        lines.append(("Stale Libs (.so) : 0 deleted", curses.color_pair(CP_GREEN)))

    for text, attr in lines:
        if y >= bottom_y:
            break
        _safe_addstr(win, y, 0, text, attr)
        y += 1


def _draw_detail_pane(win: Any, finding: Finding, top_y: int, bottom_y: int, width: int) -> None:
    if top_y >= bottom_y:
        return
    _safe_addstr(win, top_y, 0, "─" * max(0, width - 1), curses.color_pair(CP_CYAN))
    y = top_y + 1

    url = f"https://security.archlinux.org/{finding.avg}"
    epss_summary = (
        f"{finding.epss * 100:.1f}% (p{finding.epss_percentile * 100:.0f})"
        if finding.epss is not None and finding.epss_percentile is not None
        else (f"{finding.epss * 100:.1f}%" if finding.epss is not None else "n/a")
    )
    kev_str = ", ".join(finding.kev_cves) if finding.kev_cves else "None"
    fix_cmd = f"sudo pacman -Syu {finding.package}"

    if finding.cve_epss:
        breakdown = ", ".join(
            f"{cve}:{score * 100:.1f}%"
            for cve, score in sorted(finding.cve_epss.items(), key=lambda kv: -kv[1])[:4]
        )
        if len(finding.cve_epss) > 4:
            breakdown += f" (+{len(finding.cve_epss) - 4})"
    else:
        breakdown = ", ".join(finding.cves[:4]) or "None"

    rows = [
        (f"AVG : {finding.avg}  {url}", curses.A_BOLD | curses.color_pair(CP_CYAN)),
        (
            f"Pkg : {finding.package}   Sev: {finding.severity}   Ver: {finding.installed} -> {finding.fixed or 'unfixed'}",
            _sev_attr(finding.severity, bool(finding.kev_cves)),
        ),
        (
            f"KEV : {kev_str}",
            curses.color_pair(CP_RED) | curses.A_BOLD if finding.kev_cves else curses.A_DIM,
        ),
        (f"EPSS: {epss_summary}   CVEs: {breakdown}", 0),
        (
            f"Fix : {fix_cmd}"
            + (" (repo synced)" if finding.repo_sync else ("" if finding.fixed else "  (upstream unfixed)"))
            + (" [NEW]" if finding.is_new else ""),
            curses.color_pair(CP_GREEN) if finding.fixed else curses.color_pair(CP_YELLOW),
        ),
    ]

    for text, attr in rows:
        if y >= bottom_y:
            break
        _safe_addstr(win, y, 0, text, attr)
        y += 1


def _draw_footer(
    win: Any,
    status_msg: str,
    mode: str,
    searching: bool,
    search_query: str,
    max_y: int,
    width: int,
) -> None:
    pad_w = max(0, width - 1)
    if max_y >= 2:
        line = f"/{search_query}_" if searching else status_msg
        attr = (
            curses.A_BOLD | curses.color_pair(CP_YELLOW)
            if searching
            else curses.color_pair(CP_CYAN)
        )
        _safe_addstr(win, max_y - 2, 0, line.ljust(pad_w), attr)
    if max_y >= 1:
        if searching:
            help_bar = "Type to filter  Enter:confirm  Backspace:del  Esc:clear"
        elif mode == "host":
            help_bar = "h/Enter/Esc:close  r:refresh  q:quit"
        else:
            help_bar = "j/k:nav Enter:det f:flt /:srch h:host c/C:cpy i:ign e:md r:ref q:quit"
        _safe_addstr(win, max_y - 1, 0, help_bar.ljust(pad_w), curses.A_REVERSE)


def _tui_loop(
    stdscr: Any,
    initial_report: ScanReport,
    deep: bool,
    offline: bool,
    initial_filter: str,
) -> ScanReport:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.keypad(True)
    _init_colors()

    report = initial_report
    cursor = 0
    scroll = 0
    mode = "list"  # "list" | "detail" | "host"
    filter_mode = initial_filter if initial_filter in FILTER_MODES else "ALL"
    search_query = ""
    searching = False
    status_msg = (
        "Offline mode (cached feeds). Press r to refresh online."
        if offline
        else "Ready. Enter:detail f:filter /:search h:host c/C:copy e:md"
    )

    while True:
        stdscr.erase()
        max_y, max_x = stdscr.getmaxyx()

        if max_y < 8 or max_x < 40:
            _safe_addstr(stdscr, 0, 0, "Terminal too small (need >= 40x8). Press q to quit.")
            stdscr.refresh()
            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                return report
            continue

        top_y = _draw_header(stdscr, report, max_x)
        footer_y = max_y - 2
        visible = _filter_findings(report.findings, filter_mode, search_query)

        if mode == "host":
            _draw_host_pane(stdscr, report, deep, top_y, footer_y, max_x)
        elif not report.findings:
            _draw_zero_findings(stdscr, report, top_y, footer_y)
        elif not visible:
            _draw_table_header(
                stdscr, top_y, max_x, filter_mode, search_query, 0, len(report.findings)
            )
            _safe_addstr(
                stdscr,
                top_y + 2,
                0,
                f"No findings match [{filter_mode}]"
                + (f" /{search_query}" if search_query else "")
                + ". Press f to cycle filter or Esc to clear search.",
                curses.color_pair(CP_YELLOW),
            )
        else:
            cursor = max(0, min(cursor, len(visible) - 1))
            detail_height = 7 if (mode == "detail" and (footer_y - top_y) >= 10) else 0
            list_bottom = footer_y - detail_height

            _draw_table_header(
                stdscr,
                top_y,
                max_x,
                filter_mode,
                search_query,
                len(visible),
                len(report.findings),
            )
            list_start = top_y + 1
            visible_rows = max(1, list_bottom - list_start)

            if cursor < scroll:
                scroll = cursor
            elif cursor >= scroll + visible_rows:
                scroll = cursor - visible_rows + 1
            scroll = max(0, min(scroll, max(0, len(visible) - visible_rows)))

            for idx in range(scroll, min(len(visible), scroll + visible_rows)):
                row_y = list_start + (idx - scroll)
                f = visible[idx]
                line = _format_row(f, max_x)
                attr = _sev_attr(f.severity, bool(f.kev_cves))
                if idx == cursor:
                    attr |= curses.A_REVERSE
                _safe_addstr(stdscr, row_y, 0, line, attr)

            if detail_height > 0:
                _draw_detail_pane(stdscr, visible[cursor], list_bottom, footer_y, max_x)

        _draw_footer(stdscr, status_msg, mode, searching, search_query, max_y, max_x)
        stdscr.refresh()

        ch = stdscr.getch()
        if searching:
            if ch == 27:  # Esc cancels/clears search
                search_query = ""
                searching = False
                cursor = 0
                scroll = 0
                status_msg = "Search cleared."
            elif ch in (10, 13, curses.KEY_ENTER):
                searching = False
                status_msg = (
                    f"Search '/{search_query}': {len(visible)}/{len(report.findings)} matches."
                    if search_query
                    else "Search cleared."
                )
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                search_query = search_query[:-1]
                cursor = 0
                scroll = 0
            elif 32 <= ch <= 126:
                search_query += chr(ch)
                cursor = 0
                scroll = 0
            continue

        if ch in (ord("q"), ord("Q")):
            return report
        if ch == 27:  # Esc
            if mode == "host":
                mode = "list"
                status_msg = "Closed host posture pane."
            elif mode == "detail":
                mode = "list"
                status_msg = "Closed detail pane."
            elif search_query:
                search_query = ""
                cursor = 0
                scroll = 0
                status_msg = "Cleared search."
        elif ch == ord("h"):
            mode = "list" if mode == "host" else "host"
            status_msg = "Host posture pane." if mode == "host" else "Closed host posture pane."
        elif ch in (10, 13, curses.KEY_ENTER):
            if mode == "host":
                mode = "list"
                status_msg = "Closed host posture pane."
            elif visible:
                mode = "list" if mode == "detail" else "detail"
        elif ch in (ord("f"), ord("F")):
            filter_mode = FILTER_MODES[(FILTER_MODES.index(filter_mode) + 1) % len(FILTER_MODES)]
            cursor = 0
            scroll = 0
            if mode == "host":
                mode = "list"
            new_vis = _filter_findings(report.findings, filter_mode, search_query)
            status_msg = f"Filter [{filter_mode}]: {len(new_vis)}/{len(report.findings)} findings."
        elif ch == ord("/"):
            if mode == "host":
                mode = "list"
            searching = True
        elif ch in (ord("j"), curses.KEY_DOWN):
            if mode != "host" and visible:
                cursor = min(len(visible) - 1, cursor + 1)
        elif ch in (ord("k"), curses.KEY_UP):
            if mode != "host" and visible:
                cursor = max(0, cursor - 1)
        elif ch in (ord("g"), curses.KEY_HOME):
            if mode != "host":
                cursor = 0
                scroll = 0
        elif ch in (ord("G"), curses.KEY_END):
            if mode != "host" and visible:
                cursor = len(visible) - 1
        elif ch == ord("c"):
            if mode == "host":
                continue
            if visible:
                pkg = visible[cursor].package
                _, msg = copy_to_clipboard(f"sudo pacman -Syu {pkg}")
                status_msg = msg
            else:
                status_msg = "No finding selected to copy."
        elif ch == ord("C"):
            if mode == "host":
                continue
            pkgs = list(dict.fromkeys(f.package for f in visible if f.fixed is not None))
            if pkgs:
                _, msg = copy_to_clipboard("sudo pacman -Syu " + " ".join(pkgs))
                status_msg = f"{msg} ({len(pkgs)} pkg{'s' if len(pkgs) != 1 else ''})"
            else:
                status_msg = "No patchable packages"
        elif ch in (ord("i"), ord("I")):
            if mode == "host":
                continue
            if visible:
                target_f = visible[cursor]
                comment = f"{target_f.package} {','.join(target_f.cves[:2])}".strip()
                try:
                    append_ignore_entry(target_f.avg, comment)
                    report.findings = [f for f in report.findings if f.avg != target_f.avg]
                    report.verdict, report.score = compute_verdict(
                        report.findings,
                        report.kernel_mismatch,
                        report.exposed_ports,
                        report.failed_units,
                        report.qkk_issues,
                        report.stale_libs,
                    )
                    new_visible = _filter_findings(report.findings, filter_mode, search_query)
                    if new_visible:
                        cursor = min(cursor, len(new_visible) - 1)
                    else:
                        cursor = 0
                        if mode == "detail":
                            mode = "list"
                    status_msg = f"Ignored {target_f.avg} ({target_f.package})"
                except OSError as exc:
                    status_msg = f"Ignore failed: {exc}"
            else:
                status_msg = "No finding selected to ignore."
        elif ch in (ord("e"), ord("E")):
            try:
                out_path = export_markdown(report)
                status_msg = f"Exported: {out_path}"
            except OSError as exc:
                status_msg = f"Export failed: {exc}"
        elif ch in (ord("r"), ord("R")):
            status_msg = "Refreshing feeds & rescanning..."
            _draw_footer(stdscr, status_msg, mode, False, search_query, max_y, max_x)
            stdscr.refresh()
            try:
                report = run_scan(refresh=True, deep=deep, offline=False)
                cursor = 0
                scroll = 0
                if mode == "detail":
                    mode = "list"
                refreshed_vis = _filter_findings(report.findings, filter_mode, search_query)
                status_msg = (
                    f"Refreshed: {report.verdict} ({report.score}/100), "
                    f"{len(refreshed_vis)}/{len(report.findings)} shown."
                )
            except Exception as exc:
                status_msg = f"Refresh failed: {exc}"


def run_tui(
    initial_report: ScanReport,
    deep: bool = False,
    offline: bool = False,
    initial_filter: str = "ALL",
) -> ScanReport:
    """Launch curses TUI and return the latest ScanReport on exit."""
    os.environ.setdefault("ESCDELAY", "25")
    return curses.wrapper(_tui_loop, initial_report, deep, offline, initial_filter)
