"""Core Arch Linux vulnerability, KEV/EPSS enrichment, and host posture scan engine."""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import requests

ARCH_SEC_URL = "https://security.archlinux.org/json"
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CACHE_TTL_SEC = 3600
EPSS_BATCH_SIZE = 100
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) cooked/0.3.0"
SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unknown": 0}


@dataclass
class Finding:
    package: str
    installed: str
    fixed: str | None
    avg: str
    severity: str
    cves: list[str]
    kev_cves: list[str] = field(default_factory=list)
    epss: float | None = None
    epss_percentile: float | None = None
    cve_epss: dict[str, float] = field(default_factory=dict)
    repo_sync: bool = False
    is_new: bool = False


@dataclass
class ScanReport:
    hostname: str
    running_kernel: str
    installed_kernels: dict[str, str]
    kernel_mismatch: bool
    pkg_count: int
    kev_catalog_ver: str
    findings: list[Finding]
    exposed_ports: list[tuple[str, str, str]]  # proto, addr, proc
    failed_units: list[str]
    qkk_issues: list[str]
    verdict: str  # CHILL | WARM | COOKED
    score: int
    stale_cache: bool = False
    stale_libs: list[tuple[str, str]] = field(default_factory=list)
    score_delta: int | None = None


def get_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME")
    cache_root = Path(base) if base else Path.home() / ".cache"
    return cache_root / "cooked-radar"


def run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return ""
    return res.stdout.strip()


def _alpm_vercmp_segment(a: str, b: str) -> int:
    """Compare two ALPM version components (alphanumeric/non-alphanumeric segments)."""
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la and ib < lb:
        while ia < la and not a[ia].isalnum():
            ia += 1
        while ib < lb and not b[ib].isalnum():
            ib += 1
        if ia >= la or ib >= lb:
            break
        if a[ia].isdigit() != b[ib].isdigit():
            return 1 if a[ia].isdigit() else -1
        is_num = a[ia].isdigit()
        ja, jb = ia, ib
        while ja < la and (a[ja].isdigit() if is_num else a[ja].isalpha()):
            ja += 1
        while jb < lb and (b[jb].isdigit() if is_num else b[jb].isalpha()):
            jb += 1
        seg_a, seg_b = a[ia:ja], b[ib:jb]
        if is_num:
            na, nb = int(seg_a), int(seg_b)
            if na != nb:
                return 1 if na > nb else -1
        else:
            if seg_a != seg_b:
                return 1 if seg_a > seg_b else -1
        ia, ib = ja, jb
    if ia == la and ib == lb:
        return 0
    if ia < la:
        return -1 if a[ia].isalpha() else 1
    return 1 if b[ib].isalpha() else -1


def _alpm_vercmp(a: str, b: str) -> int:
    """Pure-Python ALPM vercmp fallback when vercmp binary is unavailable."""
    if a == b:
        return 0

    def _split(v: str) -> tuple[int, str, str | None]:
        epoch = 0
        if ":" in v:
            ep, v = v.split(":", 1)
            epoch = int(ep) if ep.isdigit() else 0
        if "-" in v:
            ver, rel = v.rsplit("-", 1)
        else:
            ver, rel = v, None
        return epoch, ver, rel

    ep_a, ver_a, rel_a = _split(a)
    ep_b, ver_b, rel_b = _split(b)
    if ep_a != ep_b:
        return 1 if ep_a > ep_b else -1
    cmp_v = _alpm_vercmp_segment(ver_a, ver_b)
    if cmp_v != 0:
        return cmp_v
    if rel_a is None or rel_b is None:
        return 0
    return _alpm_vercmp_segment(rel_a, rel_b)


def vercmp(a: str, b: str) -> int:
    return _alpm_vercmp(a, b)


def _fetch_json(
    url: str, cache_name: str, refresh: bool = False, offline: bool = False
) -> tuple[Any, bool]:
    """Fetch JSON feed with 1h cache, offline mode, and stale-cache fallback."""
    cache_dir = get_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / cache_name

    def _read_cache() -> tuple[Any, bool] | None:
        if not cache_path.exists():
            return None
        try:
            age = time.time() - cache_path.stat().st_mtime
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            return data, age >= CACHE_TTL_SEC
        except (OSError, ValueError):
            return None

    if offline:
        cached = _read_cache()
        if cached is None:
            raise RuntimeError(f"Offline mode: missing cache {cache_path}")
        return cached

    if not refresh:
        cached = _read_cache()
        if cached is not None and not cached[1]:
            return cached

    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        cache_path.write_text(json.dumps(data), encoding="utf-8")
        return data, False
    except requests.RequestException:
        cached = _read_cache()
        if cached is not None:
            return cached[0], True
        raise


def fetch_json_cached(
    url: str, cache_name: str, refresh: bool = False, offline: bool = False
) -> Any:
    data, _ = _fetch_json(url, cache_name, refresh=refresh, offline=offline)
    return data


def fetch_epss(
    cves: list[str], refresh: bool = False, offline: bool = False
) -> dict[str, tuple[float, float]]:
    """Fetch EPSS (score, percentile) for matched CVEs in batches of 100 with 1h cache."""
    unique_cves = sorted({c.upper() for c in cves if c and c.upper().startswith("CVE-")})
    if not unique_cves:
        return {}

    cache_dir = get_cache_dir()
    cache_path = cache_dir / "epss.json"
    scores: dict[str, tuple[float, float]] = {}
    missing_cached: set[str] = set()
    stale_scores: dict[str, tuple[float, float]] = {}

    if cache_path.exists():
        try:
            age = time.time() - cache_path.stat().st_mtime
            raw = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                loaded_scores: dict[str, tuple[float, float]] = {}
                for cve, vals in raw.get("scores", {}).items():
                    if isinstance(vals, list) and len(vals) == 2:
                        loaded_scores[cve] = (float(vals[0]), float(vals[1]))
                if offline or (not refresh and age < CACHE_TTL_SEC):
                    scores = loaded_scores
                    missing_cached = set(raw.get("missing", []))
                elif not refresh:
                    stale_scores = loaded_scores
        except (OSError, ValueError, TypeError, AttributeError):
            scores = {}
            missing_cached = set()
            stale_scores = {}

    to_query = [] if offline else [c for c in unique_cves if c not in scores and c not in missing_cached]
    if to_query:
        fetched_any = False
        for i in range(0, len(to_query), EPSS_BATCH_SIZE):
            batch = to_query[i : i + EPSS_BATCH_SIZE]
            try:
                resp = requests.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(batch)},
                    headers={"User-Agent": USER_AGENT},
                    timeout=15,
                )
                resp.raise_for_status()
                payload = resp.json()
            except (requests.RequestException, ValueError, OSError, RuntimeError):
                # Graceful degradation: return whatever we already have or stale cache
                if not fetched_any and stale_scores:
                    scores = stale_scores
                break

            fetched_any = True
            seen_in_batch: set[str] = set()
            entries = payload.get("data") if isinstance(payload, dict) else None
            for entry in entries or []:
                cve_id = str(entry.get("cve", "")).upper()
                if not cve_id:
                    continue
                try:
                    epss_val = float(entry["epss"])
                    pct_val = float(entry.get("percentile", 0.0))
                except (KeyError, ValueError, TypeError):
                    continue
                scores[cve_id] = (epss_val, pct_val)
                seen_in_batch.add(cve_id)

            for cve_id in batch:
                if cve_id not in seen_in_batch:
                    missing_cached.add(cve_id)

        if fetched_any:
            try:
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(
                    json.dumps(
                        {
                            "scores": {k: [v[0], v[1]] for k, v in scores.items()},
                            "missing": sorted(missing_cached),
                        }
                    ),
                    encoding="utf-8",
                )
            except OSError:
                pass

    return {c: scores[c] for c in unique_cves if c in scores}


def get_installed_packages() -> dict[str, str]:
    out = run_cmd(["pacman", "-Q"])
    pkgs: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            pkgs[parts[0]] = parts[1]
    return pkgs


def get_repo_upgrades() -> dict[str, str]:
    """Return pending repo upgrade pkg -> target_ver from pacman -Qu."""
    out = run_cmd(["pacman", "-Qu"])
    upgrades: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "->":
            upgrades[parts[0]] = parts[3]
    return upgrades


def get_ignore_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    cfg_root = Path(base) if base else Path.home() / ".config"
    return cfg_root / "cooked" / "ignore"


def load_ignore_set(
    cli_ignores: list[str] | None = None, ignore_path: Path | None = None
) -> set[str]:
    """Load AVG/CVE ignore IDs from ~/.config/cooked/ignore and --ignore flags."""
    ignores: set[str] = set()
    path = ignore_path or get_ignore_path()
    if path.exists():
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if line:
                    ignores.add(line.upper())
        except OSError:
            pass
    for item in cli_ignores or []:
        for token in item.split(","):
            tok = token.strip().upper()
            if tok:
                ignores.add(tok)
    return ignores


def filter_ignored_findings(findings: list[Finding], ignores: set[str]) -> list[Finding]:
    """Suppress findings matching any ignored AVG or CVE ID."""
    if not ignores:
        return findings
    return [
        f
        for f in findings
        if f.avg.upper() not in ignores and not any(c.upper() in ignores for c in f.cves)
    ]


def append_ignore_entry(
    entry_id: str, comment: str = "", path: Path | None = None
) -> Path:
    """Append an AVG/CVE ID to ignore file without duplicates."""
    target = path or get_ignore_path()
    token = entry_id.strip()
    if not token:
        return target
    existing = load_ignore_set(ignore_path=target)
    if token.upper() in existing:
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    line = f"{token}  # {comment.strip()}" if comment.strip() else token
    prefix = "\n" if target.exists() and target.read_text(encoding="utf-8", errors="ignore") and not target.read_text(encoding="utf-8", errors="ignore").endswith("\n") else ""
    with target.open("a", encoding="utf-8") as fh:
        fh.write(f"{prefix}{line}\n")
    return target


def check_kernel_sync(running: str, installed: dict[str, str]) -> tuple[dict[str, str], bool]:
    kernels = {
        k: v
        for k, v in installed.items()
        if re.fullmatch(r"linux(|-lts|-zen|-hardened|-cachyos.*)", k)
        and not any(s in k for s in ("-headers", "-docs", "-dbg", "-nvidia", "-zfs"))
    }
    if not kernels:
        return {}, False
    # Arch uname -r uses '-' before arch1-1, pacman -Q uses '.' (e.g. 7.3.6-arch1-2 vs 7.3.6.arch1-2)
    norm_running = running.replace("-", ".")
    synced = any(
        norm_running == norm_ver or norm_running.startswith(norm_ver + ".")
        for norm_ver in (ver.replace("-", ".") for ver in kernels.values())
    )
    return kernels, not synced


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Deterministic sort: KEV first, patchable next, max EPSS desc, severity desc, pkg asc."""
    findings.sort(
        key=lambda f: (
            0 if f.kev_cves else 1,
            0 if f.fixed is not None else 1,
            -(f.epss if f.epss is not None else -1.0),
            -SEVERITY_ORDER.get(f.severity, 0),
            f.package,
        )
    )
    return findings


def enrich_findings_epss(
    findings: list[Finding], epss_map: dict[str, tuple[float, float]]
) -> list[Finding]:
    for f in findings:
        cve_scores: dict[str, float] = {}
        max_epss: float | None = None
        max_pct: float | None = None
        for cve in f.cves:
            hit = epss_map.get(cve.upper())
            if hit is None:
                continue
            score_val, pct_val = hit
            cve_scores[cve] = score_val
            if max_epss is None or score_val > max_epss:
                max_epss = score_val
                max_pct = pct_val
        f.cve_epss = cve_scores
        f.epss = max_epss
        f.epss_percentile = max_pct
    return sort_findings(findings)


def match_vulnerabilities(
    installed: dict[str, str],
    arch_sec: list[dict[str, Any]],
    kev_cves: set[str],
    epss_map: dict[str, tuple[float, float]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for avg in arch_sec:
        status = avg.get("status", "")
        if status in ("Not affected", "Unknown"):
            continue
        fixed = avg.get("fixed")
        affected = avg.get("affected")
        cves = avg.get("issues") or []
        severity = avg.get("severity") or "Unknown"

        for pkg in avg.get("packages") or []:
            inst_ver = installed.get(pkg)
            if not inst_ver:
                continue

            vulnerable = False
            if fixed:
                if vercmp(inst_ver, fixed) < 0:
                    vulnerable = True
            elif status == "Vulnerable" and affected:
                if vercmp(inst_ver, affected) >= 0:
                    vulnerable = True

            if vulnerable:
                kev_hits = [c for c in cves if c.upper() in kev_cves]
                findings.append(
                    Finding(
                        package=pkg,
                        installed=inst_ver,
                        fixed=fixed,
                        avg=avg.get("name", "?"),
                        severity=severity,
                        cves=cves,
                        kev_cves=kev_hits,
                    )
                )

    if epss_map:
        return enrich_findings_epss(findings, epss_map)
    return sort_findings(findings)


def get_exposed_listeners() -> list[tuple[str, str, str]]:
    out = run_cmd(["ss", "-tulnpH"])
    exposed: list[tuple[str, str, str]] = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        # Flag wildcard binds (0.0.0.0, *, [::]) rather than loopback (127.0.0.1, ::1)
        if local.startswith(("0.0.0.0:", "*:", "[::]:", ":::")):
            proc_match = re.search(r'users:\(\("([^"]+)"', line)
            proc = proc_match.group(1) if proc_match else "-"
            exposed.append((proto, local, proc))
    return exposed


def get_failed_units() -> list[str]:
    out = run_cmd(["systemctl", "--failed", "--no-legend", "--plain"])
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def get_qkk_issues() -> list[str]:
    try:
        res = subprocess.run(["pacman", "-Qkk", "-q"], capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return []
    issues: list[str] = []
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        if "warning:" in line.lower() or "modified" in line.lower():
            issues.append(line.strip())
    return issues[:20]


def get_stale_libs(proc_root: Path = Path("/proc")) -> list[tuple[str, str]]:
    """Scan /proc/<pid>/maps for deleted .so binaries held in memory."""
    seen: set[tuple[str, str]] = set()
    results: list[tuple[str, str]] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for pid_dir in entries:
        if not pid_dir.name.isdigit():
            continue
        try:
            text = (pid_dir / "maps").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        proc_name: str | None = None
        for line in text.splitlines():
            if "(deleted)" not in line or ".so" not in line:
                continue
            parts = line.split()
            if len(parts) < 6:
                continue
            lib_path = parts[5]
            if ".so" not in lib_path:
                continue
            lib_name = Path(lib_path).name
            if proc_name is None:
                try:
                    proc_name = (
                        (pid_dir / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                        or pid_dir.name
                    )
                except OSError:
                    proc_name = pid_dir.name
            key = (proc_name, lib_name)
            if key not in seen:
                seen.add(key)
                results.append(key)
                if len(results) >= 20:
                    return results
    return results


def compute_verdict(
    findings: list[Finding],
    kernel_mismatch: bool,
    exposed_ports: list[tuple[str, str, str]],
    failed_units: list[str],
    qkk_issues: list[str],
    stale_libs: list[tuple[str, str]] | None = None,
) -> tuple[str, int]:
    score = 100
    kev_hits = sum(1 for f in findings if f.kev_cves)
    patchable = [f for f in findings if f.fixed]
    patchable_crit_high = sum(1 for f in patchable if f.severity in ("Critical", "High"))
    patchable_high_epss = sum(1 for f in patchable if f.epss is not None and f.epss >= 0.5)
    unfixed_count = len(findings) - len(patchable)
    stale_count = len(stale_libs or [])

    score -= kev_hits * 35
    score -= patchable_crit_high * 15
    score -= patchable_high_epss * 10
    score -= max(0, len(patchable) - patchable_crit_high) * 5
    score -= min(15, unfixed_count * 1)
    if kernel_mismatch:
        score -= 15
    score -= len(exposed_ports) * 10
    score -= len(failed_units) * 5
    score -= len(qkk_issues) * 15
    score -= min(10, stale_count * 2)
    score = max(0, min(100, score))

    if kev_hits > 0 or any(f.severity == "Critical" for f in patchable) or qkk_issues or score < 50:
        return "COOKED", score
    if patchable or kernel_mismatch or exposed_ports or failed_units or stale_count or score < 85:
        return "WARM", score
    return "CHILL", score


def _apply_and_save_diff(report: ScanReport, diff: bool) -> None:
    """Compare against last.json if diff=True, then persist current scan baseline."""
    cache_dir = get_cache_dir()
    last_path = cache_dir / "last.json"
    if diff and last_path.exists():
        try:
            prev = json.loads(last_path.read_text(encoding="utf-8"))
            if isinstance(prev, dict):
                prev_score = prev.get("score")
                if isinstance(prev_score, int):
                    report.score_delta = report.score - prev_score
                prev_keys = {
                    (str(item[0]), str(item[1]))
                    for item in prev.get("findings", [])
                    if isinstance(item, list) and len(item) >= 2
                }
                for f in report.findings:
                    if (f.package, f.avg) not in prev_keys:
                        f.is_new = True
        except (OSError, ValueError, TypeError):
            pass

    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        last_path.write_text(
            json.dumps(
                {
                    "score": report.score,
                    "findings": [[f.package, f.avg] for f in report.findings],
                }
            ),
            encoding="utf-8",
        )
    except OSError:
        pass


def run_scan(
    refresh: bool = False,
    deep: bool = False,
    offline: bool = False,
    ignores: set[str] | None = None,
    diff: bool = False,
) -> ScanReport:
    installed = get_installed_packages()
    repo_upgrades = get_repo_upgrades()
    running_k = platform.release()
    kernels, k_mismatch = check_kernel_sync(running_k, installed)

    arch_sec, sec_stale = _fetch_json(
        ARCH_SEC_URL, "arch_sec.json", refresh=refresh, offline=offline
    )
    kev_data, kev_stale = _fetch_json(
        CISA_KEV_URL, "cisa_kev.json", refresh=refresh, offline=offline
    )
    kev_cves = {v["cveID"] for v in kev_data.get("vulnerabilities", []) if "cveID" in v}

    findings = match_vulnerabilities(installed, arch_sec, kev_cves)
    if ignores:
        findings = filter_ignored_findings(findings, ignores)

    for f in findings:
        target_ver = repo_upgrades.get(f.package)
        if target_ver and f.fixed and vercmp(target_ver, f.fixed) >= 0:
            f.repo_sync = True

    matched_cves = [cve for f in findings for cve in f.cves]
    epss_map = fetch_epss(matched_cves, refresh=refresh, offline=offline)
    if epss_map:
        enrich_findings_epss(findings, epss_map)

    exposed = get_exposed_listeners()
    failed = get_failed_units()
    qkk = get_qkk_issues() if deep else []
    stale_libs = get_stale_libs()

    verdict, score = compute_verdict(findings, k_mismatch, exposed, failed, qkk, stale_libs)
    report = ScanReport(
        hostname=platform.node(),
        running_kernel=running_k,
        installed_kernels=kernels,
        kernel_mismatch=k_mismatch,
        pkg_count=len(installed),
        kev_catalog_ver=kev_data.get("catalogVersion", "unknown"),
        findings=findings,
        exposed_ports=exposed,
        failed_units=failed,
        qkk_issues=qkk,
        verdict=verdict,
        score=score,
        stale_cache=sec_stale or kev_stale,
        stale_libs=stale_libs,
    )
    _apply_and_save_diff(report, diff=diff)
    return report


def export_markdown(report: ScanReport, path: Path | None = None) -> Path:
    """Export a concise SOC triage Markdown report."""
    if path is None:
        safe_host = re.sub(r"[^A-Za-z0-9_.-]+", "_", report.hostname or "host")
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = Path.cwd() / f"cooked-triage-{safe_host}-{stamp}.md"

    kev_count = sum(1 for f in report.findings if f.kev_cves)
    patchable = [f for f in report.findings if f.fixed]
    kernel_state = "REBOOT NEEDED" if report.kernel_mismatch else "synced"

    lines = [
        f"# Cooked SOC Triage — {report.hostname}",
        "",
        f"- **Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Verdict**: **{report.verdict}** ({report.score}/100)",
        f"- **Kernel**: `{report.running_kernel}` ({kernel_state})",
        f"- **Packages**: {report.pkg_count} | **Findings**: {len(report.findings)} (patchable: {len(patchable)}, KEV: {kev_count})",
        f"- **CISA KEV Catalog**: {report.kev_catalog_ver}",
        "",
        "## Findings",
        "",
    ]

    if report.findings:
        lines.append("| Package | Severity | EPSS | Installed -> Fixed | AVG | CVEs / KEV |")
        lines.append("| --- | --- | ---: | --- | --- | --- |")
        for f in report.findings:
            epss_str = f"{f.epss * 100:.1f}%" if f.epss is not None else "-"
            fixed_str = f.fixed or "unfixed"
            cves_str = ", ".join(f.cves[:4]) + (f" (+{len(f.cves) - 4})" if len(f.cves) > 4 else "")
            if f.kev_cves:
                cves_str = f"**KEV: {', '.join(f.kev_cves)}**; {cves_str}"
            avg_link = f"[{f.avg}](https://security.archlinux.org/{f.avg})"
            lines.append(
                f"| `{f.package}` | {f.severity} | {epss_str} | `{f.installed}` -> `{fixed_str}` | {avg_link} | {cves_str} |"
            )
    else:
        lines.append("Zero vulnerable packages matched in Arch Security Tracker.")

    if patchable:
        pkgs = " ".join(sorted({f.package for f in patchable}))
        lines.extend(
            [
                "",
                "## Remediation",
                "",
                "```bash",
                f"sudo pacman -Syu {pkgs}",
                "```",
            ]
        )

    lines.extend(["", "## Host Posture", ""])
    if report.exposed_ports:
        ports = ", ".join(f"`{p}:{a}` ({proc})" for p, a, proc in report.exposed_ports)
        lines.append(f"- **Exposed Sockets**: {ports}")
    else:
        lines.append("- **Exposed Sockets**: None (loopback only)")

    if report.failed_units:
        lines.append(f"- **Failed Systemd Units**: {', '.join(f'`{u}`' for u in report.failed_units)}")
    else:
        lines.append("- **Failed Systemd Units**: 0")

    if report.qkk_issues:
        lines.append(f"- **Integrity (`pacman -Qkk`)**: {len(report.qkk_issues)} warnings")
        for issue in report.qkk_issues[:10]:
            lines.append(f"  - `{issue}`")

    lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def copy_to_clipboard(text: str) -> tuple[bool, str]:
    """Copy text to Wayland clipboard via wl-copy."""
    try:
        res = subprocess.run(
            ["wl-copy"],
            input=text,
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError:
        return False, "wl-copy not found"
    except subprocess.TimeoutExpired:
        return False, "wl-copy timed out"

    if res.returncode != 0:
        err = res.stderr.strip() or "wl-copy failed (no Wayland session?)"
        return False, err
    return True, f"Copied: {text}"
