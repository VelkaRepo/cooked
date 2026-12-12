"""Unit tests for cooked engine, renderer, TUI helpers, and CLI."""

from __future__ import annotations

import curses
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import requests

from cooked import __version__
from cooked.cli import evaluate_exit_code, main
from cooked.engine import (
    Finding,
    ScanReport,
    _apply_and_save_diff,
    _fetch_json,
    append_ignore_entry,
    check_kernel_sync,
    compute_verdict,
    copy_to_clipboard,
    enrich_findings_epss,
    export_markdown,
    fetch_epss,
    fetch_json_cached,
    filter_ignored_findings,
    get_exposed_listeners,
    get_failed_units,
    get_qkk_issues,
    get_repo_upgrades,
    get_stale_libs,
    load_ignore_set,
    match_vulnerabilities,
    sort_findings,
    vercmp,
)
from cooked.render import _format_epss, report_to_dict
from cooked.tui import (
    _clip,
    _draw_footer,
    _draw_host_pane,
    _filter_findings,
    _format_row,
    _safe_addstr,
    _tui_loop,
)


def _simple_vercmp(a: str, b: str) -> int:
    """Minimal numeric-tuple version comparator for deterministic tests."""
    ta = tuple(int(x) for x in a.replace("-", ".").split(".") if x.isdigit())
    tb = tuple(int(x) for x in b.replace("-", ".").split(".") if x.isdigit())
    return (ta > tb) - (ta < tb)


def _make_finding(
    package: str = "openssl",
    installed: str = "3.0.0-1",
    fixed: str | None = "3.0.1-1",
    avg: str = "AVG-1000",
    severity: str = "High",
    cves: list[str] | None = None,
    kev_cves: list[str] | None = None,
    epss: float | None = None,
    epss_percentile: float | None = None,
) -> Finding:
    return Finding(
        package=package,
        installed=installed,
        fixed=fixed,
        avg=avg,
        severity=severity,
        cves=cves if cves is not None else ["CVE-2025-0001"],
        kev_cves=kev_cves if kev_cves is not None else [],
        epss=epss,
        epss_percentile=epss_percentile,
    )


def _make_report(
    findings: list[Finding] | None = None,
    verdict: str = "CHILL",
    score: int = 100,
    kernel_mismatch: bool = False,
    exposed_ports: list[tuple[str, str, str]] | None = None,
    failed_units: list[str] | None = None,
    qkk_issues: list[str] | None = None,
) -> ScanReport:
    return ScanReport(
        hostname="archbox",
        running_kernel="6.12.1-arch1-1",
        installed_kernels={"linux": "6.12.1.arch1-1"},
        kernel_mismatch=kernel_mismatch,
        pkg_count=512,
        kev_catalog_ver="2026.01.01",
        findings=findings or [],
        exposed_ports=exposed_ports or [],
        failed_units=failed_units or [],
        qkk_issues=qkk_issues or [],
        verdict=verdict,
        score=score,
    )


class TestVersionMatching(unittest.TestCase):
    @mock.patch("cooked.engine.vercmp", side_effect=_simple_vercmp)
    def test_fixed_vs_installed_and_status_filtering(self, _mock_vercmp: mock.Mock) -> None:
        installed = {
            "pkg-vuln": "1.0.0-1",
            "pkg-patched": "1.2.0-1",
            "pkg-unfixed-hit": "2.1.0-1",
            "pkg-unfixed-old": "1.9.0-1",
            "pkg-ignored": "1.0.0-1",
        }
        arch_sec = [
            # installed < fixed -> vulnerable; fixed < installed -> safe; uninstalled skipped
            {
                "name": "AVG-1",
                "status": "Fixed",
                "packages": ["pkg-vuln", "pkg-patched", "pkg-missing"],
                "fixed": "1.1.0-1",
                "affected": "1.0.0-1",
                "severity": "High",
                "issues": ["CVE-2025-1111"],
            },
            # unfixed Vulnerable: installed >= affected -> vulnerable; installed < affected -> safe
            {
                "name": "AVG-2",
                "status": "Vulnerable",
                "packages": ["pkg-unfixed-hit", "pkg-unfixed-old"],
                "fixed": None,
                "affected": "2.0.0-1",
                "severity": "Medium",
                "issues": ["CVE-2025-2222"],
            },
            # Not affected / Unknown skipped
            {
                "name": "AVG-3",
                "status": "Not affected",
                "packages": ["pkg-ignored"],
                "fixed": "9.9.9-1",
                "severity": "Critical",
                "issues": ["CVE-2025-3333"],
            },
            {
                "name": "AVG-4",
                "status": "Unknown",
                "packages": ["pkg-ignored"],
                "fixed": "9.9.9-1",
                "severity": "Critical",
                "issues": ["CVE-2025-4444"],
            },
        ]
        findings = match_vulnerabilities(installed, arch_sec, kev_cves={"CVE-2025-1111"})
        self.assertEqual([f.package for f in findings], ["pkg-vuln", "pkg-unfixed-hit"])
        self.assertEqual(findings[0].kev_cves, ["CVE-2025-1111"])
        self.assertIsNone(findings[1].fixed)

    @mock.patch("cooked.engine.vercmp", side_effect=_simple_vercmp)
    def test_multiple_packages_in_single_avg(self, _mock_vercmp: mock.Mock) -> None:
        installed = {"libfoo": "1.0.0", "foo-tools": "1.0.0"}
        arch_sec = [
            {
                "name": "AVG-9",
                "status": "Fixed",
                "packages": ["libfoo", "foo-tools"],
                "fixed": "1.0.1",
                "severity": "Low",
                "issues": ["CVE-2025-9999"],
            }
        ]
        findings = match_vulnerabilities(installed, arch_sec, kev_cves=set())
        self.assertEqual([f.package for f in findings], ["foo-tools", "libfoo"])

    @mock.patch("cooked.engine.run_cmd", return_value="")
    def test_vercmp_python_fallback_when_binary_missing(self, _mock_run: mock.Mock) -> None:
        self.assertEqual(vercmp("1.0.0-1", "1.0.1-1"), -1)
        self.assertEqual(vercmp("1:1.0-1", "2.0-1"), 1)
        self.assertEqual(vercmp("1.0a-1", "1.0-1"), -1)
        self.assertEqual(vercmp("1.0.0-1", "1.0.0-1"), 0)

    @unittest.skipUnless(shutil.which("vercmp"), "vercmp binary not installed")
    def test_alpm_vercmp_parity_with_vercmp_binary(self) -> None:
        pairs = [
            ("1:1.0~rc1-1", "1:1.0-1"),
            ("1:1.0-1", "2.0-1"),
            ("2.0a-1", "2.0-1"),
            ("1.0.1-1", "1.0.1-2"),
            ("1.0.0-1", "1.0.0-1"),
            ("6.12.1.arch1-1", "6.12.1.arch1-10"),
        ]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                expected = int(subprocess.check_output(["vercmp", a, b], text=True).strip())
                self.assertEqual(vercmp(a, b), expected)


class TestKevEpssAndSorting(unittest.TestCase):
    def test_sort_findings_priority(self) -> None:
        items = [
            _make_finding(package="unfixed-hi", fixed=None, severity="Critical", epss=0.9),
            _make_finding(package="patch-low-b", fixed="2.0", severity="Low", epss=0.1),
            _make_finding(package="patch-low-a", fixed="2.0", severity="Low", epss=0.1),
            _make_finding(package="patch-med", fixed="2.0", severity="Medium", epss=0.1),
            _make_finding(package="patch-epss", fixed="2.0", severity="Low", epss=0.8),
            _make_finding(
                package="kev-unfixed", fixed=None, severity="Low", kev_cves=["CVE-2025-0001"]
            ),
            _make_finding(
                package="kev-patch", fixed="2.0", severity="Low", kev_cves=["CVE-2025-0002"]
            ),
        ]
        ordered = [f.package for f in sort_findings(items)]
        self.assertEqual(
            ordered,
            [
                "kev-patch",
                "kev-unfixed",
                "patch-epss",
                "patch-med",
                "patch-low-a",
                "patch-low-b",
                "unfixed-hi",
            ],
        )

    def test_enrich_findings_picks_max_epss(self) -> None:
        f = _make_finding(cves=["CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"])
        epss_map = {
            "CVE-2025-0001": (0.12, 0.50),
            "CVE-2025-0002": (0.75, 0.98),
        }
        enrich_findings_epss([f], epss_map)
        self.assertAlmostEqual(f.epss or 0.0, 0.75)
        self.assertAlmostEqual(f.epss_percentile or 0.0, 0.98)
        self.assertEqual(f.cve_epss, {"CVE-2025-0001": 0.12, "CVE-2025-0002": 0.75})

    def test_fetch_epss_batching_cache_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmpdir}):
                cves = [f"CVE-2025-{i:04d}" for i in range(1, 106)]  # 105 -> 2 batches (100 + 5)

                def fake_get(_url: str, params: dict[str, str], **_kwargs: object) -> mock.Mock:
                    batch = params["cve"].split(",")
                    resp = mock.Mock()
                    resp.raise_for_status.return_value = None
                    # Omit CVE-2025-0105 to test missing-cache tracking
                    resp.json.return_value = {
                        "data": [
                            {"cve": c, "epss": "0.25", "percentile": "0.80"}
                            for c in batch
                            if c != "CVE-2025-0105"
                        ]
                    }
                    return resp

                with mock.patch("cooked.engine.requests.get", side_effect=fake_get) as mock_get:
                    result = fetch_epss(cves)
                    self.assertEqual(mock_get.call_count, 2)
                    self.assertEqual(len(result), 104)
                    self.assertNotIn("CVE-2025-0105", result)

                # Cache hit within 1h -> zero HTTP calls (including missing CVE)
                with mock.patch(
                    "cooked.engine.requests.get", side_effect=AssertionError("should not fetch")
                ):
                    cached = fetch_epss(["CVE-2025-0001", "CVE-2025-0105"])
                    self.assertEqual(cached, {"CVE-2025-0001": (0.25, 0.80)})

                # Cache miss when expired -> refetches
                cache_file = Path(tmpdir) / "cooked-radar" / "epss.json"
                old_ts = time.time() - 7200
                os.utime(cache_file, (old_ts, old_ts))
                with mock.patch("cooked.engine.requests.get", side_effect=fake_get) as mock_get:
                    refetched = fetch_epss(["CVE-2025-0001"])
                    self.assertEqual(mock_get.call_count, 1)
                    self.assertEqual(refetched, {"CVE-2025-0001": (0.25, 0.80)})

                # Stale cache falls back to cached scores when network fails
                old_ts2 = time.time() - 7200
                os.utime(cache_file, (old_ts2, old_ts2))
                with mock.patch(
                    "cooked.engine.requests.get",
                    side_effect=requests.ConnectionError("network down"),
                ):
                    stale_fallback = fetch_epss(["CVE-2025-0001"])
                    self.assertEqual(stale_fallback, {"CVE-2025-0001": (0.25, 0.80)})

                # Refresh with no usable fallback returns {}
                with mock.patch(
                    "cooked.engine.requests.get", side_effect=RuntimeError("network down")
                ):
                    fallback = fetch_epss(["CVE-2025-9999"], refresh=True)
                    self.assertEqual(fallback, {})

    def test_fetch_json_cached_recovers_corrupt_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmpdir}):
                cache_dir = Path(tmpdir) / "cooked-radar"
                cache_dir.mkdir(parents=True)
                (cache_dir / "feed.json").write_text("{broken json", encoding="utf-8")

                resp = mock.Mock()
                resp.raise_for_status.return_value = None
                resp.json.return_value = {"ok": True}
                with mock.patch("cooked.engine.requests.get", return_value=resp) as mock_get:
                    data = fetch_json_cached("https://example.test/feed.json", "feed.json")
                    self.assertEqual(data, {"ok": True})
                    self.assertEqual(mock_get.call_count, 1)

    def test_fetch_json_offline_and_stale_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmpdir}):
                with self.assertRaises(RuntimeError):
                    _fetch_json("https://example.test/feed.json", "feed.json", offline=True)

                cache_dir = Path(tmpdir) / "cooked-radar"
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_file = cache_dir / "feed.json"
                cache_file.write_text('{"cached": 1}', encoding="utf-8")
                old_ts = time.time() - 7200
                os.utime(cache_file, (old_ts, old_ts))

                # Offline allows stale cache without HTTP calls
                with mock.patch(
                    "cooked.engine.requests.get", side_effect=AssertionError("should not fetch")
                ):
                    data, stale = _fetch_json(
                        "https://example.test/feed.json", "feed.json", offline=True
                    )
                    self.assertEqual(data, {"cached": 1})
                    self.assertTrue(stale)

                # Network failure falls back to stale cache
                with mock.patch(
                    "cooked.engine.requests.get", side_effect=requests.ConnectionError("down")
                ):
                    data, stale = _fetch_json("https://example.test/feed.json", "feed.json")
                    self.assertEqual(data, {"cached": 1})
                    self.assertTrue(stale)


class TestHostChecks(unittest.TestCase):
    def test_check_kernel_sync_variants(self) -> None:
        cases = [
            ("6.12.1-arch1-1", {"linux": "6.12.1.arch1-1"}, False),
            ("6.12.1-arch1-1", {"linux": "6.12.4.arch1-1"}, True),
            ("6.6.65-1-lts", {"linux-lts": "6.6.65-1"}, False),
            ("6.12.1-zen1-1-zen", {"linux-zen": "6.12.1.zen1-1"}, False),
            ("6.12.3-2-cachyos", {"linux-cachyos": "6.12.3-2"}, False),
            ("6.12.1-2-cachyos", {"linux-cachyos": "6.12.5-1"}, True),
            ("6.12.1-arch1-1", {"linux": "6.12.1.arch1-10"}, True),
            ("6.6.65-1-lts", {"linux-lts": "6.6.65-10"}, True),
            (
                "6.12.3-2-cachyos",
                {"linux-cachyos": "6.12.3-2", "linux-cachyos-headers": "6.12.5-1"},
                False,
            ),
            ("6.12.1-arch1-1", {"bash": "5.2.0-1"}, False),
        ]
        for running, installed, expect_mismatch in cases:
            with self.subTest(running=running, installed=installed):
                kernels, mismatch = check_kernel_sync(running, installed)
                self.assertEqual(mismatch, expect_mismatch)
                if "bash" in installed:
                    self.assertEqual(kernels, {})

    @mock.patch("cooked.engine.run_cmd")
    def test_get_exposed_listeners(self, mock_run: mock.Mock) -> None:
        mock_run.return_value = "\n".join(
            [
                'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))',
                'tcp LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=200,fd=4))',
                "udp UNCONN 0 0 *:5353 *:*",
                'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=300,fd=5))',
                'tcp LISTEN 0 128 [::1]:631 [::]:* users:(("cupsd",pid=400,fd=6))',
            ]
        )
        exposed = get_exposed_listeners()
        self.assertEqual(
            exposed,
            [
                ("tcp", "0.0.0.0:22", "sshd"),
                ("tcp", "[::]:443", "nginx"),
                ("udp", "*:5353", "-"),
            ],
        )

    @mock.patch("cooked.engine.run_cmd")
    def test_get_failed_units(self, mock_run: mock.Mock) -> None:
        mock_run.return_value = (
            "docker.service loaded failed failed Docker\n"
            "backup.timer   loaded failed failed Backup\n"
        )
        self.assertEqual(get_failed_units(), ["docker.service", "backup.timer"])

    def test_get_qkk_issues(self) -> None:
        fake_res = subprocess.CompletedProcess(
            args=["pacman", "-Qkk", "-q"],
            returncode=1,
            stdout="\n".join(f"warning: pkg{i}: /etc/f{i} (Modification time mismatch)" for i in range(25)),
            stderr="pkgX: /usr/bin/x modified\nok line ignored\n",
        )
        with mock.patch("cooked.engine.subprocess.run", return_value=fake_res):
            issues = get_qkk_issues()
            self.assertEqual(len(issues), 20)
            self.assertTrue(issues[0].startswith("warning: pkg0"))

        with mock.patch("cooked.engine.subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual(get_qkk_issues(), [])

    def test_get_stale_libs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = Path(tmpdir)
            (proc / "self").mkdir()
            p1 = proc / "123"
            p1.mkdir()
            (p1 / "comm").write_text("sshd\n", encoding="utf-8")
            (p1 / "maps").write_text(
                "7f00-7f01 r-xp 0000 00:00 1 /usr/lib/libssl.so.3 (deleted)\n"
                "7f02-7f03 r-xp 0000 00:00 2 /usr/lib/libssl.so.3 (deleted)\n"
                "7f04-7f05 r-xp 0000 00:00 3 /usr/lib/libc.so.6\n",
                encoding="utf-8",
            )
            self.assertEqual(get_stale_libs(proc), [("sshd", "libssl.so.3")])

    @mock.patch("cooked.engine.run_cmd")
    def test_get_repo_upgrades(self, mock_run: mock.Mock) -> None:
        mock_run.return_value = "openssl 3.0.1-1 -> 3.0.2-1\nbadline\n"
        self.assertEqual(get_repo_upgrades(), {"openssl": "3.0.2-1"})

    def test_ignore_and_diff_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir) / "ignore"
            cfg.write_text("# comment\navg-1\n", encoding="utf-8")
            ignores = load_ignore_set(["CVE-2025-2222,avg-3"], ignore_path=cfg)
            self.assertEqual(ignores, {"AVG-1", "CVE-2025-2222", "AVG-3"})

            f1 = _make_finding(package="a", avg="AVG-1", cves=["CVE-2025-1111"])
            f2 = _make_finding(package="b", avg="AVG-2", cves=["CVE-2025-2222"])
            f3 = _make_finding(package="c", avg="AVG-9", cves=["CVE-2025-9999"])
            self.assertEqual(filter_ignored_findings([f1, f2, f3], ignores), [f3])

            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmpdir}):
                r1 = _make_report(findings=[f1], score=85)
                _apply_and_save_diff(r1, diff=False)
                self.assertIsNone(r1.score_delta)

                r2 = _make_report(findings=[f1, f3], score=70)
                _apply_and_save_diff(r2, diff=True)
                self.assertEqual(r2.score_delta, -15)
                self.assertFalse(f1.is_new)
                self.assertTrue(f3.is_new)

    def test_append_ignore_entry_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir) / "cooked" / "ignore"
            append_ignore_entry("AVG-10", "openssl CVE-2025-1", path=cfg)
            append_ignore_entry("avg-10", "dup", path=cfg)
            self.assertEqual(cfg.read_text(encoding="utf-8"), "AVG-10  # openssl CVE-2025-1\n")


class TestVerdictCalibration(unittest.TestCase):
    def test_chill_and_unfixed_noise_cap(self) -> None:
        verdict, score = compute_verdict([], False, [], [], [])
        self.assertEqual((verdict, score), ("CHILL", 100))

        # 30 unfixed findings cap at -15 -> score 85 -> still CHILL
        unfixed = [_make_finding(package=f"p{i}", fixed=None, epss=0.9) for i in range(30)]
        verdict, score = compute_verdict(unfixed, False, [], [], [])
        self.assertEqual((verdict, score), ("CHILL", 85))

    def test_warm_triggers(self) -> None:
        # Patchable medium
        v, s = compute_verdict([_make_finding(severity="Medium")], False, [], [], [])
        self.assertEqual((v, s), ("WARM", 95))

        # Kernel mismatch (-15)
        v, s = compute_verdict([], True, [], [], [])
        self.assertEqual((v, s), ("WARM", 85))

        # Exposed port (-10) + failed unit (-5)
        v, s = compute_verdict([], False, [("tcp", "0.0.0.0:22", "sshd")], ["foo.service"], [])
        self.assertEqual((v, s), ("WARM", 85))

        # High EPSS (>= 0.5) on patchable adds -10 on top of High (-15)
        v, s = compute_verdict([_make_finding(severity="High", epss=0.6)], False, [], [], [])
        self.assertEqual((v, s), ("WARM", 75))

        # Stale in-memory libs -> WARM and capped at -10
        v, s = compute_verdict([], False, [], [], [], [("sshd", "libssl.so.3")])
        self.assertEqual((v, s), ("WARM", 98))
        many_stale = [(f"p{i}", f"lib{i}.so") for i in range(8)]
        v, s = compute_verdict([], False, [], [], [], many_stale)
        self.assertEqual((v, s), ("WARM", 90))

    def test_cooked_overrides_and_clamping(self) -> None:
        # KEV override even with score >= 50
        kev_f = _make_finding(severity="Low", kev_cves=["CVE-2025-0001"])
        v, s = compute_verdict([kev_f], False, [], [], [])
        self.assertEqual((v, s), ("COOKED", 60))

        # Patchable Critical override
        crit_f = _make_finding(severity="Critical")
        v, s = compute_verdict([crit_f], False, [], [], [])
        self.assertEqual((v, s), ("COOKED", 85))

        # Qkk integrity override
        v, s = compute_verdict([], False, [], [], ["warning: coreutils: modified"])
        self.assertEqual((v, s), ("COOKED", 85))

        # Score floor at 0
        many = [_make_finding(package=f"k{i}", kev_cves=["CVE-2025-0001"]) for i in range(5)]
        v, s = compute_verdict(many, True, [("tcp", "0.0.0.0:22", "sshd")], ["a.service"], ["w"])
        self.assertEqual((v, s), ("COOKED", 0))


class TestCliAndExitCodes(unittest.TestCase):
    def test_evaluate_exit_code_matrix(self) -> None:
        chill = _make_report(verdict="CHILL", score=100)
        warm_high = _make_report(
            findings=[_make_finding(severity="High")], verdict="WARM", score=85
        )
        cooked_crit = _make_report(
            findings=[_make_finding(severity="Critical")], verdict="COOKED", score=85
        )
        cooked_kev = _make_report(
            findings=[_make_finding(severity="Low", kev_cves=["CVE-2025-0001"])],
            verdict="COOKED",
            score=60,
        )

        self.assertEqual(evaluate_exit_code(chill, None), 0)
        self.assertEqual(evaluate_exit_code(warm_high, None), 0)
        self.assertEqual(evaluate_exit_code(warm_high, "warm"), 2)
        self.assertEqual(evaluate_exit_code(warm_high, "high"), 2)
        self.assertEqual(evaluate_exit_code(warm_high, "critical"), 0)
        self.assertEqual(evaluate_exit_code(cooked_crit, "critical"), 2)
        self.assertEqual(evaluate_exit_code(cooked_crit, "kev"), 0)
        self.assertEqual(evaluate_exit_code(cooked_kev, "kev"), 2)
        self.assertEqual(evaluate_exit_code(cooked_kev, "cooked"), 2)

    def test_main_json_plain_fail_on_and_version(self) -> None:
        report = _make_report(
            findings=[_make_finding(severity="High", epss=0.42)],
            verdict="WARM",
            score=85,
        )

        # --json
        buf = io.StringIO()
        with mock.patch("cooked.cli.run_scan", return_value=report), redirect_stdout(buf):
            rc = main(["--json", "--fail-on", "warm"])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["verdict"], "WARM")
        self.assertEqual(parsed["findings"][0]["package"], "openssl")

        # --plain + --fail-on kev (no KEV -> 0)
        buf = io.StringIO()
        with mock.patch("cooked.cli.run_scan", return_value=report), redirect_stdout(buf):
            rc = main(["--plain", "--fail-on", "kev"])
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT: WARM", buf.getvalue())

        # --plain + --fail-on cooked (WARM -> 0)
        with mock.patch("cooked.cli.run_scan", return_value=report), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--plain", "--fail-on", "cooked"]), 0)

        # --version
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, buf.getvalue())

        # Network error -> exit 1 with stderr message
        err = io.StringIO()
        with (
            mock.patch(
                "cooked.cli.run_scan", side_effect=requests.ConnectionError("offline")
            ),
            redirect_stderr(err),
        ):
            self.assertEqual(main(["--plain"]), 1)
        self.assertIn("scan failed", err.getvalue())

        # Invalid --limit -> argparse error (exit 2)
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            main(["--plain", "--limit", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_main_offline_patchable_and_export(self) -> None:
        patchable_f = _make_finding(package="openssl", fixed="3.0.1-1", severity="High")
        unfixed_f = _make_finding(package="curl", fixed=None, severity="Medium")
        report = ScanReport(
            hostname="archbox",
            running_kernel="6.12.1-arch1-1",
            installed_kernels={"linux": "6.12.1.arch1-1"},
            kernel_mismatch=False,
            pkg_count=512,
            kev_catalog_ver="2026.01.01",
            findings=[patchable_f, unfixed_f],
            exposed_ports=[],
            failed_units=[],
            qkk_issues=[],
            verdict="WARM",
            score=85,
            stale_cache=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            export_file = Path(tmpdir) / "out.md"
            out = io.StringIO()
            err = io.StringIO()
            with (
                mock.patch("cooked.cli.run_scan", return_value=report) as mock_scan,
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                rc = main(["--json", "--offline", "--patchable", "--export", str(export_file)])
            self.assertEqual(rc, 0)
            mock_scan.assert_called_once_with(refresh=False, deep=False, offline=True)
            parsed = json.loads(out.getvalue())
            self.assertTrue(parsed["stale_cache"])
            self.assertEqual(parsed["verdict"], "WARM")
            self.assertEqual(parsed["score"], 85)
            self.assertEqual([f["package"] for f in parsed["findings"]], ["openssl"])
            self.assertTrue(export_file.exists())
            self.assertIn("Exported:", err.getvalue())

        # --plain surfaces [STALE CACHE]
        plain_out = io.StringIO()
        with mock.patch("cooked.cli.run_scan", return_value=report), redirect_stdout(plain_out):
            main(["--plain"])
        self.assertIn("[STALE CACHE]", plain_out.getvalue())

        # --patchable with --fail-on kev still exits 2 for unfixed KEV
        unfixed_kev = _make_finding(
            package="curl", fixed=None, severity="High", kev_cves=["CVE-2025-9999"]
        )
        kev_report = _make_report(findings=[unfixed_kev], verdict="COOKED", score=60)
        kev_out = io.StringIO()
        with mock.patch("cooked.cli.run_scan", return_value=kev_report), redirect_stdout(kev_out):
            rc = main(["--json", "--patchable", "--fail-on", "kev"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(kev_out.getvalue())["findings"], [])

        # --ignore and --diff forwarded to run_scan
        diff_report = _make_report(findings=[_make_finding(package="openssl")], verdict="WARM", score=80)
        diff_report.score_delta = -5
        diff_report.stale_libs = [("sshd", "libssl.so.3")]
        diff_report.findings[0].is_new = True
        diff_report.findings[0].repo_sync = True
        diff_out = io.StringIO()
        with (
            mock.patch("cooked.cli.run_scan", return_value=diff_report) as mock_scan,
            redirect_stdout(diff_out),
        ):
            rc = main(["--json", "--ignore", "AVG-1", "--diff"])
        self.assertEqual(rc, 0)
        mock_scan.assert_called_once_with(
            refresh=False, deep=False, offline=False, ignores={"AVG-1"}, diff=True
        )
        parsed_diff = json.loads(diff_out.getvalue())
        self.assertEqual(parsed_diff["score_delta"], -5)
        self.assertEqual(parsed_diff["stale_libs"], [["sshd", "libssl.so.3"]])
        self.assertTrue(parsed_diff["findings"][0]["is_new"])
        self.assertTrue(parsed_diff["findings"][0]["repo_sync"])


class TestExportClipboardAndHelpers(unittest.TestCase):
    def test_export_markdown_content(self) -> None:
        finding = _make_finding(
            package="curl",
            installed="8.0.0-1",
            fixed="8.1.0-1",
            avg="AVG-4242",
            severity="Critical",
            cves=["CVE-2025-1234"],
            kev_cves=["CVE-2025-1234"],
            epss=0.876,
            epss_percentile=0.99,
        )
        report = _make_report(
            findings=[finding],
            verdict="COOKED",
            score=40,
            kernel_mismatch=True,
            exposed_ports=[("tcp", "0.0.0.0:22", "sshd")],
            failed_units=["nginx.service"],
            qkk_issues=["warning: curl: modified"],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            out = export_markdown(report, Path(tmpdir) / "triage.md")
            text = out.read_text(encoding="utf-8")
            self.assertIn("**COOKED** (40/100)", text)
            self.assertIn("REBOOT NEEDED", text)
            self.assertIn("87.6%", text)
            self.assertIn("[AVG-4242](https://security.archlinux.org/AVG-4242)", text)
            self.assertIn("**KEV: CVE-2025-1234**", text)
            self.assertIn("sudo pacman -Syu curl", text)
            self.assertIn("`tcp:0.0.0.0:22` (sshd)", text)
            self.assertIn("`nginx.service`", text)

    def test_copy_to_clipboard(self) -> None:
        ok_res = subprocess.CompletedProcess(["wl-copy"], 0, "", "")
        with mock.patch("cooked.engine.subprocess.run", return_value=ok_res):
            ok, msg = copy_to_clipboard("sudo pacman -Syu curl")
            self.assertTrue(ok)
            self.assertIn("Copied:", msg)

        with mock.patch("cooked.engine.subprocess.run", side_effect=FileNotFoundError):
            ok, msg = copy_to_clipboard("x")
            self.assertFalse(ok)
            self.assertIn("wl-copy not found", msg)

        fail_res = subprocess.CompletedProcess(["wl-copy"], 1, "", "no display")
        with mock.patch("cooked.engine.subprocess.run", return_value=fail_res):
            ok, msg = copy_to_clipboard("x")
            self.assertFalse(ok)
            self.assertEqual(msg, "no display")

    def test_tui_and_render_helpers(self) -> None:
        # _clip
        self.assertEqual(_clip("abc", 5), "abc  ")
        self.assertEqual(_clip("abcdef", 4), "abc…")
        self.assertEqual(_clip("abcdef", 1), "a")
        self.assertEqual(_clip("abcdef", 0), "")

        # _safe_addstr clips & skips bottom-right cell & swallows curses.error
        win = mock.Mock()
        win.getmaxyx.return_value = (10, 20)
        _safe_addstr(win, 9, 15, "1234567890", 0)
        win.addstr.assert_called_once_with(9, 15, "1234", 0)

        win.addstr.reset_mock()
        _safe_addstr(win, 10, 0, "oob", 0)
        win.addstr.assert_not_called()

        win.addstr.side_effect = curses.error("boom")
        _safe_addstr(win, 0, 0, "ok", 0)  # must not raise

        # _format_row
        f = _make_finding(
            package="openssl",
            fixed="3.0.1-1",
            severity="Critical",
            kev_cves=["CVE-2025-0001"],
            epss=0.65,
        )
        row80 = _format_row(f, 80)
        self.assertIn("openssl", row80)
        self.assertIn("65.0%", row80)
        self.assertIn("[KEV]", row80)
        self.assertLessEqual(len(row80), 80)

        # render helpers
        self.assertEqual(_format_epss(None).plain, "-")
        self.assertEqual(_format_epss(0.55).plain, "55.0%")
        d = report_to_dict(_make_report())
        self.assertEqual(d["hostname"], "archbox")

    def test_filter_findings_modes_and_query(self) -> None:
        f_kev = _make_finding(
            package="openssl",
            avg="AVG-1",
            severity="Medium",
            fixed="3.0.1-1",
            cves=["CVE-2025-1111"],
            kev_cves=["CVE-2025-1111"],
        )
        f_high_unfixed = _make_finding(
            package="curl",
            avg="AVG-2",
            severity="High",
            fixed=None,
            cves=["CVE-2025-2222"],
        )
        f_low_fixed = _make_finding(
            package="zlib",
            avg="AVG-3",
            severity="Low",
            fixed="1.3.1-1",
            cves=["CVE-2025-3333"],
        )
        findings = [f_kev, f_high_unfixed, f_low_fixed]

        self.assertEqual(_filter_findings(findings, "ALL", ""), findings)
        self.assertEqual(_filter_findings(findings, "PATCHABLE", ""), [f_kev, f_low_fixed])
        self.assertEqual(_filter_findings(findings, "HIGH+", ""), [f_kev, f_high_unfixed])

        self.assertEqual(_filter_findings(findings, "ALL", "OPEN"), [f_kev])
        self.assertEqual(_filter_findings(findings, "ALL", "avg-2"), [f_high_unfixed])
        self.assertEqual(_filter_findings(findings, "ALL", "3333"), [f_low_fixed])
        self.assertEqual(_filter_findings(findings, "PATCHABLE", "curl"), [])

    def test_tui_host_pane_footer_and_keybinds(self) -> None:
        win = mock.Mock()
        win.getmaxyx.return_value = (24, 80)

        report = _make_report(
            findings=[
                _make_finding(package="openssl", fixed="3.0.1-1", severity="Critical"),
                _make_finding(package="openssl", avg="AVG-2", fixed="3.0.1-2", severity="High"),
                _make_finding(package="curl", avg="AVG-3", fixed=None, severity="Medium"),
            ],
            exposed_ports=[("tcp", "0.0.0.0:22", "sshd")],
            failed_units=["foo.service"],
            qkk_issues=["curl: 1 missing"],
        )

        refreshed = _make_report(findings=[])
        refreshed.stale_cache = True
        with (
            mock.patch("cooked.tui.curses.color_pair", return_value=0),
            mock.patch("cooked.tui.curses.has_colors", return_value=False),
            mock.patch("cooked.tui.curses.curs_set"),
            mock.patch("cooked.tui.copy_to_clipboard", return_value=(True, "Copied")) as mock_clip,
            mock.patch("cooked.tui.append_ignore_entry") as mock_ignore,
            mock.patch("cooked.tui.run_scan", return_value=refreshed) as mock_scan,
        ):
            # Host pane renders exact fields without raising
            _draw_host_pane(win, report, deep=True, top_y=4, bottom_y=22, width=80)
            rendered = "\n".join(call.args[2] for call in win.addstr.call_args_list)
            self.assertIn("HOST POSTURE", rendered)
            self.assertIn("tcp 0.0.0.0:22 (sshd)", rendered)
            self.assertIn("foo.service", rendered)
            self.assertIn("curl: 1 missing", rendered)

            # Footer fits 80 cols
            win.addstr.reset_mock()
            _draw_footer(win, "ok", "list", False, "", 24, 80)
            help_line = win.addstr.call_args_list[-1].args[2]
            self.assertEqual(len(help_line), 79)  # padded to width - 1

            # Keybind flow: f (cycle), / + 'curl' + Enter, Esc (clear), h, c/i (ignored in host), Esc, i (ignore), C (bulk copy), r, q
            win.getch.side_effect = [
                ord("f"),
                ord("/"),
                ord("c"),
                ord("u"),
                ord("r"),
                ord("l"),
                10,
                27,
                ord("h"),
                ord("c"),
                ord("i"),
                27,
                ord("i"),
                ord("C"),
                ord("r"),
                ord("q"),
            ]
            out = _tui_loop(win, report, deep=False, offline=True, initial_filter="ALL")

        mock_ignore.assert_called_once_with("AVG-1000", "openssl CVE-2025-0001")
        mock_clip.assert_called_once_with("sudo pacman -Syu openssl")
        mock_scan.assert_called_once_with(refresh=True, deep=False, offline=False)
        self.assertEqual(out, refreshed)

    def test_tui_resize_and_narrow_detail_render(self) -> None:
        win = mock.Mock()
        win.getmaxyx.return_value = (20, 60)
        report = _make_report(
            findings=[
                _make_finding(
                    package="openssl",
                    fixed="3.0.1-1",
                    severity="Critical",
                    cves=["CVE-2025-0001", "CVE-2025-0002"],
                    kev_cves=["CVE-2025-0001"],
                    epss=0.75,
                )
            ]
        )
        with (
            mock.patch("cooked.tui.curses.color_pair", return_value=0),
            mock.patch("cooked.tui.curses.has_colors", return_value=False),
            mock.patch("cooked.tui.curses.curs_set"),
        ):
            win.getch.side_effect = [curses.KEY_RESIZE, 10, curses.KEY_RESIZE, 27, ord("q")]
            out = _tui_loop(win, report, deep=False, offline=False, initial_filter="ALL")
        self.assertEqual(out, report)


if __name__ == "__main__":
    unittest.main()
