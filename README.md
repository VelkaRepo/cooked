# cooked

**Am I Cooked? — Arch Linux vulnerability & CISA KEV/EPSS triage TUI.**

`cooked` scans installed `pacman` packages against the Arch Security Tracker, enriches matched CVEs with CISA KEV and FIRST EPSS scores, runs quick host posture checks, and gives you a single verdict (`CHILL`, `WARM`, or `COOKED`) in an interactive curses TUI or scriptable CLI.

## Features

- **Threat-feed triage**: Matches `pacman -Q` (plus `pacman -Qu` repo-sync `[SYNCED]`/`[S]` status) against [Arch Security Tracker](https://security.archlinux.org/json), cross-checks [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and batches [FIRST EPSS](https://www.first.org/epss/) lookups (100 CVEs/request) with a 1-hour XDG cache (`$XDG_CACHE_HOME/cooked-radar`). Supports `--ignore` / `~/.config/cooked/ignore` suppression and `--diff` (`[NEW]` + score delta).
- **Deterministic priority**: Sorts findings by KEV hits first, patchable packages next, max EPSS descending, severity descending, then package name.
- **Host posture checks**: Running vs. installed kernel sync (`linux`, `linux-lts`, `linux-zen`, `linux-hardened`, `linux-cachyos*`), stale in-memory `.so` libs (`/proc/*/maps` `(deleted)`), wildcard listening sockets (`ss -tulnpH`), failed systemd units (`systemctl --failed`), and optional package integrity (`pacman -Qkk` via `--deep`).
- **Interactive TUI + CI-ready CLI**: Zero-dependency `curses` TUI when attached to a TTY, or `--plain` / `--json` output with `--fail-on` exit code `2` for scripts and cron/hooks.

## Requirements

- Arch Linux (or derivative) with `pacman`, `vercmp`, `ss` (`iproute2`), and `systemctl`
- Python 3.10+
- Python packages: `rich`, `requests`
- Optional: `wl-copy` (`wl-clipboard`) for copying fix commands from the TUI on Wayland

## Install

```bash
git clone https://github.com/<user>/cooked.git
cd cooked
pipx install .
```

Or build an Arch package with `contrib/PKGBUILD`:

```bash
makepkg -si -p contrib/PKGBUILD
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python3 -m cooked
```

## Usage

```bash
# Interactive curses TUI (default when stdout is a TTY)
cooked

# Static Rich table (80-100 col friendly)
cooked --plain --limit 5

# Raw JSON output for jq / automation
cooked --json

# Force fresh feed downloads and include slow pacman -Qkk check
cooked --refresh --deep

# Offline scan using cached feeds only, filtered to patchable packages
cooked --plain --offline --patchable

# Export Markdown triage report (auto-named or custom path)
cooked --plain --export
cooked --plain --export ./triage.md

# Exit 2 on policy threshold (kev | critical | high | warm | cooked)
cooked --plain --fail-on high
```

### CLI Flags

| Flag | Description |
| --- | --- |
| `--plain` | Render static Rich table instead of launching the TUI |
| `--json` | Emit raw JSON scan report to stdout |
| `--fail-on {kev,critical,high,warm,cooked}` | Exit `2` when threshold is met (default: `cooked`) |
| `--refresh` | Bypass 1-hour feed cache |
| `--offline` | Use cached threat feeds only (allow stale cache) |
| `--patchable` | Show only findings with an upstream fix |
| `--export [PATH]` | Export Markdown triage report (optional output path) |
| `--deep` | Include `pacman -Qkk` package file integrity check |
| `--ignore ID` | Suppress AVG or CVE ID (repeatable; also reads `~/.config/cooked/ignore`) |
| `--diff` | Compare against last cached scan and tag `[NEW]` findings + score delta |
| `--limit N` | Max CVE rows shown in `--plain` output (default: `15`) |
| `--version` | Show version and exit |

Exit codes: `0` pass, `1` scan/network error, `2` verdict/policy threshold triggered.

## TUI Keybinds

| Key | Action |
| --- | --- |
| `j` / `k` or `↓` / `↑` | Move selection down / up |
| `g` / `G` | Jump to top / bottom |
| `f` | Cycle filter (`ALL` → `PATCHABLE` → `HIGH+`) |
| `/` | Live search by package, AVG, or CVE (`Enter` confirm, `Esc` clear) |
| `h` | Toggle host posture pane (kernels, stale `.so` libs, sockets, failed units, `-Qkk`) |
| `Enter` | Toggle finding detail pane (AVG URL, KEV, per-CVE EPSS, fix command) |
| `Esc` | Close active pane or clear search |
| `c` | Copy `sudo pacman -Syu <pkg>` for selected finding (`wl-copy`) |
| `C` | Copy `sudo pacman -Syu <pkgs...>` for all visible patchable findings |
| `i` | Append selected AVG to `~/.config/cooked/ignore` and recompute verdict |
| `e` | Export Markdown SOC triage report to current directory |
| `r` | Refresh threat feeds and rescan |
| `q` | Quit |

## Sample Output

```text
$ COLUMNS=80 cooked --plain --limit 5
╭───────────────────────── COOKED? // ARCH SOC RADAR ──────────────────────────╮
│ VERDICT: CHILL (85/100) • Machine chill. Zero KEV hits, no urgent fires.     │
│ Host: archbox | Kernel: 7.3.6-arch1-2 (synced) | Pkgs: 1055 | KEV: 0         │
│ (2026.12.10)                                                                 │
╰──────────────────────────────────────────────────────────────────────────────╯
                      Matched Arch CVEs (19 total, top 5)

 Pkg       Sev        EPSS   Installed → Fixed         CVEs / KEV
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 openssl   Medium    96.4%   4.1.0-1 → unfixed         CVE-2022-2068
 openvpn   Medium     5.6%   2.7.9-1 → unfixed         CVE-2021-3773
 cpio      Medium     4.2%   2.15-3 → unfixed          CVE-2021-38185
 giflib    Medium     2.2%   6.1.3-2 → unfixed         CVE-2020-23922
 linux     Medium     1.9%   7.3.6.arch1-2 → unfixed   CVE-2021-43976,
                                                       CVE-2021-4095 (+4)

                                    ╷
 Exposed Sockets                    │ None (loopback only)
 Failed Units                       │ 0 failed
                                    ╵
```
