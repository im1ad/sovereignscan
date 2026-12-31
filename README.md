# SovereignScan

Local, self-sovereign file inspection and behavioral analysis. Own your rules,
your evidence, and your history. No cloud, no external threat feeds.

**Absence of evidence is never proof of safety.** A LOW verdict means "no
significant findings", not "clean". Incomplete analysis is always UNKNOWN.

## Install

    python3 -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev,analysis]"
    sudo apt install -y libmagic1t64 strace qemu-system-x86 qemu-utils genisoimage cloud-image-utils
    pytest -q

Optional proxy adapter (not installed by default): `pip install -e ".[proxy]"`.

## Behavioral analysis prerequisite

Untrusted samples are executed ONLY inside a disposable, offline VM. Provision
the golden image once (downloads ~600 MB, boots a guest to install strace):

    python3 -m scanner.behavioral.vm_setup

Provisioning is fail-closed: no golden image is produced unless strace is proven
to run inside the guest.

## Commands

| Command | Purpose |
|---|---|
| `dsc scan PATH` | static analysis: filename, magic, PE, ELF, archive, strings |
| `dsc observe PATH` | strace a TRUSTED allowlisted binary (calibration only) |
| `dsc detonate PATH` | run an ELF sample in the disposable offline VM |
| `dsc fetch URL` | stream-download with hard size cap, scan, allow/quarantine |
| `dsc quarantine PATH` | move a file into the restricted store (audited) |
| `dsc quarantine-list` | held items with live integrity status |
| `dsc quarantine-verify SHA` | OK / MISSING / CORRUPT |
| `dsc quarantine-review SHA` | effective assessment + findings + audit |
| `dsc quarantine-discard SHA` | audited disposal of corrupt/unrecoverable items |
| `dsc release SHA` | verify-then-restore, audited, non-executable |
| `dsc verdict SHA malicious\|benign\|suspicious` | versioned analyst decision |
| `dsc report SHA --format json\|markdown\|html` | evidence export |
| `dsc reassess [--dry-run]` | re-analyze files assessed under older rules/versions |
| `dsc history` / `dsc stats` / `dsc dashboard` | views |

## Safety model

- Static analysis never executes anything.
- Untrusted execution happens only in a disposable VM: no network, read-only
  sample ISO, throwaway overlay, telemetry out via virtio-serial.
- bubblewrap is NOT used as a malware boundary (it shares the host kernel).
- Downloads: http/https only, SSRF guard, redirects refused, streaming size cap,
  per-read timeout AND total wall-clock deadline.
- Quarantine: content-addressed, integrity-verified before the original is
  removed, symlinks refused, protected paths refused, every action audited.
- Rendering: terminal control/bidi chars neutralized; markdown and HTML escaped;
  HTML ships a restrictive CSP and no JavaScript.

## Known limitations

- `src/scanner/static_analysis/strings.py` embeds the standard EICAR
  anti-malware test string (harmless). Some antivirus may flag this
  repository on clone.
- Windows PE is parsed, never detonated (needs a Windows guest; deferred).
- Authenticode certificate *presence* is reported; signatures are NOT verified.
- DNS rebinding is a documented residual in the download path (redirects are
  refused; the resolved IP is not pinned).
- Findings are indicators, not proof. Scoring is severity-weighted with
  diminishing returns per detector and a corroboration bonus.
- No traffic interception by default. `dsc fetch` is the download path.

## Status

M1 foundation, M2 static, M3 decision engine, M4 behavioral detonation,
M5 quarantine lifecycle, M6 download integration, M7 reporting — all complete.
The mitmproxy adapter is optional and not enabled.

## Benchmark

Evaluation harness in `bench/`. Measures detection quality on labelled corpora by
calling the production `scan_file()` and `scan_and_detonate()` paths.

### Static baseline (v0)

Benign-only on 2705 real Debian/Ubuntu goodware files:

- flag_rate: 0.63% (17 of 2705)
- fpr_strict: 0.0%
- inconclusive: 0%
- TPR: unmeasured (no malicious corpus yet)

Baseline recorded in `bench/baselines/v0-static-benign.json` with scanner/rules/policy versions and caveats.

### Running the benchmark

    python3 -m bench.build_goodware --dest ~/sovereign-bench-data
    python3 -m bench.runner --split test
    python3 -m bench.metrics --split test
    dsc reassess

Corpus is content-addressed as `<sha256>.bin`, stored in a 0700 directory outside
the repo, never executed. The benchmark imports the scanner; the scanner never
imports the benchmark.

### Caveats

- Test split was development-touched during FILE-003 tuning; freeze it going forward.
- Corpus is dpkg-derived and shared-library heavy; not representative of /usr/bin-only.
- TPR unmeasured. A malicious corpus is a follow-on milestone.
