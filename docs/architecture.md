# Architecture

## Pipeline

    collector  ->  static analysis  ->  decision engine  ->  reporting
                        |                    ^
                   behavioral (VM) ----------+
                        |
                   quarantine / audit

## Layers

- **collector** — hashing (streaming, capped), metadata (claims vs resolved
  reality), download (scheme/SSRF/redirect/deadline hardened), stream
  (the single bounded-accumulator implementation shared by fetch and proxy).
- **static_analysis** — filename rules, magic identification, PE/ELF structure,
  archive metadata (never extracted), bounded strings.
- **behavioral** — telemetry (trusted allowlist only), vm (tested safety
  envelope), vm_setup (fail-closed golden image), detonate (host orchestration),
  guest_agent + strace_parse (one parser, shipped into the guest).
- **detection** — scoring (severity weights, per-detector diminishing returns,
  corroboration bonus) and verdict (policy; incomplete => UNKNOWN).
- **intelligence** — SQLite schema, append-only scans, and `assessment.py`, the
  canonical READ projection every consumer uses.
- **reporting** — terminal (sanitized), JSON, markdown, HTML (escaped + CSP).
- **quarantine** — content-addressed store, integrity verify, audited
  release/discard.

## Data model

`files` is one row per SHA-256. `scans` is **append-only**: every analysis pass
is a separate event, preserving verdict history and scanner/rules versions.
`findings` attach to scans. `analyst_verdicts` are versioned and re-assessable —
never a permanent trust override.

Because scans are events, "the current state of a file" is a *projection*:
`assessment_for_hash()` picks the strongest **non-superseded** analysis and
unions findings across those scans. review, report, export and dashboard all
consume it, so no consumer can accidentally report the latest (possibly weaker)
pass.

Supersession separates two concerns that "strongest wins" alone conflated:
- **completeness** — a static pass never supersedes a scan carrying behavioral
  evidence, so detonation findings cannot be erased by weaker analysis;
- **correctness** — `dsc reassess` supersedes older *static-only* scans, so a
  corrected rule can clear its own false positives instead of preserving them
  forever.

Superseded rows are excluded from the projection, never deleted: the audit
trail stays intact.

## Isolation boundary

The guest can reach only: its own throwaway overlay, a read-only sample ISO, and
a virtio-serial byte stream. No network, no shared folder, no host filesystem.
The overlay is deleted after every run; the golden backing image is never
written.
