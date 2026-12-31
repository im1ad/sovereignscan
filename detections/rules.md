# Detection Rules

Each rule carries a unique ID, severity, and detector. Rules are versioned
(RULES_VERSION); bumping a rule's logic requires bumping the version so
reassessment knows which files to re-evaluate.

## Severity weights

- **info**: 0 points — presence without risk
- **low**: 5 points — weak indicator
- **medium**: 25 points — requires investigation
- **high**: 60 points — strong indicator of malicious intent

Per-detector diminishing returns: first finding at full weight, each additional
from the same detector adds +5 (capped at 75). Corroboration bonus: +10 when
≥2 independent detectors report non-info findings.

## FILE rules (filename intelligence)

### FILE-001 — double extension with lure (medium)

`invoice.pdf.exe` — document/media lure followed by executable extension.

Discipline: only fires for known lure extensions (pdf, doc, jpg, zip…) and
known executable extensions. `file.txt.exe` fires; `file.weird.exe` does not.

### FILE-002 — bidirectional controls (high)

Unicode bidi overrides/isolates (U+202E RTLO, U+200F RLM…) used to spoof
visual display order. Classic trick: `evil\u202Efdp.exe` displays as
`evilpdf.exe` in a right-to-left context.

### FILE-003 — executable content under non-executable extension (high)

Executable MIME (PE, ELF, sharedlib) with an extension that **positively claims**
a non-executable type (pdf, jpg, txt, zip…).

**Discipline (0.4.0+):** the extension must claim a benign type, not merely lack
a known executable extension. On Linux, dots in names are naming, not type
claims: `libgomp.so.1.0.0`, `fsck.fat`, `python3.14` are legitimate.
`statement.pdf` containing a PE is deception.

### FILE-004 — content contradicts extension (medium)

Extension claims one type, libmagic identifies another. `.doc` containing a ZIP,
`.pdf` containing a JPEG.

Discipline: unidentified content is not contradiction. `application/octet-stream`
never fires FILE-004.

## PE rules

PE-001 through PE-004: structural anomalies in Windows executables. Not detonated
(needs a Windows guest).

## ELF rules

ELF-001, ELF-002: structural properties. Detonated when golden image available.

## ARC rules (archives)

ARC-001 through ARC-004: zip-slip paths, nested archives, suspicious entries.
Never extracted; metadata only.

## STR rules (strings)

STR-001 through STR-003: presence of sensitive paths, network destinations,
embedded URLs. Indicators only — legitimate tools contain these strings.

## BEH rules (behavioral, requires detonation)

BEH-001, BEH-002, BEH-003: observed syscalls during VM execution. Proof of
intent, not just capability.
