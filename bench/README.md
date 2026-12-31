# sovereign-bench

Evaluation harness. Imports the scanner; the scanner never imports this.
It measures `scan_file()` and `scan_and_detonate()` — the production paths.

The corpus lives OUTSIDE the repo (default `~/sovereign-bench-data`, mode 0700),
content-addressed as `<label>/<sha256>.bin`, every file mode 0600 (no execute
bit anywhere). The manifest is regenerable from apt, so it is not committed.

Build benign ground truth:

    python3 -m bench.build_goodware --dest ~/sovereign-bench-data

Splits are deterministic by hash (`split_for`), assigned after dedup, so no
hash can appear in two splits. Tune on train; report on test and challenge.
