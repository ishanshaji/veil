# Synthetic baseline
Run `cargo build --locked` then `python3 benchmarks/evaluate.py` from the root. The figures below come from WSL2 Ubuntu 26.04 on an AMD Ryzen 9 8945HX (32 logical CPUs, 15 GiB memory visible to WSL), using debug builds with a warm cache and optional Gitleaks disabled. Each run covers 5,000 UTF-8 files and includes CLI startup and JSON output. File generation and scoring are excluded. "Before" is commit `fb638c5`, built without dependency optimization. "After" is the current tree, whose dev profile builds dependencies at `opt-level=2`. Three runs each:

|Build|Runs (s)|Median (s)|
|---|---|---:|
|Before (`fb638c5`)|1.387, 1.467, 1.417|1.417|
|After|1.364, 1.328, 1.352|1.352|

Detection results are identical before and after:

|Category|True positives|False positives|False negatives|Precision|Recall|F1|
|---|---:|---:|---:|---:|---:|---:|
|Email|1000|0|0|1|1|1|
|Phone|500|0|0|1|1|1|
|Credential|1000|0|0|1|1|1|
|IP|500|0|0|1|1|1|

Peak memory was measured separately with `/usr/bin/time -v` on one generated 50 MB text file containing seven emails. Before: 68,808 KB maximum resident set size, 32.5 s. After: 125,012 KB, 6.3 s. The before build reads the whole file, so its peak grows with file size (18.5 MB at 1 MB, 110 MB at 90 MB). The after build streams text, and its peak stayed near 124 MB from 1 MB to 90 MB. Most of that fixed cost comes from the compiled detection rules, whose bounded repetitions use larger regex size limits.

These are a few warm-cache observations on one machine and cannot predict deployment speed. Ten repeated templates cover two forms of a shared email, IP addresses, one phone format, two assignments, placeholders, inventory numbers, a local address and version strings. Files are padded to unique lengths for anonymous label lookup. The original run took 4.656 seconds, missed 500 short assignments and classified 500 version strings as IP addresses. The current rules were tuned with these examples. Skipping trailing whitespace also disproportionately benefits this padded dataset. This development corpus does not measure general accuracy, OCR, cancellation latency or branch coverage. Independent held-out evaluation remains open.
