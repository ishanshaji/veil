# Synthetic baseline
Run `cargo build --locked` then `python3 benchmarks/evaluate.py` from the root. A Linux x86-64 development run on an AMD EPYC 9V74 VM (4 CPU quota, 32 GiB memory) took **1.730 s** with optional Gitleaks disabled for 5,000 UTF-8 files, including CLI startup and JSON output. File generation and scoring were excluded. One warm-cache observation cannot predict deployment speed.

|Category|True positives|False positives|False negatives|Precision|Recall|F1|
|---|---:|---:|---:|---:|---:|---:|
|Email|1000|0|0|1|1|1|
|Phone|500|0|0|1|1|1|
|Credential|1000|0|0|1|1|1|
|IP|500|0|0|1|1|1|

Ten repeated templates cover two forms of a shared email, IP addresses, one phone format, two assignments, placeholders, inventory numbers, a local address and version strings. Files are padded to unique lengths for anonymous label lookup. The original run took 4.656 seconds, missed 500 short assignments and classified 500 version strings as IP addresses. The current rules were tuned with these examples. Skipping trailing whitespace also disproportionately benefits this padded dataset. This development corpus does not measure general accuracy, OCR, peak memory, cancellation latency or branch coverage. Independent held-out evaluation remains open.
