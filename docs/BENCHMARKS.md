# Synthetic baseline
Run `cargo build --locked` then `python3 benchmarks/evaluate.py` from the root. A Linux x86-64 development run on an AMD EPYC 9V74 VM (4 CPU quota, 32 GiB memory) took **4.656 s** for 5,000 UTF-8 files, including CLI startup and JSON output. File generation and scoring were excluded. One warm-cache observation cannot predict deployment speed.

|Category|True positives|False positives|False negatives|Precision|Recall|F1|
|---|---:|---:|---:|---:|---:|---:|
|Email|1000|0|0|1|1|1|
|Phone|500|0|0|1|1|1|
|Credential|500|0|500|1|0.5|0.667|
|IP|500|500|0|0.5|1|0.667|

Ten repeated templates cover two forms of a shared email, IP addresses, one phone format, two assignments, placeholders, inventory numbers, a local address and version strings. Files are padded to unique lengths for anonymous label lookup. Version strings resemble valid IPv4 addresses. The short token falls below the six-character rule. This development corpus does not measure general accuracy, OCR, peak memory, cancellation latency or branch coverage. Independent held-out evaluation remains open.
