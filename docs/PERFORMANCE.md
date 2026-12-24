# Resource behavior
The initial scanner processes files serially. Limits are 100 MB per input, 1 GB per batch, 10,000 files and 50 million image pixels. A ZIP traversal limits nested archives to three levels, 10,000 members, 16 MB per member and 500 MB expanded per outer archive. These are fixed constants. Tesseract uses up to two OpenMP threads. Parser output is limited on read.

Inputs are buffered individually. Scans can still require substantial memory. Cancellation is checked between files, between archive entries and during child-process polling. Decode, long regex passes, export and publication are not interruptible. See [benchmark baseline](BENCHMARKS.md).
