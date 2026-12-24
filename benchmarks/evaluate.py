"""Small controlled workload, independent of imported files. Run from repository root."""
from pathlib import Path
from collections import Counter
import json
import subprocess
import tempfile
import time

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    expected = {}
    for i in range(5000):
        sample, labels = [
            (f"reader{i//10}@example.org", ["Email"]),
            (f"API_KEY=fictional-demo-{i}", ["Credential"]),
            (f"Inventory unit {i}", []),
            (f"192.0.2.{i%250}", ["IP"]),
            ("password=changeme", []),
            (f"reader{i//10}@EXAMPLE.ORG", ["Email"]),
            ("bad@localhost", []),
            ("+91 98765 43210", ["Phone"]),
            ("Version 1.2.3.4", []),
            ("token=demo", ["Credential"]),
        ][i % 10]
        name = f"{i:04}.txt"
        expected[name] = Counter(labels)
        (root / name).write_text(sample, encoding="utf-8")
    # Scan each in a single batch. Use file sizes with unique padding for ordering-independent labels.
    for i, name in enumerate(expected):
        p = root / name
        with p.open("a") as stream:
            stream.write(" " * (i+100-p.stat().st_size))
    start = time.perf_counter()
    run = subprocess.run(["target/debug/veil", "scan", directory, "--format", "json"],
                         capture_output=True, check=False)
    elapsed = time.perf_counter()-start
    assert run.returncode == 1
    files = json.loads(run.stdout)["files"]
    assert len(files) == len(expected)
    tp, fp, fn = Counter(), Counter(), Counter()
    for file in files:
        truth = expected.pop(f"{file['size']-100:04}.txt")
        hits = Counter(h["category"] for h in file["findings"])
        tp.update(hits & truth)
        fp.update(hits - truth)
        fn.update(truth - hits)
    print(f"{len(files)} files in {elapsed:.3f} seconds")
    for key in sorted(tp.keys() | fp.keys() | fn.keys()):
        a, b, c = tp[key], fp[key], fn[key]
        print(key, a, b, c, *(round(v, 3) for v in (
            a/max(a+b,1), a/max(a+c,1), 2*a/max(2*a+b+c,1))))
