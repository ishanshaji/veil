# Correlation
An ordered inverted index maps category and normalized value to file IDs and occurrence IDs. Email domains are case folded, local parts retained, IP text is canonicalized and credential strings are compared exactly. Only high-confidence matches in multiple files survive. Raw keys never enter serialized graph records.

Each link has one evidence list per file. Union-find joins the files incident to that identifier to form components. This avoids pairwise comparison. Index construction takes roughly O(H log H) for H hits plus string costs. The UI draws a bipartite graph and a table. Projection drops selected hits in the active file and removes links with fewer than two files. Repeated values can persist. Projection is an estimate. Re-scan exported files for observed results.
