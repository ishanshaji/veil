# Detection
The rule set covers email, international and Indian phone candidates, PAN patterns, parseable IPs, labelled names, dates of birth, user and institutional IDs, credential assignments, some key material and database URLs. High pattern confidence does not validate a person or credential. Several placeholder prefixes are ignored. OCR passes one word at a time and classifies scores below 85 as low confidence. Split identifiers can be missed.

The versioned profiles in resources/policies.json raise selected categories to high and supply advice. Credential candidates stay critical across profiles. Profiles operate after detection. Missing rules include payment checksums, Aadhaar, address and bank data. Gitleaks integration is open.
