# Verification
Image export reopens the encoded PNG and compares the entire decoded buffer and dimensions against the edited image. It checks opaque black pixels independently, rechecks previously detected metadata tags with ExifTool and runs Tesseract again. A repeated selected OCR value blocks publication. OCR misses remain possible.

Text verification checks the reopened bytes, searches for every selected value, and repeats detection. JSON copies must preserve parsed keys, array shape and non-string values. CSV copies must retain record and column counts using the default comma dialect. Encoded equivalents and duplicate JSON keys remain limitations. The receipt reports selected regions and remaining findings. It is not a whole-file safety certificate.
