# Sanitization
Each operation applies to one current file. Select detected words or draw rectangles on an image, use Undo and Redo, compare Original and return to Preview. Confirm the output folder. PNG copies discard original metadata as a group. Text results show masked byte offsets. Selected spans become [REDACTED]. Use the CLI for all detections at once. Never run sanitized source without separate review.

The engine hashes the source on import and compares it again during export. A temporary file is written in the chosen directory, checked, and published with a randomized name without replacing an existing file. Failed checks normally remove the temporary file. Storage exhaustion, hostile local races and crashes have not been fully tested.
