export type JobError = { code: string; class: string; message: string };

export function isJobError(e: unknown): e is JobError {
  if (typeof e !== "object" || e === null) return false;
  const o = e as Record<string, unknown>;
  return (
    typeof o.code === "string" &&
    typeof o.class === "string" &&
    typeof o.message === "string"
  );
}

export function messageOf(e: unknown): string {
  return isJobError(e) ? e.message : String(e);
}
