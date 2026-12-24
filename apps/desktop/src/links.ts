export type Link = { category: string; evidence: Record<string, number[]> };
export function projected(links: Link[], file: number, removed: number[]) {
  return links
    .map((link) => ({
      ...link,
      evidence: Object.fromEntries(
        Object.entries(link.evidence)
          .map(
            ([id, hits]) =>
              [
                id,
                +id === file ? hits.filter((h) => !removed.includes(h)) : hits,
              ] as const,
          )
          .filter(([, hits]) => hits.length > 0),
      ),
    }))
    .filter((link) => Object.keys(link.evidence).length > 1);
}
