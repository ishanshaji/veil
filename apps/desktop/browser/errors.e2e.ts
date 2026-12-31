import { test, expect, type Page } from "@playwright/test";

function entry(name: string, image = false) {
  return {
    metadata: [],
    members: [],
    editable: true,
    name,
    size: 10,
    status: "Scanned",
    duplicate: null,
    image,
    findings: [],
    outcome: { state: "complete", code: "ok" },
  };
}

// Installs a Tauri IPC stub. `replies` maps a command to a value it resolves
// with or, under `err`, a value it rejects with. `previewFail` makes preview of
// index 0 reject after `ms`; other previews resolve with a 1x1 PNG.
async function mock(
  page: Page,
  replies: Record<string, { ok?: unknown; err?: unknown }>,
  previewFail?: { ms: number; err: unknown },
) {
  await page.addInitScript(
    ({ replies, previewFail }) => {
      const png =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
      Object.assign(window, {
        __TAURI_INTERNALS__: {
          transformCallback: () => 0,
          invoke: async (name: string, args: { index?: number }) => {
            if (name === "preview") {
              if (previewFail && args.index === 0) {
                await new Promise((r) => setTimeout(r, previewFail.ms));
                throw previewFail.err;
              }
              return png;
            }
            const r = replies[name];
            if (!r) return 0;
            if (r.err !== undefined) throw r.err;
            return r.ok;
          },
        },
        __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => {} },
      });
    },
    { replies, previewFail },
  );
}

test("a rejected clear shows its message and keeps the files", async ({
  page,
}) => {
  const busy = {
    code: "busy",
    class: "input",
    message: "Another job is still running",
  };
  await mock(page, {
    scan: { ok: { links: [], advice: "", files: [entry("a.txt")] } },
    clear: { err: busy },
  });
  await page.goto("/");
  await page.getByText("Choose files").click();
  await expect(page.getByText("1. a.txt")).toBeVisible();
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(page.getByRole("status")).toHaveText(busy.message);
  await expect(page.getByText("1. a.txt")).toBeVisible();
  await expect(page.getByRole("heading", { name: "a.txt" })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("[object Object]");
});

test("a late preview error for a previous file is not shown", async ({
  page,
}) => {
  await mock(
    page,
    {
      scan: {
        ok: {
          links: [],
          advice: "",
          files: [entry("a.png", true), entry("b.png", true)],
        },
      },
    },
    {
      ms: 500,
      err: { code: "decode_failed", class: "internal", message: "Stale" },
    },
  );
  await page.goto("/");
  await page.getByText("Choose files").click();
  await page.getByText("2. b.png").click();
  await expect(page.getByAltText("Sensitive original")).toBeVisible();
  await page.waitForTimeout(800);
  await expect(page.locator("body")).not.toContainText("Stale");
});

test("rescan keeps the selected file when earlier files are removed", async ({
  page,
}) => {
  const files = ["a.txt", "b.txt", "c.txt"].map((n) => entry(n));
  await mock(page, {
    scan: { ok: { links: [], advice: "", files } },
    rescan: {
      ok: {
        session: { links: [], advice: "", files: files.slice(1) },
        summary: { reused: 2, reinspected: 0, added: 0, removed: 1 },
      },
    },
  });
  await page.goto("/");
  await page.getByText("Choose files").click();
  await page.getByText("3. c.txt").click();
  await expect(page.getByRole("heading", { name: "c.txt" })).toBeVisible();
  await page.getByRole("button", { name: "Rescan" }).click();
  await expect(page.getByRole("status")).toContainText("1 removed");
  await expect(page.getByRole("heading", { name: "c.txt" })).toBeVisible();
  await expect(page.getByRole("button", { name: /c\.txt/ })).toHaveClass(
    "active",
  );
});
