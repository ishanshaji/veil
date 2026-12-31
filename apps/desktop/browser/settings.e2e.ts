import { test, expect, type Page } from "@playwright/test";

// Each command resolves with `ok`, rejects with `err`, or (with `echo`)
// resolves with its own `preferences` argument. Unlisted commands resolve 0.
type Reply = { ok?: unknown; err?: unknown; echo?: boolean };
type Call = { name: string; args: unknown };

// Mirrors ScanLimits::CEILING; hard-coded so a drift in limits.ts is caught.
const CEILING = {
  maxFileSize: 100_000_000,
  maxImagePixels: 50_000_000,
  maxFiles: 10_000,
  maxBatchSize: 1_000_000_000,
  maxFindings: 1_000,
  maxArchiveDepth: 3,
  maxArchiveExpanded: 500_000_000,
};

function entry(name: string) {
  return {
    metadata: [],
    members: [],
    editable: true,
    name,
    size: 10,
    status: "Scanned",
    duplicate: null,
    image: false,
    findings: [],
    outcome: { state: "complete", code: "ok" },
  };
}
const session = {
  links: [],
  advice: "",
  files: ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "f.txt"].map(entry),
};

async function mock(page: Page, replies: Record<string, Reply>) {
  await page.addInitScript((replies: Record<string, Reply>) => {
    const calls: Call[] = [];
    Object.assign(window, {
      __calls: calls,
      __TAURI_INTERNALS__: {
        transformCallback: () => 0,
        invoke: async (name: string, args: unknown) => {
          calls.push({ name, args });
          const r = replies[name];
          if (!r) return 0;
          if (r.err !== undefined) throw r.err;
          if (r.echo) return (args as { preferences: unknown }).preferences;
          return r.ok;
        },
      },
      __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => {} },
    });
  }, replies);
}

function calls(page: Page, name: string) {
  return page.evaluate(
    (name) =>
      (window as unknown as { __calls: Call[] }).__calls.filter(
        (c) => c.name === name,
      ),
    name,
  );
}

test("settings save sends preferences and closes the dialog", async ({
  page,
}) => {
  await mock(page, { preferences_set: { echo: true } });
  await page.goto("/");
  await page.getByLabel("Settings").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.locator('input[name="maxFiles"]').fill("500");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, "preferences_set")).toEqual([
    {
      name: "preferences_set",
      args: {
        preferences: {
          version: 1,
          policy: "general",
          limits: { ...CEILING, maxFiles: 500 },
        },
      },
    },
  ]);
});

test("settings rejection keeps the dialog open; restore defaults resets fields", async ({
  page,
}) => {
  const message = "Invalid limit: maxFiles must be between 1 and 10000";
  await mock(page, {
    preferences_set: {
      err: { code: "invalid_limit", class: "input", message },
    },
  });
  await page.goto("/");
  await page.getByLabel("Settings").click();
  const dialog = page.getByRole("dialog");
  const maxFiles = dialog.locator('input[name="maxFiles"]');
  await maxFiles.fill("0");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog.getByRole("alert")).toHaveText(message);
  await expect(dialog).toBeVisible();
  await dialog.locator('input[name="maxArchiveDepth"]').fill("1");
  await dialog.getByRole("button", { name: "Restore defaults" }).click();
  for (const [field, value] of Object.entries(CEILING))
    await expect(dialog.locator(`input[name="${field}"]`)).toHaveValue(
      String(value),
    );
  await expect(dialog.getByRole("alert")).toHaveCount(0);
});

test("non-integer limits are rejected without calling the backend", async ({
  page,
}) => {
  await mock(page, { preferences_set: { echo: true } });
  await page.goto("/");
  await page.getByLabel("Settings").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Policy")).toBeFocused();
  const maxFiles = dialog.locator('input[name="maxFiles"]');
  for (const value of ["1.5", ""]) {
    await maxFiles.fill(value);
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(dialog.getByRole("alert")).toHaveText(
      "Enter a whole number between 1 and 10,000",
    );
    await expect(maxFiles).toHaveAttribute("aria-invalid", "true");
    await expect(maxFiles).toBeFocused();
  }
  await expect(dialog).toBeVisible();
  expect(await calls(page, "preferences_set")).toEqual([]);
  await maxFiles.fill("20");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, "preferences_set")).toHaveLength(1);
});

test("rescan reports the reuse summary", async ({ page }) => {
  await mock(page, {
    scan: { ok: session },
    rescan: {
      ok: {
        session: { ...session, files: session.files.slice(0, 5) },
        summary: { reused: 4, reinspected: 1, added: 0, removed: 1 },
      },
    },
  });
  await page.goto("/");
  await page.getByText("Choose files").click();
  await page.getByRole("button", { name: "Rescan" }).click();
  await expect(page.getByRole("status")).toHaveText(
    "Rescanned · 4 reused · 1 re-inspected · 0 added · 1 removed",
  );
  expect(await calls(page, "rescan")).toHaveLength(1);
});

test("a rejected Job_Error shows its message", async ({ page }) => {
  await mock(page, {
    scan: {
      err: {
        code: "file_limit",
        class: "limit",
        message: "File limit reached: 10000",
      },
    },
  });
  await page.goto("/");
  await page.getByText("Choose files").click();
  await expect(page.getByRole("status")).toHaveText(
    "File limit reached: 10000",
  );
  await expect(page.locator("body")).not.toContainText("[object Object]");
});

test("defaulted preferences show a notice", async ({ page }) => {
  await mock(page, {
    preferences_get: {
      ok: {
        preferences: { version: 1, policy: "general", limits: CEILING },
        defaulted: true,
      },
    },
  });
  await page.goto("/");
  await expect(page.getByRole("status")).toHaveText(
    "Saved settings were invalid. Defaults applied.",
  );
});
