import { test, expect } from "@playwright/test";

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
  links: [{ category: "Email", evidence: { "0": [0], "1": [2] } }],
  advice: "",
  files: [entry("a.txt"), entry("b.txt")],
};

test("the exposure map loads on demand and opens linked files", async ({
  page,
}) => {
  await page.addInitScript((session) => {
    Object.assign(window, {
      __TAURI_INTERNALS__: {
        transformCallback: () => 0,
        invoke: async (name: string) => (name === "scan" ? session : 0),
      },
      __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => {} },
    });
  }, session);
  const scripts: string[] = [];
  page.on("request", (r) => {
    if (r.resourceType() === "script") scripts.push(r.url());
  });
  await page.goto("/");
  await page.getByText("Choose files").click();
  await expect(page.getByRole("heading", { name: "a.txt" })).toBeVisible();
  const before = scripts.length;
  await page.getByRole("button", { name: /Exposure map/ }).click();
  await expect(
    page.getByText("1 shared values.", { exact: false }),
  ).toBeVisible();
  await expect(page.locator("canvas").first()).toBeAttached();
  // The map is a separate chunk fetched only after the button is pressed.
  expect(scripts.length).toBeGreaterThan(before);
  await page.getByRole("button", { name: /^File 2/ }).click();
  await expect(page.getByRole("heading", { name: "b.txt" })).toBeVisible();
});
