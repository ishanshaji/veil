import { test, expect } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
test("review real CLI results using a dialog and IPC test adapter", async ({
  page,
}) => {
  const path = "../../tests/fixtures/synthetic.png";
  const scan = spawnSync("../../target/debug/veil", [
    "scan",
    path,
    "--format",
    "json",
  ]);
  expect(scan.status).toBe(4);
  const data = JSON.parse(scan.stdout.toString());
  const external: string[] = [];
  page.on("request", (r) => {
    if (
      !r.url().startsWith("http://127.0.0.1:4173/") &&
      !r.url().startsWith("data:")
    )
      external.push(r.url());
  });
  await page.addInitScript(
    ({ data, png }) => {
      Object.assign(window, {
        __TAURI_INTERNALS__: {
          transformCallback: () => 0,
          invoke: async (name: string) =>
            name === "scan" ? data : name === "preview" ? png : 0,
        },
        __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => {} },
      });
    },
    { data, png: readFileSync(path).toString("base64") },
  );
  await page.goto("/");
  await page.getByText("Choose files").click();
  const box = page.getByLabel("Region 1");
  await expect(box).toBeVisible();
  await box.click();
  await expect(page.getByRole("checkbox")).toBeChecked();
  await page.getByLabel("Undo").click();
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  await page.getByLabel("Redo").click();
  await expect(box).toHaveCSS("background-color", "rgb(0, 0, 0)");
  await page.getByText("Clear", { exact: true }).click();
  await expect(box).toHaveCount(0);
  expect(external).toEqual([]);
});
