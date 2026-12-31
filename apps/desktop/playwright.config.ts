import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "browser",
  testMatch: "*.e2e.ts",
  use: {
    baseURL: "http://127.0.0.1:4173",
    launchOptions: { executablePath: process.env.CHROMIUM },
  },
  webServer: {
    // Run Vite's JS entry through node: node_modules/.bin/vite is a shell
    // script that cmd.exe cannot execute on Windows.
    command:
      "node node_modules/vite/bin/vite.js preview --host 127.0.0.1 --port 4173 --strictPort",
    url: "http://127.0.0.1:4173",
  },
});
