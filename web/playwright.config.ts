import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Three processes back the e2e tests: the Thrum server on 8081 (fresh
// database every run); the Vite dev server on 5173, which proxies /v1 to
// it; and a second Thrum server on 8082 that serves the built client from
// dist. The server binary and the client must be built first:
//   cargo build -p thrum-server && npm run build
const serverDb = join(tmpdir(), "thrum-playwright.sqlite");
const builtDb = join(tmpdir(), "thrum-playwright-built.sqlite");

export default defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:5173",
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: [
    {
      command: 'rm -f "$THRUM_DB" && exec ../target/debug/thrum-server',
      port: 8081,
      env: {
        THRUM_DB: serverDb,
        THRUM_PORT: "8081",
        // Every test registers its own accounts, all from one address.
        THRUM_REGISTER_PER_MINUTE: "1000",
        THRUM_LOGIN_PER_MINUTE: "1000",
      },
      stdout: "pipe",
      stderr: "pipe",
    },
    {
      command: 'rm -f "$THRUM_DB" && exec ../target/debug/thrum-server',
      port: 8082,
      env: { THRUM_DB: builtDb, THRUM_PORT: "8082", THRUM_WEB_DIR: "dist" },
      stdout: "pipe",
      stderr: "pipe",
    },
    {
      command: "npx vite --port 5173 --strictPort --host 127.0.0.1",
      port: 5173,
      env: { THRUM_SERVER: "http://127.0.0.1:8081" },
      stdout: "pipe",
      stderr: "pipe",
    },
  ],
});
