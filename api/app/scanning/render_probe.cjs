// Starts Chromium the way a scan's browser is started, opens an empty page and
// stops again: whether a browser starts on this host at all, and whether with
// its sandbox (app/scanning/render.py, probe). It is handed no page of a
// target and no proxy; it asks for nothing.
"use strict";
const { chromium } = require("playwright");

const config = JSON.parse(process.argv[2] || "{}");
const out = (message) => process.stdout.write(JSON.stringify(message) + "\n");

(async () => {
  let browser;
  try {
    browser = await chromium.launch({
      ...(config.chromiumPath ? { executablePath: config.chromiumPath } : {}),
      chromiumSandbox: !config.noSandbox,
      args: [...(config.noSandbox ? ["--no-zygote"] : []), "--disable-gpu", "--no-first-run"],
    });
    // A page is what the sandbox is for: its process must start too.
    const page = await browser.newPage();
    await page.goto("about:blank");
    const version = browser.version();
    await browser.close();
    out({ ready: true, version });
  } catch (error) {
    if (browser) await browser.close().catch(() => {});
    const lines = String(error.message || error).split("\n").map((line) => line.trim());
    const told = lines.filter((line) => /\]\[err\]|sandbox|process did exit|Executable/i.test(line));
    out({ fatal: (told.length ? told.slice(-6) : lines.slice(0, 2)).join(" | ").slice(0, 900) });
    process.exit(2);
  }
})();
