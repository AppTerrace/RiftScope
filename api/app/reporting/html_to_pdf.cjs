// Render an HTML file to PDF using the pre-installed Playwright + Chromium.
// Usage: node html_to_pdf.cjs <input.html> <output.pdf>
// RS_CHROMIUM_PATH points at a system Chromium (the images set it); without it,
// Playwright's own downloaded browser is used.
//
// Two attempts, so one launch quirk can't take PDF export down:
//   1. Playwright drives Chromium (the normal path).
//   2. If Chromium dies before Playwright can talk to it, Chromium prints the
//      file itself (`--headless --print-to-pdf`), no DevTools connection needed.
// If both fail, stderr carries Chromium's own error lines rather than its long
// launch command line, so the API can show why.
const { chromium } = require("playwright");
const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { pathToFileURL } = require("url");

// Flags that keep Chromium alive in a container: no zygote process (it needs the
// sandbox, which containers lack anyway) and no GPU process.
const CONTAINER_ARGS = ["--no-zygote", "--disable-gpu"];

// Chromium writes crash-reporter and config state under HOME / XDG dirs; a
// system user in a container often has no writable home, and Chromium exits at
// startup when it can't create them. Give it a private, writable one.
function chromiumEnv(home) {
  return {
    ...process.env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_CACHE_HOME: path.join(home, ".cache"),
  };
}

// Keep what explains a failure: Chromium's stderr lines and its exit status.
// Playwright's message also holds the full launch command line (~2 KB of flags),
// which buried the reason when the API truncated the message.
function condense(message) {
  const lines = String(message)
    .split("\n")
    .map((l) => l.replace(/^\s*-\s*/, "").trim())
    .filter((l) => /\]\[err\]|process did exit/.test(l));
  const unique = [...new Set(lines)];
  if (unique.length === 0) return String(message).split("\n")[0];
  return unique.slice(-12).join("\n");
}

async function viaPlaywright(htmlPath, pdfPath, executablePath, env) {
  const html = fs.readFileSync(htmlPath, "utf8");
  const browser = await chromium.launch({
    ...(executablePath ? { executablePath } : {}),
    args: CONTAINER_ARGS,
    env,
  });
  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: "networkidle" });
    await page.pdf({ path: pdfPath, format: "A4", printBackground: true });
  } finally {
    await browser.close();
  }
}

function viaCli(htmlPath, pdfPath, executablePath, env, home) {
  const r = spawnSync(
    executablePath,
    [
      "--headless",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      ...CONTAINER_ARGS,
      "--no-first-run",
      "--no-pdf-header-footer",
      `--user-data-dir=${path.join(home, "profile")}`,
      `--print-to-pdf=${pdfPath}`,
      pathToFileURL(htmlPath).href,
    ],
    { env, encoding: "utf8", timeout: 40000 },
  );
  if (fs.existsSync(pdfPath) && fs.statSync(pdfPath).size > 0) return;
  const why = r.error
    ? String(r.error)
    : `exit code ${r.status}${r.signal ? `, signal ${r.signal}` : ""}`;
  const err = (r.stderr || "").trim().split("\n").slice(-12).join("\n");
  throw new Error(`chromium --print-to-pdf failed (${why})${err ? `:\n${err}` : ""}`);
}

(async () => {
  const [htmlPath, pdfPath] = process.argv.slice(2);
  if (!htmlPath || !pdfPath) {
    console.error("usage: html_to_pdf.cjs <input.html> <output.pdf>");
    process.exit(2);
  }
  const configured = process.env.RS_CHROMIUM_PATH;
  const executablePath = configured && fs.existsSync(configured) ? configured : undefined;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "rs-chromium-"));
  const env = chromiumEnv(home);
  try {
    try {
      await viaPlaywright(htmlPath, pdfPath, executablePath, env);
      return;
    } catch (e) {
      const first = condense(e && e.message ? e.message : e);
      try {
        viaCli(htmlPath, pdfPath, executablePath || chromium.executablePath(), env, home);
        console.error(`playwright launch failed, printed with chromium directly:\n${first}`);
      } catch (e2) {
        throw new Error(
          `playwright: ${first}\n${e2 && e2.message ? e2.message : String(e2)}`,
        );
      }
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e && e.message ? e.message : String(e));
  process.exit(1);
});
