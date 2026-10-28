// Render an HTML file to PDF using the pre-installed Playwright + Chromium.
// Usage: node html_to_pdf.cjs <input.html> <output.pdf>
// RS_CHROMIUM_PATH points at a system Chromium (the images set it); without it,
// Playwright's own downloaded browser is used.
const { chromium } = require("playwright");
const fs = require("fs");

(async () => {
  const [htmlPath, pdfPath] = process.argv.slice(2);
  if (!htmlPath || !pdfPath) {
    console.error("usage: html_to_pdf.cjs <input.html> <output.pdf>");
    process.exit(2);
  }
  const html = fs.readFileSync(htmlPath, "utf8");
  const executablePath = process.env.RS_CHROMIUM_PATH;
  const browser = await chromium.launch(
    executablePath && fs.existsSync(executablePath) ? { executablePath } : {},
  );
  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: "networkidle" });
    await page.pdf({ path: pdfPath, format: "A4", printBackground: true });
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e && e.stack ? e.stack : String(e));
  process.exit(1);
});
