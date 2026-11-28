// The web application, used the way a person uses it: a real browser, the
// real pages, the real API and database behind them.
//
//   node .github/smoke-web/check_web.cjs <base url> <admin email> <admin password>
//
// The unit tests of the web app run against a stubbed API, and the API's
// tests never open a page; this is the one place the two meet. It signs in as
// the seeded administrator and then:
//
//   - opens every page of the menu and of the Admin area, and fails on a page
//     that does not come up, an uncaught error in a page's script, or an
//     answer of 500 or more from the API;
//   - adds an organization through its dialog and finds it in the list;
//   - opens Admin → System check and reads what it says of the database;
//   - reloads (the session holds), signs out, and is asked to sign in again.
//
// Exits non-zero on the first thing that fails, and leaves a picture of the
// page as it stood (check_web-failure.png) beside where it was run.
"use strict";
const { chromium } = require("playwright");

const [base, email, password] = process.argv.slice(2);
if (!base || !email || !password) {
  console.error("usage: check_web.cjs <base url> <admin email> <admin password>");
  process.exit(2);
}

const PAGES = [
  ["/", "Home"],
  ["/approvals", "Approvals"],
  ["/projects", "Projects"],
  ["/targets", "Targets"],
  ["/scans", "Scans"],
  ["/findings", "Findings"],
  ["/reports", "Reports"],
  ["/admin", "Admin overview"],
  ["/admin/organizations", "Organizations"],
  ["/admin/users", "Users"],
  ["/admin/sign-in", "Sign-in"],
  ["/admin/audit", "Audit log"],
  ["/admin/scan-configuration", "Scan configuration"],
  ["/admin/ai", "AI agents"],
  ["/admin/notifications", "Notifications"],
  ["/admin/licensing", "Licensing"],
  ["/admin/system-check", "System check"],
  ["/about", "About"],
  ["/account/tokens", "API tokens"],
  ["/account/second-factor", "Second factor"],
];

(async () => {
  const browser = await chromium.launch({
    ...(process.env.RS_CHROMIUM_PATH ? { executablePath: process.env.RS_CHROMIUM_PATH } : {}),
    args: ["--no-sandbox"],
  });
  const context = await browser.newContext({ viewport: { width: 1360, height: 900 } });
  const page = await context.newPage();
  const thrown = [];
  const failed = [];
  let where = "start";
  page.on("pageerror", (e) => thrown.push(`${where}: ${e.message}`));
  page.on("response", (r) => {
    const url = r.url();
    if (url.includes("/api/") && r.status() >= 500) failed.push(`${where}: ${r.status()} ${r.request().method()} ${url}`);
  });

  const fail = async (why) => {
    console.error(`FAILED at ${where}: ${why}`);
    await page.screenshot({ path: "check_web-failure.png" }).catch(() => {});
    await browser.close();
    process.exit(1);
  };
  // Some pages ask the API again every few seconds (a running scan, the
  // queue), so the network is never idle: a page is given a moment for its
  // first answers instead.
  const settle = async () => {
    await page.waitForLoadState("load", { timeout: 20000 }).catch(() => {});
    await page.waitForTimeout(900);
    if (thrown.length) await fail(`a script threw: ${thrown[0]}`);
    if (failed.length) await fail(`the API failed: ${failed[0]}`);
  };

  try {
    // Signed out, every address leads to the sign-in page.
    where = "sign in";
    await page.goto(`${base}/projects`);
    await page.getByRole("heading", { name: "Sign in to RiftScope" }).waitFor({ timeout: 30000 });
    await page.getByLabel("Work email").fill(email);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    // …and back to the page that asked for it.
    await page.waitForURL(`${base}/projects`, { timeout: 30000 });
    await settle();
    console.log("signed in, and returned to the page that asked");

    for (const [path, name] of PAGES) {
      where = `${name} (${path})`;
      await page.goto(`${base}${path}`);
      await page.locator("h1").first().waitFor({ timeout: 30000 });
      await settle();
      const title = (await page.locator("h1").first().innerText()).trim();
      if (/not found|something went wrong/i.test(title)) await fail(`the page says "${title}"`);
      console.log(`  ${path.padEnd(28)} ${title}`);
    }

    where = "add an organization";
    const org = `Smoke test ${Date.now()}`;
    await page.goto(`${base}/admin/organizations`);
    await page.getByRole("button", { name: "Add organization" }).first().click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name").fill(org);
    await dialog.getByRole("button", { name: "Add organization" }).click();
    await page.getByText(org).first().waitFor({ timeout: 15000 });
    await settle();
    console.log(`added an organization, and it is in the list: ${org}`);

    where = "system check";
    await page.goto(`${base}/admin/system-check`);
    const summary = page.getByText(/^\d+ checks/);
    await summary.waitFor({ timeout: 90000 });
    await settle();
    console.log(`system check: ${(await summary.innerText()).replace(/\s+/g, " ")}`);
    const database = page.getByRole("listitem").filter({ hasText: "Database" });
    const said = (await database.innerText()).replace(/\s+/g, " ");
    if (!/\bOK\b/.test(said)) await fail(`the database is not well: ${said}`);

    where = "the session";
    await page.reload();
    await page.getByRole("heading", { name: "System check" }).waitFor({ timeout: 30000 });
    await settle();
    const cookies = await context.cookies();
    const session = cookies.find((c) => c.httpOnly);
    if (!session) await fail("no HttpOnly session cookie was set");
    console.log(`the session holds across a reload (cookie ${session.name}: HttpOnly, SameSite=${session.sameSite})`);

    where = "sign out";
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").getByRole("combobox").fill("Sign out");
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { name: "Sign in to RiftScope" }).waitFor({ timeout: 30000 });
    // Signed out, the API answers 401: that is no failure of the API.
    await page.goto(`${base}/findings`);
    await page.getByRole("heading", { name: "Sign in to RiftScope" }).waitFor({ timeout: 30000 });
    console.log("signed out, and asked to sign in again");
  } catch (e) {
    await fail(e.message.split("\n")[0]);
  }
  await browser.close();
  console.log("OK");
})();
