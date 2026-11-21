// The browser of a rendering crawl. Started by app/scanning/render.py, which
// is the only thing that talks to it:
//
//   node render_page.cjs <config.json>
//
// It keeps one Chromium open, and for each page it is asked to render it says
// what the rendered page links to and which requests the page's own scripts
// made. Lines of JSON on stdin and stdout; nothing else is written to stdout.
//
//   in:   {"cmd":"render","url":"…"}   {"cmd":"quit"}
//         {"cmd":"confirm","url":"…","token":123456}
//         {"answer":<id>,"allow":true,"url":"…","headers":{…}}   or  {"answer":<id>,"allow":false}
//   out:  {"ready":true}   {"fatal":"…"}
//         {"ask":<id>,"method":"GET","url":"…","type":"fetch","nav":false}
//         {"done":<id>,"status":200,"ms":12}   or  {"done":<id>,"status":null,"error":"…"}
//         {"result":{…}}   (for "confirm": {"result":{"ran":true|false,…}})
//
// "confirm" loads one address and says whether a script in it ran: the scan
// put a value in a parameter that, if the page writes it back unencoded,
// sets window.__rsx to the token. Only the document and its own scripts are
// fetched for it, and far fewer of them.
//
// The page decides nothing about what is sent, and neither does Chromium.
//
// Chromium has no way out: the only proxy it is given (config.deadProxy)
// accepts a connection and closes it. What it asks for on its own — a
// favicon, a WebSocket, a prefetch, whatever a later version thinks of —
// ends there, and is counted.
//
// Every request a page makes is intercepted here. One to another origin, one
// that is not GET/HEAD/OPTIONS, an image, a font, a stylesheet or a media
// file is dropped. For each of the others this asks ("ask") and goes on only
// on a yes — the answer comes from the scan's own client, with its kill
// switch, excluded paths, egress policy, request budget and rate. The request
// is then made from *this* process, through the scope proxy (config.proxy),
// one hop at a time — a redirect is asked about like any other request — and
// the answer is handed to the page. Service workers are blocked, since they
// would answer requests without the interception seeing them.
const { chromium, request: apiRequest } = require("playwright");
const fs = require("fs");
const readline = require("readline");

const config = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const ORIGIN = new URL(config.origin).origin;
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const NOT_FETCHED = new Set(["image", "media", "font", "stylesheet"]);
const MAX_HOPS = 5;
// Not passed on from the page's request: they are this connection's own.
const NOT_FORWARDED = new Set(["host", "connection", "content-length", "proxy-connection"]);

const out = (message) => process.stdout.write(JSON.stringify(message) + "\n");

let nextId = 0;
const waiting = new Map(); // id -> resolve
function ask(question) {
  const id = ++nextId;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    out({ ask: id, ...question });
  }).then((answer) => ({ id, ...answer }));
}

function mergeCookies(own, given) {
  // The page's own cookies, with the scan's session over them.
  const jar = new Map();
  for (const source of [own, given]) {
    for (const part of String(source || "").split(";")) {
      const at = part.indexOf("=");
      if (at > 0) jar.set(part.slice(0, at).trim(), part.slice(at + 1).trim());
    }
  }
  return [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
}

let tally = null; // the page being rendered: what it asked for
let api = null; // what sends the admitted requests, through the scope proxy

async function serve(route) {
  const request = route.request();
  const method = request.method();
  const type = request.resourceType();
  const nav = request.isNavigationRequest();
  let url = request.url();
  const page = tally;
  if (page === null) return route.abort("blockedbyclient");
  let origin = "";
  try {
    origin = new URL(url).origin;
  } catch {
    return route.abort("blockedbyclient");
  }
  if (!/^https?:/.test(url)) return route.abort("blockedbyclient"); // data:, blob: never get here
  if (origin !== ORIGIN) {
    page.offOrigin += 1;
    if (type === "script") page.offOriginScripts += 1;
    return route.abort("blockedbyclient");
  }
  if (!SAFE.has(method)) {
    if (page.writes.length < 50) page.writes.push({ method, url });
    page.writesTotal += 1;
    return route.abort("blockedbyclient");
  }
  if (NOT_FETCHED.has(type)) return route.abort("blockedbyclient");
  if (page.only && !page.only.has(type)) return route.abort("blockedbyclient");
  const ownHeaders = await request.allHeaders().catch(() => request.headers());
  for (let hop = 0; hop <= MAX_HOPS; hop += 1) {
    if (page.asked >= page.cap) {
      page.overCap += 1;
      return route.abort("blockedbyclient");
    }
    page.asked += 1;
    const answer = await ask({ method, url, type, nav });
    if (!answer.allow) {
      page.refused += 1;
      return route.abort("blockedbyclient");
    }
    const headers = {};
    for (const [name, value] of Object.entries(ownHeaders)) {
      if (!name.startsWith(":") && !NOT_FORWARDED.has(name.toLowerCase())) headers[name] = value;
    }
    for (const [name, value] of Object.entries(answer.headers || {})) {
      const lower = name.toLowerCase();
      if (lower === "cookie") headers.cookie = mergeCookies(ownHeaders.cookie, value);
      else headers[lower] = value;
    }
    const started = Date.now();
    let response;
    try {
      response = await api.fetch(answer.url || url, {
        method,
        headers,
        maxRedirects: 0,
        timeout: config.requestTimeoutMs,
      });
    } catch (error) {
      out({ done: answer.id, status: null, error: String(error.message || error).split("\n")[0] });
      return route.abort("failed").catch(() => {});
    }
    const status = response.status();
    out({ done: answer.id, status, ms: Date.now() - started });
    if (page.requests.length < 400) page.requests.push({ method, url, type, status });
    const location = response.headers()["location"];
    if (status >= 300 && status < 400 && location) {
      let next = null;
      try {
        next = new URL(location, url).href;
      } catch {
        next = null;
      }
      if (next !== null) {
        if (page.redirects.length < 50) page.redirects.push(next);
        if (nav) {
          // A document's redirect: the browser goes there itself, as a new
          // navigation — which is intercepted and asked about like this one.
          const target = JSON.stringify(next).replace(/</g, "\\u003c");
          return route.fulfill({
            status: 200,
            contentType: "text/html; charset=utf-8",
            body: `<!doctype html><script>location.replace(${target})</script>`,
          });
        }
        if (new URL(next).origin !== ORIGIN) {
          page.offOrigin += 1;
          return route.abort("blockedbyclient");
        }
        url = next;
        continue;
      }
    }
    return route.fulfill({ response }).catch(() => {});
  }
  return route.abort("blockedbyclient");
}

// What the document shows, read in the page.
function collect() {
  const absolute = (value) => {
    try {
      return new URL(value, document.baseURI).href;
    } catch {
      return null;
    }
  };
  const links = new Set();
  const add = (selector, attribute) => {
    for (const element of document.querySelectorAll(selector)) {
      if (links.size >= 3000) return;
      const href = absolute(element.getAttribute(attribute));
      if (href) links.add(href);
    }
  };
  add("a[href], area[href]", "href");
  add('link[rel~="next"][href], link[rel~="prev"][href]', "href");
  add("iframe[src], frame[src]", "src");
  add("[data-href]", "data-href");
  add("[data-url]", "data-url");
  add("[routerlink]", "routerlink");
  const forms = [];
  for (const form of document.querySelectorAll("form")) {
    if (forms.length >= 100) break;
    const fields = [];
    for (const element of form.querySelectorAll("[name]")) {
      const name = element.getAttribute("name");
      if (name && fields.length < 50 && !fields.includes(name)) fields.push(name);
    }
    forms.push({
      method: (form.getAttribute("method") || "get").toUpperCase(),
      action: absolute(form.getAttribute("action") || document.baseURI),
      fields,
    });
  }
  // Every control a visitor types into or chooses from, in a form or not,
  // with what the page asks of it — the scan's input inventory
  // (app/scanning/inputs.py). Read, never typed into.
  const text = (value, cap = 120) => String(value || "").replace(/\s+/g, " ").trim().slice(0, cap);
  const labelOf = (element) => {
    if (element.getAttribute("aria-label")) return text(element.getAttribute("aria-label"));
    const by = (element.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean);
    const named = text(by.map((id) => (document.getElementById(id) || {}).textContent || "").join(" "));
    if (named) return named;
    if (element.labels && element.labels.length) return text(element.labels[0].textContent);
    return text(element.getAttribute("title"));
  };
  const length = (value) => (typeof value === "number" && value >= 0 ? value : null);
  const controls = [];
  for (const element of document.querySelectorAll("input, textarea, select")) {
    if (controls.length >= 300) break;
    const tag = element.tagName.toLowerCase();
    const kind = tag === "input" ? (element.getAttribute("type") || "text").toLowerCase() : tag;
    if (["submit", "button", "reset", "image"].includes(kind)) continue;
    const form = element.form;
    let visible = kind !== "hidden";
    if (visible) {
      const style = window.getComputedStyle(element);
      visible = style.display !== "none" && style.visibility !== "hidden" && element.getClientRects().length > 0;
    }
    controls.push({
      tag,
      kind: kind.slice(0, 30),
      name: text(element.getAttribute("name"), 100),
      id: text(element.id, 100),
      label: labelOf(element),
      placeholder: text(element.getAttribute("placeholder")),
      required: element.required === true,
      pattern: text(element.getAttribute("pattern"), 200),
      minlength: length(element.minLength),
      maxlength: length(element.maxLength),
      min: text(element.getAttribute("min"), 40),
      max: text(element.getAttribute("max"), 40),
      step: text(element.getAttribute("step"), 40),
      readonly: element.readOnly === true,
      disabled: element.disabled === true,
      visible,
      autocomplete: text(element.getAttribute("autocomplete"), 60),
      inputmode: text(element.getAttribute("inputmode"), 30),
      options: tag === "select" ? [...element.options].slice(0, 20).map((option) => text(option.value, 100)) : [],
      form: form
        ? {
            method: (form.getAttribute("method") || "get").toUpperCase(),
            action: absolute(form.getAttribute("action") || document.baseURI),
            // A form that names no address is sent, if a script lets it, to
            // the page itself; one handled by a script may never be.
            has_action: form.hasAttribute("action"),
          }
        : null,
    });
  }
  return { links: [...links], forms, controls, title: document.title.slice(0, 200) };
}

async function settle(page, ms) {
  await page.waitForLoadState("networkidle", { timeout: ms }).catch(() => {});
}

function freshTally(cap, only) {
  return {
    asked: 0, refused: 0, offOrigin: 0, offOriginScripts: 0, overCap: 0,
    writes: [], writesTotal: 0, requests: [], redirects: [], cap, only,
  };
}

// Load one address and say whether the script the scan put in it ran.
async function confirm(context, url, token) {
  tally = freshTally(config.maxConfirmRequests, new Set(["document", "script"]));
  const page = tally;
  const result = { url, ran: false, status: null, error: "" };
  const tab = await context.newPage();
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    // An event handler (onerror, onfocus) fires a moment after the load.
    await tab.waitForTimeout(config.confirmWaitMs);
    result.ran = await tab.evaluate((wanted) => window.__rsx === wanted, token);
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.requests.length, refused: page.refused };
}

async function render(context, url) {
  tally = freshTally(config.maxRequestsPerPage, null);
  const page = tally;
  const result = {
    url, final_url: url, status: null, links: [], forms: [], controls: [], routes: 0, error: "",
  };
  const tab = await context.newPage();
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const links = new Set();
    const forms = new Map();
    const controls = new Map();
    const merge = (found) => {
      for (const link of found.links) if (links.size < 3000) links.add(link);
      for (const form of found.forms) {
        forms.set(`${form.method} ${form.action} ${form.fields.join(",")}`, form);
      }
      for (const control of found.controls || []) {
        const where = control.form ? `${control.form.method} ${control.form.action}` : "";
        const key = `${where} ${control.tag} ${control.kind} ${control.name} ${control.id}`;
        if (!controls.has(key) && controls.size < 300) controls.set(key, control);
      }
    };
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    result.final_url = tab.url();
    merge(await tab.evaluate(collect));
    // Routes kept in the fragment (#/users): the document stays, the view
    // changes, and what each view asks the server for is what a crawl that
    // only reads addresses never sees.
    const here = tab.url().split("#")[0];
    const routes = [...links]
      .filter((link) => link.split("#")[0] === here && /#[!/]/.test(link))
      .map((link) => link.slice(link.indexOf("#")));
    for (const route of [...new Set(routes)].slice(0, config.maxHashRoutes)) {
      if (page.asked >= page.cap) break;
      await tab.evaluate((hash) => { location.hash = hash; }, route).catch(() => {});
      await tab.waitForTimeout(150);
      await settle(tab, config.routeSettleMs);
      if (tab.url().split("#")[0] !== here) break; // the view navigated away
      merge(await tab.evaluate(collect).catch(() => ({ links: [], forms: [], controls: [] })));
      result.routes += 1;
    }
    result.links = [...links];
    result.forms = [...forms.values()];
    result.controls = [...controls.values()];
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return {
    ...result,
    requests: page.requests,
    redirects: page.redirects,
    writes: page.writes,
    writes_total: page.writesTotal,
    off_origin: page.offOrigin,
    off_origin_scripts: page.offOriginScripts,
    refused: page.refused,
    over_cap: page.overCap,
  };
}

(async () => {
  let browser;
  try {
    browser = await chromium.launch({
      ...(config.chromiumPath ? { executablePath: config.chromiumPath } : {}),
      chromiumSandbox: !config.noSandbox,
      args: [
        "--no-zygote", "--disable-gpu", "--disable-background-networking",
        "--disable-component-update", "--disable-sync", "--disable-default-apps",
        "--disable-domain-reliability", "--no-first-run", "--no-pings",
        "--disable-features=OptimizationHints,MediaRouter,Translate,InterestFeedContentSuggestions",
      ],
      // Everything Chromium asks for itself, loopback included, goes to a
      // proxy that carries nothing.
      proxy: { server: config.deadProxy, bypass: "<-loopback>" },
    });
  } catch (error) {
    const lines = String(error.message || error).split("\n").map((line) => line.trim());
    const told = lines.filter((line) => /\]\[err\]|sandbox|process did exit|Executable/i.test(line));
    out({ fatal: (told.length ? told.slice(-6) : lines.slice(0, 2)).join(" | ").slice(0, 900) });
    process.exit(2);
  }
  const context = await browser.newContext({
    userAgent: config.userAgent,
    ignoreHTTPSErrors: !!config.ignoreHTTPSErrors,
    serviceWorkers: "block",
    acceptDownloads: false,
    permissions: [],
  });
  api = await apiRequest.newContext({
    proxy: { server: config.proxy, bypass: "<-loopback>" },
    ignoreHTTPSErrors: !!config.ignoreHTTPSErrors,
    userAgent: config.userAgent,
  });
  if (config.cookies && config.cookies.length) {
    // The session's cookies, for the page's own scripts to see where they may.
    await context
      .addCookies(config.cookies.map((cookie) => ({ ...cookie, url: ORIGIN })))
      .catch(() => {});
  }
  await context.route("**/*", (route) => serve(route).catch(() => route.abort().catch(() => {})));
  context.on("page", (opened) => {
    // A window the page opened: not somewhere the crawl goes.
    if (opened.opener && opened.opener()) opened.opener().then((o) => o && opened.close().catch(() => {}));
  });

  let busy = Promise.resolve();
  const lines = readline.createInterface({ input: process.stdin });
  const finish = async () => {
    await api.dispose().catch(() => {});
    await browser.close().catch(() => {});
    process.exit(0);
  };
  lines.on("line", (line) => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (message.answer !== undefined) {
      const resolve = waiting.get(message.answer);
      waiting.delete(message.answer);
      if (resolve) resolve(message);
    } else if (message.cmd === "render") {
      busy = busy.then(async () => out({ result: await render(context, message.url) }));
    } else if (message.cmd === "confirm") {
      busy = busy.then(async () =>
        out({ result: await confirm(context, message.url, message.token) }),
      );
    } else if (message.cmd === "quit") {
      // Whatever still waits for an answer is refused, so the page can end.
      for (const resolve of waiting.values()) resolve({ allow: false });
      waiting.clear();
      busy.then(finish);
    }
  });
  lines.on("close", finish);
  out({ ready: true });
})();
