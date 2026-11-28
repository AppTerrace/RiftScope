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
//         {"cmd":"framed","url":"…"}
//         {"cmd":"capture","url":"…","fields":["…"],"values":{"…":"…"},"submit":true}
//         {"cmd":"probe","url":"…","fields":["…"],"values":{"…":"…"},"cases":[{"name":"…","value":"…"}]}
//         {"cmd":"login","url":"…","username":"…","password":"…","code":"…","hosts":["…"],"steps":[…]}
//         {"answer":<id>,"allow":true,"url":"…","headers":{…}}   or  {"answer":<id>,"allow":false}
//         {"answer":<id>,"code":"…"}   (to {"ask":<id>,"need":"code"}; "" = none came)
//         {"certificate":{"certificate":"…","key":"…","passphrase":"…"}}   (first line, when
//           config.expectCertificate: the client certificate the target is shown)
//   out:  {"ready":true}   {"fatal":"…"}
//         {"ask":<id>,"method":"GET","url":"…","type":"fetch","nav":false}
//         {"ask":<id>,"need":"code","at":"…"}   (a login whose code a person types)
//         {"done":<id>,"status":200,"ms":12}   or  {"done":<id>,"status":null,"error":"…"}
//         {"result":{…}}   (for "confirm": {"result":{"ran":true|false,…}})
//
// "confirm" loads one address and says whether a script in it ran: the scan
// put a value in a parameter that, if the page writes it back unencoded,
// sets window.__rsx to the token. Only the document and its own scripts are
// fetched for it, and far fewer of them.
//
// "capture" is for a form its page's script sends. It loads the page, finds
// the form that holds the named fields, types the given values into it, and
// — with "submit" — submits it. The first request the page then makes that
// would change something (not GET, HEAD or OPTIONS) is handed back as it
// stands: method, address, headers, body. It is not sent — nothing that is
// not a GET ever is, from here — and neither is anything after it. The scan
// sends it itself, through its own client, where its rules for
// state-changing requests are (app/scanning/script_forms.py). Without
// "submit" only the form is read, as it stands with its values.
//
// "probe" asks a page what its own script says about a value. It loads the
// page, fills the form with the given values, and then — one case at a time
// — types the case's value into its field and has the form submitted with
// every way out closed: while a form is being submitted here, each request
// the page makes is stopped (a GET as well), and the browser's own sending
// of the form is cancelled. So nothing a probe submits is sent anywhere.
// What is read is whether the page *would* have sent it: a page that sends
// the form with the given values and does not with the case's value refuses
// that value, and what it shows beside the field is its reason.
//
// "login" signs in as a person would: it opens the login page, types the
// user name, the password and — where a page asks — a one-time code, each
// into the field made for it, and presses Enter; or, given recorded steps,
// repeats those. It is the one command for which a request that is not a
// GET is sent: signing in is what the scan is authorized to do before it
// tests anything (app/scanning/auth.py). Every such request is still asked
// of the scan first, one at a time, and may go only to the target itself
// or to a sign-in host the login's settings name (single sign-on). What
// comes back is the session — the cookies the target set, and the
// Authorization header its pages then send — never a page. A login whose
// code a person types ("ask_code") asks for it when a page shows a field
// for a code, waits for the answer, and types it; it is kept nowhere here.
//
// A target that takes no connection without a client certificate is shown
// one by what sends the admitted requests (the certificate is given to
// nothing else, and to no other origin). It arrives on standard input,
// before anything else, so that its key is in no file.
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

// What the session's sign-in left in the storage of the target's own pages
// ({ local: [[key, value], …], session: […] }): from the configuration, and
// from a "storage" message after a new sign-in. A page of the target's
// origin is given each entry it does not hold itself, before its own scripts
// run — an application that keeps its token there then starts signed in.
const pairs = (list) =>
  (Array.isArray(list) ? list : [])
    .filter((pair) => Array.isArray(pair) && typeof pair[0] === "string" && typeof pair[1] === "string")
    .map((pair) => [pair[0], pair[1]]);
const storageOf = (given) => ({ local: pairs((given || {}).local), session: pairs((given || {}).session) });
let stored = storageOf(config.storage);
// After a new sign-in: what the earlier one left is the browser's still (a
// page's local storage outlives its tab), so the first tab opened then is
// given the new entries over the old, and loses those the new sign-in did
// not leave.
let renewed = null; // { local: [key…], session: [key…] } to take away, or null

// (Runs in the page.) Never for another origin's frame; and, but for the
// first page after a new sign-in, never over what the page holds already —
// an application that renewed its token keeps the one it has.
function SEEDING(given) {
  if (location.origin !== given.origin) return;
  for (const [kind, name] of [["local", "localStorage"], ["session", "sessionStorage"]]) {
    try {
      const store = window[name];
      for (const key of (given.gone || {})[kind] || []) store.removeItem(key);
      for (const [key, value] of given[kind] || []) {
        if (given.gone || store.getItem(key) === null) store.setItem(key, value);
      }
    } catch {
      // A page that may not use storage has none to be given.
    }
  }
}

// A tab for a page of the crawl or of a test: with the session's storage.
// (The tab a login is made in is opened without: a sign-in starts from nothing.)
async function openTab(context) {
  const tab = await context.newPage();
  const gone = renewed;
  renewed = null;
  if (gone || stored.local.length || stored.session.length) {
    await tab.addInitScript(SEEDING, { origin: ORIGIN, local: stored.local, session: stored.session, gone });
  }
  return tab;
}

// What the page a login ended on keeps in its storage — only where that page
// is the target's own origin, and within the limits. ``left`` counts what was
// over them; ``indexed`` the IndexedDB databases the page has, which are not
// read.
async function readStorage(tab) {
  const nothing = { local: [], session: [], left: 0, indexed: 0, elsewhere: false };
  let origin = "";
  try {
    origin = new URL(tab.url()).origin;
  } catch {
    return nothing;
  }
  if (origin !== ORIGIN) return { ...nothing, elsewhere: true };
  const limits = {
    entries: config.maxStorageEntries || 40,
    value: config.maxStorageValue || 16384,
    total: config.maxStorageTotal || 131072,
  };
  return tab
    .evaluate(async (limits) => {
      const out = { local: [], session: [], left: 0, indexed: 0, elsewhere: false };
      let total = 0;
      let kept = 0;
      for (const [kind, name] of [["local", "localStorage"], ["session", "sessionStorage"]]) {
        let store;
        try {
          store = window[name];
        } catch {
          continue;
        }
        for (let i = 0; i < store.length; i++) {
          const key = store.key(i);
          const value = key === null ? null : store.getItem(key);
          if (key === null || value === null) continue;
          const size = key.length + value.length;
          if (kept >= limits.entries || key.length > 256 || value.length > limits.value || total + size > limits.total) {
            out.left++;
            continue;
          }
          kept++;
          total += size;
          out[kind].push([key, value]);
        }
      }
      try {
        if (window.indexedDB && indexedDB.databases) out.indexed = (await indexedDB.databases()).length;
      } catch {
        // Not every page may ask.
      }
      return out;
    }, limits)
    .catch(() => nothing);
}

let tally = null; // the page being rendered: what it asked for
let api = null; // what sends the admitted requests, through the scope proxy

// One request of a page that is signing in, or of a page of a recorded flow
// that is being walked. Asked of the scan like every other; unlike every
// other it may be a POST. A login's may also go to a sign-in host; a flow's
// goes to the target's own origin only, and is kept for the flow's chain.
async function serveLogin(route, page) {
  const request = route.request();
  let method = request.method();
  const type = request.resourceType();
  const nav = request.isNavigationRequest();
  let url = request.url();
  let body = request.postDataBuffer();
  const allowed = (address) => {
    try {
      const parts = new URL(address);
      return parts.origin === ORIGIN || (!!page.login && page.login.hosts.has(parts.hostname.toLowerCase()));
    } catch {
      return false;
    }
  };
  if (!/^https?:/.test(url) || NOT_FETCHED.has(type)) return route.abort("blockedbyclient");
  if (!allowed(url)) {
    let host = "";
    try {
      host = new URL(url).hostname;
    } catch {
      host = "";
    }
    // Named for whoever sets the login up: a sign-in host that is missing
    // from its settings shows here.
    if (page.login && host && (nav || type === "fetch" || type === "xhr") && page.login.refused.length < 20) {
      if (!page.login.refused.includes(host)) page.login.refused.push(host);
    }
    page.offOrigin += 1;
    return route.abort("blockedbyclient");
  }
  const ownHeaders = await request.allHeaders().catch(() => request.headers());
  if (page.login && ownHeaders.authorization && new URL(url).origin === ORIGIN) {
    // What the target's own pages send once signed in: the session of an
    // application that keeps its token in the page, not in a cookie.
    page.login.authorization = ownHeaders.authorization;
  }
  for (let hop = 0; hop <= MAX_HOPS; hop += 1) {
    if (page.asked >= page.cap) {
      page.overCap += 1;
      return route.abort("blockedbyclient");
    }
    page.asked += 1;
    const answer = await ask({ method, url, type, nav, ...(page.flow ? { flow: true } : { login: true }) });
    if (!answer.allow) {
      page.refused += 1;
      return route.abort("blockedbyclient");
    }
    const headers = {};
    for (const [name, value] of Object.entries(ownHeaders)) {
      if (!name.startsWith(":") && !NOT_FORWARDED.has(name.toLowerCase())) headers[name] = value;
    }
    for (const [name, value] of Object.entries(answer.headers || {})) headers[name.toLowerCase()] = value;
    if (SAFE.has(method)) delete headers["content-type"];
    const started = Date.now();
    let response;
    try {
      response = await api.fetch(answer.url || url, {
        method,
        headers,
        data: SAFE.has(method) || body === null ? undefined : body,
        maxRedirects: 0,
        timeout: config.requestTimeoutMs,
      });
    } catch (error) {
      out({ done: answer.id, status: null, error: String(error.message || error).split("\n")[0] });
      return route.abort("failed").catch(() => {});
    }
    const status = response.status();
    out({ done: answer.id, status, ms: Date.now() - started });
    const cookies = response
      .headersArray()
      .filter((header) => header.name.toLowerCase() === "set-cookie")
      .map((header) => header.value);
    const location = response.headers()["location"];
    if (page.flow && (nav || type === "fetch" || type === "xhr" || type === "document") && page.flow.seen.length < 200) {
      // What the flow's chain is made from: the request as it was sent, and
      // how it was answered — read here, cut to size, and handed over.
      const sent = SAFE.has(method) || body === null ? null : body;
      const entry = {
        method,
        url,
        type,
        content_type: ownHeaders["content-type"] || "",
        headers: Object.fromEntries(
          Object.entries(ownHeaders).filter(([name]) => /csrf|xsrf/i.test(name)).slice(0, 4),
        ),
        body: sent === null ? "" : sent.subarray(0, config.maxFlowBody).toString("utf8"),
        body_cut: sent !== null && sent.length > config.maxFlowBody,
        status,
        answer_type: response.headers()["content-type"] || "",
        location: location || "",
        answer: "",
      };
      if (!(status >= 300 && status < 400)) {
        const bytes = await response.body().catch(() => Buffer.alloc(0));
        entry.answer = bytes.subarray(0, config.maxFlowAnswer).toString("utf8");
      }
      page.flow.seen.push(entry);
    }
    if (status >= 300 && status < 400 && location) {
      let next = null;
      try {
        next = new URL(location, url).href;
      } catch {
        next = null;
      }
      if (next !== null) {
        if (nav) {
          // A document's redirect: the browser goes there itself — with the
          // cookies this answer set, which a sign-in sets exactly here.
          const target = JSON.stringify(next).replace(/</g, "\\u003c");
          return route.fulfill({
            status: 200,
            headers: {
              "content-type": "text/html; charset=utf-8",
              ...(cookies.length ? { "set-cookie": cookies.join("\n") } : {}),
            },
            body: `<!doctype html><script>location.replace(${target})</script>`,
          });
        }
        if (!allowed(next)) {
          page.offOrigin += 1;
          return route.abort("blockedbyclient");
        }
        url = next;
        if (status !== 307 && status !== 308) {
          method = "GET";
          body = null;
        }
        continue;
      }
    }
    return route.fulfill({ response }).catch(() => {});
  }
  return route.abort("blockedbyclient");
}

// A POST a page's own script sends the GraphQL endpoint while the page is
// drawn for a value a mutation stored (shown(), below). It is asked of the
// scan with its body, and the scan admits a document that holds queries and
// nothing else (transport.py, admit_query): a mutation is refused there, as
// every other write of a page is here. A redirect of it is not followed.
async function serveQuery(route, page) {
  const request = route.request();
  const url = request.url();
  const type = request.resourceType();
  const body = request.postData();
  const refuse = () => {
    if (page.writes.length < 50) page.writes.push({ method: "POST", url });
    page.writesTotal += 1;
    return route.abort("blockedbyclient");
  };
  if (typeof body !== "string" || body.length > 100000) return refuse();
  if (page.asked >= page.cap) {
    page.overCap += 1;
    return route.abort("blockedbyclient");
  }
  page.asked += 1;
  const answer = await ask({ method: "POST", url, type, nav: false, query: true, body });
  if (!answer.allow) {
    page.refused += 1;
    return refuse();
  }
  const ownHeaders = await request.allHeaders().catch(() => request.headers());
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
      method: "POST",
      headers,
      data: body,
      maxRedirects: 0,
      timeout: config.requestTimeoutMs,
    });
  } catch (error) {
    out({ done: answer.id, status: null, error: String(error.message || error).split("\n")[0] });
    return route.abort("failed").catch(() => {});
  }
  const status = response.status();
  out({ done: answer.id, status, ms: Date.now() - started });
  if (page.requests.length < 400) page.requests.push({ method: "POST", url, type, status });
  if (status >= 300 && status < 400) return route.abort("blockedbyclient");
  return route.fulfill({ response }).catch(() => {});
}

async function serve(route) {
  const request = route.request();
  const method = request.method();
  const type = request.resourceType();
  const nav = request.isNavigationRequest();
  let url = request.url();
  const page = tally;
  if (page === null) return route.abort("blockedbyclient");
  if (page.login || page.flow) return serveLogin(route, page);
  let origin = "";
  try {
    origin = new URL(url).origin;
  } catch {
    return route.abort("blockedbyclient");
  }
  if (!/^https?:/.test(url)) return route.abort("blockedbyclient"); // data:, blob: never get here
  if (page.pressing) {
    // A form is being submitted to see what its page does: whatever the
    // page asks for now is its answer, and none of it is sent.
    page.attempts += 1;
    return route.abort("blockedbyclient");
  }
  if (origin !== ORIGIN) {
    page.offOrigin += 1;
    if (type === "script") page.offOriginScripts += 1;
    return route.abort("blockedbyclient");
  }
  if (page.capturing && nav && page.captured === null && page.navigated === null && SAFE.has(method)) {
    // The submitted form is being sent by the browser itself, by GET: no
    // script's doing. Said, and stopped — the scan sends its forms itself.
    page.navigated = url;
    return route.abort("blockedbyclient");
  }
  if (page.queries && method === "POST" && new URL(url).pathname === page.queries) {
    return serveQuery(route, page);
  }
  if (!SAFE.has(method)) {
    if (page.writes.length < 50) {
      // Refused, like every request that is not a GET. What it would have
      // sent is handed to the scan with it, where it is a JSON document, a
      // form or an XML document: its fields — or the document as a whole —
      // are places a value can be put in. The scan keeps it in memory for
      // this run and stores none of it.
      const kept = { method, url };
      const sent = request.postData();
      const kind = String(request.headers()["content-type"] || "").split(";")[0].trim().toLowerCase();
      if (
        typeof sent === "string" && sent.length > 1 && sent.length <= 20000 &&
        (kind === "application/json" || kind === "application/x-www-form-urlencoded" ||
          /^(application|text)\/([\w.+-]*\+)?xml$/.test(kind))
      ) {
        kept.body = sent;
        kept.ctype = kind;
      }
      page.writes.push(kept);
    }
    page.writesTotal += 1;
    if (page.capturing && page.captured === null) {
      // The request a submitted form's script made: kept as it stands, and
      // stopped here like every other one that is not a GET.
      const headers = await request.allHeaders().catch(() => request.headers());
      const body = request.postData();
      // A body that is not text as it stands — a file among a form's parts —
      // is read as the bytes it is, each kept as one character: the scan
      // reads its shape (script_forms.py), and a file it made itself is text.
      const raw = typeof body === "string" ? null : request.postDataBuffer();
      page.captured = {
        method,
        url,
        headers,
        body: typeof body === "string" ? body.slice(0, 200000) : raw ? raw.subarray(0, 200000).toString("latin1") : "",
        nav,
      };
    }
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
  // A router's own attribute names a view. Where the application keeps its
  // views in the fragment — its anchors say so, by pointing at "#/…" — the
  // view named is a route of this document, not a path of the server: read
  // as a path it would be fetched, answered with the same shell, and the
  // view itself never opened.
  const inFragment =
    /^#[!/]/.test(location.hash) || document.querySelector('a[href^="#/"], a[href^="#!/"]') !== null;
  for (const element of document.querySelectorAll("[routerlink]")) {
    if (links.size >= 3000) break;
    const named = element.getAttribute("routerlink") || "";
    const href =
      inFragment && named.startsWith("/")
        ? document.baseURI.split("#")[0] + "#" + named
        : absolute(named);
    if (href) links.add(href);
  }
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
  // Whether a script listens for a form being submitted: on the form, or on
  // anything around it (a framework listens at the root of its page). What
  // was listened for is kept by the script every page starts with
  // (LISTENING, below).
  const up = Object.getOwnPropertyDescriptor(Node.prototype, "parentNode").get;
  const heard = (form) => {
    if (form.hasAttribute("onsubmit")) return true;
    const listened = window.__rsSubmit;
    if (!listened) return false;
    for (let node = form; node; node = up.call(node)) {
      if (listened.has(node)) return true;
    }
    return listened.has(window);
  };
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
  const handles = window.__rsHandles || null;
  for (const element of document.querySelectorAll("input, textarea, select")) {
    if (controls.length >= 300) break;
    const tag = element.tagName.toLowerCase();
    const kind = tag === "input" ? (element.getAttribute("type") || "text").toLowerCase() : tag;
    if (["submit", "button", "reset", "image"].includes(kind)) continue;
    const form = element.form;
    // A control in no form, beside a button: what a single-page application
    // has in place of one. The box that holds them is read as a form its
    // page's script sends (HANDLES, below).
    const group = !form && handles ? handles.group(element) : null;
    const holder = form || group;
    let visible = kind !== "hidden";
    if (visible) {
      const style = window.getComputedStyle(element);
      visible = style.display !== "none" && style.visibility !== "hidden" && element.getClientRects().length > 0;
    }
    controls.push({
      tag,
      kind: kind.slice(0, 30),
      name: text(element.getAttribute("name"), 100),
      // How the browser finds a control again that has no name: its id, its
      // label, its placeholder, or its place among its form's controls.
      handle:
        !element.getAttribute("name") && holder && handles ? String(handles.of(element, holder)).slice(0, 100) : "",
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
            // Whether a script of the page listens for it being submitted.
            handled: heard(form),
          }
        : group
          ? {
              // No form at all: a script sends what is typed, when the
              // button beside the controls is pressed.
              method: "GET",
              action: absolute(document.baseURI),
              has_action: false,
              handled: true,
              group: true,
            }
          : null,
    });
  }
  return { links: [...links], forms, controls, title: document.title.slice(0, 200) };
}

// Run in every page before its own scripts: remembers what is listened to
// for a form being submitted, so that a form its page's script handles can
// be told from one the browser sends (collect(), above). It changes nothing
// a page does.
function LISTENING() {
  const add = EventTarget.prototype.addEventListener;
  const listened = new WeakSet();
  Object.defineProperty(window, "__rsSubmit", { value: listened, enumerable: false });
  EventTarget.prototype.addEventListener = function (type, ...rest) {
    if (type === "submit") {
      try {
        listened.add(this);
      } catch {
        // not something that can be remembered: nothing is lost but the note
      }
    }
    return add.call(this, type, ...rest);
  };
}

// Run in every page before its own scripts: how a control is found again,
// and what stands in for a form where a page has none. It changes nothing a
// page does.
//
// A field of a single-page application often has no name: its script reads
// it by reference and builds a request of its own. Such a control is known
// by a handle the browser can give — "#id" where it has an id of its own,
// "@label:…" by its aria-label, "@placeholder:…" by its placeholder (each
// where no other control of the form says the same), "@nth:3" by its place
// among the form's controls. A control with a name is known by its name.
//
// And where the controls are in no form at all, the box that holds them and
// a button is read as one (group): it is "submitted" by pressing that button
// — never one named for undoing or removing something.
function HANDLES() {
  const CONTROLS = "input, textarea, select";
  const BUTTONS = new Set(["submit", "button", "reset", "image"]);
  const DESTROYS =
    /\b(delete|remove|log\s?out|sign\s?out|cancel|reset|clear|close|back|deactivate|unsubscribe|destroy|erase|purge|revoke|hapus|batal|keluar)\b/i;
  const SENDS =
    /\b(submit|save|send|register|sign\s?up|create|update|add|apply|continue|next|ok|confirm|post|go|search|simpan|kirim|daftar|lanjut)\b/i;
  const kindOf = (element) =>
    element.tagName === "INPUT" ? (element.getAttribute("type") || "text").toLowerCase() : element.tagName.toLowerCase();
  const said = (value) => String(value || "").replace(/\s+/g, " ").trim().slice(0, 80);
  // The controls of a form, or of a box read as one: in the page's order.
  const controls = (holder) =>
    [...holder.querySelectorAll(CONTROLS)].filter(
      (element) => !BUTTONS.has(kindOf(element)) && (holder.tagName === "FORM" || !element.form),
    );
  const of = (element, holder) => {
    const list = controls(holder);
    const id = element.id || "";
    if (/^[A-Za-z][\w\-:.]{0,79}$/.test(id) && document.querySelectorAll("#" + CSS.escape(id)).length === 1) {
      return "#" + id;
    }
    for (const [prefix, attribute] of [["@label:", "aria-label"], ["@placeholder:", "placeholder"]]) {
      const text = said(element.getAttribute(attribute));
      if (text && list.filter((other) => said(other.getAttribute(attribute)) === text).length === 1) {
        return prefix + text;
      }
    }
    const at = list.indexOf(element);
    return at >= 0 && at < 999 ? "@nth:" + (at + 1) : "";
  };
  const find = (holder, key) => {
    const wanted = String(key);
    const list = controls(holder);
    const named = list.find((element) => element.getAttribute("name") === wanted);
    if (named) return named;
    const nameless = list.filter((element) => !element.getAttribute("name"));
    if (wanted.startsWith("#")) return nameless.find((element) => element.id === wanted.slice(1)) || null;
    for (const [prefix, attribute] of [["@label:", "aria-label"], ["@placeholder:", "placeholder"]]) {
      if (wanted.startsWith(prefix)) {
        const text = wanted.slice(prefix.length);
        return nameless.find((element) => said(element.getAttribute(attribute)) === text) || null;
      }
    }
    if (wanted.startsWith("@nth:")) {
      const at = Number(wanted.slice(5));
      const element = Number.isInteger(at) ? list[at - 1] : null;
      return element && !element.getAttribute("name") ? element : null;
    }
    return null;
  };
  // The button a box of controls is sent with: one that says it submits,
  // else one whose words say so, else the last — and never one named for
  // undoing or removing something.
  const submitter = (holder) => {
    const eligible = [...holder.querySelectorAll("button, input[type=submit]")].filter((button) => {
      if (button.closest("form")) return false;
      if ((button.getAttribute("type") || "").toLowerCase() === "reset") return false;
      const words = `${button.textContent || ""} ${button.getAttribute("aria-label") || ""} ${button.getAttribute("title") || ""} ${button.value || ""}`;
      return !DESTROYS.test(words.slice(0, 200));
    });
    const worded = (button) =>
      SENDS.test(`${button.textContent || ""} ${button.getAttribute("aria-label") || ""} ${button.value || ""}`.slice(0, 200));
    return (
      eligible.find((button) => (button.getAttribute("type") || "").toLowerCase() === "submit") ||
      eligible.find(worded) ||
      eligible[eligible.length - 1] ||
      null
    );
  };
  // The box a control in no form belongs to: the nearest one around it that
  // also holds such a button, where it holds no more than a form's worth of
  // controls.
  const group = (element) => {
    if (element.form) return null;
    let node = element.parentElement;
    for (let depth = 0; node && node !== document.documentElement && depth < 10; depth += 1) {
      if (node.tagName !== "FORM" && submitter(node)) return controls(node).length <= 30 ? node : null;
      node = node.parentElement;
    }
    return null;
  };
  // Have a form, or a box read as one, submitted as its page would have it.
  const submit = (holder) => {
    if (holder.tagName === "FORM") {
      if (typeof holder.requestSubmit === "function") holder.requestSubmit();
      else holder.submit();
      return true;
    }
    const button = submitter(holder);
    if (!button || button.disabled) return false;
    button.click();
    return true;
  };
  Object.defineProperty(window, "__rsHandles", {
    value: { controls, of, find, submitter, group, submit },
    enumerable: false,
  });
}

async function settle(page, ms) {
  await page.waitForLoadState("networkidle", { timeout: ms }).catch(() => {});
}

function freshTally(cap, only) {
  return {
    asked: 0, refused: 0, offOrigin: 0, offOriginScripts: 0, overCap: 0,
    writes: [], writesTotal: 0, requests: [], redirects: [], cap, only,
    capturing: false, captured: null, navigated: null, pressing: false, attempts: 0,
    login: null, flow: null, queries: "",
  };
}

// In the page: the form that holds the most of the named fields, marked so
// that it can be found again. How many of them it holds.
// A field is named by its name or, where it has none, by its handle
// (HANDLES); and a box of controls with a button, in no form, counts as one.
function markForm(names) {
  const handles = window.__rsHandles;
  const holders = [...document.querySelectorAll("form")];
  if (handles) {
    for (const element of document.querySelectorAll("input, textarea, select")) {
      const group = holders.length < 200 ? handles.group(element) : null;
      if (group && !holders.includes(group)) holders.push(group);
    }
  }
  let best = null;
  let most = 0;
  for (const holder of holders) {
    let held = 0;
    for (const name of names) {
      const found = handles
        ? handles.find(holder, name)
        : holder.querySelector(`[name="${CSS.escape(name)}"]`);
      if (found) held += 1;
    }
    if (held > most) {
      best = holder;
      most = held;
    }
  }
  if (best) best.setAttribute("data-rs-form", "1");
  return most;
}

// In the page: the marked form written out with the values it holds now — a
// value typed into a field is in the field, not in the markup — and what
// each named control would send.
// A control without a name is written out under its handle: the scan knows a
// field by what it is called, and that is what this one is called. (In the
// copy only. The page's own control is left as it is.) A box of controls
// that is no form is written out as one.
function readForm() {
  const form = document.querySelector('[data-rs-form="1"]');
  if (!form) return null;
  const handles = window.__rsHandles;
  const own = handles ? new Set(handles.controls(form)) : null;
  const copy = form.cloneNode(true);
  const selector = "input, textarea, select";
  const live = form.querySelectorAll(selector);
  const written = copy.querySelectorAll(selector);
  const typed = {};
  const files = [];
  live.forEach((element, index) => {
    const twin = written[index];
    if (!twin) return;
    const tag = element.tagName;
    const kind = (element.getAttribute("type") || "").toLowerCase();
    let name = element.getAttribute("name") || "";
    if (!name && own && own.has(element)) {
      name = String(handles.of(element, form)).slice(0, 100);
      if (name) twin.setAttribute("name", name);
    }
    if (kind === "file" && name && files.length < 10) files.push(name);
    if (tag === "TEXTAREA") {
      twin.textContent = element.value;
    } else if (tag === "SELECT") {
      [...twin.options].forEach((option, at) => {
        if (element.options[at] && element.options[at].selected) option.setAttribute("selected", "");
        else option.removeAttribute("selected");
      });
    } else if (kind === "checkbox" || kind === "radio") {
      if (element.checked) twin.setAttribute("checked", "");
      else twin.removeAttribute("checked");
      if (name && element.checked && !element.disabled) typed[name] = element.value || "on";
      return;
    } else if (kind !== "file" && kind !== "password") {
      twin.setAttribute("value", element.value);
    }
    if (name && !element.disabled && kind !== "file" && kind !== "password") typed[name] = element.value;
  });
  copy.removeAttribute("data-rs-form");
  for (const marked of copy.querySelectorAll("[data-rs-field]")) marked.removeAttribute("data-rs-field");
  if (form.tagName === "FORM") return { html: copy.outerHTML.slice(0, 300000), typed, files };
  // No form: its controls, as one. (A form the box also holds is another's.)
  for (const inner of copy.querySelectorAll("form")) inner.remove();
  return { html: `<form>${copy.innerHTML}</form>`.slice(0, 300000), typed, files };
}

// The control of the marked form that is called ``name`` — by its name, or
// by its handle where it has none — marked in turn, so that the driver can
// act on it. Whether there is one.
function markField(form, name) {
  for (const marked of document.querySelectorAll("[data-rs-field]")) marked.removeAttribute("data-rs-field");
  const handles = window.__rsHandles;
  const field = handles ? handles.find(form, name) : form.querySelector(`[name="${CSS.escape(name)}"]`);
  if (!field) return false;
  field.setAttribute("data-rs-field", "1");
  return true;
}

// Type a value into the named control of a form, as a visitor would (the
// page's scripts see it typed). Whether that could be done.
async function typeInto(form, name, value) {
  try {
    if (!(await form.evaluate(markField, String(name), { timeout: 2000 }))) return false;
  } catch {
    return false;
  }
  const control = form.locator('[data-rs-field="1"]').first();
  try {
    const tag = await control.evaluate((element) => element.tagName, null, { timeout: 2000 });
    if (tag === "SELECT") await control.selectOption(String(value), { timeout: 2000 });
    else await control.fill(String(value), { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

// In the page: what the marked form shows about one of its fields — whether
// the browser holds it valid, and what the page says beside it.
function readField(name) {
  const form = document.querySelector('[data-rs-form="1"]');
  const handles = window.__rsHandles;
  const field =
    form && (handles ? handles.find(form, name) : form.querySelector(`[name="${CSS.escape(name)}"]`));
  if (!field) return null;
  const texts = [];
  const add = (node) => {
    if (!node || node === field || node.offsetParent === null) return;
    const text = (node.innerText || "").trim().replace(/\s+/g, " ");
    if (text) texts.push(text.slice(0, 200));
  };
  for (const attribute of ["aria-errormessage", "aria-describedby"]) {
    for (const id of (field.getAttribute(attribute) || "").split(/\s+/)) {
      if (id) add(document.getElementById(id));
    }
  }
  // What is beside the field: the largest box around it that holds no
  // other control.
  const controls = "input:not([type=hidden]), textarea, select";
  let box = field.parentElement;
  while (
    box && box !== form && box.parentElement && box.parentElement !== form &&
    box.parentElement.querySelectorAll(controls).length <= 1
  ) {
    box = box.parentElement;
  }
  const said = '[role="alert"], [aria-live], [class*="error" i], [class*="invalid" i], [class*="danger" i]';
  if (box && box !== form) box.querySelectorAll(said).forEach(add);
  form.querySelectorAll('[role="alert"]').forEach(add);
  // The button it is sent with: a form's own, or — for a box of controls
  // that is no form — the one that would be pressed.
  const pressed = form.tagName !== "FORM" && handles ? handles.submitter(form) : null;
  const buttons =
    form.tagName === "FORM"
      ? [...form.querySelectorAll('button:not([type="button"]), input[type="submit"]')]
      : pressed
        ? [pressed]
        : [];
  return {
    valid: field.validity ? field.validity.valid : true,
    message: String(field.validationMessage || "").slice(0, 200),
    ariaInvalid: field.getAttribute("aria-invalid") === "true",
    texts: [...new Set(texts)].slice(0, 8),
    disabled: buttons.length > 0 && buttons.every((button) => button.disabled),
  };
}

// Have the marked form submitted with every way out closed, and say whether
// its page would have sent it: a request it made (stopped in serve()), or
// the browser's own sending of the form (cancelled in the page).
async function press(tab, form, page, waitMs) {
  page.attempts = 0;
  page.pressing = true;
  try {
    await form
      .evaluate((element) => {
        window.__rsNative = 0;
        if (!window.__rsHeld) {
          window.__rsHeld = true;
          // After the page's own handlers: what they did not stop, the
          // browser would now send. It does not.
          window.addEventListener("submit", (event) => {
            if (!event.defaultPrevented) {
              window.__rsNative += 1;
              event.preventDefault();
            }
          });
        }
        if (window.__rsHandles) window.__rsHandles.submit(element);
        else if (typeof element.requestSubmit === "function") element.requestSubmit();
      })
      .catch(() => {});
    const until = Date.now() + waitMs;
    let native = 0;
    while (Date.now() < until) {
      native = await tab.evaluate(() => window.__rsNative || 0).catch(() => 0);
      if (page.attempts > 0 || native > 0) break;
      await tab.waitForTimeout(40);
    }
    return page.attempts > 0 || native > 0;
  } finally {
    page.pressing = false;
  }
}

// What the page newly says about a field: its reason for refusing a value.
function saysNow(before, after) {
  if (!after) return "";
  if (!after.valid && after.message && (!before || before.valid)) return after.message;
  const had = new Set(before ? before.texts : []);
  const fresh = after.texts.find((text) => !had.has(text));
  if (fresh) return fresh;
  if (after.ariaInvalid && !(before && before.ariaInvalid)) return "the page marks the field invalid";
  if (after.disabled && !(before && before.disabled)) return "the page disables the form's button";
  return "";
}

// Load a page, fill one of its forms, and say for each case — a field and a
// value — whether the page refuses that value there. Nothing is sent.
// ── A picture of what the browser shows ─────────────────────────────────────

// Runs in the page: blank what a picture must not show. Every password field,
// and every piece of text or field value that holds one of the scan's secrets.
function blankSecrets(secrets) {
  const blank = "\u2588".repeat(8);
  for (const field of document.querySelectorAll("input[type=password]")) field.value = "";
  if (!secrets.length) return;
  const clean = (text) => {
    let out = text;
    for (const secret of secrets) out = out.split(secret).join(blank);
    return out;
  };
  for (const field of document.querySelectorAll("input, textarea")) {
    if (typeof field.value === "string" && field.value !== clean(field.value)) {
      field.value = clean(field.value);
    }
  }
  const walker = document.createTreeWalker(document.body || document, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const cleaned = clean(node.nodeValue || "");
    if (cleaned !== node.nodeValue) node.nodeValue = cleaned;
  }
}

// A JPEG of the tab as it stands, base64 — "" where the project keeps no
// screenshots, where none could be taken, or where it would be too large.
// Nothing is asked of the target for it.
async function shot(tab) {
  if (!config.screenshots) return "";
  try {
    await tab.evaluate(blankSecrets, config.mask || []);
    for (const quality of [55, 30]) {
      const picture = await tab.screenshot({ type: "jpeg", quality, timeout: 5000 });
      if (picture.length <= config.maxScreenshotBytes) return picture.toString("base64");
    }
  } catch {
    // A page that cannot be pictured costs the picture, nothing else.
  }
  return "";
}

async function probe(context, url, wanted) {
  tally = freshTally(config.maxRequestsPerPage, null);
  const page = tally;
  const result = { url, status: null, error: "", found: 0, sends: false, verdicts: [] };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    const names = (wanted.fields || []).map(String).slice(0, 60);
    result.found = await tab.evaluate(markForm, names);
    if (!result.found) return result;
    const form = tab.locator('[data-rs-form="1"]');
    const valid = Object.entries(wanted.values || {});
    const fill = async () => {
      for (const [name, value] of valid) await typeInto(form, name, value);
    };
    await fill();
    // With the values it was given, does the page send the form at all?
    result.sends = await press(tab, form, page, config.probeWaitMs);
    const started = Date.now();
    let shots = 0;
    for (const item of (wanted.cases || []).slice(0, config.maxProbeCases)) {
      if (Date.now() - started > config.probeBudgetMs) break;
      const name = String(item.name);
      const verdict = { name, value: String(item.value), refused: false, says: "", typed: false };
      await fill();
      // A page that does not send its form shows what it says of the values
      // it holds only when asked: asked with the valid ones, to compare.
      if (!result.sends) await press(tab, form, page, config.probeWaitMs);
      const before = await tab.evaluate(readField, name).catch(() => null);
      verdict.typed = before !== null && (await typeInto(form, name, verdict.value));
      if (!verdict.typed) {
        result.verdicts.push(verdict);
        continue;
      }
      await form.evaluate(() => document.activeElement && document.activeElement.blur()).catch(() => {});
      const sent = await press(tab, form, page, config.probeWaitMs);
      const after = await tab.evaluate(readField, name).catch(() => null);
      verdict.says = saysNow(before, after);
      if (result.sends) {
        verdict.refused = !sent;
        if (!sent) {
          // Refused — or is the page past sending anything? With the given
          // values again it must send, or nothing was learned.
          await fill();
          if (!(await press(tab, form, page, config.probeWaitMs))) {
            verdict.refused = false;
            result.error = "the page stopped sending its form";
            result.verdicts.push(verdict);
            break;
          }
        } else {
          verdict.says = "";
        }
      } else {
        // A form the page does not send from here: only what it shows.
        verdict.refused = verdict.says !== "";
      }
      // The page as it stands, refusing the value: a few a form at most.
      if (verdict.refused && shots < 3) {
        verdict.shot = await shot(tab);
        if (verdict.shot) shots += 1;
      }
      result.verdicts.push(verdict);
    }
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.requests.length, refused: page.refused, writes_total: page.writesTotal };
}

// ── Signing in ──────────────────────────────────────────────────────────────

const USER_FIELD = [
  'input[autocomplete="username"]', 'input[type="email"]', 'input[name*="user" i]',
  'input[name*="email" i]', 'input[name*="login" i]', 'input[id*="user" i]', 'input[id*="email" i]',
  'input[id*="login" i]', 'input[type="text"]', "input:not([type])",
].join(", ");
const CODE_FIELD = [
  'input[autocomplete="one-time-code"]', 'input[name*="otp" i]', 'input[name*="totp" i]',
  'input[name*="code" i]', 'input[id*="otp" i]', 'input[id*="code" i]', 'input[inputmode="numeric"]',
].join(", ");
const KEYS = new Set(["Enter", "Tab", "Escape", "ArrowDown", "ArrowUp", "Space", " "]);
const NO_CODE = "the sign-in asked for a code, and none was entered";
// How often a person is asked for a code at one sign-in (a code computed
// from a secret is typed once): a mistyped code does not cost the scan.
const PERSON_CODE_TRIES = 3;

// The code a page of the login asks for: the one the scan computed, else —
// for a login whose code a person types — whatever the scan answers when
// asked, which it does once a person has typed one ("" when nobody did).
// "again": the page shows the field again after a code was typed.
async function codeFor(wanted, at, again = false) {
  if (wanted.code) return String(wanted.code);
  if (!wanted.ask_code) return "";
  const answer = await ask({ need: "code", at, ...(again ? { again: true } : {}) });
  return String(answer.code || "");
}

async function firstVisible(tab, selector) {
  const found = tab.locator(selector);
  const count = Math.min(await found.count().catch(() => 0), 12);
  for (let index = 0; index < count; index += 1) {
    const one = found.nth(index);
    if (await one.isVisible().catch(() => false) && await one.isEditable().catch(() => false)) return one;
  }
  return null;
}

// Where the tab is, without what its address may carry (a code, a token).
function place(tab) {
  try {
    const parts = new URL(tab.url());
    return parts.origin + parts.pathname;
  } catch {
    return "";
  }
}

// Send the form a field is in, as a person does: by its own button where it
// has one, by Enter where it has none.
async function submitted(tab, field) {
  const buttons = field
    .locator("xpath=ancestor::form[1]")
    .locator('button[type="submit"], input[type="submit"], button:not([type])');
  let pressed = false;
  const count = Math.min(await buttons.count().catch(() => 0), 6);
  for (let index = 0; index < count && !pressed; index += 1) {
    const button = buttons.nth(index);
    if (await button.isVisible().catch(() => false) && await button.isEnabled().catch(() => false)) {
      pressed = await button.click({ timeout: 5000 }).then(() => true).catch(() => false);
    }
  }
  if (!pressed) await field.press("Enter").catch(() => {});
  await tab.waitForLoadState("load", { timeout: config.pageTimeoutMs }).catch(() => {});
  await settle(tab, config.settleMs);
  await tab.waitForTimeout(300);
}

// A login page that offers more than one way in — single sign-on beside a
// password, say — may show its password form only once that way is chosen,
// as a tab or a button. What names a way in by a password or an e-mail is
// such a choice; one that names single sign-on, a provider, signing up or a
// forgotten password is not, and is never clicked.
const WAY_IN = /credential|password|passwort|contrase|kata\s*sandi|e-?mail|user\s*name|username|nama\s+pengguna|local\s+(?:account|login|sign)/i;
const NOT_A_WAY_IN = /\bsso\b|single\s*sign|google|microsoft|azure|okta|github|gitlab|apple|facebook|linkedin|saml|oauth|openid|passkey|magic\s*link|sign\s*up|register|create|daftar|forgot|lupa|reset/i;
const CHOICE = '[role="tab"], [role="button"], button[type="button"], button:not([type]), a[href^="#"], a:not([href])';

// Choose the way in by a password where the page shows such a choice and no
// password field: click it, once. True when one was chosen.
async function choseWayIn(tab, result) {
  const choices = tab.locator(CHOICE);
  const count = Math.min(await choices.count().catch(() => 0), 40);
  for (let index = 0; index < count; index += 1) {
    const one = choices.nth(index);
    if (!(await one.isVisible().catch(() => false))) continue;
    const label = (
      (await one.innerText({ timeout: 1000 }).catch(() => "")) ||
      (await one.getAttribute("aria-label").catch(() => "")) || ""
    ).replace(/\s+/g, " ").trim();
    if (!label || label.length > 40 || !WAY_IN.test(label) || NOT_A_WAY_IN.test(label)) continue;
    // A button with no type sends the form it is in: that is not a choice.
    const sends = await one
      .evaluate((element) => element.tagName === "BUTTON" && !element.getAttribute("type") && !!element.closest("form"))
      .catch(() => true);
    if (sends) continue;
    const at = place(tab);
    if (!(await one.click({ timeout: 5000 }).then(() => true).catch(() => false))) continue;
    await settle(tab, config.settleMs);
    await tab.waitForTimeout(300);
    result.steps.push({ did: `chose "${label}" to show the sign-in form`, at });
    return true;
  }
  return false;
}

// Sign in by what the pages show: a user name, a password, a one-time code —
// together or a page each, in whatever order they are asked for.
async function signInByLooking(tab, wanted, result) {
  // code: how many codes were typed, and where the last one was.
  const done = { user: false, password: false, code: 0, codeAt: "" };
  const codes = wanted.ask_code && !wanted.code ? PERSON_CODE_TRIES : 1;
  let chose = false;
  for (let pageNumber = 0; pageNumber < 5 + codes; pageNumber += 1) {
    const password = done.password ? null : await firstVisible(tab, 'input[type="password"]');
    const user = done.user ? null : await firstVisible(tab, USER_FIELD);
    const asksCode = !!(wanted.code || wanted.ask_code);
    const at = place(tab);
    // A code is typed once — and, for a code a person types, again where the
    // same page shows its field again: that one was not taken. A field on a
    // page the sign-in has moved on to is not the code's.
    const mayType = done.code === 0 || (done.code < codes && at === done.codeAt);
    if (!mayType && codes > 1 && at === done.codeAt && (await firstVisible(tab, CODE_FIELD))) {
      // Asked again after the last code a person may type: each was turned down.
      result.error = `the code was not accepted: the page asked for it again after each of the ${codes} codes that were typed`;
      return;
    }
    const code = !mayType || !asksCode ? null : await firstVisible(tab, CODE_FIELD);
    if (!password && !user && !code && !done.user && !chose) {
      // Nothing to type into yet: the page may want its way in chosen first.
      chose = true;
      if (await choseWayIn(tab, result)) continue;
      break;
    }
    if (password) {
      const did = [];
      if (user) {
        await user.fill(String(wanted.username || "")).catch(() => {});
        done.user = true;
        did.push("user name");
      }
      await password.fill(String(wanted.password || "")).catch(() => {});
      done.password = true;
      did.push("password");
      if (code && code !== password) {
        const value = await codeFor(wanted, at);
        if (!value) {
          result.error = NO_CODE;
          return;
        }
        await code.fill(value).catch(() => {});
        done.code += 1;
        done.codeAt = at;
        did.push("one-time code");
      }
      result.steps.push({ did: `typed the ${did.join(", ")} and sent the form`, at });
      await submitted(tab, password);
    } else if (code) {
      const value = await codeFor(wanted, at, done.code > 0);
      if (!value) {
        result.error = NO_CODE;
        return;
      }
      await code.fill(value).catch(() => {});
      done.code += 1;
      done.codeAt = at;
      result.steps.push({ did: "typed the one-time code and sent the form", at });
      await submitted(tab, code);
    } else if (user && !done.password) {
      await user.fill(String(wanted.username || "")).catch(() => {});
      done.user = true;
      result.steps.push({ did: "typed the user name and sent the form", at });
      await submitted(tab, user);
    } else {
      break;
    }
  }
  if (!done.password) result.error = "no password field was shown";
}

// Sign in by repeating recorded steps (a Chrome DevTools Recorder export,
// checked and reduced when it was imported: app/scanning/login_steps.py).
async function signInByRecording(tab, wanted, result) {
  await repeat(tab, wanted, result, 60);
}

// Repeat recorded steps: a login's, or a flow's.
async function repeat(tab, wanted, result, most) {
  const typed = { "{{username}}": wanted.username, "{{password}}": wanted.password, "{{otp}}": wanted.code };
  for (const step of (wanted.steps || []).slice(0, most)) {
    const said = { did: String(step.type), at: place(tab), ok: true };
    const target = step.selector ? tab.locator(String(step.selector)).first() : null;
    try {
      if (step.type === "navigate") {
        await tab.goto(String(step.url), { waitUntil: "load", timeout: config.pageTimeoutMs });
      } else if (step.type === "click" && target) {
        await target.click({ timeout: 8000 });
      } else if (step.type === "change" && target) {
        const value = String(step.value ?? "");
        if (value === "{{otp}}" && !typed[value] && wanted.ask_code) {
          // A recorded login whose code a person types: asked for here,
          // where the recording typed one.
          typed[value] = await codeFor(wanted, said.at);
          if (!typed[value]) throw new Error(NO_CODE);
        }
        await target.fill(Object.hasOwn(typed, value) ? String(typed[value] || "") : value, { timeout: 8000 });
      } else if ((step.type === "keyDown" || step.type === "keyUp") && KEYS.has(String(step.key))) {
        if (step.type === "keyDown") await tab.keyboard.down(String(step.key));
        else await tab.keyboard.up(String(step.key));
      } else if (step.type === "waitForElement" && target) {
        await target.waitFor({ state: "visible", timeout: 10000 });
      } else {
        said.ok = false;
        said.error = "not a step this browser repeats";
      }
    } catch (error) {
      said.ok = false;
      said.error = String(error.message || error).split("\n")[0].slice(0, 200);
    }
    result.steps.push(said);
    if (!said.ok) {
      result.error = `step ${result.steps.length} (${said.did}) could not be repeated`;
      break;
    }
    await tab.waitForLoadState("load", { timeout: config.pageTimeoutMs }).catch(() => {});
    await tab.waitForTimeout(150);
  }
  await settle(tab, config.settleMs);
}

async function login(context, wanted) {
  tally = freshTally(config.maxRequestsPerPage * 4, null);
  const page = tally;
  page.login = {
    hosts: new Set((wanted.hosts || []).map((host) => String(host).toLowerCase())),
    authorization: "",
    refused: [],
  };
  const result = {
    error: "", steps: [], cookies: [], authorization: "", ended_at: "", refused_hosts: [],
    storage: { local: [], session: [], left: 0, indexed: 0, elsewhere: false },
  };
  // A sign-in starts from nothing: no session of an earlier one.
  await context.clearCookies().catch(() => {});
  const tab = await context.newPage();
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(String(wanted.url), { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    if (Array.isArray(wanted.steps) && wanted.steps.length) await signInByRecording(tab, wanted, result);
    else await signInByLooking(tab, wanted, result);
    if (wanted.check_url && !result.error) {
      // The page only a signed-in visitor is shown: opening it makes the
      // application send what it sends when signed in.
      await tab.goto(String(wanted.check_url), { waitUntil: "load", timeout: config.pageTimeoutMs }).catch(() => {});
      await settle(tab, config.settleMs);
    }
    result.ended_at = place(tab);
    const host = new URL(ORIGIN).hostname;
    const mine = (cookie) => {
      const domain = String(cookie.domain || "").replace(/^\./, "").toLowerCase();
      return domain === host || host.endsWith("." + domain);
    };
    const jar = new Map();
    const held = [...(await api.storageState()).cookies, ...(await context.cookies())];
    for (const cookie of held) {
      if (mine(cookie)) jar.set(cookie.name, { name: cookie.name, value: cookie.value, sameSite: cookie.sameSite || "" });
    }
    result.cookies = [...jar.values()].slice(0, 60);
    result.authorization = page.login.authorization;
    // …and what the page keeps in its storage, where it is the target's own.
    result.storage = await readStorage(tab);
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    result.refused_hosts = page.login.refused;
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.asked, refused: page.refused, off_origin: page.offOrigin };
}

// Walk a recorded flow once, signed in, and hand back every request its
// pages made on the way — sent for the scan, each asked of it first — with
// how each was answered. Only for a scan that may send what a flow sends:
// the scan's client says so, request by request.
async function walk(context, wanted) {
  tally = freshTally(config.maxFlowRequests, null);
  const page = tally;
  page.flow = { seen: [] };
  const result = { error: "", steps: [], seen: [], ended_at: "", shows: "" };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.accept().catch(() => {}));
  try {
    await repeat(tab, wanted, result, 80);
    await settle(tab, config.settleMs);
    result.ended_at = place(tab);
    // What the last page says, for whoever says what success looks like.
    result.shows = String(await tab.innerText("body").catch(() => "")).replace(/\s+/g, " ").trim().slice(0, 600);
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  result.seen = page.flow.seen;
  return { ...result, requests: page.asked, refused: page.refused, off_origin: page.offOrigin, over_cap: page.overCap };
}

// Load a page, fill one of its forms, and hand back the request its script
// makes when it is submitted. That request is stopped in serve().
async function capture(context, url, wanted) {
  tally = freshTally(config.maxRequestsPerPage, null);
  const page = tally;
  const result = {
    url, status: null, error: "", found: 0, html: "", typed: {}, request: null, not_typed: [],
    files: [], files_given: [],
  };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    const names = (wanted.fields || []).map(String).slice(0, 60);
    result.found = await tab.evaluate(markForm, names);
    if (!result.found) return result;
    const form = tab.locator('[data-rs-form="1"]');
    for (const [name, value] of Object.entries(wanted.values || {})) {
      // Hidden, disabled, read-only, or a kind that cannot be typed into:
      // left as the page has it.
      if (!(await typeInto(form, name, value)) && result.not_typed.length < 60) {
        result.not_typed.push(name);
      }
    }
    if (wanted.file && typeof wanted.file.text === "string") {
      // A form that sends a file: one of the scan's own small files is
      // chosen in its file field, as a visitor chooses one. It goes nowhere
      // from here — the request that would carry it is stopped like any
      // other — and the scan sends its own files itself.
      const picker = form.locator('input[type="file"]').first();
      result.file_field = await picker.getAttribute("name", { timeout: 2000 }).catch(() => null);
      result.file_set = await picker
        .setInputFiles(
          {
            name: String(wanted.file.name || "rs.txt").slice(0, 120),
            mimeType: String(wanted.file.mime || "text/plain").slice(0, 120),
            buffer: Buffer.from(wanted.file.text.slice(0, 4000), "utf8"),
          },
          { timeout: 3000 },
        )
        .then(() => true)
        .catch(() => false);
    }
    // A file its field is handed: a small one the scan made, so that the
    // request an upload's script makes can be read. It goes nowhere — that
    // request is stopped like every other that is not a GET.
    for (const [name, file] of Object.entries(wanted.files || {}).slice(0, 4)) {
      const given = file && typeof file === "object" ? file : {};
      const content = Buffer.from(String(given.content || ""), "utf8").subarray(0, 4096);
      let chosen = false;
      try {
        if (await form.evaluate(markField, String(name), { timeout: 2000 })) {
          await form.locator('[data-rs-field="1"]').first().setInputFiles(
            {
              name: String(given.name || "riftscope.txt").slice(0, 80),
              mimeType: String(given.type || "text/plain").slice(0, 80),
              buffer: content,
            },
            { timeout: 2000 },
          );
          chosen = true;
        }
      } catch {
        chosen = false;
      }
      if (chosen) result.files_given.push(name);
      else if (result.not_typed.length < 60) result.not_typed.push(name);
    }
    const read = await tab.evaluate(readForm);
    if (read) {
      result.html = read.html;
      result.typed = read.typed;
      result.files = read.files;
    }
    if (wanted.submit) {
      page.capturing = true;
      await form
        .evaluate((element) => {
          if (window.__rsHandles) window.__rsHandles.submit(element);
          else if (typeof element.requestSubmit === "function") element.requestSubmit();
          else element.submit();
        })
        .catch(() => {});
      const until = Date.now() + config.captureWaitMs;
      while (page.captured === null && page.navigated === null && Date.now() < until) {
        await tab.waitForTimeout(50);
      }
      result.request = page.captured;
      result.navigated = page.navigated;
    }
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.requests.length, refused: page.refused, writes_total: page.writesTotal };
}

// Load one address and say whether the script the scan put in it ran.
// ``view``: the address is a view of an application drawn in the browser
// (#/search?q=…). Such a view is drawn from what the application's own API
// answers, so its scripts' reads are let through as well — more of them,
// and given time to come back.
// ``holds``: names the scan put in the address as properties for the
// prototype of every object (__proto__[name]=1). Which of them the prototype
// has once the page's scripts have run is said beside ``ran``.
async function confirm(context, url, token, view = false, holds = null) {
  tally = view
    ? freshTally(config.maxViewConfirmRequests || config.maxConfirmRequests, null)
    : freshTally(config.maxConfirmRequests, new Set(["document", "script"]));
  const page = tally;
  const result = { url, ran: false, status: null, error: "" };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    // A view is drawn once its reads have come back, and each of them waits
    // its turn at the scan's rate: until the network is quiet, or the script
    // is seen to have run, whichever is first — within a bound.
    if (view) {
      const quiet = settle(tab, config.viewSettleMs || config.routeSettleMs);
      const seen = tab
        .waitForFunction((wanted) => window.__rsx === wanted, token, {
          timeout: config.viewSettleMs || config.routeSettleMs,
          polling: 200,
        })
        .catch(() => {});
      await Promise.race([quiet, seen]);
    }
    // An event handler (onerror, onfocus) fires a moment after the load.
    await tab.waitForTimeout(config.confirmWaitMs);
    result.ran = await tab.evaluate((wanted) => window.__rsx === wanted, token);
    if (Array.isArray(holds)) {
      result.held = await tab.evaluate(
        (names) => names.filter((name) => Object.prototype.hasOwnProperty.call(Object.prototype, name)),
        holds.map(String).slice(0, 8),
      );
    }
    if (result.ran) result.shot = await shot(tab);
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.requests.length, refused: page.refused };
}

// Load one address inside a frame of a page of another origin, and say
// whether the browser drew it there. The page around the frame is text this
// process writes into an empty tab: nothing is fetched for it, and its origin
// is no site's — so to the framed document it is another site, as an
// attacker's page would be. Only the frame's document is fetched, asked of
// the scan like any other; none of its scripts, styles or images. A page
// that forbids framing (X-Frame-Options, frame-ancestors) is refused by
// Chromium itself, which shows its own error document in the frame instead.
async function framed(context, url) {
  tally = freshTally(config.maxConfirmRequests, new Set(["document"]));
  const page = tally;
  const result = { url, drew: false, at: "", parent: "", controls: 0, error: "" };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    await tab.setContent(
      '<!doctype html><title>RiftScope frame test</title><iframe id="rs-frame" width="800" height="600"></iframe>',
    );
    result.parent = await tab.evaluate(() => String(window.origin)).catch(() => "");
    const arrived = tab
      .waitForEvent("framenavigated", {
        predicate: (frame) => frame !== tab.mainFrame(),
        timeout: config.pageTimeoutMs,
      })
      .catch(() => null);
    await tab.evaluate((address) => {
      document.getElementById("rs-frame").src = address;
    }, url);
    await arrived;
    await settle(tab, config.settleMs);
    await tab.waitForTimeout(config.confirmWaitMs);
    const frame = tab.frames().find((one) => one !== tab.mainFrame());
    let at = null;
    try {
      at = frame ? new URL(frame.url()) : null;
    } catch {
      at = null;
    }
    if (frame && at !== null && at.origin === ORIGIN) {
      // The frame holds a document of the target: what is in it?
      const seen = await frame
        .evaluate(() => ({
          nodes: document.querySelectorAll("body *").length,
          text: ((document.body && document.body.innerText) || "").trim().length,
          controls: document.querySelectorAll("form, button, input, select, textarea").length,
        }))
        .catch(() => null);
      result.at = at.origin + at.pathname;
      result.drew = !!seen && (seen.nodes > 0 || seen.text > 0);
      result.controls = seen ? seen.controls : 0;
    }
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return { ...result, requests: page.requests.length, refused: page.refused };
}

// In the page: which of the marked values the scan stored stand in the
// document as markup — the element named "x" each was sent with is an
// element here, directly after the text of its marker and holding the
// marker's closing half. By marker: the tag the element stands in.
function MARKED(markers) {
  const found = {};
  for (const element of document.querySelectorAll("x")) {
    const before = element.previousSibling;
    const text = before && before.nodeType === 3 ? before.textContent.toLowerCase() : "";
    const inside = (element.textContent || "").toLowerCase();
    for (const marker of markers) {
      const closing = marker.split("").reverse().join("");
      if (!(marker in found) && text.includes(marker) && inside.startsWith(closing)) {
        const parent = element.parentElement;
        found[marker] = parent ? parent.tagName.toLowerCase() : "";
      }
    }
  }
  return found;
}

// Draw one page as a visitor's browser does and say which of the marked
// values the scan stored stand in it as markup. For this, and only this, a
// POST the page's own script sends the GraphQL endpoint is asked of the scan
// (serveQuery): a page over a GraphQL API gets what it shows that way.
async function shown(context, url, wanted) {
  tally = freshTally(config.maxRequestsPerPage, null);
  const page = tally;
  page.queries = typeof wanted.endpoint === "string" ? wanted.endpoint : "";
  const markers = (Array.isArray(wanted.markers) ? wanted.markers : [])
    .filter((marker) => typeof marker === "string" && /^[a-z0-9]{4,40}$/.test(marker))
    .slice(0, 20);
  const result = { url, status: null, error: "", found: {} };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  try {
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    result.found = await tab.evaluate(MARKED, markers);
  } catch (error) {
    result.error = String(error.message || error).split("\n")[0].slice(0, 300);
  } finally {
    tally = null;
    await tab.close().catch(() => {});
  }
  return {
    ...result,
    requests: page.requests.length,
    refused: page.refused,
    writes_total: page.writesTotal,
    over_cap: page.overCap,
  };
}

// In the page: how tall the document is and how many links it shows — and,
// with ``move``, scroll to the end first: the window, and the largest box of
// the page that scrolls by itself (an application that keeps its content in
// a shell scrolls there, not the window). ``moved``: whether there was
// anywhere to scroll to.
function SCROLL(move) {
  const root = document.documentElement;
  const height = () => Math.max(root.scrollHeight, document.body ? document.body.scrollHeight : 0);
  let box = null;
  let most = 0;
  let seen = 0;
  for (const element of document.querySelectorAll("main, section, article, div, ul, ol, table, [role]")) {
    seen += 1;
    if (seen > 1500) break;
    if (element.clientHeight < 80 || element.scrollHeight <= element.clientHeight + 40) continue;
    const flow = window.getComputedStyle(element).overflowY;
    if (flow !== "auto" && flow !== "scroll") continue;
    if (element.scrollHeight > most) {
      box = element;
      most = element.scrollHeight;
    }
  }
  const out = { height: height() + most, links: document.querySelectorAll("a[href]").length, moved: false };
  if (!move) return out;
  if (height() > window.innerHeight + window.scrollY + 40) {
    window.scrollTo(0, height());
    out.moved = true;
  }
  if (box && box.scrollTop + box.clientHeight < box.scrollHeight - 40) {
    box.scrollTop = box.scrollHeight;
    out.moved = true;
  }
  return out;
}

// In the page: what a visitor sees only after opening it — a menu, a tab, a
// section folded shut — each marked for the browser to click, in the order
// of the document. Not a link (a link is read, not clicked), nothing in a
// form, nothing that submits, nothing named for what pressing it does: the
// browser refuses every request that would change something, but a button
// called "Delete" is not pressed to find that out.
function OPENERS(most) {
  const ACTS = /\b(delete|remove|log\s?out|sign\s?out|pay|buy|order|send|submit|save|cancel|reset|clear|purchase|checkout|confirm|accept|reject|approve|unsubscribe|deactivate|close account)\b/i;
  const selector = [
    "[aria-haspopup]:not([aria-haspopup='false'])", "[aria-expanded='false']",
    "[role='tab'][aria-selected='false']", "summary",
    "[data-toggle='collapse']", "[data-toggle='dropdown']", "[data-toggle='tab']",
    "[data-bs-toggle='collapse']", "[data-bs-toggle='dropdown']", "[data-bs-toggle='tab']",
    "button.navbar-toggler", "button[aria-label*='menu' i]", "button[aria-label*='navigation' i]",
    "[role='menuitem'][aria-haspopup]",
  ].join(",");
  let marked = 0;
  for (const element of document.querySelectorAll(selector)) {
    if (marked >= most) break;
    if (element.closest("form")) continue;
    const tag = element.tagName.toLowerCase();
    if (tag === "input" || tag === "select" || tag === "textarea") continue;
    if (tag === "button" && (element.getAttribute("type") || "").toLowerCase() === "submit") continue;
    if (tag === "a") {
      const href = (element.getAttribute("href") || "").trim();
      if (href && !href.startsWith("#") && !/^javascript:/i.test(href)) continue;
    }
    if (element.disabled || element.getAttribute("aria-disabled") === "true") continue;
    const box = element.getBoundingClientRect();
    if (box.width < 1 || box.height < 1) continue;
    const said = `${element.textContent || ""} ${element.getAttribute("aria-label") || ""} ${element.getAttribute("title") || ""}`;
    if (ACTS.test(said.slice(0, 200))) continue;
    element.setAttribute("data-rs-open", String(marked));
    marked += 1;
  }
  return marked;
}

async function render(context, url, wanted = {}) {
  tally = freshTally(config.maxRequestsPerPage, null);
  const page = tally;
  const result = {
    url, final_url: url, status: null, links: [], forms: [], controls: [], routes: 0, opened: 0,
    views: [], route_requests: 0, scrolled: 0, frames: 0, error: "",
  };
  const tab = await openTab(context);
  tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  // What the page's scripts ask for, noted when they ask — an answer may be
  // long in coming, each request waiting its turn at the scan's rate — and
  // which of those reads are still out. (A socket's polling is always out.)
  const SOCKET = /\/(socket\.io|engine\.io|sockjs|signalr)(\/|$)/i;
  const started = [];
  const out_now = new Set();
  tab.on("request", (made) => {
    const type = made.resourceType();
    if (type !== "xhr" && type !== "fetch") return;
    let path = "";
    try { path = new URL(made.url()).pathname; } catch (_) { return; }
    if (SOCKET.test(path)) return;
    if (started.length < 600) started.push({ method: made.method(), url: made.url() });
    out_now.add(made);
  });
  const back = (made) => out_now.delete(made);
  tab.on("requestfinished", back);
  tab.on("requestfailed", back);
  const drawn = async () => {
    await settle(tab, config.routeSettleMs);
    const until = Date.now() + (config.routeBusyMs || 0);
    while (out_now.size > 0 && Date.now() < until) await tab.waitForTimeout(200);
  };
  try {
    const links = new Set();
    const forms = new Map();
    const controls = new Map();
    // ``view``: the view kept in the fragment that drew what was found.
    // A control of a form that names no address, first seen in a view, is
    // that view's: it is kept with the view, so that the form can be found
    // again where it is (#/register), and so that two views' forms with a
    // field of the same name stay two. What the document shows whatever the
    // view (a search box in its header) was seen before any view, and is one.
    const merge = (found, view = "") => {
      for (const link of found.links) if (links.size < 3000) links.add(link);
      for (const form of found.forms) {
        forms.set(`${form.method} ${form.action} ${form.fields.join(",")}`, form);
      }
      for (const control of found.controls || []) {
        const where = control.form ? `${control.form.method} ${control.form.action}` : "";
        const plain = `${where} ${control.tag} ${control.kind} ${control.name} ${control.handle || ""} ${control.id}`;
        const ofView = view && !(control.form && control.form.has_action) && !controls.has(plain);
        const key = ofView ? `${view} ${plain}` : `${control.frame || ""} ${plain}`.trimStart();
        if (ofView) control.view = view;
        if (!controls.has(key) && controls.size < 300) controls.set(key, control);
      }
    };
    // A page that draws more of itself as it is scrolled — a list that loads
    // on — is scrolled to its end, a few times: the window, and the largest
    // box of the page that scrolls by itself. What appears is read like the
    // rest; what the page asks for meanwhile is asked of the scan like every
    // request of a page. Nothing is pressed and nothing is typed.
    let scrollsLeft = config.maxScrolls || 0;
    const scrollOn = async (view = "") => {
      while (scrollsLeft > 0 && page.asked < page.cap) {
        const before = started.length;
        const was = await tab.evaluate(SCROLL, true).catch(() => null);
        if (!was || !was.moved) return;
        scrollsLeft -= 1;
        await tab.waitForTimeout(250);
        await drawn();
        const now = await tab.evaluate(SCROLL, false).catch(() => null);
        if (!now || (now.height <= was.height && now.links <= was.links && started.length === before)) return;
        merge(await tab.evaluate(collect).catch(() => ({ links: [], forms: [], controls: [] })), view);
        result.scrolled += 1;
      }
    };
    const response = await tab.goto(url, { waitUntil: "load", timeout: config.pageTimeoutMs });
    result.status = response ? response.status() : null;
    await settle(tab, config.settleMs);
    result.final_url = tab.url();
    merge(await tab.evaluate(collect));
    const here = tab.url().split("#")[0];
    await scrollOn();
    // A frame of the target's own is read where it stands: its links, its
    // forms and its controls, each with the frame's address. The frame's
    // document was asked of the scan when the page loaded, like every
    // request of a page; reading it asks for nothing more.
    for (const frame of tab.frames()) {
      if (result.frames >= (config.maxFrames || 0)) break;
      if (frame === tab.mainFrame()) continue;
      let within = "";
      try {
        within = new URL(frame.url()).origin;
      } catch {
        continue;
      }
      if (within !== ORIGIN) continue;
      const found = await frame.evaluate(collect).catch(() => null);
      if (!found) continue;
      const at = frame.url().split("#")[0];
      for (const control of found.controls || []) control.frame = at;
      merge(found);
      result.frames += 1;
    }
    // What the page keeps folded shut — a menu, a tab, a section: opened, a
    // few of them, for the links and the forms inside. A click that takes
    // the browser to another document ends the opening; what the page then
    // asks for by POST is refused like every write.
    const openers = await tab.evaluate(OPENERS, config.maxOpens || 0).catch(() => 0);
    for (let index = 0; index < openers; index += 1) {
      if (page.asked >= page.cap) break;
      const pressed = await tab
        .click(`[data-rs-open="${index}"]`, { timeout: 1500, noWaitAfter: true })
        .then(() => true)
        .catch(() => false);
      if (!pressed) continue;
      await tab.waitForTimeout(150);
      await settle(tab, config.routeSettleMs);
      if (tab.url().split("#")[0] !== here) break; // it was a way out, not a way in
      merge(await tab.evaluate(collect).catch(() => ({ links: [], forms: [], controls: [] })));
      result.opened += 1;
    }
    // Routes kept in the fragment (#/users): the document stays, the view
    // changes, and what each view asks the server for is what a crawl that
    // only reads addresses never sees. Those the page links first, then
    // those its scripts name and nothing on it shows.
    const named = (Array.isArray(wanted.routes) ? wanted.routes : [])
      .filter((route) => typeof route === "string" && /^#[!/][A-Za-z0-9_\-./]{0,120}$/.test(route))
      .slice(0, 40);
    const routes = [...links]
      .filter((link) => link.split("#")[0] === here && /#[!/]/.test(link))
      .map((link) => link.slice(link.indexOf("#")))
      .concat(named);
    // A view is a page of its own to the application: each may ask for a
    // few things beyond what the document was allowed, out of what the run
    // has left for views (wanted.routeAllowance). The document's own
    // allowance, where some is left, is used first.
    let forViews = Math.max(0, Number(wanted.routeAllowance) || 0);
    for (const route of [...new Set(routes)].slice(0, config.maxHashRoutes)) {
      if (page.asked >= page.cap) {
        if (forViews <= 0) break;
        const more = Math.min(config.maxRequestsPerRoute || 0, forViews);
        page.cap = page.asked + more;
        forViews -= more;
        result.route_requests += more;
      }
      const before = started.length;
      await tab.evaluate((hash) => { location.hash = hash; }, route).catch(() => {});
      await tab.waitForTimeout(150);
      await drawn();
      if (tab.url().split("#")[0] !== here) break; // the view navigated away
      merge(await tab.evaluate(collect).catch(() => ({ links: [], forms: [], controls: [] })), route);
      await scrollOn(route);
      result.routes += 1;
      // What this view asked the application's own API for, by the names
      // of the parameters it sent: a view hands its own parameters on
      // (#/search?q=… asks /rest/products/search?q=…).
      // …and which of them went to a function named as the view is: a view
      // called "search" that asks ".../search?q=" hands on its own q.
      const names = new Set();
      const own = new Set();
      const word = (route.replace(/^#[!/]+/, "").split(/[/?]/).filter(Boolean).pop() || "").toLowerCase();
      for (const made of started.slice(before)) {
        if (!SAFE.has(String(made.method || "GET"))) continue;
        try {
          const asked = new URL(made.url);
          if (asked.origin !== ORIGIN) continue;
          const named = word.length >= 3 && asked.pathname.toLowerCase().split("/").includes(word);
          for (const name of asked.searchParams.keys()) {
            if (!/^[A-Za-z_][A-Za-z0-9_\-.]{0,40}$/.test(name) || names.size >= 6) continue;
            names.add(name);
            if (named) own.add(name);
          }
        } catch (_) { /* not an address */ }
      }
      if (result.views.length < 60) {
        result.views.push({ route, queries: [...names], own: [...own] });
      }
    }
    // What was set aside for views and not asked for is the run's again.
    result.route_requests -= Math.max(0, page.cap - page.asked);
    if (result.route_requests < 0) result.route_requests = 0;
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
        // Without its sandbox Chromium needs no zygote; with it, it refuses
        // to start when told to do without one.
        ...(config.noSandbox ? ["--no-zygote"] : []),
        "--disable-gpu", "--disable-background-networking",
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
  await context.addInitScript(LISTENING);
  await context.addInitScript(HANDLES);
  // Lines of standard input, from the first: those that come before this
  // script is ready for commands are kept, in order.
  const lines = readline.createInterface({ input: process.stdin });
  const early = [];
  let onLine = null;
  lines.on("line", (line) => (onLine ? onLine(line) : early.push(line)));
  let clientCertificates;
  if (config.expectCertificate) {
    const first = await new Promise((resolve) => {
      if (early.length) resolve(early.shift());
      else {
        onLine = (line) => {
          onLine = null;
          resolve(line);
        };
        lines.once("close", () => resolve(""));
      }
    });
    try {
      const given = JSON.parse(first).certificate;
      clientCertificates = [
        {
          origin: ORIGIN,
          cert: Buffer.from(String(given.certificate)),
          key: Buffer.from(String(given.key)),
          ...(given.passphrase ? { passphrase: String(given.passphrase) } : {}),
        },
      ];
    } catch {
      out({ fatal: "the client certificate for the target was not handed over" });
      await browser.close().catch(() => {});
      process.exit(2);
    }
  }
  api = await apiRequest.newContext({
    proxy: { server: config.proxy, bypass: "<-loopback>" },
    ignoreHTTPSErrors: !!config.ignoreHTTPSErrors,
    userAgent: config.userAgent,
    ...(clientCertificates ? { clientCertificates } : {}),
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
  const finish = async () => {
    await api.dispose().catch(() => {});
    await browser.close().catch(() => {});
    process.exit(0);
  };
  const handle = (line) => {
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
      busy = busy.then(async () => out({ result: await render(context, message.url, message) }));
    } else if (message.cmd === "confirm") {
      busy = busy.then(async () =>
        out({ result: await confirm(context, message.url, message.token, message.view === true, message.holds || null) }),
      );
    } else if (message.cmd === "framed") {
      busy = busy.then(async () => out({ result: await framed(context, message.url) }));
    } else if (message.cmd === "capture") {
      busy = busy.then(async () => out({ result: await capture(context, message.url, message) }));
    } else if (message.cmd === "login") {
      busy = busy.then(async () => out({ result: await login(context, message) }));
    } else if (message.cmd === "walk") {
      busy = busy.then(async () => out({ result: await walk(context, message) }));
    } else if (message.cmd === "storage") {
      // After a new sign-in: what the pages opened from now on are given.
      busy = busy.then(async () => {
        const before = stored;
        stored = storageOf(message.storage);
        const left = (kind) => {
          const now = new Set(stored[kind].map((pair) => pair[0]));
          return before[kind].map((pair) => pair[0]).filter((key) => !now.has(key));
        };
        renewed = { local: left("local"), session: left("session") };
        out({ result: { ok: true } });
      });
    } else if (message.cmd === "shown") {
      busy = busy.then(async () => out({ result: await shown(context, message.url, message) }));
    } else if (message.cmd === "probe") {
      busy = busy.then(async () => out({ result: await probe(context, message.url, message) }));
    } else if (message.cmd === "quit") {
      // Whatever still waits for an answer is refused, so the page can end.
      for (const resolve of waiting.values()) resolve({ allow: false });
      waiting.clear();
      busy.then(finish);
    }
  };
  onLine = handle;
  for (const line of early.splice(0)) handle(line);
  lines.on("close", finish);
  out({ ready: true });
})();
