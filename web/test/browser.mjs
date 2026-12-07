// Real-browser gate for the front end (ADR-0019).
//
//     ./target/release/risepir-rpc mock --web web &
//     node web/test/browser.mjs http://127.0.0.1:8645
//
// `e2e.mjs` covers the protocol under Node; this covers what only a
// browser can: that the page boots under its own Content-Security-Policy,
// that WebAssembly instantiates and finds real entropy there, that the DOM
// wiring actually performs a lookup, and — the point of the whole
// exercise — that the balance it displays is the true one.
//
// Drives headless Chromium (Brave/Chrome/Chromium, whichever is present)
// over the DevTools protocol using Node's built-in WebSocket client, so it
// adds no dependency to the repo.
//
// On a developer's laptop, no browser present is a reason to skip, not to
// fail — so by default this exits 0 with a note. In CI that same exit code
// would mean a gate that ran zero checks reporting as a pass, which is
// worse than not having the gate at all. Pass `--require-browser` (or set
// `RISEPIR_REQUIRE_BROWSER=1`) to turn "not found" into a loud, non-zero
// failure — CI always sets it, a laptop never needs to.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const base = process.argv[2] ?? "http://127.0.0.1:8645";
const PORT = 9333;
const requireBrowser = process.argv.includes("--require-browser") || process.env.RISEPIR_REQUIRE_BROWSER === "1";

// Order is load-bearing on Linux. `/usr/bin/chromium` on GitHub's
// `ubuntu-latest` is a **snap** wrapper: it works, but its first launch
// does snap mount/confinement setup and floods stderr with dbus failures,
// and on a loaded runner it can take longer to expose the DevTools port
// than the whole gate used to allow — observed exactly that, twice, as a
// spurious red on a PR whose page was fine. `/usr/bin/google-chrome` is a
// plain deb on the same image with none of that startup cost, so it goes
// first and the snap stays as the fallback for images that only ship it.
const CANDIDATES = [
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
];

// An explicit override wins over the search: it lets CI pin the exact
// binary it verified is present (and printed the version of) rather than
// trusting this list to agree with the workflow's own check.
const override = process.env.RISEPIR_BROWSER;
if (override && !existsSync(override)) {
  console.error(`RISEPIR_BROWSER=${override} does not exist`);
  process.exit(1);
}
const browser = override ?? CANDIDATES.find((p) => existsSync(p));

if (!browser) {
  if (requireBrowser) {
    console.error("no Chromium-family browser found, and --require-browser (or RISEPIR_REQUIRE_BROWSER=1) demands one");
    console.error("looked for:");
    for (const c of CANDIDATES) console.error(`  ${c}`);
    process.exit(1);
  }
  console.log("no Chromium-family browser found; skipping the browser gate");
  process.exit(0);
}

let failures = 0;
function check(name, cond, detail = "") {
  if (cond) console.log(`  ok    ${name}`);
  else {
    failures += 1;
    console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

const profile = mkdtempSync(join(tmpdir(), "risepir-browser-"));

// On Linux CI runners Chrome's setuid/namespace sandbox usually cannot
// start, and it fails by never bringing up the DevTools endpoint at all
// rather than by saying so — which is exactly how this gate first failed
// on GitHub Actions. `--no-sandbox` is scoped to Linux so a developer's
// macOS run keeps the sandbox; the browser here only ever loads a
// localhost page this repo just built, so dropping it there is a test-rig
// concession, not a posture change. `--disable-dev-shm-usage` avoids the
// small /dev/shm typical of containers.
const sandboxArgs = process.platform === "linux" ? ["--no-sandbox", "--disable-dev-shm-usage"] : [];

const proc = spawn(
  browser,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    ...sandboxArgs,
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profile}`,
    base,
  ],
  // stderr is captured rather than discarded: when the browser fails to
  // come up, its own message is the only thing that explains why, and a
  // bare "never exposed a debugging target" sent the first CI failure
  // looking in the wrong place.
  { stdio: ["ignore", "ignore", "pipe"] },
);

let browserStderr = "";
proc.stderr?.on("data", (chunk) => {
  // Bounded: a chatty browser must not accumulate unboundedly in a
  // long-running gate.
  if (browserStderr.length < 8192) browserStderr += String(chunk);
});
let browserExit = null;
proc.on("exit", (code, signal) => {
  browserExit = signal ? `signal ${signal}` : `code ${code}`;
});

const cleanup = () => {
  try {
    proc.kill("SIGKILL");
  } catch {}
  try {
    rmSync(profile, { recursive: true, force: true });
  } catch {}
};
process.on("exit", cleanup);

// How long to wait for the browser's DevTools endpoint. 15s was enough on
// a laptop and not on a shared CI runner, where a cold browser start
// competing with a release build's leftovers exceeded it — a gate failing
// for a reason that has nothing to do with the page. This is a ceiling on
// a failure path, not a delay anyone pays: a browser that comes up in two
// seconds still proceeds in two seconds.
const DEVTOOLS_BUDGET_MS = 60_000;

async function devtoolsTarget() {
  const deadline = Date.now() + DEVTOOLS_BUDGET_MS;
  while (Date.now() < deadline) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      const page = list.find((t) => t.type === "page" && t.url.startsWith(base));
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  const why = [
    `browser never exposed a debugging target on 127.0.0.1:${PORT} after ${DEVTOOLS_BUDGET_MS / 1000}s`,
    `  browser: ${browser}`,
    browserExit ? `  it exited early with ${browserExit}` : "  it is still running",
    browserStderr.trim() ? `  its stderr:\n${browserStderr.trim()}` : "  it printed nothing to stderr",
  ].join("\n");
  throw new Error(why);
}

const ws = new WebSocket(await devtoolsTarget());
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve, { once: true });
  ws.addEventListener("error", reject, { once: true });
});

let nextId = 1;
const pending = new Map();
const consoleErrors = [];

ws.addEventListener("message", (event) => {
  const msg = JSON.parse(event.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  }
  if (msg.method === "Log.entryAdded" && msg.params?.entry?.level === "error") {
    consoleErrors.push(msg.params.entry.text);
  }
  if (msg.method === "Runtime.exceptionThrown") {
    consoleErrors.push(msg.params?.exceptionDetails?.text ?? "exception");
  }
});

function send(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
}

/// Evaluate an async expression in the page and return its resolved value.
///
/// Two failure modes, deliberately distinguished. A CDP-level `error` means
/// the *harness* could not run the expression at all — most often "Execution
/// context was destroyed", because the initial navigation was still in flight.
/// Returning `undefined` for that made a perfectly working page report as a
/// boot failure with no detail attached, so it throws instead.
async function evaluate(expression) {
  const res = await send("Runtime.evaluate", {
    expression: `(async () => { ${expression} })()`,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.error) {
    throw new Error(`devtools: ${res.error.message ?? JSON.stringify(res.error)}`);
  }
  if (res.result?.exceptionDetails) {
    throw new Error(res.result.exceptionDetails.exception?.description ?? "page threw");
  }
  return res.result?.result?.value;
}

/// Wait for the initial navigation to settle before evaluating into the page.
///
/// Against `127.0.0.1` the document is already there by the time the debugging
/// socket opens, so this is a no-op. Against a real origin — TLS handshake,
/// then a document from another continent — it is not, and evaluating into a
/// context that is about to be replaced fails the run before the page has had
/// any chance to boot. This is the difference between the gate working on a
/// laptop and working against a deployment.
async function waitForDocument() {
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    const res = await send("Runtime.evaluate", {
      expression: "document.readyState",
      returnByValue: true,
    });
    if (!res.error && res.result?.result?.value === "complete") return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("the page never finished its initial load");
}

await send("Runtime.enable");
await send("Log.enable");
await send("Page.enable");
await waitForDocument();

// Tracks every body-bearing GET /setup on the wire for the *whole* run —
// shared by the capacity-gate sub-test (3.5) and the cache round-trip
// test (3.6) below, both of which need to know how many real network
// fetches of /setup happened during some specific window, not a
// cumulative count since the process started. Each phase snapshots
// `setupGetLog.length` before its own window and compares the delta after,
// rather than an absolute count — section 1's own initial boot below
// already puts at least one entry in this log before either sub-test
// runs.
await send("Network.enable");
const setupGetLog = [];
// Every request the page makes, for the whole run — the redesign's
// same-origin check (below) needs the complete list, not just /setup.
const allRequestUrls = [];
ws.addEventListener("message", (event) => {
  const msg = JSON.parse(event.data);
  if (msg.method === "Network.requestWillBeSent") {
    const { url, method } = msg.params.request;
    allRequestUrls.push(url);
    if (method === "GET" && new URL(url).pathname === "/setup") setupGetLog.push(url);
  }
});

// ── fonts (ADR-0049): self-hosted, same origin, right content-type ────
for (const route of ["/fonts/raleway.woff2", "/fonts/raleway-italic.woff2", "/fonts/jetbrains-mono.woff2"]) {
  const resp = await fetch(`${base}${route}`);
  const ct = resp.headers.get("content-type");
  check(`GET ${route} is 200 with content-type font/woff2`, resp.status === 200 && ct === "font/woff2", `status ${resp.status}, content-type ${ct}`);
}

// Which deployment is this? The page adapts to `GET /mode` and so must
// the gate: in a complete set an absent address is exactly 0, in a partial
// one it must be an error. Asserting the wrong one would be asserting the
// bug this project most wants to catch.
const modeByte = new Uint8Array(await (await fetch(`${base}/mode`)).arrayBuffer());
const complete = modeByte[0] === 1;

console.log(
  `\ndriving ${browser.split("/").pop()} against ${base} (${complete ? "COMPLETE" : "PARTIAL"} set)\n`,
);

// ── 1. the page boots: wasm instantiated, hint loaded ─────────────────

// The budget is sized for the hint download, not for page rendering, so it
// has to follow the deployment's scale: 46.51 MB at --partial-capacity
// 1000000 (ADR-0034's deployed geometry; was 49 MB pre-ADR-0034) is seconds
// on loopback and about a minute across an ocean. The complete mainnet set —
// still serving the pre-ADR-0034 `(3,4)` geometry until re-bootstrapped —
// ships a **830.73 MB** hint (docs/numbers.md §4c) and takes minutes; a
// `(2,4)` re-bootstrap computes to 553.82 MB. A fixed 240 s budget — sized
// for the partial case — reported the complete-set deployment as a boot
// failure while the page was in fact booting perfectly, measured at 153 s
// over the public origin.
const BOOT_BUDGET_MS = complete ? 900_000 : 240_000;

// Poll in short evaluates from *this* side rather than one long-running one
// in the page. An 831 MB navigation (554 MB once this origin is
// re-bootstrapped onto ADR-0034's geometry — either is large) keeps the main
// frame in flight long enough that the execution context is replaced
// underneath a single `Runtime.evaluate`, which then dies with "Execution
// context was destroyed" — the gate failing for a reason that has nothing to
// do with the page. Short polls simply re-issue against whatever context is
// current.
async function pollForBoot(deadlineMs) {
  const deadline = Date.now() + deadlineMs;
  let lastHarnessError = "";
  while (Date.now() < deadline) {
    try {
      const r = await evaluate(`
        const q = document.getElementById("query");
        const err = document.getElementById("boot-error");
        if (err && !err.classList.contains("hidden")) return { ok: false, error: err.textContent };
        if (q && !q.classList.contains("hidden")) {
          return { ok: true, state: document.getElementById("state-rows").innerText };
        }
        return null;
      `);
      if (r) return r;
    } catch (e) {
      // Context churn during the initial load is expected; keep polling and
      // only surface it if we never boot at all.
      lastHarnessError = String(e.message ?? e);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return {
    ok: false,
    error: `timed out after ${Math.round(deadlineMs / 1000)}s waiting for the client to boot${
      lastHarnessError ? ` (last harness error: ${lastHarnessError})` : ""
    }`,
  };
}

const booted = await pollForBoot(BOOT_BUDGET_MS);

check("the page boots and the private client initialises", booted?.ok === true, booted?.error ?? "");
if (!booted?.ok) {
  console.log(`\nFAIL: ${failures} failing checks\n`);
  process.exit(1);
}
check(
  "deployment state is rendered rather than implied",
  /Data set|Server head/.test(booted.state ?? ""),
  JSON.stringify(booted.state ?? "").slice(0, 120),
);

// ── 1.5 self-hosted webfonts actually loaded (ADR-0049) ────────────────
//
// `document.fonts.check(...)` returns `true` whenever no matching
// @font-face needs loading at all — including a family that was never
// declared — so it proves nothing about whether *our* fonts loaded. The
// real check: after `document.fonts.ready`, the document's `FontFaceSet`
// must contain a `loaded` FontFace for each family this redesign declares.
const fonts = await evaluate(`
  await document.fonts.ready;
  return [...document.fonts].map((f) => ({
    family: f.family.replace(/^["']|["']$/g, ""),
    style: f.style,
    status: f.status,
  }));
`);
check(
  "Raleway (normal) is a loaded FontFace",
  Array.isArray(fonts) && fonts.some((f) => f.family === "Raleway" && f.style === "normal" && f.status === "loaded"),
  JSON.stringify(fonts),
);
check(
  "JetBrains Mono is a loaded FontFace",
  Array.isArray(fonts) && fonts.some((f) => f.family === "JetBrains Mono" && f.status === "loaded"),
  JSON.stringify(fonts),
);

// ── 1.6 the back-link the demo never had ───────────────────────────────
const hasBackLink = await evaluate(`return !!document.querySelector('a[href="https://risepir.org"]');`);
check("a back-link to https://risepir.org exists", hasBackLink === true);

// ── 1.7 the wire panel's fine print speaks in future tense before the ──
// first lookup, since no computation has happened, no response has been
// returned, and no address has been typed yet (issue #27).
const fineBefore = await evaluate(`return document.getElementById("wire-fine").textContent.replace(/\\s+/g, " ").trim();`);
check(
  "before the first lookup, the wire panel's fine print is future/conditional tense",
  /When you look up an address, the server computes/.test(fineBefore ?? "") &&
    /The address you type never appears in this list/.test(fineBefore ?? ""),
  JSON.stringify(fineBefore),
);

// ── 2. a real lookup through the real DOM ────────────────────────────
//
// The address is typed into the input and the form submitted, exactly as
// a person would. The expected value comes from the server's own startup
// banner (the mock's seeded demo accounts).

// `complete` is not the same thing as `mock`, though it used to be: until
// the complete *mainnet* set was deployed (2026-07-26) the only complete
// deployment in existence was the mock, so this gate asserted the mock's
// seeded dust account (100 wei) whenever `/mode` said complete. Against
// real mainnet that same address holds a real balance — 1345804390675688562
// wei — and the gate failed on a correct deployment.
//
// So the exact-value assertion is now opt-in with `--mock`, and every other
// complete deployment is checked for the *shape* of the answer plus its
// block label. Byte-exactness against an independent provider is the job of
// `web/test/e2e.mjs`'s reported result and docs/deploy.md's recorded runs.
const expectMock = process.argv.includes("--mock");
const probe = complete
  ? "0x5555555555555555555555555555555555555555"
  : await (async () => {
      const bytes = new Uint8Array(await (await fetch(`${base}/recent`)).arrayBuffer());
      const count = new DataView(bytes.buffer, 0, 4).getUint32(0, true);
      if (count === 0) throw new Error("server reports no tracked accounts yet; let it follow a few blocks");
      let hex = "0x";
      for (const b of bytes.subarray(4, 24)) hex += b.toString(16).padStart(2, "0");
      return hex;
    })();

const lookup = await evaluate(`
  const input = document.getElementById("address");
  input.value = "${probe}";
  document.getElementById("form").requestSubmit();
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const box = document.getElementById("result");
    const wei = box.querySelector(".wei");
    const err = box.querySelector(".error");
    if (wei) return { ok: true, wei: wei.textContent, eth: box.querySelector(".balance").textContent,
                      asof: box.querySelector(".asof").textContent,
                      wire: document.getElementById("wire-rows").innerText,
                      fine: document.getElementById("wire-fine").textContent.replace(/\\s+/g, " ").trim() };
    if (err) return { ok: false, error: err.textContent };
    await new Promise((r) => setTimeout(r, 100));
  }
  return { ok: false, error: "timed out waiting for a result" };
`);

check("a lookup completes in the browser", lookup?.ok === true, lookup?.error ?? "");
if (expectMock) {
  check(
    "the displayed balance is byte-exact (100 wei, the mock's dust account)",
    lookup?.wei === "100 wei",
    `got ${JSON.stringify(lookup?.wei)}`,
  );
} else if (complete) {
  check(
    "a complete-set account shows an exact wei balance",
    /^\d+ wei$/.test(lookup?.wei ?? ""),
    `got ${JSON.stringify(lookup?.wei)} for ${probe}`,
  );
  console.log(`        ${probe} -> ${lookup?.wei}`);
} else {
  check(
    "a tracked mainnet account shows an exact wei balance",
    /^\d+ wei$/.test(lookup?.wei ?? ""),
    `got ${JSON.stringify(lookup?.wei)} for ${probe}`,
  );
  console.log(`        ${probe} -> ${lookup?.wei}`);
}
check(
  "the answer is labelled with the block it is as of",
  // The block number is digit-grouped for display, like every other block
  // number on the page (app.js), so this matches "25,892,623" too.
  /finalized block [\d,]+/.test(lookup?.asof ?? ""),
);
check(
  "the wire panel reports LWE ciphertext and no addresses",
  /LWE ciphertext/.test(lookup?.wire ?? "") && /none/i.test(lookup?.wire ?? ""),
);
check(
  "real entropy was drawn in the browser",
  /crypto\.getRandomValues/.test(lookup?.wire ?? "") && !/ 0 bytes of crypto/.test(lookup?.wire ?? ""),
);
check(
  "after a completed lookup, the wire panel's fine print switches to past tense",
  /The server computed over every account it holds and returned a response/.test(lookup?.fine ?? "") &&
    /The address you typed is not in the list/.test(lookup?.fine ?? ""),
  JSON.stringify(lookup?.fine),
);

// ── 2.35 the number renders as one continuous run, not two detached chunks ──
//
// .balance is a flex row whose 12px gap is tuned for its two children —
// the .balance-num wrapper and .balance-unit — not for the two spans
// *inside* the wrapper. An earlier version of the fix below made
// .balance-int/.balance-frac/.balance-unit three separate flex children
// of .balance directly, which put that same 12px gap between the
// integer and fraction too, so every balance with a fractional part
// rendered as two detached chunks (issue #25 review). Assert the two
// spans sit flush together whenever they land on the same line — first
// for the value the mock just rendered, then for a typical one-line
// value (the mock's own balance is short enough it wouldn't catch a
// regression here on its own) — and that the unit keeps a visible gap
// from the number when they share a line.
const adjacency = await evaluate(`
  function measure() {
    const intEl = document.querySelector(".balance-int");
    const fracEl = document.querySelector(".balance-frac");
    const unitEl = document.querySelector(".balance-unit");
    if (!intEl || !fracEl || !unitEl) return { skipped: true };
    const intRect = intEl.getBoundingClientRect();
    const fracRect = fracEl.getBoundingClientRect();
    const unitRect = unitEl.getBoundingClientRect();
    const sameLineIF = Math.abs(intRect.top - fracRect.top) < 1;
    const sameLineFU = Math.abs(fracRect.top - unitRect.top) < 1;
    return {
      skipped: false,
      sameLineIF,
      intFracGap: sameLineIF ? fracRect.left - intRect.right : null,
      sameLineFU,
      fracUnitGap: sameLineFU ? unitRect.left - fracRect.right : null,
    };
  }

  const real = measure();

  const intEl = document.querySelector(".balance-int");
  const fracEl = document.querySelector(".balance-frac");
  if (intEl && fracEl) {
    intEl.textContent = "1";
    fracEl.textContent = ".345804390675688562";
  }
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  const typical = measure();

  return { real, typical };
`);
check(
  "the real (mock) balance's integer and fraction are adjacent whenever they share a line",
  adjacency?.real?.skipped === false && (!adjacency.real.sameLineIF || adjacency.real.intFracGap < 1),
  JSON.stringify(adjacency?.real),
);
check(
  "a typical balance's integer and fraction are adjacent whenever they share a line, not detached chunks",
  adjacency?.typical?.skipped === false && (!adjacency.typical.sameLineIF || adjacency.typical.intFracGap < 1),
  JSON.stringify(adjacency?.typical),
);
check(
  "the ETH unit keeps a visible gap from the number when they share a line",
  adjacency?.typical?.skipped === false && (!adjacency.typical.sameLineFU || adjacency.typical.fracUnitGap >= 6),
  JSON.stringify(adjacency?.typical),
);

// ── 2.4 the balance never overflows its card, even at the 96-bit worst case ──
//
// The mock only ever shows an 18-character balance (100 wei) — nowhere
// near enough to exercise the layout a real mainnet account (a 28-char
// balance clipped the answer card live, issue #25) or the true 96-bit
// worst case (33 chars) can produce. Overwrite the just-rendered answer
// with that worst case and assert nothing renders outside the answer
// card's content box. Range.getClientRects() sees the actual laid-out
// text runs — robust against a wrapped run being clipped by an ancestor
// rather than pushing the page wider, which a bare `scrollWidth` check
// would miss entirely.
const overflowCheck = await evaluate(`
  const intEl = document.querySelector(".balance-int");
  const weiEl = document.querySelector(".wei");
  if (!intEl || !weiEl) return { skipped: true };

  let fracEl = document.querySelector(".balance-frac");
  if (!fracEl) {
    fracEl = document.createElement("span");
    fracEl.className = "balance-frac";
    intEl.after(fracEl);
  }
  // The 96-bit ValueCodec max: 2^96 - 1 wei.
  intEl.textContent = "79,228,162,514";
  fracEl.textContent = ".264337593543950335";
  weiEl.textContent = "79228162514264337593543950335 wei";

  // Let layout settle before measuring.
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

  function rectsOutside(el, contentRect) {
    const range = document.createRange();
    range.selectNodeContents(el);
    return [...range.getClientRects()].filter(
      (r) => r.width > 0 && (r.left < contentRect.left - 0.5 || r.right > contentRect.right + 0.5),
    );
  }

  const card = document.querySelector(".answer-card");
  const cardRect = card.getBoundingClientRect();
  const cs = getComputedStyle(card);
  const contentRect = {
    left: cardRect.left + parseFloat(cs.paddingLeft) + parseFloat(cs.borderLeftWidth),
    right: cardRect.right - parseFloat(cs.paddingRight) - parseFloat(cs.borderRightWidth),
  };

  const balanceEl = document.querySelector(".balance");
  const balanceOverflow = rectsOutside(balanceEl, contentRect).length;
  const weiOverflow = rectsOutside(weiEl, contentRect).length;
  return {
    skipped: false,
    balanceOverflow,
    weiOverflow,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  };
`);
check(
  "the 96-bit worst-case balance and wei fit the answer card, not clipped or pushed off-page",
  overflowCheck?.skipped === false && overflowCheck.balanceOverflow === 0 && overflowCheck.weiOverflow === 0,
  JSON.stringify(overflowCheck),
);

// ── 2.5 the "Patched in place" block strip ──────────────────────────
//
// Built from session data alone (pinnedBlock, pendingHead, deltaBytes —
// see app.js's renderBlockStrip). Its folded count must agree with the
// difference the deployment-state panel already reports, read straight
// back out of the DOM rather than re-derived here.
//
// lookup() renders the strip synchronously (session.pendingHead is
// already final by the time getBalance() resolves) but kicks off
// refreshState() without awaiting it — a real GET /head round trip. On
// localhost that resolves in ~1 ms, so #state-rows is already caught up
// by the time this reads it; over a real network it can take 100-300 ms,
// and reading #state-rows before that lands is a harness race, not a
// product bug. Poll until #state-rows' "Client caught up to" agrees with
// the strip's own head tile (both ultimately read the same
// session.pendingHead, just on different render passes), bounded so a
// genuine mismatch still fails instead of hanging.
async function readBlockStripAndState() {
  return await evaluate(`
    function blockNear(label) {
      const lines = document.getElementById("state-rows").innerText.split("\\n").map((l) => l.trim()).filter(Boolean);
      const idx = lines.findIndex((l) => l.includes(label));
      if (idx === -1) return null;
      for (let i = idx; i < Math.min(idx + 2, lines.length); i++) {
        const m = lines[i].match(/([\\d,]+)/);
        if (m) return m[1];
      }
      return null;
    }
    const strip = document.getElementById("block-strip");
    // Scoped to the caption specifically, not the whole strip's textContent —
    // the tile labels ("…009") sit right before it with no separator, so a
    // whole-strip scan can glue a tile's trailing digits onto the caption's
    // own number (e.g. "...009" + "9 finalized blocks" -> a bogus "0099").
    const captionText = strip?.querySelector(".block-strip-caption")?.textContent ?? "";
    const foldedMatch = captionText.match(/([\\d,]+) finalized block/);
    // The current (solid) tile's title carries the full, comma-grouped
    // block number session.pendingHead was rendered with — the strip's
    // own notion of "caught up to", independent of #state-rows.
    const currentTile = strip?.querySelector(".block-tile.is-current .bt-num");
    return {
      visible: !!strip && !strip.classList.contains("hidden"),
      pinned: blockNear("Hint pinned at"),
      caughtUp: blockNear("Client caught up to"),
      stripHead: currentTile ? currentTile.title : null,
      folded: foldedMatch ? foldedMatch[1] : null,
      noNewer: /no newer finalized block/.test(captionText),
    };
  `);
}

const STRIP_CONVERGE_DEADLINE_MS = 10_000;
const stripDeadline = Date.now() + STRIP_CONVERGE_DEADLINE_MS;
let blockStrip = await readBlockStripAndState();
let stripConverged = blockStrip.stripHead != null && blockStrip.caughtUp === blockStrip.stripHead;
while (!stripConverged && Date.now() < stripDeadline) {
  await new Promise((r) => setTimeout(r, 200));
  blockStrip = await readBlockStripAndState();
  stripConverged = blockStrip.stripHead != null && blockStrip.caughtUp === blockStrip.stripHead;
}
check(
  `#state-rows converges with the block strip's head within ${STRIP_CONVERGE_DEADLINE_MS / 1000}s`,
  stripConverged,
  JSON.stringify(blockStrip),
);

const stripPinned = blockStrip?.pinned != null ? Number(blockStrip.pinned.replace(/,/g, "")) : null;
const stripCaughtUp = blockStrip?.caughtUp != null ? Number(blockStrip.caughtUp.replace(/,/g, "")) : null;
const stripFolded = blockStrip?.folded != null ? Number(blockStrip.folded.replace(/,/g, "")) : null;
const expectedFolded = stripPinned !== null && stripCaughtUp !== null ? stripCaughtUp - stripPinned : null;
check("the block strip is visible after a completed lookup", blockStrip?.visible === true, JSON.stringify(blockStrip));
check(
  "its folded count matches (client caught up to) minus (hint pinned at)",
  expectedFolded !== null &&
    (expectedFolded === 0 ? blockStrip?.noNewer === true : stripFolded === expectedFolded),
  JSON.stringify({ blockStrip, expectedFolded }),
);

// The same address queried twice must not produce the same ciphertext —
// checked here in the browser, where the entropy comes from Web Crypto
// rather than from the OS backend the native tests use.
const fresh = await evaluate(`
  const tails = [];
  for (let i = 0; i < 2; i++) {
    document.getElementById("address").value = "0x5555555555555555555555555555555555555555";
    document.getElementById("form").requestSubmit();
    const deadline = Date.now() + 60000;
    while (Date.now() < deadline) {
      const wire = document.getElementById("wire-rows").innerText;
      const m = wire.match(/([0-9a-f]{64})/);
      if (m && (tails.length === 0 || m[1] !== tails[0])) { tails.push(m[1]); break; }
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  return tails;
`);
check(
  "two browser queries for the same address send different ciphertext",
  Array.isArray(fresh) && fresh.length === 2 && fresh[0] !== fresh[1],
  JSON.stringify(fresh),
);

// ── 3. an absent address is handled honestly ─────────────────────────

const absent = await evaluate(`
  const input = document.getElementById("address");
  input.value = "0x" + "de".repeat(20);
  document.getElementById("form").requestSubmit();
  const deadline = Date.now() + 60000;
  const before = document.getElementById("result").textContent;
  while (Date.now() < deadline) {
    const box = document.getElementById("result");
    const text = box.textContent;
    if (text !== before && !/Querying privately/.test(text)) {
      return { text, isZero: !!box.querySelector(".balance"), isError: !!box.querySelector(".error") };
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return { text: "timeout" };
`);

if (complete) {
  // Absence is exactly zero — and the UI must say *why* rather than just
  // printing 0.
  check(
    "an absent address in a complete set shows 0 and says the absence is server-reported, not authenticated",
    absent?.isZero === true &&
      /reported absent from the complete nonzero-balance set/.test(absent?.text ?? "") &&
      /unauthenticated/.test(absent?.text ?? ""),
    JSON.stringify(absent?.text ?? "").slice(0, 160),
  );
} else {
  // The rule that outranks everything, at the last place it can go wrong:
  // the pixels. An untracked account must render as an error, and must
  // not render a zero anywhere.
  check(
    "an untracked address in a partial set is an error, never a 0 balance",
    absent?.isError === true && absent?.isZero === false,
    JSON.stringify(absent?.text ?? "").slice(0, 160),
  );
  check(
    "and the page explains why it will not answer 0",
    /will not answer 0|absence says nothing/.test(absent?.text ?? ""),
    JSON.stringify(absent?.text ?? "").slice(0, 200),
  );
}

// ── 3.3 post-lookup traffic does not depend on the outcome (#63) ───────
//
// A server that corrupts chosen response regions can read the client's
// reaction. The browser's reaction on the wire must therefore be the same
// whether the answer was accepted or not: after `POST /answer`, nothing
// until the 12 s timer fires. Before the fix a successful lookup ended with
// an immediate `GET /head` and a failed one with nothing.
//
// A fetch wrapper inside the page logs every request in order (the real
// network sees only what the page actually sends), and can make `/answer`
// fail. The periodic `/head` poll is the one legitimate request in the
// window, so each trial waits for a tick, starts right after it, and is
// retried if its window could contain the next one.
const POLL_MS = 12_000;
const WINDOW_MS = 1_500;

await evaluate(`
  if (!window.__reqLog) {
    window.__reqLog = [];
    window.__answerMode = "pass";
    const realFetch = window.fetch.bind(window);
    window.fetch = async (input, init) => {
      const url = new URL(String(input?.url ?? input), location.href);
      const entry = { path: url.pathname, method: init?.method ?? "GET", t: performance.now() };
      window.__reqLog.push(entry);
      if (entry.path === "/answer" && window.__answerMode === "500") {
        return new Response("injected failure", { status: 500 });
      }
      const resp = await realFetch(input, init);
      if (entry.path === "/answer" && window.__answerMode === "truncate") {
        const body = new Uint8Array(await resp.arrayBuffer());
        return new Response(body.subarray(0, Math.max(1, body.length - 9)), { status: resp.status });
      }
      return resp;
    };
  }
`);

/// One trial: returns the paths requested after `/answer` within WINDOW_MS of
/// the lookup finishing, or null when the window could have held a poll tick.
async function postAnswerTraffic(mode) {
  const r = await evaluate(`
    window.__answerMode = ${JSON.stringify(mode)};
    // Wait for a periodic /head (nothing else is running), then query at once.
    const seen = window.__reqLog.length;
    const tickDeadline = Date.now() + ${POLL_MS} + 3000;
    let tickAt = null;
    while (Date.now() < tickDeadline && tickAt === null) {
      const e = window.__reqLog.slice(seen).find((x) => x.path === "/head");
      if (e) tickAt = e.t;
      else await new Promise((r) => setTimeout(r, 50));
    }
    if (tickAt === null) return { error: "no periodic /head observed" };

    const mark = window.__reqLog.length;
    document.getElementById("address").value = "${probe}";
    document.getElementById("form").requestSubmit();
    const deadline = Date.now() + 60000;
    let outcome = null;
    while (Date.now() < deadline && outcome === null) {
      const box = document.getElementById("result");
      if (box.querySelector(".balance")) outcome = "result";
      else if (box.querySelector(".error")) outcome = "error";
      else await new Promise((r) => setTimeout(r, 50));
    }
    if (outcome === null) return { error: "lookup never finished" };
    await new Promise((r) => setTimeout(r, ${WINDOW_MS}));
    const windowEnd = performance.now();
    const log = window.__reqLog.slice(mark);
    const ai = log.findIndex((x) => x.path === "/answer");
    if (ai < 0) return { error: "no /answer request was made" };
    return {
      outcome,
      after: log.slice(ai + 1).map((x) => x.method + " " + x.path),
      tickClear: windowEnd - tickAt < ${POLL_MS} - 500,
    };
  `);
  return r;
}

async function trialsFor(mode) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await postAnswerTraffic(mode);
    if (r?.error) return r;
    if (r.tickClear) return r;
  }
  return { error: "every trial's window overlapped a periodic poll tick" };
}

const okRun = await trialsFor("pass");
const failRun = await trialsFor("500");
const badRun = await trialsFor("truncate");
await evaluate(`window.__answerMode = "pass";`);

check("outcome test: a normal lookup produced an answer", okRun?.outcome === "result", JSON.stringify(okRun));
check("outcome test: a 500 from /answer shows an error", failRun?.outcome === "error", JSON.stringify(failRun));
check("outcome test: a corrupted /answer body shows an error", badRun?.outcome === "error", JSON.stringify(badRun));
check(
  "after /answer the page sends no request on a successful lookup",
  Array.isArray(okRun?.after) && okRun.after.length === 0,
  JSON.stringify(okRun?.after ?? okRun),
);
check(
  "after /answer the page sends no request when /answer fails (500)",
  Array.isArray(failRun?.after) && failRun.after.length === 0,
  JSON.stringify(failRun?.after ?? failRun),
);
check(
  "after /answer the page sends no request when the body is corrupted",
  Array.isArray(badRun?.after) && badRun.after.length === 0,
  JSON.stringify(badRun?.after ?? badRun),
);

// ── 3.4 the cached hint round-trip (ADR-0038) ─────────────────────────
//
// Section 1's own boot just cached this origin's hint bytes in
// IndexedDB, keyed by epoch. This is the point of the whole feature: a
// second visit — modelled here as `Page.navigate` reloading the same page
// in the same browser profile (IndexedDB persists across a navigation
// within one run, which is what makes this testable at all — a fresh
// `mkdtemp` profile is what makes it *not* leak between separate re-runs
// of this whole script) — must boot without a single body-bearing
// `GET /setup`, and must still answer a real query correctly.
//
// Deliberately runs *before* section 3.5 below: that sub-test injects a
// persistent `Page.addScriptToEvaluateOnNewDocument` hook (faking
// `deviceMemory` and the HEAD `/setup` probe) that survives every
// subsequent navigation for the rest of this process, which would force
// the capacity gate open again here and stop `boot()` from running
// automatically — this phase needs the page in its ordinary, unrigged
// state.
{
  const setupGetsBefore = setupGetLog.length;
  const t0 = Date.now();
  await send("Page.navigate", { url: `${base}/` });

  const rebooted = await pollForBoot(BOOT_BUDGET_MS);
  const cachedBootMs = Date.now() - t0;
  check("a second visit boots successfully from the cached hint", rebooted?.ok === true, rebooted?.error ?? "");
  check(
    "...with no body-bearing GET /setup at all — the whole point of caching the hint",
    setupGetLog.length === setupGetsBefore,
    setupGetLog.slice(setupGetsBefore).join(" | "),
  );

  const readyNote = await evaluate(`return document.getElementById("ready-note").textContent;`);
  console.log(`        cached reboot: ${cachedBootMs} ms wall clock (navigate → query box visible); page says: "${readyNote}"`);
  check(
    "the ready line says the hint came from this browser's cache",
    /cache/i.test(readyNote ?? ""),
    JSON.stringify(readyNote ?? ""),
  );

  // And it still answers correctly — a cache hit must be functionally
  // identical to a fresh download, not merely fast. Reuses `probe` (the
  // same address section 2 queried) so the comparison is apples to apples.
  const cachedLookup = await evaluate(`
    const input = document.getElementById("address");
    input.value = "${probe}";
    document.getElementById("form").requestSubmit();
    const deadline = Date.now() + 60000;
    while (Date.now() < deadline) {
      const box = document.getElementById("result");
      const wei = box.querySelector(".wei");
      const err = box.querySelector(".error");
      if (wei) return { ok: true, wei: wei.textContent };
      if (err) return { ok: false, error: err.textContent };
      await new Promise((r) => setTimeout(r, 100));
    }
    return { ok: false, error: "timed out waiting for a result" };
  `);
  check("a lookup completes after the cached boot", cachedLookup?.ok === true, cachedLookup?.error ?? "");
  check(
    "...and matches the original session's answer for the same address exactly",
    cachedLookup?.wei === lookup?.wei,
    `got ${JSON.stringify(cachedLookup?.wei)} vs original ${JSON.stringify(lookup?.wei)}`,
  );
}

// ── 3.4b the cached hint is verified, and heals itself (ADR-0065, #81) ────
//
// The cache used to hand back whatever bytes it held: a flipped bit on disk, an
// entry written by another build, or a planted hint all booted, and a wrong hint
// persisted across reloads even after the server was honest again. Each case
// below tampers with the entry the previous boot left in IndexedDB, reloads, and
// asserts the cache was *not* trusted: the ready line says "downloaded", one real
// GET /setup went out, and a lookup is correct. The last case models the entry
// Tier 1 cannot catch (a poisoned hint whose digest was fixed up to match): it
// boots from the cache, its lookup fails the noise-margin self-check (ADR-0064)
// instead of showing a number, and that failure evicts it, so the next boot is
// a clean download. Mock only: each case re-downloads the hint.
if (expectMock) {
  // Runs in the page: opens the hint cache and leaves `db`, `meta`, `getChunk`,
  // `putChunk`, `putMeta` in scope for the snippet appended to it.
  const IDB_PRELUDE = `
    const req = (r) => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    const db = await req(indexedDB.open("risepir-hint-cache"));
    const metas = await req(db.transaction("meta").objectStore("meta").getAll());
    const meta = metas[0];
    const done = (tx) => new Promise((res, rej) => { tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); });
    const getChunk = (i) => req(db.transaction("chunks").objectStore("chunks").get([meta.epoch, i]));
    const putChunk = async (rec) => { const tx = db.transaction("chunks", "readwrite"); tx.objectStore("chunks").put(rec); await done(tx); };
    const putMeta = async (m) => { const tx = db.transaction("meta", "readwrite"); tx.objectStore("meta").put(m); await done(tx); };
    const sha = async (u8) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", u8))).map((b) => b.toString(16).padStart(2, "0")).join("");
  `;
  const tamper = (body) => evaluate(`${IDB_PRELUDE} const out = await (async () => { ${body} })(); db.close(); return out;`);

  const lookupViaDom = () =>
    evaluate(`
      const input = document.getElementById("address");
      input.value = "${probe}";
      document.getElementById("form").requestSubmit();
      const deadline = Date.now() + 60000;
      while (Date.now() < deadline) {
        const box = document.getElementById("result");
        const wei = box.querySelector(".wei");
        const err = box.querySelector(".error");
        if (wei) return { ok: true, wei: wei.textContent };
        if (err) return { ok: false, error: err.textContent };
        await new Promise((r) => setTimeout(r, 100));
      }
      return { ok: false, error: "timed out waiting for a result" };
    `);

  /// Reload, wait for boot, and report what the page says and how many body-
  /// bearing GET /setup went out.
  async function reload() {
    const before = setupGetLog.length;
    await send("Page.navigate", { url: `${base}/` });
    const r = await pollForBoot(BOOT_BUDGET_MS);
    const note = r?.ok ? await evaluate(`return document.getElementById("ready-note").textContent;`) : "";
    return { ok: r?.ok === true, error: r?.error ?? "", note: note ?? "", gets: setupGetLog.length - before };
  }

  /// One tamper-then-reload case that must fall back to the network.
  async function mustNotTrust(name, body) {
    const before = await tamper(body);
    const r = await reload();
    check(`${name}: the page still boots`, r.ok, r.error);
    check(`${name}: the entry is not trusted (ready line says downloaded, not cache)`, /downloaded/.test(r.note) && !/cache/i.test(r.note), JSON.stringify(r.note));
    check(`${name}: exactly one real GET /setup followed`, r.gets === 1, `${r.gets} GET /setup`);
    const l = await lookupViaDom();
    check(`${name}: a lookup is correct`, l?.ok === true && l.wei === lookup?.wei, JSON.stringify(l));
    return before;
  }

  const sane = await tamper(`
    const chunks = await getChunk(0);
    return { schema: meta.schema, complete: meta.complete, n: Array.isArray(meta.chunkSha256) ? meta.chunkSha256.length : -1,
             hex: (meta.chunkSha256 ?? []).every((d) => /^[0-9a-f]{64}$/.test(d)), size: meta.chunkSize, haveChunk: !!chunks,
             match: !!chunks && (await sha(chunks.bytes)) === meta.chunkSha256?.[0] };
  `);
  check(
    "the cache entry carries schema 2, a per-chunk SHA-256 list and the chunk size, and chunk 0 matches its digest",
    sane?.schema === 2 && sane.complete === true && sane.n >= 1 && sane.hex && sane.size === 16 * 1024 * 1024 && sane.match,
    JSON.stringify(sane),
  );

  await mustNotTrust(
    "one flipped byte in a stored chunk",
    `const c = await getChunk(0); c.bytes[100] ^= 0xff; await putChunk(c); return true;`,
  );
  await mustNotTrust(
    "a corrupted chunk digest in the meta record",
    `const d = meta.chunkSha256?.[0] ?? "0".repeat(64); (meta.chunkSha256 ??= [])[0] = (d[0] === "0" ? "1" : "0") + d.slice(1); await putMeta(meta); return true;`,
  );
  await mustNotTrust(
    "an entry from the old cache format (no schema, no digests)",
    `delete meta.schema; delete meta.chunkSha256; delete meta.chunkSize; await putMeta(meta); return true;`,
  );
  await mustNotTrust(
    "a missing chunk",
    `const tx = db.transaction("chunks", "readwrite"); tx.objectStore("chunks").delete([meta.epoch, 0]); await done(tx); return true;`,
  );

  // After a clean download the entry is back in the current format, so the
  // *next* boot is a cache hit again -- the self-healing did not just turn the
  // cache off.
  {
    const r = await reload();
    check("after the heal the next boot is served from the cache again", r.ok && /cache/i.test(r.note) && r.gets === 0, JSON.stringify(r));
  }

  // A poisoned hint with a matching digest passes every Tier 1 check. Random
  // words from inside the first segment's hint (past the 137-byte header, short
  // of the next segment's length prefix) still decode as a well-formed bundle,
  // so only the noise-margin self-check can see it.
  await tamper(`
    const c = await getChunk(0);
    const from = 4096;
    const to = Math.min(c.bytes.length, from + 1_000_000);
    for (let i = from; i < to; i += 65536) crypto.getRandomValues(c.bytes.subarray(i, Math.min(to, i + 65536)));
    await putChunk(c);
    (meta.chunkSha256 ??= [])[0] = await sha(c.bytes);
    await putMeta(meta);
    return true;
  `);
  {
    const r = await reload();
    check("a poisoned hint with a matching digest still boots from the cache (Tier 1 cannot see it)", r.ok && /cache/i.test(r.note) && r.gets === 0, JSON.stringify(r));
    const l = await lookupViaDom();
    check(
      "...but its lookup fails the integrity self-check instead of showing a balance",
      l?.ok === false && /integrity self-check/.test(l.error ?? ""),
      JSON.stringify(l),
    );
    check("...and the error tells the user to reload for a fresh hint", /reload/i.test(l?.error ?? ""), JSON.stringify(l?.error));
    const left = await evaluate(`
      const req = (r) => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
      const db = await req(indexedDB.open("risepir-hint-cache"));
      const n = await req(db.transaction("meta").objectStore("meta").count());
      db.close();
      return n;
    `);
    check("...and the poisoned entry was evicted by that failure", left === 0, `${left} meta records left`);
    const next = await reload();
    check("the next boot is not served from the poisoned entry", next.ok && /downloaded/.test(next.note) && next.gets === 1, JSON.stringify(next));
    const l2 = await lookupViaDom();
    check("...and a lookup is correct again", l2?.ok === true && l2.wei === lookup?.wei, JSON.stringify(l2));
  }
}

// ── 3.5 the capacity gate actually gates (mock only) ─────────────────
//
// ADR-0032's REFUSE path is a designed no-op against mock's ~1.77 MB
// hint, so nothing anywhere exercised it in a real browser: a regression
// letting preflight() fall through to boot() on REFUSE, or leaving
// "Download anyway" dead, passed every gate. This phase makes the gate
// fire against the same mock server by giving the *page* a rigged view
// of the world — `navigator.deviceMemory` pinned to 4 and the HEAD
// /setup probe answered in-page with a complete-set-sized
// Content-Length — then asserts the one thing the gate is for: **no GET
// /setup happens before consent, one happens after.** The interception
// lives entirely inside the page (CDP-injected before its scripts run),
// so the network assertions below observe the real wire.
if (expectMock) {
  // Section 1's own boot already cached this origin's hint in IndexedDB
  // (ADR-0038) — left in place, "Download anyway" below would be a cache
  // hit and legitimately fetch *zero* bytes, which would be the caching
  // feature working, not a broken gate, but would make the "exactly one
  // GET /setup followed consent" check below meaningless. Clearing it
  // first restores this sub-test's original, narrower question: does
  // consent actually trigger the network fetch it is supposed to gate?
  // The cache round-trip itself is section 3.6's job, not this one's.
  await evaluate(`
    if (typeof indexedDB !== "undefined" && indexedDB.databases) {
      const dbs = await indexedDB.databases();
      await Promise.all(dbs.map((d) => new Promise((res) => {
        const req = indexedDB.deleteDatabase(d.name);
        req.onsuccess = req.onerror = req.onblocked = () => res();
      })));
    }
    return true;
  `);

  const setupGetsBefore = setupGetLog.length;

  await send("Page.enable");
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: `
      Object.defineProperty(Navigator.prototype, "deviceMemory", { get: () => 4, configurable: true });
      const realFetch = window.fetch;
      window.fetch = function (input, init) {
        const url = typeof input === "string" ? input : input?.url ?? "";
        const method = (init?.method ?? (typeof input === "object" ? input?.method : "") ?? "GET").toUpperCase();
        if (method === "HEAD" && url.includes("/setup")) {
          // The complete mainnet set's measured size: with deviceMemory 4
          // (budget 2.0 GB) the 3x peak estimate must land on REFUSE.
          return Promise.resolve(new Response(null, { status: 200, headers: { "content-length": "830728800" } }));
        }
        return realFetch.call(this, input, init);
      };
    `,
  });
  await send("Page.navigate", { url: `${base}/` });

  // The gate must render instead of the download starting.
  let gate = null;
  for (const deadline = Date.now() + 20_000; Date.now() < deadline; ) {
    try {
      gate = await evaluate(`
        const g = document.getElementById("capacity-gate");
        if (g && !g.classList.contains("hidden")) {
          return {
            lede: document.getElementById("capacity-gate-lede").textContent,
            bootHidden: document.getElementById("boot").classList.contains("hidden"),
          };
        }
        return null;
      `);
      if (gate) break;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  check("a refused device sees the capacity gate, not a download", gate !== null, "gate never rendered");
  check(
    "the gate names the memory problem",
    /bigger than this device says/.test(gate?.lede ?? ""),
    JSON.stringify(gate?.lede ?? ""),
  );
  check("the setup panel is hidden while the gate is up", gate?.bootHidden === true);
  check(
    "no GET /setup fired before consent — the whole point of the gate",
    setupGetLog.length === setupGetsBefore,
    setupGetLog.slice(setupGetsBefore).join(" | "),
  );

  // "Download anyway" must be a real door, not a label: one click, and
  // the very boot() a capable device runs unconditionally.
  await evaluate(`document.getElementById("capacity-continue").click(); return true;`);
  const rebooted = await pollForBoot(BOOT_BUDGET_MS);
  check("Download anyway boots the client end-to-end", rebooted?.ok === true, rebooted?.error ?? "");
  check(
    "and exactly one GET /setup followed consent",
    setupGetLog.length === setupGetsBefore + 1,
    setupGetLog.slice(setupGetsBefore).join(" | "),
  );
}

// ── 4. nothing broke quietly ─────────────────────────────────────────

const csp = consoleErrors.filter((e) => /Content Security Policy|Refused to/i.test(e));
check("no Content-Security-Policy violations", csp.length === 0, csp.join(" | "));
check(
  "no uncaught page errors",
  consoleErrors.length === 0,
  consoleErrors.slice(0, 3).join(" | "),
);

// Every request the page made this run — the self-hosted fonts are the
// point (ADR-0049): a page that could reach anything else would defeat
// the same purpose `connect-src 'self'` already serves for the protocol.
const baseOrigin = new URL(base).origin;
const offOrigin = allRequestUrls.filter((u) => {
  if (u.startsWith("data:")) return false;
  try {
    return new URL(u).origin !== baseOrigin;
  } catch {
    return true;
  }
});
check(
  "every network request the page made is same-origin",
  offOrigin.length === 0,
  offOrigin.slice(0, 5).join(" | "),
);

console.log(`\n${failures === 0 ? "PASS" : "FAIL"}: ${failures} failing check${failures === 1 ? "" : "s"}\n`);
process.exit(failures === 0 ? 0 : 1);
