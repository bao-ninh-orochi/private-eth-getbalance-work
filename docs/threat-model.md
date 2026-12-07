# Threat model

*What this system defends against, what it detects, and what it plainly does
not — the adversary definitions every other security decision in this repo
hangs on. Written 2026-07-21 (ADR-0020). If a change alters any boundary
below, update this document in the same commit.*

The system: a server follows Ethereum mainnet and answers `eth_getBalance`
via LWE keyword-PIR (RisePIR over a Segmented Cuckoo Filter) without learning
which account was asked. Two listeners: the binary PIR transport on `:8645`
(`/setup`, `/answer`, `/delta/{block}`, `/sync`, `/head`, `/mode`) and a
JSON-RPC front end on `:8545`. In the remote deployment shape, the front end
and PIR client run on the *user's* machine (`risepir-rpc client`) and only
PIR messages cross the network.

## 1. Assets

| asset | held by | worth protecting because |
|---|---|---|
| **Which address was queried** | the user | the entire point of the system; linking address ↔ requester deanonymizes holdings |
| **Answer integrity** | both | the repo's first binding rule: *never return a wrong answer* — a silently wrong balance is total failure |
| **The stored balance set** | operator | corrupting it converts into wrong answers downstream |
| **Availability** | operator | a PoC concern only; documented, mostly undefended |

## 2. Actors and what each is trusted with

| actor | trust assumption |
|---|---|
| PIR operator | **honest-but-curious** (runs the protocol as written, may inspect everything it sees) — the load-bearing assumption; see §4 |
| Feed provider (dRPC) | untrusted, and only partly audited: a systematic error is *likely* to be caught, a targeted one usually is not (§6: unpredictable sampling plus a reference-block cross-check at each checkpoint, ~0.1% per targeted single-account lie from sampling alone); nothing is prevented |
| Reconcile provider (publicnode) | trusted to be independent of the feed provider; only makes the feed audit meaningful, and a feed and reference that collude go undetected (§6) |
| Network observer | untrusted for content; **conceded the metadata of §5** |
| Anyone who can send bytes to the listeners | fully untrusted (§3) |
| The Rust dependency graph | **locked and gated, not audited.** `Cargo.lock` is committed and every build and deploy is `--locked` (ADR-0070); `cargo deny` (advisories, licenses, sources) is the gate, run locally before a merge and, once GitHub Actions is re-enabled, by CI and the nightly (Actions is currently **disabled** on this repository for the minutes quota, deploy.md §3.9, so nothing runs it automatically today). The IKPIR primitive, which holds the cryptography, is **unaudited** by anyone; it is pinned to the tag `v0.2.0-perf` of a public personal fork (ADR-0045/0046), which `Cargo.lock` resolves to one exact commit. Registry crates are trusted as published, with advisories as the only check |

## 3. Adversary: anyone who can reach the listeners

**Capability:** send arbitrary bytes to `:8645`/`:8545`; open many
connections.

**Guaranteed:** malformed, truncated, or adversarial input produces a clean
error — never a panic, never an attempted oversized allocation, and never a
value that decodes "successfully" into something a PIR call indexes
out-of-bounds. Mechanisms: request bodies are size-capped before buffering
(`/answer`'s limit is the exact query length plus 4 KiB, derived from the geometry at router construction, ADR-0068; `MAX_ANSWER_BODY_BYTES` is the router-wide default, `risepir-http/src/node.rs`); every wire length is
validated against bytes-actually-present before allocation, and query/response
/hint segment lengths are checked **exactly** against the deployment geometry,
not merely bounded (`risepir-http/src/wire.rs` module docs — the exactness is
load-bearing: upstream slices on that assumption with only a
`debug_assert`). Enforced by unit tests, in-tree byte-fuzz tests, and
coverage-guided fuzz targets (`fuzz/`).

**Asymmetric denial of service (#74, ADR-0066 edge, ADR-0068 server).** Three
requests cost the server far more than the caller, and are now bounded
in-process. `POST /answer` has a server-side compute cost by design (a PIR
answer touches the whole database, ~23.6 GB at the deployed geometry): scans
run on blocking threads, at most 2 at a time, behind a queue of 16
(`ANSWER_MAX_RUNNING`, `ANSWER_MAX_QUEUED`); a request past the queue is
`503` with `Retry-After`, malformed bodies are rejected before they can queue,
a request whose client left while queued is never scanned, and the body is
capped at the exact query length plus 4 KiB, derived from the geometry. So a
handful of forged valid-length queries can no longer stall the runtime, the
follow loop, `/head` or autosave. `GET /sync` coalesces and encodes off the
store's lock, two at a time, with the last four encoded responses memoized, so
a maximal-range request costs one coalesce per distinct range, not one per
request, and no longer blocks `apply_block`. `GET /setup` is a ~553.82 MB
response at the deployed geometry (~46.51 MB at 1M-account partial scale,
ADR-0034): every reader of one generation shares one refcounted buffer, and a
reader that stalls across a regeneration pins its generation's buffer, so live
buffers are bounded at `MAX_LIVE_SETUP_GENERATIONS = 3`; past that a
regeneration is `503` + `Retry-After: 300` rather than another 553 MB
allocation, which bounds resident memory (about 2.8 GB) even if the edge
timeout is misconfigured or the port is exposed directly.

**Not guaranteed:** resistance to volumetric denial of service. What the
bounds above do and do not mean: they cap the work and memory one cheap
request can cause, not the rate or number of requests a source may send. The
shared `/answer` queue can still be kept full by a sender with 18 requests in
flight, which denies honest `/answer` requests (`503`) without stalling
anything else; three stalled `/setup` connections, one per generation, deny
*new* bootstraps until the edge `write` timeout cuts them (existing clients
and every other route are unaffected). An attacker's own `/answer` latency
reveals server load (queue wait), never another user's query. Per-client
rate limiting and quotas (they need a trusted-proxy source address), a CDN
for `/setup` (it must authenticate the bytes first, ADR-0068), and **egress
cost** (~$0.05 per `/setup` download against a credit-funded account) remain
open. The mitigation for the last is operational: an AWS Budget alarm on data
transfer, and optionally per-source connection limits at the host firewall
(deploy.md §3.7). `/metrics` gains gauges for answer running/queued, sync
running and live setup generations, and a per-route overload-refusal counter,
so an attack of this kind is visible on the host.

The same discipline runs in the *other* direction: the Rust client transport
(`risepir-http/src/client.rs`) and the browser client (`web/pir.js`) cap every
response body per endpoint before buffering (a declared `Content-Length` over
the cap is refused unread, and a running byte count cuts the stream) and bound
connect/stall time, so a hostile or wedged **server** cannot make a front end
buffer an unbounded body or wait forever on silence (a stalled stream is cut
after 30 s natively and 45 s in the browser; the server can still delay or
refuse service, which is availability, §8), through `/setup` or through
`/sync`/`/answer` (the setup bundle's
own dimensions are checked against the client policy before any is used to
size an allocation, a delta is checked against the geometry and a cell cap
before any of it is applied, and the caps are derived, not guessed; limits in
ADR-0062). The
state-file loader applies it to disk
input too: every in-file size is bounded by the bytes the file really has
left before anything is allocated (`setup_len`, and `cells_len`, which must
make the tail exactly cells plus the checksum), every stored backend
parameter and the item count is cross-checked against the geometry (the
reshape dimensions are re-derived, `lwe_dim` has a hard ceiling), and a
journal header or record cannot overflow a height or claim more items than
slots — "validate every length before allocating" holds on every input path,
not just the listener. That bounds what a hostile file can *cost*; whether it is *genuine* is the
optional keyed MAC below. Because a
fuzzer cannot satisfy those checksums either, the state-file and journal
fuzz targets seal or frame their own inputs with the real encoders so the
parsers behind the checksums are exercised (`fuzz/`, `docs/verification.md`).

**State-file, journal and quarantine tampering (#78, ADR-0069).** The
persisted set is authenticated, by default, only by unkeyed xxh3 checksums,
which anyone who can write the files can recompute: a forged but well-formed
state file loads, and forged balances then persist across restarts. The
operator streams a 24 GB file between hosts (scp/rsync, a shared bucket, a
restored volume), so "anyone who can write it" is a real set. With
`--state-key-file` (a 32-byte secret, never on argv) the state file
(`<state>.mac`, HMAC-SHA256 over every byte), the journal (`RPJL2`, a tag per
record bound to the header tag) and the quarantine sidecar (a tagged
version 2) must all verify under the key, and a file that does not is refused:
without the key an attacker cannot produce a loadable file. A key with a
missing sidecar is a hard error, never a downgrade (deleting the sidecar is the
obvious attack); the quarantine sidecar is covered because dropping an entry
would serve a quarantined key as `0x0`.

*Does not protect against:* any process that can read the key (the service
user, root); a malicious operator (§4.2); **rollback** to an older genuine
file set (it costs replay time only, and an older quarantine sidecar is the
same non-goal); and parse-before-verify exposure (the MAC is checked after the
single streaming pass, because a second 24 GB read is not acceptable, so a
keyless attacker still reaches the parser; the bounded loader above is why that
is safe, and nothing parsed is used until the MAC verifies). **The
`<state>.halted` marker is not authenticated:** deleting it makes the next
start resume following a store that may be wrong (an integrity-by-omission
act). A MAC cannot prevent that: it needs the same file access that could
delete the state file itself (also unpreventable), which the MAC stops only
from being *replaced* with a forgery. Without a key none of this applies and the files are authenticated
only against accidents; that is the default, and the live deployment has no key
until the operator enables one (deploy.md, "Authenticating the persisted
state").

**Host compromise: what a code-execution bug in the server reaches (#67, ADR-0071).**
The assumption is a memory-safety or logic bug reachable from the network that
gives an attacker code execution, or an arbitrary file write, inside
`risepir-rpc`. Before this change the process ran as `ubuntu`, a login user with
passwordless sudo that owned the served `web/` assets, its own `~/.ssh` and
shell files, and had no sandbox beyond `NoNewPrivileges` and `PrivateTmp`
(`systemd-analyze security` 8.7 EXPOSED), so that one bug also reached the
served client, persistence over SSH and, at the next `sudo`, root. The
shipped unit (`ops/systemd/risepir.service`) now runs the server as `risepir`: a system account
with no login shell, no home and no sudo; the binary and the served client are
root-owned and read-only to it under `/opt/risepir`; `/home` is invisible; the
only writable path is its own state directory `/var/lib/risepir`; it has no
capabilities, cannot gain privileges, and is confined by a syscall filter, an
address-family allowlist and `MemoryDenyWriteExecute`. *Closed:* rewriting the
binary or the client on disk (so a restart cannot serve a planted page),
persistence through login files, reaching the operator's sudo from the service,
and touching any file outside the state directory. *Not closed:* the process
still serves its assets from memory, so an attacker already executing in it can
alter what that process serves until it is restarted (the delivered client is
protected only by TLS and the DNS/CA controls, §4.2); it can overwrite the state
directory (which only the keyed MAC of ADR-0069 makes detectable, and not with a
key the process can read); it can use the provider network access the server
needs; and the host kernel and the operator account are outside this boundary.
Sandbox score and the live migration are operator-verified, not asserted by the
repo (deploy.md "Hardened systemd install").

**Drive-by web pages and DNS rebinding (the local JSON-RPC port, #73).**
`127.0.0.1:8545` is reachable by any page the user visits, so loopback is not
a boundary by itself. Two attacks: a page `POST`s `Content-Type: text/plain`
(a "simple" request that needs no CORS preflight) and so drives lookups, which
also lets it observe when a lookup holds the session lock; and a page that
rebinds its own name to `127.0.0.1` becomes same-origin and can *read*
responses. Both are closed in `rpc_guard.rs` before the body is read (ADR-0067):
`Content-Type` must be `application/json` (a page cannot send that cross-site
without a preflight, which is answered only for `--allow-origin`), `Host` must
be `localhost` or an IP literal or an `--allow-host` name (rebinding forges a
name, not an IP literal), and `Origin` must be absent, an `--allow-origin`
value, or a browser-extension origin. No CORS header is sent unless
`--allow-origin` is set. **Not defended:** an installed browser extension (it
can already talk to localhost; MetaMask needs this), and any local process,
which is outside the listener adversary. With `--proxy-upstream` the upstream
URL (which may hold an API key) is no longer echoed to the caller or printed in
full at startup, redirects are not followed, the upstream response is capped
at 8 MiB, and signing/account methods are not forwarded. Operator-supplied
`--feed-url` values that carry keys are still printed by two log lines (the
feed's trace-size line and the `feed <urls>` startup failure); transport
errors are now stripped of the URL, the rest is recorded in ADR-0067 as a
follow-up.

## 4. Adversary: the PIR operator

### 4.1 Honest-but-curious (assumed)

**Guaranteed, against an operator that runs the protocol as written (an
honest-but-curious operator, and only that):** the operator does not learn which
account a query targets.
The query is an LWE encryption of a unit selector; distinguishing targets
reduces to decision-LWE at the deployed parameters. This holds
per-query with no bound on query count, and the single-server setting means
there is no non-collusion assumption to violate. It also assumes the client is
the unmodified build, delivered over HTTPS by a party you trust (§4.2: whoever
serves the page chooses the client). It does **not** cover an operator that
deviates from the protocol: one that supplies weak LWE parameters (closed by the
client floor, ADR-0062) or corrupts chosen parts of an answer and watches for a
reaction (§4.3, **not defended**).

**The operator still sees:** that a query happened, from which IP, when, how
often; the client's pinned epoch (a `/sync?from=…` or `/delta/{block}` fetch
names the blocks the client lacks, dating its bootstrap). None of this names
the account, but see §5 for what correlation can do with it.

### 4.2 Malicious (NOT defended — the honest gap)

Two things a dishonest operator can do are documented: serve a wrong balance
(below), and probe which account is queried by corrupting parts of a response
and watching for a reaction (§4.3). Neither is defended.

**A dishonest operator can serve a wrong balance that passes every client
check.** The client's `key_tag` and checksum (ADR-0009) are recomputed over
whatever value the store holds; an operator who *places* a forged
value under an account's key produces a perfectly consistent forgery. The
client has no independent reference — and cannot fetch one per-query without
revealing the address, which would defeat the system. Every integrity
mechanism in this repo (ADR-0005's `|Δ| < p` bound, ADR-0009,
ADR-0017's verified store scan) defends against *accident* — bugs,
corruption, collisions — not against the operator lying.

Posture (ADR-0020): this is a **documented trust assumption plus
operator-side detection**, stated here, in the README, and in the web UI's
section "What this does not protect" (which links here). Detection rungs, in
increasing strength, are future work: a signed per-block store digest (makes
*global* tampering attributable), public anchoring of that digest (stops
serving different histories to different clients), full verifiable PIR
(VeriSimplePIR-style — a research effort, and none of the weaker rungs stop
*targeted* lying to one user; anything describing them must say so).

**An active operator choosing weak LWE parameters is closed (ADR-0062).**
The privacy of a query rests on two numbers the server supplies in `/setup`: the
LWE dimension `n` and the error width `sigma`. With a near-zero `sigma` or a
small `n` the operator (or an on-path party) can solve for the client's secret
and read which account was queried, while every balance still decodes correctly
and nothing looks wrong. Every client now refuses a bundle below a compile-time
**floor** (`n >= 1275`, `sigma >= 6.4`, the deployed parameter set, and
ceilings `n <= 4096`, `sigma <= 64`), checks every segment, and recomputes the
geometry from the cuckoo parameters instead of trusting the server's copy, all
before any hint is read. The floor is code, not configuration: there is no flag
or setting that weakens it, so a downgrade needs a client release and an ADR.
`epoch` deliberately does **not** cover the parameters: it identifies a hint
lineage for `/sync` and `/answer`, and widening it would invalidate every cached
bundle for no gain over the floor. Two limits: the floor equals the deployed
parameters and its bit-security has not been re-estimated in this change (an
operator/author follow-up, ADR-0062), and `q = 2^32` is fixed in the pinned
primitive, not carried on the wire, so it is not a runtime check.

**Without TLS this assumption silently widens.** Plain HTTP means anyone
on-path can *be* the operator (swap `/setup`, serve their own answers).
An active MITM tampering with a response falls into one of three classes
(ADR-0064), only the first of which the client can detect:

1. *Unstructured corruption* (bit flips, garbling, a wrong or poisoned hint, a
   wrong-lineage response) leaves a rounding residual that is uniform instead
   of small LWE noise. The client's noise-margin self-check turns it into an
   error (`NoiseMarginExceeded`, JSON-RPC `-32000`): a corrupted queried row of
   88 cells slips through with probability `2^-88`, a single cell with 1/2.
   (The checksum alone did not do this: in complete mode a corrupted
   fingerprint or `key_tag` cell makes the scan miss, which reads as `0x0`.)
2. *Structured shifts*, by an exact multiple of the plaintext scale, add no noise
   and are indistinguishable from a database with different contents. The
   layout is public, so an on-path party or the operator can add one on the
   fingerprint cell of every slot with no knowledge of the queried row and
   force a present account to read as absent: `0x0` in complete mode,
   probability 1. Forging a different non-zero balance additionally has to pass
   the 16-bit checksum (about `2^-16` per attempt). **Undefended** against the
   operator by design (above), and against an on-path attacker until TLS (below).
   The web UI therefore says a complete-mode zero is *reported* absent and
   unauthenticated. The checksum is not widened or keyed (ADR-0064): that only
   helps against the on-path forger of a non-zero balance, which TLS closes.
3. *Wholesale session replacement* is indistinguishable from a different
   operator.

TLS is therefore a hard prerequisite for any deployment where "the operator" is meant to name a
specific party — until then, trust extends to the network path.

**As of 2026-07-26 the public deployment has TLS** (Caddy + Let's Encrypt in
front of a loopback-only `:8645`, deploy.md §3.7), which closes the on-path
gap above **once the browser is on HTTPS** — and, in closing it, names the
parties. TLS alone leaves the first hop open: a first visit, a typed
hostname or an `http://` link starts on port 80, whose redirect an on-path
attacker can suppress while serving a modified client. Since ADR-0066 the
edge sends `Strict-Transport-Security: max-age=63072000; includeSubDomains`
for `demo.risepir.org`, which closes that hole for any browser that has
**seen the header once**; a browser that has never visited is still exposed,
because `demo.` is not on the HSTS preload list (preload is keyed on the
apex and is an operator decision, ADR-0066). The apex page's `site/_headers`
asks for a shorter HSTS pin (`max-age=31536000`, no `includeSubDomains` or
`preload`), but that file takes effect only when the operator deploys `site/`,
and whether Pages honours HSTS from `_headers` is unverified (check with
`curl -sI https://risepir.org | grep -i strict`; ADR-0066); until then the apex
has no HSTS. *Who* is now trusted is
worth being explicit about, because it is more than "the operator":

- **Whoever controls the DNS record.** Anyone who can repoint the hostname at
  another machine can obtain a valid certificate for it, since DNS control is
  the whole of what Let's Encrypt verifies. They would then serve a wasm
  client of their choosing under this name.
- **The CA.** A mis-issued certificate has the same effect.
- Both are the *same category* as ADR-0019's disclosed code-delivery trust —
  the page's crypto is delivered by the party serving the page — just widened
  from one party to three. TLS does not remove that trust; it makes it
  attributable to named parties rather than to anyone on the path.

**The provider legs.** The same TLS reasoning applies to the server's own
connections to the feed and reference providers (§6). Until PR #85 the locked
TLS stack (`webpki-roots`, `rustls-webpki`) trusted emSign intermediates whose
keys had leaked (RUSTSEC-2026-0381/0382), so an on-path attacker able to forge
such a certificate could impersonate a provider and feed the server poisoned
data. The lockfile now carries the patched versions, and `cargo deny` is the
gate that keeps an advisory like that from sitting unseen; a deployed binary
only has the fix once it is rebuilt from that lockfile (operator step,
deploy.md §3.8).

**As of 2026-08-17 the name is `demo.risepir.org`, a registered domain**
(deploy.md §3.7), which is the "buys a domain it controls" mitigation this
section used to only recommend. It does not remove the trust above — DNS
control still implies certificate control, inherently — but it shrinks and
hardens the set of parties who hold it:

- **Out:** DuckDNS, a free service authenticated by a bearer token with no
  second factor, plus a subdomain the operator never owned. This was true of
  the *design* from 2026-08-17 but not of the deployment, which kept serving
  the DuckDNS name (valid certificate, same client) until ADR-0066 removed it
  from the Caddyfile. The remaining host-side steps (delete the DuckDNS
  record, retire the token, remove the stored certificate key, scrub images
  that captured the token) are operator actions, deploy.md §3.7.
- **In:** Cloudflare, as registrar and DNS for a domain held on an account
  with 2FA and a registrar lock (`clientTransferProhibited`).
- **New, and not previously available on a free subdomain:** DNSSEC on the
  zone, and CAA records — which narrow "any of ~50 public CAs may issue for
  this name" to five.

  Five, not one, and the gap is worth recording because it is invisible in the
  dashboard. The zone's own CAA record is `0 issue "letsencrypt.org"`, but
  Cloudflare **injects additional CAA records authorising its own CAs** the
  moment any CAA record exists in a zone it serves, so that Universal SSL can
  still issue. Those injected records do not appear in the DNS UI — `dig CAA
  risepir.org` returns eleven records where the dashboard lists two. The
  effective issuer set is Let's Encrypt, Google Trust Services, SSL.com,
  Sectigo and DigiCert. They cannot be removed without disabling Universal SSL
  for the whole zone.

  For the same reason the zone's `0 issuewild ";"` is **inert**: CAA is a union
  of permissions rather than a veto, so an injected `issuewild "letsencrypt.org"`
  authorises wildcards regardless of what `;` says. Read the policy with `dig`,
  never from the dashboard — this is a case where the UI and the DNS disagree.

One deliberate non-change belongs here, because it is the obvious future
"optimization" that would silently undo the above: the `demo.` record is
**DNS-only (unproxied)** at Cloudflare. Enabling the proxy would terminate
TLS at Cloudflare and re-add exactly one party to the code-delivery chain
this section exists to enumerate. PIR queries are LWE ciphertexts and stay
private under a proxy; the wasm client is what must not gain a party. Any
future CDN for `/setup` (roadmap C5) must therefore serve *the bundle*
without becoming the origin for *the page*.

Reducing this further means serving the page from a different party than the
PIR server (ADR-0019's stronger arrangement, which needs CORS the PIR routes
do not currently emit), or delivering the client through a channel the server
operator cannot vary per-visitor.

**A second name, and a second party, since 2026-08-17 (ADR-0043).** The zone
apex `risepir.org` — the URL a paper cites — is an always-on static page on
**Cloudflare Pages**, so that a cited link resolves while the demo VM is
stopped. Three things about it belong in this section:

- **It is not the mitigation named in the paragraph above.** That mitigation
  is *the demo's own page* served by a party other than the PIR server. This
  is a *different page* answering a different question. The demo's page and
  its PIR transport remain on one hostname with `connect-src 'self'`. Do not
  read ADR-0043 as having reduced the code-delivery trust; it has not.
- **It delivers no client**, makes no PIR query, and holds no key, so it sits
  outside the code-delivery boundary this section enumerates. What it *can* do
  is send a reader somewhere other than the real demo, or show screenshots
  that lie. That is a genuine capability, and it is **undefended** — but it is
  strictly more visible than a modified wasm client: a wrong destination is
  legible in the address bar, where tampered client bytes are legible to
  nobody who does not audit them.
- **It adds no party who was not already trusted.** Cloudflare is already this
  zone's registrar and DNS, so the account that could serve a bad apex page
  could already repoint `demo.` itself. The marginal exposure is a cheaper and
  more visible route to a class of harm this section already attributes to the
  Cloudflare account — not a new class.

The apex is a **proxied** Pages record, unavoidably, since that is how Pages
serves at all; its certificate comes from Google Trust Services under the
CAA records Cloudflare injects. That is acceptable precisely because no
cryptographic client is delivered there. It changes nothing about `demo.`,
which stays a **DNS-only, unproxied `A` record** for the reason above.

**One thing the apex does that is worth naming, because it was not asked
for.** Cloudflare injects its own analytics beacon
(`static.cloudflareinsights.com/beacon.min.js`) into the apex page at the
edge. It is absent from the source and absent from a plain `curl` — it
appears only for requests carrying a browser `User-Agent`, which is why it
is easy to miss. It is zone-level Web Analytics, not a Pages project setting
(`web_analytics_tag` on the project is `null`), so turning it off is a
dashboard action on the zone. Until it is off, the apex page **discloses it
in its own trust section**: a page that asks a reader to care who serves it
cannot quietly ship a third-party script it never mentions. This is a
privacy wart on a marketing page, not a break in any PIR property — no
cryptographic client, no query, and no key is delivered there — but a
project that documents its trust this carefully should not have to be told
about its own beacon by an auditor.

None of this reaches `demo.`, which is unproxied end to end.

### 4.3 Active malicious operator and privacy (NOT defended)

**Privacy holds against an honest-but-curious operator only (§4.1).** LWE hides
the query from a server that answers it as written. It does not hide the query
from a server that answers it *wrongly on purpose and watches what happens
next*. This is the selective-failure (reaction) attack that authenticated PIR
exists to prevent.

**The attack.** The operator corrupts a chosen region of the response (a set of
rows or cells) and observes anything that reveals whether the client accepted
the answer: a retry of the same address, a follow-up request that exists only
on one outcome, a different timing, or a consumer that re-queries after an
error. If the queried row lies in the corrupted region the answer fails the
client's checks (the checksum and `key_tag` of ADR-0009, the noise margin of
ADR-0064); if it lies outside, the answer is accepted. One lookup therefore leaks one bit
about the queried bucket, and repeating the lookup with different regions
narrows it. The server needs no break of LWE and learns nothing from the
query ciphertext itself.

**What the code now does about it (ADR-0063).**
- The browser client sends the same requests after `POST /answer` whatever the
  outcome (found, zero, untracked, quarantined, decode failure, or any thrown
  error): none, until the 12 s liveness timer fires. Before this, a lookup that
  completed ended with an immediate `GET /head` and a failed one did not, so a
  server watching one client could read acceptance from request timing. A
  lookup never retries itself, and integrity-error copy does not tell the user
  to retry. "Retry the lookup" is shown only for a timeout, which the server
  could cause at will whatever row was queried, so it carries no information
  about the row.
- The native client (`risepir-rpc`) already issues no request that depends on
  the decode outcome. Its only branch on the wire, re-bootstrapping after a
  `Stalled` or `409`, is triggered by the server's own response.

**What it cannot do.** The client cannot remove reactions that happen outside
it. A person who presses the button again after an error, or a wallet or script
that retries `eth_getBalance` when the JSON-RPC call returns an error (several
common libraries do) but not when it returns a result, re-queries the same
address in one outcome and not the other, and the operator sees that as a
second query. A short negative cache in `PrivateEth` that absorbs such retries
was considered and not built (ADR-0063); a deployment whose users or
consumers retry on error should treat this attack as open.

**The fix is cryptographic.** An answer the client can verify before it reacts
(authenticated or verifiable PIR, the last rung in §4.2) turns a corrupted
region into a rejection the server could have produced for any queried row, so
accept versus reject carries no information about the row. The weaker rungs
(a signed digest, public anchoring) do not help here: they make tampering
attributable or consistent across clients, not blind to the queried row.

## 5. Adversary: a network / traffic observer

PIR hides *which record*. It does not hide **that** you asked, **when**,
**from where**, or **how often** — and this deployment currently does nothing
to change that:

- **Timing correlation:** a query that lands seconds after an on-chain
  transaction touching some account is a strong join between that account
  and the client IP. This is a realistic deanonymization path, not a
  theoretical one.
- **Anonymity set:** with a single small deployment, the set of possible
  requesters is tiny regardless of the cryptography. The crypto bounds what
  the *content* reveals; it cannot manufacture crowd cover.
- **Sync patterns:** delta fetches reveal the client's pin age and how
  regularly it follows the chain.

**`GET /metrics`/`GET /status` (ADR-0039) do not change this status, but
they would change who can observe it — which is why, since ADR-0066, they
are operator-only.** The server still serves them on the PIR port, but the
Caddy edge answers `404` for `/metrics`, `/status`, `/status.js` and
`/status.css` and the lookup page no longer links to them; the operator
reads them on the host (`curl -s http://127.0.0.1:8645/metrics`) or through
an SSH tunnel. Left public, both would expose only aggregates — request rate and outcome by route, error counts
by class, block lag, store occupancy, an answer-latency histogram — never
which account any single request named. The answer-latency histogram is
designed not to leak the queried bucket: `RisePirServer::answer` folds
over its *entire* segment for every query regardless of content (ADR-0039
has the full argument, and what would falsify it). That is a design
property of the server code, not something measured end to end, and the timing
of a request still includes queue wait under load (§3), so the timing exposed
here is real metadata about *when* and *how often* people ask. What genuinely
changed, while they were public (to 2026-11), was reach: the query-rate/timing
metadata this section already treats as conceded previously required a
position on the network path to observe; anyone could obtain the same order of
metadata — request volume, timing, error rates — by just polling the server,
including per-second counts of other users' `/answer` and `/setup` requests
(#75). That exposure is closed at the edge. It reopens if the PIR port is ever
exposed without the Caddy rule, so the post-deploy check (deploy.md §3.7) is
part of the control.

Mitigations, cheap to expensive, all future work and none implemented: state
this in the UI; a Tor onion service; fixed-rate polling / cover traffic; an
OHTTP relay so the operator never sees client IPs.

## 6. Adversary: the feed provider

The store is built from a feed the server chooses (dRPC traces ⊕ block
withdrawals). A poisoned or subtly wrong feed writes well-formed wrong
balances that every client-side check accepts — the ingest path is where
*never-wrong-answer* currently stops.

**Present defense — probabilistic detection, a deterministic block check at each checkpoint, and fail-closed on a hit:** on average once every
`reconcile_every` blocks (each applied block independently runs a checkpoint
with probability `1/reconcile_every`, from a process-private CSPRNG, so which
blocks are checked is unpredictable to the feed provider; ADR-0059) the server
diffs a uniform random sample of that block's own touched accounts — not the
lowest addresses, as it did until ADR-0059 — plus, on a complete set, one
withdrawal recipient, against an independent operator (publicnode) at the same
explicit height; a
mismatch is re-checked once (the reference is fetched again and our store
re-read, so a transient provider disagreement does not take the service
down), and a confirmed one is CRITICAL and **fails closed** (ADR-0054): the
server stops following *and stops answering* — every data route returns
`503` (`/healthz`, `/mode` and `/metrics` stay up), no state or journal is
written again, and a persisted `<state>.halted` marker makes a restart refuse
to resume on the suspect store (exit 78) until an operator re-bootstraps. The
block that failed the check is already in the store, so "keep serving the last
good block" was never available: there is no defined good block to roll back
to (reconcile certifies a few accounts, not a block range, and clients have
already ingested the deltas), and stopping is what keeps a wrong balance from
being served (`risepir-rpc/src/mainnet.rs`, `risepir-http/src/node.rs`). The live feed gate
(`cargo test -p risepir-feed --release -- --ignored`) independently
cross-validates trace parsing. Assumes feed and reconcile providers do not
collude. There is no bound on the lag: a checkpoint is a per-block coin flip, so a
corrupted account can sit in the store for any number of blocks before a
checkpoint happens to touch it. The sample is random, so it bounds
**systematic** corruption (a feed that gets a fraction of accounts wrong) but
not a **targeted** lie: a
single-account, single-block falsification is caught with probability about
`(1/8) x (2/300)` = 0.1% per lie at the defaults (~0.8% for a withdrawal
recipient on a complete set). The deterministic checks do not depend on
sampling and bound those: the block binding (ADR-0058, §6 below), the
reference-side block cross-check at each checkpoint (ADR-0060, below), and the
N-provider quorum (A3) as the end state. An account the feed *omits* from a
block's change set is never a candidate, so sampling cannot see it; the block
cross-check does, for every transaction sender.

**Honest throughput:** at the defaults (`reconcile_every 8`,
`reconcile_samples 2`) that is a checkpoint on ~12.5% of blocks (~900 a day,
one per ~96 s of chain time on average, at unpredictable heights) with 2
comparisons each, plus one withdrawal recipient on a complete set: **~1,800
(partial) to ~2,700 (complete) account comparisons per day** against a complete
set of **204.7 M** accounts (2026-09-03; was 200.5 M) — 0.25 to 0.375 balance
requests per block, plus one block request per checkpoint (ADR-0060), so 0.375
to 0.5 reference requests per block in all, against 0.27 before (up to 0.625 to
0.75 while a backlog of deferred addresses drains). Say plainly what that is: not coverage of the
whole set, but a uniform sample of the accounts each checked block just
changed — precisely where a feed error would actually show up. Against a feed
that corrupts a fraction `f` of touched accounts, the expected time to first
detection is about `1 / (0.25 f)` blocks: ~80 min at `f = 1%`, ~13 h at
`f = 0.1%`; the chance of going a whole day unseen is about `1e-8` to `1e-12`
at `f = 1%` and 7-17% at `f = 0.1%`. The store holds only `keccak256(address)`,
so a uniform sample of the whole 204.7 M set is not possible without an address
list. Before ADR-0059 the same ~1,920 comparisons a day were *predictable* (every
30th block, the lowest 8 addresses) and so gave no assurance about any other account.

**Observability of the check itself (ADR-0027):** the check can go dark —
every fetch to the independent provider failing, e.g. a keyless tier refusing
archive-depth reads during a catch-up — and the old code made that
indistinguishable from "checked and exact": both logged nothing and both
reported success. `GET /healthz` now reports the reconcile check's own health
(configured or not, last checkpoint, last *successful* checkpoint, running
totals, consecutive dark checkpoints), a dark checkpoint always logs a
warning, and a prolonged dark streak escalates to a `DEGRADED` log line
(and `degraded=` on `/healthz`; ADR-0053 — `CRITICAL` is now reserved for
what stops following, and a halt turns `/healthz` into a `503`) without halting
— halting the follow loop because a third party is unreachable would convert
that party's outage into this deployment's, for zero additional wrong-answer
prevention. A value mismatch that survives its re-check still halts,
unconditionally, exactly as above — and the cost of that is now explicit: an
availability hit (503 until re-bootstrap, hours at the complete-set scale),
chosen over serving a store known to disagree with an independent provider.

**Availability of the feed itself (ADR-0057):** the feed and reconcile providers
are also a denial-of-service surface. A provider (or an on-path party) that
trickles bytes, or answers with an enormous body, used to freeze chain-following
or exhaust memory. Every feed request now carries a per-method total deadline and
a hard response-size cap, a breach falls through to the next endpoint like any
other failure, and a reconcile checkpoint is bounded to 60 s of fetching, so such
a provider costs freshness for the attempt and not the process. The caps are
deliberately far above any observed response (a too-low cap would wedge
following on a legitimate block); the memory bound is cap times `--prefetch`.

**Block binding (ADR-0058):** each block is bound to the height asked for and
its body to its trace before either is used. The body's `number` must equal
`n`; the trace must have exactly one entry per body transaction (so "no
changes" for a non-empty block is refused), with `txHash` matched at each index
when present; `withdrawals` must be present from block 17,034,870 (Shanghai); and
`hash`/`parentHash` must be well-formed. The follow loop also refuses to apply a
block whose `parentHash` is not the hash of the block it applied just before
(retry, then an integrity stop after three consecutive mismatches at one height).
**What is not bound:** a feed that lies *consistently* in body and trace, since
nothing in the binding checks a hash against an independent operator; and the
first block after a restart, which has no previous hash in memory to link to.
Both are left to the reference cross-check below and the sampled reconcile above.
This closes inconsistency and omission (a buggy, mixed-endpoint or
partially-answering feed), not a single lying provider.

**Reference block cross-check (ADR-0060):** at each checkpoint the server also
fetches the whole block (`eth_getBlockByNumber(n, true)`) from the reference and
requires the feed's `hash`, `parentHash`, ordered transaction-hash list and
withdrawals (address and amount, in order) to equal it, and every transaction
sender the reference names to be in the feed's change set (a sender always pays
gas, so its balance changes). This authenticates the block hash at checkpoints
against an independent operator and, through the parent-hash chain above, every
block back to the previous checkpoint; it detects deterministically, on a
checkpointed block, a feed that omits a sender, drops or reorders a transaction,
or invents, drops or alters a withdrawal. A mismatch is re-fetched once and then
halts exactly like a value mismatch (ADR-0054). A reference that answers `null`,
fails, is malformed or is too slow is dark, never a halt; a run of `null`s for
blocks the feed calls finalized is reported as `degraded=reference_behind` (a
lagging reference or a lying `finalized`). **Still not bound:** the balance diff
of a non-sender account (a recipient, a contract touched by an internal call)
and a sender's value, which only sampling reaches; blocks between checkpoints,
whose contents are covered only by the hash chain; and a feed and reference that
collude.

**Zero inferred from absence (ADR-0061):** the one balance the feed derives from
an omission (an account in the trace's `pre`, absent from `post`, so `0`) is
confirmed against the reference **before** the block is applied. A contradicted
zero holds the block back, and a third contradiction at one height stops
following (`dead`: nothing wrong was applied). A reference that is unavailable or
too far behind does not stall following: the block applies and the address is
confirmed first at the next checkpoint, halting on a mismatch, so the unconfirmed
window is *a buggy tracer and a dark reference at the same time*. **Still not
bound:** the mirror rule (a post account without a `balance` field is untouched)
trusts an omission too and is covered only by the sender check and sampling.

**Planned strengthening (A3):** an N-provider quorum on each block's effects
before apply — prevention rather than detection — extends the
never-wrong-answer contract to ingest. Blocked today on the shortage of
independent keyless *trace* providers; do not fake it with two frontends of
the same operator.

**Rule (operator-side only):** the reconcile check must **never** run
client-side per query — fetching a queried account from a public RPC reveals
the address and undoes the system. It is an operator audit tool, full stop.

## 7. Honesty invariants (self-imposed, enforced in code)

- **Partial mode never answers `0x0` for an untracked account** and never
  applies a withdrawal credit to one — absence only means zero for a
  *complete* set (ADR-0015/0017). The completeness flag is served via
  `GET /mode`, never guessed by a front end.
- **`"latest"` means our finalized head** (~13 min behind the public head,
  ADR-0007) — deletes the reorg bug class; conformance must compare at an
  explicit height, never "latest"-vs-"latest".
- **Fail loudly.** `NotFound` / `DecodeFailed` / `FingerprintAmbiguity` /
  `CorruptStoredValue` / strict-partial errors all exist so that no doubt is
  ever resolved by answering a number.
- **Colliding keys are written in their own slot (ADR-0055).** Account keys
  are attacker-chosen: a 1-wei transfer to any 20-byte string needs no
  private key, so the "~2⁻⁶⁰ for random keys" estimate does not bound an
  adversary who grinds. At the deployed geometry the candidate set is fixed
  by `(idx0, fp)`, a 25 + 32 = 57-bit class. A pair of attacker keys in one
  class costs about 2^28.5 hashes (birthday), and an attacker-vs-attacker
  pair is all the old `Shadowed` halt needed: fund A, fund B, touch B again,
  and the apply refused the write and stopped following. That is now
  harmless. A key whose own entry (fp ∧ `key_tag`, the client's own
  identity) sits behind a foreign same-fp slot is written *in place* through
  the located `(bucket, slot)`, never through the store's fp-only first-match
  `update`/`delete`, so the foreign entry is untouched and the delta, ring,
  journal and rollback see an ordinary mutation (no format change).
  What a grinding adversary can still reach is **quarantined**, not a halt
  (ADR-0056): an identity-collision pair (same candidate set, fp and
  `key_tag`, an 89-bit class, about 2^44.5) and `TableFull` (nine members of
  one class saturate the bucket pair; at least 2^49). A targeted collision
  against a chosen victim is 2^57 per victim, not practical.
- **Unplaceable keys are quarantined, and clients fail loudly for them
  (ADR-0056).** A key the server cannot place (`TableFull`) or cannot tell
  apart from another (`DuplicateTag`, or a second key with the same identity
  in one block) goes into a public, capped (1024) list instead of stopping
  the follow loop; every later change or credit for it is skipped. Its PIR
  read is meaningless — `NotFound` (`0x0` in complete mode) when it was never
  placed, *another account's balance* for an alias, or a failed checksum — so
  every client checks the list **after decoding, for every outcome** and
  returns an error: the native client and JSON-RPC front end
  (`RpcError::Quarantined`) and the browser (`STATUS_QUARANTINED`). The list
  is public chain data, identical for every client and fetched wholesale
  (`GET /quarantine`, the size advertised in `x-risepir-quarantine`), so it
  adds no per-query information. A hostile server is bounded: the cap, the
  exact length, and a header over the cap are all rejected before allocating.
  Persisted in `<state>.quarantine`, never older than base plus journal; a
  malformed sidecar refuses to start. **Residuals:** (1) an alias pair split
  across blocks is not detected — that needs a map of every key — so its
  second key overwrites the first's slot unflagged; only the two
  attacker-chosen colliding keys are involved, and each reads a wrong balance
  only for the other (a victim collision is 2^89 for an alias), but state it
  honestly: the two attacker accounts can read each other's balance. A block
  touching both is caught. (2) Clients that ignore the new header and
  endpoint (old pages, old front ends) are unsafe only for a quarantined key,
  which is attacker-created; ship the new wasm promptly. (3) A quarantined
  key stays so until a re-bootstrap. (4) Past 1024 keys following stops
  (`QuarantineFull`, a `Dead` stop). The alternative that closes (1) — a
  key-bound checksum — changes the record format and forces a re-bootstrap;
  it is a future ADR.
- **A rejected block changes nothing (ADR-0052).** `apply_block` is
  all-or-nothing: if any change or credit fails (`QuarantineFull`,
  `CorruptStoredValue`, an unencodable balance, a credit overflow),
  every store write the block already made is undone before the write lock
  is released, so `/answer`, `/setup` and the next autosave or shutdown save
  never see cells that the served hints do not describe. A failed block
  halts the follow loop with the last good state intact; it never leaves a
  half-applied store behind.

## 8. Residual risks, plainly

| risk | status |
|---|---|
| Operator forges a balance | **undefended** (§4.2) — trust assumption, stated |
| Active operator narrows the queried account by corrupting chosen response regions and watching for a reaction | **undefended** (§4.3, ADR-0063) — the browser sends no outcome-dependent request after `/answer`; user and JSON-RPC consumer retries are outside the client's control; real fix is verifiable PIR |
| On-path attacker replaces the session | closed for the public deployment by TLS once the browser is on HTTPS (§4.2); a browser that has never seen the HSTS header (and `demo.` is not preloaded) is exposed on its first plain-HTTP visit; still open for any plaintext-HTTP or SSH-tunnel-less use |
| DNS/CA holder serves a modified client under the deployment's name | **undefended, narrowed** (§4.2) — inherent: DNS control implies certificate control. Since 2026-08-17 the chain is a registered domain on a 2FA'd, transfer-locked registrar account rather than a free subdomain and its bearer token, with DNSSEC on the zone and CAA narrowing the issuer set from ~50 CAs to five (not one — the DNS provider injects records for its own CAs; §4.2). The `demo.` record stays **unproxied** so no TLS-terminating CDN rejoins the chain |
| Apex-page host (`risepir.org`, Cloudflare Pages) sends a reader to the wrong demo, or shows false screenshots | **undefended** (§4.2, ADR-0043) — but it delivers no client and holds no key, and a wrong destination is visible in the address bar where a tampered wasm client is visible to nobody. Adds no party: Cloudflare is already this zone's registrar and DNS, so the same account could already repoint `demo.` |
| Traffic analysis / timing correlation | **undefended** (§5) |
| `GET /metrics`/`GET /status` would publish aggregate request-rate, error-rate, block-lag, and answer-latency metadata to anyone | **closed at the edge** (§5, ADR-0066 amending ADR-0039): Caddy answers `404`, the operator reads them over SSH. Depends on the Caddy rule staying in place; no in-process guard yet (a bare `:8645` exposed some other way would serve them). Every field is an aggregate, never per-query, and the latency histogram is designed to be independent of the queried bucket (ADR-0039; a design property, not an end-to-end measurement). Request timing and rate remain visible to the operator and to anyone on the path |
| Slow-reader / oversized-body / connection-flood denial of service on the PIR port | **bounded work and memory, not closed** (ADR-0066 edge, ADR-0068 server): header/body/write timeouts, a 2 MB request-body cap, per-route upstream pools and caps at the edge; in-process, `/answer` scans run off the runtime under a cap of 2 with a queue of 16 (`503` past it), `/sync` coalesces off the lock under a cap of 2 with a 4-entry memo, live `/setup` buffers are capped at 3, and `/answer`'s body is capped at its exact derived length + 4 KiB. **Open:** no per-client rate limit or quota (standard Caddy has none; a plugin or trusted-proxy source address is an operator/design decision), so a sender can still fill the shared `/answer` queue or pin three `/setup` generations to deny those routes, and egress cost is unbounded without an AWS Budget alarm (operator) |
| Local process reconfigures the TLS proxy via Caddy's admin API | **closed** (ADR-0066): `admin off`; config changes are `caddy validate` + `systemctl restart caddy` |
| Feed poisoning between reconcile checkpoints | systematic corruption detected with lag by unpredictable uniform sampling (§6, ADR-0059); a **targeted** single-account lie is caught with ~0.1% probability per lie — only the deterministic checks (block binding, reference-block cross-check for senders and withdrawals, ADR-0058/0060) and A3 bound that |
| A feed that omits an account's change | **a transaction sender or a withdrawal on a checkpointed block: detected deterministically** by the reference-block cross-check (§6, ADR-0060) and halted on; **any other account: undetected by sampling** (the candidates are the feed's own list) — bounded only by A3 |
| A feed that lies consistently in body and trace (invented hash, transactions) | detected at the next checkpoint by the reference-block cross-check (§6, ADR-0060): the hash, and through the parent-hash chain every block since the last checkpoint; the contents of un-checkpointed blocks are not compared |
| The reference is behind, or its block fetches fail | the cross-check is dark for that checkpoint — logged, `degraded=reference_behind` / `crosscheck_dark` on `/healthz`, never a halt (§6, ADR-0060) |
| Feed + reconcile providers collude | undetected (§6) |
| Volumetric DoS | partially mitigated (§3, ADR-0066, ADR-0068); per-client quotas and egress cost open |
| Hostile server OOMs/hangs/panics a client | **Closed for `/setup`, `/sync` and `/answer`, on the Rust and browser clients** (ADR-0062). `/setup`: body capped at the policy's resource ceiling (2 GiB + 4 KiB) and every dimension checked against the geometry derived from the cuckoo parameters. `/sync`: the delta's block must equal the requested `to`; every row must be `< segment_size` and every offset `< row_width` (an offset at the row width used to rewind a neighbouring bucket's column silently); the pending delta holds at most 9,830,400 cells, beyond which the host re-bootstraps; the whole delta is validated first, so a rejected one changes nothing; the body is capped at 78.7 MB. `/answer`: capped at its exact derived length. `/head`, `/mode`, `/recent`, `/quarantine`: 64 B, 64 B, 64 KiB, `4 + 32 * 1024` B. In the browser a cap hit is a `PirError`, never an out-of-memory crash. **Not closed:** a server can still make a client re-bootstrap (a 409, or a delta that would pass the cap) and can still stall or refuse, which is availability, not safety |
| A code-execution or arbitrary-file-write bug in `risepir-rpc` escalates to the host: rewrites the served client or the binary, persists via SSH/login files, reaches the operator's sudo (#67) | **blast radius cut, not eliminated** (§3, ADR-0071): a dedicated non-login, non-sudo `risepir` user; root-owned read-only binary and `web/`; one writable directory (`/var/lib/risepir`); no capabilities; `NoNewPrivileges`, syscall filter, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`. **Open:** the process serves its assets from memory, so an attacker inside it can change what it serves until restart; it can still write (and, without a key it cannot read, forge) the state directory and use the provider network access; verified on the host by `systemd-analyze security` and the smoke test, an operator step |
| The operator's SSH agent is forwarded to the internet-facing host, so a root-level compromise of the host signs as the operator's GitHub key (#68) | **operator action required** (`docs/deploy.md` §3.10): `ForwardAgent no` for the host; code arrives by the verified-deploy recipe (ADR-0070), so the host needs no key. Until the config is changed and `ssh -G` confirms it, the exposure stands |
| Cloud-account hygiene widens the blast radius of a compromise or a mistake: an open unused security group, a stale write-access GitHub key, an unencrypted volume, AMI and snapshot holding the TLS, ACME and host keys and a DuckDNS token, a long-lived static IAM key that can re-point the demo's Elastic IP, and no DNS-before-address teardown order, which lets the next holder of a released IP pass HTTP-01 for the name (#72) | **operator action required** (`docs/deploy.md` §3.10): delete the group and the key, enable EBS default encryption, delete and re-create the image encrypted (rebuild the live volume with the #67 and #76 work), rotate to short-lived credentials with address actions scoped, confirm CloudTrail and GuardDuty, and tear down DNS first. The live root volume stays unencrypted until that rebuild |
| Caddy (the internet-facing process), the SSM agent and apt packages run behind releases that fixed security bugs (#76) | **operator action required** (`docs/deploy.md` §3.10): Caddy from the official apt repository at >= 2.11.9 with `caddy build-info` checked, SSM agent removed or role-scoped, `unattended-upgrades` verified and pending security updates applied. The Rust toolchain bump is a separate repo PR |
| Anyone can send mail claiming to be `@risepir.org`: no SPF, DMARC or MX is published (#82) | **operator action required** (`docs/deploy.md` §3.10): publish `v=spf1 -all`, a reject DMARC policy and a null MX at Cloudflare; no code change |
| Disk corruption of the state file silently loads | detected at load: `RPST3` whole-file checksum |
| A substituted, tampered or fabricated state file, journal or quarantine sidecar (a compromised transfer, a shared bucket, a local process) loads and persists forged balances (#78) | **closed when a state key is configured** (§3, ADR-0069): HMAC-SHA256 over the state file (`<state>.mac`), per-record tags in `RPJL2`, a tagged quarantine sidecar; a key with a missing or mismatched tag is a hard error. **Open without a key** (the default): the unkeyed xxh3 authenticates nothing against a forger. Not covered even with a key: a process that reads the key, a malicious operator, rollback to an older genuine set |
| `<state>.halted` is deleted to make the next start resume a store that failed an integrity check | **undefended** (§3, ADR-0069): the marker is not authenticated, and deleting it needs the file access that could replace the state file anyway. Detection is the operator's: the halt is logged and `/healthz` was `503` |
| Cuckoo false positive answers garbage for an absent account | ~2⁻⁶⁰ **for non-adversarial keys** (ADR-0009), bounded by conformance sampling. Account keys are attacker-chosen (§7), so this estimate does not bound a grinding adversary; what grinding reaches is handled by ADR-0055/0056 (next rows) |
| Adversary grinds colliding account keys to stop following (#54) | the cheap `Shadowed` pair (~2^28.5) is harmless (ADR-0055); an identity-collision pair (~2^44.5) or `TableFull` (≥2^49) is quarantined and following continues (ADR-0056, §7); past 1024 keys following stops (`QuarantineFull`, fail-closed, loud) |
| Two attacker-chosen alias keys split across blocks read each other's balance | **undefended, narrowed** (§7, ADR-0056) — detecting it needs a map of every key; only the two colliding attacker keys are affected; a victim collision is 2^89 |
| An old client ignores `x-risepir-quarantine` | unsafe only for a quarantined (attacker-created) key — ship the new wasm promptly (§7) |
| LWE noise, a corrupted response, or a wrong hint corrupts an SCF fingerprint cell → silent `0x0` | **detected unless the shift is a multiple of Δ** (§4.2, ADR-0064): the noise-margin self-check makes it an error; the aligned case is the row below |
| A structured response shift (a multiple of Δ on the fingerprint cells) forces `0x0` in complete mode | **undefended** (§4.2, ADR-0064) — adds no noise, so it cannot be told from an absent key without verifiable PIR; needs no knowledge of the queried row; forging a non-zero balance also needs the 16-bit checksum (`2^-16` per attempt). The operator can always do it; an on-path attacker only without TLS. The UI says the zero is server-reported and unauthenticated |
| A corrupted, spliced or planted hint persists in the browser's IndexedDB cache across reloads, or a `206` resume splices foreign bytes | **Closed for accidental corruption and for a persisted bad entry, not for a hostile server** (ADR-0065, #81): every cached chunk is SHA-256-checked before use (`schema: 2`), a failed check, a rejected `risepir_init`, an epoch mismatch or a `206` that does not match `Content-Range`/`ETag` evicts the entry and re-downloads, and a lookup that fails the noise-margin self-check (ADR-0064) evicts a cached or resumed hint. The digests are stored beside the chunks, so they do not authenticate the hint: a poisoned hint that someone with write access to the browser's storage (an extension, DevTools) or the server at download time makes self-consistent is stopped only by the margin gate, up to the Δ-aligned residual above. A server-published digest (Tier 2) would add protection against a persisted entry after the server turns honest, not against a hostile server or an on-path attacker without TLS; it is deferred |
| Side channels in client decode | best-effort branchless scan upstream; a constant-time audit is out of scope (upstream SECURITY.md) |
