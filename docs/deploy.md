# Deploy runbook — private `eth_getBalance` on Ethereum mainnet

The explicit, tested steps to run this PoC, from a 5-minute zero-prerequisite demo
to the complete-mainnet deployment. Everything here uses **free** services; the one
possibly-paid item (the snapshot export's storage/egress) is ≈ $0–1 one-time and is
called out where it occurs.

Every command in §1–§2 was executed as written on 2026-07-19 (see §5 for the
recorded evidence).

---

## 0. What runs where

```
┌─────────────────────────────── your machine / VPS ───────────────────────────────┐
│                                                                                   │
│  risepir-rpc mainnet                                                              │
│  ├── PIR server        :8645   (answer / sync / delta / setup / head — binary)    │
│  ├── JSON-RPC          :8545   (eth_getBalance — PRIVATE; deny-by-default rest)   │
│  └── follow loop       ──────► feed RPC (dRPC, keyless):  traces + blocks         │
│                        ──────► confirm RPC (publicnode, keyless): reconciliation  │
└───────────────────────────────────────────────────────────────────────────────────┘
   wallet / cast ──► :8545      (an honest-but-curious server does not learn which account you query)
```

- **Feed** (default `https://eth.drpc.org`, keyless, free): serves
  `debug_traceBlockByNumber` + `prestateTracer` — the per-block balance change set.
- **Confirm** (default `https://ethereum-rpc.publicnode.com`, keyless, free): an
  *independent operator* whose `eth_getBalance` the follow loop diffs sampled
  accounts against, on average, every `--reconcile-every` blocks (a per-block
  random trial, not a fixed cadence: ADR-0059), and whose `eth_getBlockByNumber`
  for the same block (hash, transactions, withdrawals, every sender) the
  follow loop compares with the feed's at each checkpoint (ADR-0060). A mismatch (re-checked once
  before it counts) halts the deployment: it stops following *and stops
  answering* (`503` on every data route) until it is re-bootstrapped (ADR-0054)
  — the never-wrong-answer backstop against a buggy or lying feed.
- We follow `finalized` (ADR-0007): `"latest"` on this endpoint is ~13 min behind
  the public chain's `"latest"`, by design, and reorg handling does not exist
  because finalized blocks cannot reorg.

## 1. Five-minute demo — `--partial`, zero prerequisites

No snapshot, no accounts anywhere, one laptop. The server starts **empty** at the
current finalized block and tracks exactly the accounts mainnet touches from that
moment on.

```bash
git clone https://github.com/orochi-network/private-eth-getbalance.git
cd private-eth-getbalance
cargo build --locked --release -p risepir-rpc

./target/release/risepir-rpc mainnet --partial
```

`.cargo/config.toml` builds this `target-cpu=native` by default, which is
correct for a fixed-microarchitecture machine (a laptop, a C3D). **On a GCP
E2 instance** — the live deployment's `e2-highmem-8` since 2026-09-24, §5.13
— build with `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C
target-cpu=x86-64-v3" cargo build --locked --release -p risepir-rpc` instead: E2 can
land on a different CPU generation at every restart, and a `native` build
can `SIGILL` the moment it does. Use the target-scoped variable, not plain
`RUSTFLAGS` — the latter also overrides the `wasm32` target's own
rustflags and breaks the wasm build if you later run `cargo run --locked -p xtask
--release -- web` the same way (§5.13).

Wait for the first finalization burst (up to ~7 min; bursts of ~32 blocks arrive
every ~6.4 min), then:

```bash
cast block-number --rpc-url http://127.0.0.1:8545     # advances in bursts
# pick any tx sender from a recent finalized block, then:
cast balance <that-address> --rpc-url http://127.0.0.1:8545
```

**Honesty rules in partial mode** (all enforced, not advisory):

- An account not yet touched since bootstrap answers a JSON-RPC **error**
  (`-32000 "account not in tracked set…"`), never `0x0` — absence only means zero
  for a *complete* set (ADR-0015/0017).
- Withdrawal credits to untracked recipients are skipped (no true prior to add
  to); those accounts keep erroring until a transaction touches them.
- RAM: ~600 MB at the default `--partial-capacity 4000000`.

## 1.5 The browser front end (ADR-0019)

The same rewind client, compiled to WebAssembly and running **in the page**, so a
visitor with a browser gets the same privacy property the CLI client has: the
address is hashed, turned into an LWE query, and rewound locally — the server
sees ciphertext of a fixed size and, if it answers as written (honest-but-curious),
does not learn which account was asked about. A server that deliberately corrupts
answers and watches the reaction is not covered (threat model §4.3), nor is a
page served by a party you do not trust (the code-delivery caveat below, ADR-0019).

```bash
rustup target add wasm32-unknown-unknown      # once
cargo run --locked -p xtask --release -- web           # builds web/client.wasm (~157 KB)

# mock: complete synthetic set, every address answers, no network
./target/release/risepir-rpc mock --web web
# live mainnet, partial set, 46.51 MB first load (see the table below)
./target/release/risepir-rpc mainnet --partial --partial-capacity 1000000 --web web
```

Then open the **PIR** port in a browser (`http://127.0.0.1:8645/`), not the
JSON-RPC one. Same origin as the PIR transport is deliberate: no CORS, no mixed
content, and the page can be served under a `connect-src 'self'` CSP so it
cannot POST anywhere else.

**First load is the whole product constraint.** The page downloads the PIR hint
once; everything after that is a few KB per query. Pick `--partial-capacity` for
the trade you want:

| `--partial-capacity` | first load | RAM (client) | ~time before the table fills |
|---:|---:|---:|---|
| 250,000 | 23.66 MB | ~47 MB | ~1.5 h |
| 500,000 | 32.64 MB | ~65 MB | ~3 h |
| **1,000,000** | **46.51 MB** | **~93 MB** | **~5 h** |
| 4,000,000 (default) | 93.02 MB | ~186 MB | ~1 day |

(These reflect the deployed `(arity 2, bucket_size 4)` geometry, ADR-0034;
they were 23 / 35 / 49 / 99 MB and ~46 / 70 / 99 / 198 MB at the previous
`(arity 3, bucket_size 4)` geometry. Arity 2 quantizes *worse* than arity 3 at
these small account counts — the same effect that wins big at the complete
set costs a little here: the server's own database grows at every row above
(e.g. 0.13 → 0.17 GB at 1,000,000, +33%), even though the hint a browser
downloads still shrinks slightly. ADR-0034 §5 has the full table.)

Client compute is not the constraint: a full lookup is **10 ms** at 1 M accounts
(two segments, single-threaded wasm, no SIMD), and expanding `A` from its seed
at startup is another ~0.2 s. At the **actual** complete mainnet set —
**204,714,034** accounts as of 2026-09-03 (200,503,969 when this section was
first measured, 2026-07-26; `CLAUDE.md`'s "The live GCP deployment" has the
full lineage) — the deployed geometry moved to `(arity 2, bucket_size 4)` at a
higher target load (ADR-0034) on 2026-07-27 (§5.4): the hint computes to
**553.82 MB**, and a client holds **1.11 GB** resident once `A` is expanded
alongside it (`docs/numbers.md` §4c) — down from **830.73 MB** / **1.66 GB** at
the `(arity 3, bucket_size 4)` geometry the deployment ran until that
re-bootstrap (§5.3 has that lineage's live evidence). That is past what a web
page should ask for, and is where `risepir-rpc client` on a real machine takes
over.

**What the page tells the visitor** (all of it enforced, none of it decorative):
the deployment's mode (complete ⇒ absence is exactly `0`; partial ⇒ absence is an
*error*), the block each answer is as of, that `latest` means *finalized* and so
runs ~13 min behind a block explorer, the exact bytes that left the browser, and
— stated on the page, not buried here — that the code delivering all this comes
from the same server, so a user who needs to trust nothing should run the client
themselves.

In partial mode `GET /recent` gives the page up to 128 recently-touched addresses
to offer as examples, since an arbitrary address is (honestly) not in the tracked
set. That list is public chain data, identical for every caller, and fetched
without any address — the server still cannot tell which one, if any, is queried.

### Gates

```bash
node web/test/e2e.mjs     http://127.0.0.1:8645          # protocol, in a real wasm host
node web/test/browser.mjs http://127.0.0.1:8645          # the page, in headless Chromium
node web/test/browser.mjs http://127.0.0.1:8645 --mock   # + the mock's exact seeded values
```

**Both need Node ≥ 22.** There is no `package.json` in this repo (deliberate —
the gates take no dependencies), so older Node treats `web/pir.js` as CommonJS
and the import fails *before any test runs*, with a `SyntaxError: Named export
'PirError' not found` that looks nothing like a version problem. Node ≥ 22
detects module syntax on its own. The deployment VM ships Node 18, so run the
gates from a workstation — which is also the more honest test, since it
measures what a visitor's first load actually costs.

`--mock` asserts the mock deployment's exact seeded balances. Without it the
gate checks the *shape* of the answer and its block label, which is what any
real deployment can promise; `/mode` alone cannot distinguish "the mock" from
"the complete mainnet set", and conflating them made the gate fail against a
perfectly correct mainnet deployment (PR #9).

`e2e.mjs` drives the real wasm through the real `web/pir.js` and asserts, among
other things, that the module's **only** import is the entropy shim (it cannot
phone home) and that two queries for one address ship different ciphertext of
identical length. `browser.mjs` drives Brave/Chrome/Chromium over the DevTools
protocol and checks what only a browser can: that the page boots under its own
CSP, that WebAssembly finds real entropy there, and that an untracked account
renders as an error rather than a `0`. Both adapt to `GET /mode`, so they are
valid against either deployment. Neither needs npm.

### Operational notes

- **Assets are read once, at startup.** Editing `web/*` under a running server
  changes nothing until it is restarted — deliberate (the bytes served cannot
  change under a live deployment, and a missing file is a startup error rather
  than a 404 a visitor discovers), but it will catch you while iterating.
- **`web/client.wasm` is a build artifact**, not checked in. `cargo run --locked -p xtask
  --release -- web` after every pull that touches the client crates.
- **No caching of the hint between visits** — deliberate (ADR-0019): a cached
  hint is only sound while the server still retains the deltas from its pinned
  block, and that argument is not worth standing between a user and a balance
  yet. A reload re-downloads.
- **Not exposed publicly.** `--bind 0.0.0.0` would serve it to the internet over
  plain HTTP, which is the weakest form of the code-delivery caveat above (anyone
  on path can swap the client). Doing it properly means a hostname and a
  certificate — see §3.5/§3.6 for the VM, and ADR-0019 for why serving the page
  from a *different* party than the PIR server is the stronger arrangement.
- **`web/fonts/` is served via fixed routes, not a directory.** The redesign's
  self-hosted webfonts (ADR-0049) go through three more `MANIFEST` entries,
  same as every other file under `web/`. Adding a new file to `web/` — a font,
  an icon, anything — needs a `MANIFEST` route (`crates/risepir-http/src/web.rs`)
  *and* a `route_label` entry (`crates/risepir-http/src/node.rs`) *and* a test
  (`crates/risepir-http/tests/web.rs`); there is no directory-listing fallback
  to ride a new file in on.

## 2. Complete mainnet — snapshot bootstrap

Two phases: a one-time BigQuery export (§2.1 — the only step needing a Google
account), then the server (§2.2).

### 2.1 The snapshot (one-time, ~15 min of clicking + queries)

The source is the public **`bigquery-public-data.crypto_ethereum.balances`** table
(every address's native-ETH balance). You need a GCP project; the **BigQuery
sandbox** (no credit card) can run the *gate* query below free (1 TB/month query
tier — these queries scan a few GB). The *export* needs a GCS bucket, which
requires billing enabled: covered by the new-account $300 credit, or ≈ $0.15
storage + ≈ $0.50–1 egress one-time without it. Delete the bucket after
downloading.

**Gate query** — freshness, the account count, and the snapshot block, in one shot
(`bq` CLI from the Cloud SDK, or paste into the console):

```bash
bq query --use_legacy_sql=false '
SELECT
  (SELECT COUNT(*) FROM `bigquery-public-data.crypto_ethereum.balances`
    WHERE eth_balance > 0)                                   AS nonzero_accounts,
  (SELECT MAX(number) FROM `bigquery-public-data.crypto_ethereum.blocks`
    WHERE DATE(timestamp) < CURRENT_DATE("UTC"))             AS snapshot_block,
  (SELECT MAX(timestamp) FROM `bigquery-public-data.crypto_ethereum.blocks`)
                                                             AS dataset_head_time'
```

- `nonzero_accounts` → `--snapshot-accounts` (sizes the geometry).
- `snapshot_block` → `--snapshot-block`. **This is not, and was never, an
  "exact at" point** — an earlier revision of this doc claimed the dataset
  "refreshes on UTC-day boundaries, so the last block of the previous UTC day
  is the canonical 'exact at' point", which is measurably false and was the
  root cause of the finding below. Verified directly (`bq show`, not
  inferred): `crypto_ethereum.balances` is a materialized **table**, not a
  view — description *"This table contains Ether balances of all addresses,
  updated daily. Data is exported using
  https://github.com/medvedev1088/ethereum-etl"*, 453,102,032 rows,
  27,186,121,920 bytes, created 2020-01-22. It has **one effective height per
  daily rebuild** — every row in a given rebuild shares one instant, there is
  no per-row versioning and no block-number column to check any of them
  against. `snapshot_block` here is only ever this query's *assumption* that
  that instant equals the last block of the previous UTC day, and **that
  assumption can fail in either direction** — the rebuild may have run before
  or after that block, and nothing in the table itself says which. **Check
  `dataset_head_time` is recent (today)** — if the dataset has gone stale
  (the community ETL stopping is a known risk), stop here and use the
  snap-download fallback (`docs/data-acquisition.md` path 2, the only source
  in this repo that is genuinely, cryptographically atomic at one block via
  Merkle range proofs against the state root — this BigQuery path trades that
  atomicity for being free and requiring no node). The post-bootstrap audit
  (§2.2) is what actually *detects* which way, and by how much, the
  assumption failed for a given bootstrap — nothing else in this pipeline can.
- **Measured, not assumed, ADR-0040 — the export, and, separately, what the
  deployment actually serves.** Re-verifying the 2026-07-25 export against
  the chain at its own declared block found the *export's* error is **not**
  confined to a thin boundary layer: in the 2000 blocks before the declared
  block, 6.9% of touched accounts were wrong (up to 27.99% at depth ≤1,
  decaying to 5.47% at depth (1000,2000]); a population-wide random sample
  with **no** recency constraint still measured **0.33%** wrong (Wilson 95%
  CI [0.09%, 1.21%]) — an implied ~668,000 accounts across the full
  200,503,969. But the export's own error rate is **not** the deployment's
  answer rate: re-running the same population check directly against the
  *live server* (200 addresses, applied head, quorum-verified) found **0
  wrong of 200** (Wilson 95% CI [0.00%, 1.88%]) — the ordinary forward
  replay heals most of what the CSV got wrong, for free. It does not heal all
  of it: re-checking the *specific* rows already known wrong found 28 of 150
  window-wrong rows and 22 of 100 funded-but-absent accounts **still** wrong,
  days later. The two are not in tension — an export error either reflects
  state *after* the declared block (heals unconditionally, the ordinary
  replay reaches it regardless of any rewind) or *before* it (never heals
  from forward replay alone; `--snapshot-rewind` is what reaches backward
  into that window). See ADR-0040 for the full depth table, the live-server
  numbers, and this causal model. Getting `snapshot_block` slightly **too
  low** is therefore not merely "safe" but the *documented default
  behavior*: `--snapshot-rewind` (default 2000, on by default) already
  treats the snapshot as exact that many blocks earlier and lets the
  ordinary replay re-derive the window from the chain's own absolute
  post-state — see §2.2. Getting it **too high** silently misses changes and
  is never safe; when unsure, prefer a lower value and let reconciliation
  and the post-bootstrap audit (§2.2) prove the join.

> **Note (added after the fact, 2026-09-25): the source verified above has
> since changed type, and the guidance above no longer applies as
> written.** `crypto_ethereum.balances` — and every other table in
> `bigquery-public-data.crypto_ethereum` — became a head-tracking **VIEW**
> on 2026-09-01: atomic at ~the head block *at query time*, not a daily
> rebuild. The "materialized table, not a view" finding above, and the
> "getting `snapshot_block` slightly too low is… the documented default
> behavior" guidance that follows from it, both describe the *pre-2026-09-01*
> source. Against a view, `--snapshot-rewind` at its default does not add
> safety margin — it re-applies relative withdrawal credits an
> already-head-exact export already contains, which double-credits any
> recipient with no transaction in the rewound window. **Check the source's
> current type first** (`bq show bigquery-public-data:crypto_ethereum.balances`);
> if it is now a VIEW, pin the export height, verify it against an
> independent provider at that block, and bootstrap with `--snapshot-block
> <pinned> --snapshot-rewind 0` instead of the gate-query-plus-default-rewind
> procedure above. See §5.13 (the 2026-09-24 re-bootstrap that did this) and
> ADR-0050.

**Export** (console or CLI; needs a dataset you own for the intermediate table and
a GCS bucket):

```bash
bq mk --dataset yourproject:risepir
bq query --use_legacy_sql=false --destination_table yourproject:risepir.balances '
  SELECT address, CAST(eth_balance AS STRING) AS eth_balance
  FROM `bigquery-public-data.crypto_ethereum.balances`
  WHERE eth_balance > 0'
gcloud storage buckets create gs://yourname-risepir --location=us-central1
bq extract --destination_format CSV --compression GZIP \
  yourproject:risepir.balances 'gs://yourname-risepir/balances-*.csv.gz'
gcloud storage cp 'gs://yourname-risepir/balances-*.csv.gz' ./snapshot/
gcloud storage rm -r gs://yourname-risepir          # stop the meter
```

Result: sharded `balances-000000000000.csv.gz …` files, rows of
`address,eth_balance` — exactly what `--snapshot` ingests (gzip and the header row
are handled; anything malformed hard-fails with file:line rather than guessing).

**Recorded run, 2026-07-26** (this is the gate output the live deployment was
built from, not an estimate):

```
nonzero_accounts   200503969
snapshot_block     25613233
dataset_head_time  2026-07-25 23:59:59      # fresh: the previous UTC day's close
```

The intermediate table is 200,503,969 rows / 12.1 GB; the extract is **321
shards totalling 5.64 GiB** gzipped. Pull them straight onto the server rather
than via a laptop — same-region `gcloud storage cp` moved all 321 in **13 s at
669 MiB/s**, and the VM needs only the `devstorage.read_only` scope it already
has. Delete the bucket afterwards to stop the meter.

### 2.2 Run the server

```bash
./target/release/risepir-rpc mainnet \
    --snapshot 'snapshot/balances-000000000000.csv.gz' \   # repeat --snapshot per shard, in order
    --snapshot-block   <snapshot_block from the gate> \
    --snapshot-accounts <nonzero_accounts from the gate> \
    --state risepir-state.bin
```

What happens, in order (all logged): geometry printout (sanity-check the "server
DB … GB" line against your RAM before it allocates) → streamed ingest (progress
every 5 M accounts) → one-time PIR setup → state saved to `--state` → catch-up
replay `snapshot_block+1 ‥ finalized` through the feed (~1–2 s per block — a
one-day gap is ~2–4 h; the server answers queries the whole time, labelled with
its current block) → steady-state follow.

**The export is not exact (ADR-0040) — three flags are part of this procedure,
not optional extras:**

- **`--snapshot-rewind <N>`** (default **2000**, on by default; `0` disables).
  Treats the snapshot as exact `N` blocks before `--snapshot-block` instead of
  exactly at it, so the catch-up replay above re-derives the rewind window
  from the chain's own absolute post-state before it ever reaches the
  declared block. Narrows the *densest* part of the measured error; does not
  close it (see below), and does not fix relative withdrawal credits inside
  the window — `--hard-refresh` does.
  > **Note (added after the fact, 2026-09-25):** this default-2000 framing
  > assumes a daily-rebuild table source (§2.1). Since 2026-09-01 the source
  > is a head-tracking view; against that source, pin and verify the export
  > height first and pass **`--snapshot-rewind 0`** instead — see §2.1's note
  > above and §5.13/ADR-0050.
- **`--snapshot-audit-samples <N>`** (default **512**, on by default; `0`
  disables). Reservoir-samples that many addresses during the ingest above
  and verifies them against `--refresh-url`'s quorum once setup finishes,
  logging `snapshot audit: N checked, W disagreed … (rate …%, Wilson 95% CI
  […, …])` and writing a `<state>.audit` sidecar so a later restart still
  reports it (also one line on `GET /healthz`). This does not correct
  anything — it measures and discloses whatever residual error remains after
  the rewind above, so a bad export is *visible* instead of assumed away.
- **`--hard-refresh <file>`** (off by default — needs a caller-supplied
  address list). Quorum-verifies each address against `--refresh-url` at the
  current applied head and corrects the store wherever every configured
  provider agrees on a value differing from what is stored. Runs entirely in
  the background (never blocks serving or following) and is idempotent — a
  restart with the same file is a no-op re-verification. This is the tool for
  a *known* suspect list (e.g. accounts the audit above flagged, or ones a
  specific incident turned up); it is not run automatically against the
  whole account set.

None of the three, alone or together, proves the served set is exact — see
ADR-0040 for the full measurement and what remains open. `docs/data-acquisition.md`
path 2 (the account-only `snap` download, verified against the state root via
Merkle range proofs) is the only source in this repo that is genuinely atomic
at one block; this BigQuery path trades that guarantee for being free and
node-free, and the three flags above are the documented mitigation for that
trade, not a claim that it has been eliminated.

Restarts are cheap: with `--state`, startup is a file load (bit-identical PIR
parameters — previously bootstrapped clients stay valid) plus the catch-up
replay since the save — or, with `--journal-restore` (the default since
ADR-0037), since the journal's last replayed record, which is normally much
more recent than the last save. While following, the loop rewrites the file
every `--save-interval` seconds; the default is now coupled to
`--journal-restore` (ADR-0037): **21600** (6 h) with restore on — the default —
since the journal, not the full save, is what bounds replay after an
ungraceful kill; **1800** (30 min, ADR-0025's original value) with restore
off. An explicit `--save-interval` always wins over either default, and the
startup log states which one applied. `Ctrl-C` still saves the exact final
state before exiting; each save logs a `state saved: block …, … GB in …s`
completion line.

Beside `--state` there is always a `<state>.journal` sidecar (ADR-0026, once a
first full save exists): one small per-block delta, appended and fsynced as
each block applies, rotated to a fresh file bound to the new digest right
after every save. It is *written* unconditionally. *Restoring* from it is now
the default (`--journal-restore`, ADR-0037 — ADR-0026 shipped it opt-in,
behind a soak period that has since held): a restart replays the journal onto
the loaded state before serving starts and logs `journal replayed: N block(s)
in T s — resuming at block X (base was B)` (`T` times the replay itself, never
the base file's own read, so it is not inflated by a cost this feature does
not shrink), so a kill -9 between saves costs the journal's replay time (well
under a second per block) instead of a network catch-up. `--no-journal-restore`
opts back out: a restart then only *scans* the journal and logs `journal
intact: N records to block X (drop --no-journal-restore to use it)` — the
original ADR-0026 soak signal, not a decision, still available to anyone who
wants it. Either way, a clean startup that finds a usable journal also prints
its size against the base file's once: `journal: N record(s), B bytes since
the base save (base state file is S bytes) — restoring costs the replay, not
the rewrite`. What used to be the opt-in payoff configuration — a long
`--save-interval` plus `--journal-restore` — is now simply the default:
recovery to within seconds of the last applied block at a small fraction of
the disk-write cost a short interval alone would need.

Journal-writing failures never risk correctness, only durability: a bad
rotation logs a `WARNING` and leaves journaling off until the next successful
save retries it; a continuity gap (should one ever occur) disables journaling
for the rest of that run. Either way the periodic full save keeps happening
on schedule — the worst case is falling back to the previous `--save-interval`
behavior, never a wrong answer at replay time (see ADR-0026's two failure
classes). A journal-*replay* failure is a different, louder case: a record
that passes every structural check but produces an out-of-bounds cell when
actually applied aborts the restart rather than serve a state that cannot be
trusted, and the error names `--no-journal-restore` as the way to start from
the base save alone instead (ADR-0037).

**Do not lower the LWE dimension (ADR-0062).** `--lwe-dim` (default 1275) and the
error width are the privacy parameters of every query, and every client — the
Rust front end and the browser — now refuses a `/setup` bundle whose LWE
dimension is below **1275** or whose `sigma` is below **6.4**, or whose geometry
is not the one derived from its own cuckoo parameters, with a policy error
rather than a degraded service. A server run with `--lwe-dim` below 1275 is
therefore refused by every client; raising it (up to 4096, within the
2 GiB hint-plus-`A` footprint ceiling) is accepted. The floor lives in the
client code (`risepir-http`'s `ClientPolicy`), not in a setting, so lowering it is
a code change and an ADR, never an operator flag.

### 2.3 Hardware / cost

**These numbers were revised upward on 2026-07-26**, when the gate query was
first actually run rather than estimated. Mainnet had **200,503,969** nonzero
accounts at that first measurement — not the ~100–130 M this table assumed —
which is what actually drives the geometry; the live count has grown since,
to **204,714,034** as of 2026-09-03 (`CLAUDE.md`'s "The live GCP deployment"
has the full lineage). The earlier "16 GB floor" was wrong by more than 2×;
anyone who provisioned from it would have OOMed after paying for a 5.6 GB
download and a 12-minute ingest.

**The geometry itself then changed again, in code, under ADR-0034**: deployed
`(arity 3, bucket_size 4)` moved to **`(arity 2, bucket_size 4)`**, and
`Geometry::for_accounts`'s target load rose from `min(0.75, 0.85×MAX_LOAD_FACTOR)`
to `min(0.90, 0.95×MAX_LOAD_FACTOR)`. At 200,503,969 accounts the new geometry
computes to **67,108,864 buckets, load 0.7469, server DB 23.62 GB** — every
headline number about a third smaller. That is what a *fresh* bootstrap now
produces, not what the live box is currently serving: the running deployment
bootstrapped under the old geometry on 2026-07-26 and keeps serving it
(35.43 GB, load 0.498) until an operator re-bootstraps it — §5.3 records that
original run verbatim, and the state-file loader now refuses to load the old
lineage under the new binary by design (`CLAUDE.md`'s state-file trap
paragraph, ADR-0034 §6).

| deployment | accounts | RAM needed | how to run it |
|---|---:|---:|---|
| `--partial` demo | ≤4 M tracked | ~1 GB | any laptop |
| complete mainnet, `(arity 2, bucket_size 4)` — current code (ADR-0034) | **204,714,034 nonzero** (2026-09-03; was 200.5 M at 2026-07-26 — `CLAUDE.md` has the fuller lineage) | server DB **23.62 GB** + hint 0.55 GB + A 0.55 GB ⇒ **~24.7 GB working set** | The deployment re-bootstrapped onto this geometry on 2026-07-27 (§5.4), first on `e2-highmem-8` (8 vCPU / 64 GB); ran on `c3d-highmem-16` (128 GB) in `us-central1-a` for the 2026-09-02/09-03 migration round trip, then back on an `e2-highmem-8` (62 GiB usable) since 2026-09-24 (§5.11/§5.12/§5.13) |
| complete mainnet, `(arity 3, bucket_size 4)` — what is live today | **200.5 M nonzero** (2026-07-26) | server DB **35.43 GB** + hints 0.83 GB + A 0.83 GB ⇒ **~38 GB working set: 48 GB floor, 64 GB comfortable** | GCP `e2-highmem-8` (8 vCPU / 64 GB), ~$0.36/h — what the public deployment ran on until the 2026-09-02 migration; `c3d-highmem-16` (8 cores / 16 vCPU, 128 GB) in `us-central1-a`, ~$0.98/h ≈ $23.5/day, from the 2026-09-02 migration until 2026-09-24; now an `e2-highmem-8` again (8 vCPU, 62 GiB usable), ~$0.3616/h ≈ $8.68/day (§5.11/§5.12/§5.13) |
| RPC usage | — | — | dRPC + publicnode keyless tiers (the follow loop is ~5–10 requests/min steady-state) |

Disk, not just RAM: a state file at the deployed `(2,4)` geometry computes to
**≈24.2 GB** (DB + hints; arithmetic, not yet measured — no re-bootstrap at
this geometry has run at the complete set) against the **36.26 GB** measured
today at the live `(3,4)` file (§5.3). Either way `save` writes `<path>.tmp`
before renaming, so a machine that keeps the previous state file needs disk
for two copies at once — comfortably inside 250 GB at either geometry, plus
5.7 GB of snapshot shards and the build tree.

Run the gate query first — `nonzero_accounts` fixes the real number; the geometry
line the server prints before allocating is the commitment. A fresh bootstrap
on the current code, at its deployed `(2,4)` geometry, now prints:

```
risepir-rpc mainnet: geometry for 200503969 accounts: 67108864 buckets, server DB 23.62 GB, load 0.747
```

(The account count printed above — `200503969` — is the 2026-07-26 gate-query
figure this section was written against. The live set has since grown to
**204,714,034** (2026-09-03, re-confirmed live) and keeps growing with the
chain; a bootstrap run today would print that count instead, with the same
`67108864` buckets and 23.62 GB DB, since the geometry hasn't moved.)

(The live box, at the time this section was written, was still running the
pre-ADR-0034 binary — it printed `100663296 buckets, server DB 35.43 GB,
load 0.498` when it actually bootstrapped — §5.3. It has since been
re-bootstrapped onto this `(2,4)` geometry, on 2026-07-27 — §5.4.)

The load factor of 0.7469 is `segmented-cuckoo`'s own quantization, not a
property of the target: `num_buckets` can only take the values `2^t` or
`3·2^t`, so `slots = num_buckets × bucket_size` lands on a short menu of
values regardless of which arity is chosen. At 200,503,969 accounts the
highest rung any buildable configuration can fill is `2^28 = 268,435,456`
slots (ADR-0034 §1) — reachable by `(2,4)` (the deployed choice) and by
`(4,1)`/`(4,2)`/`(4,4)`, since arity 2 and arity 4 share the same `2^t`
lattice — and there is nothing between that and the next, unfillable, rung.
Account growth is therefore **free up to 232,062,451 accounts** — the same
geometry, the same 23.62 GB, at which point load reaches the new
`min(0.90, 0.95×MAX_LOAD_FACTOR) = 0.8645` target — and
the step after that doubles the DB to 47.24 GB. Budget the machine for the
step, not for today's count. (Under the old flat-0.75 target this same `(2,4)`
geometry would have run out of headroom in about ten days — ADR-0034 §4 —
which is why the target moved too, not just the arity.)

## 3. Pointing a wallet at it

- `cast`: `--rpc-url http://127.0.0.1:8545` (only `eth_getBalance`, `eth_chainId`,
  `net_version`, `eth_blockNumber` exist; everything else is denied unless
  `--proxy-upstream` is set, which prints a loud warning about exactly what it
  leaks — ADR-0012).
- MetaMask: add network → RPC URL `http://127.0.0.1:8545`, chain ID 1. It will
  connect and show balances that lag public `"latest"` by ~13 min (finalized).
  Anything the wallet does beyond balance display needs the proxy, with the
  stated leak.
- Who may call the local port (ADR-0067, #73). The JSON-RPC listener answers
  only `Content-Type: application/json` (`curl` needs
  `-H 'content-type: application/json'`; `curl -d` alone sends a form type and
  gets `415`), a `Host` of `localhost` or an IP literal (`403` otherwise; add
  a DNS name with `--allow-host <name>`, repeatable), and no web `Origin`
  (`403`; a local dapp at `http://localhost:3000` opts in with
  `--allow-origin http://localhost:3000`, repeatable, exact string, which also
  makes the port answer that origin's CORS preflight; with no
  `--allow-origin` the port never sends a CORS header). MetaMask's custom
  network works unchanged: its requests carry a browser-extension origin
  (`chrome-extension://...`, `moz-extension://...`), which is always allowed.
  That last point is reasoned from how browsers stamp extension requests and
  **has not been tested against a real MetaMask**: test it once after
  deploying (a refusal is `403` for `Host`/`Origin`, `415` for `Content-Type`). `cast`, `ethers`, `viem` and `alloy` send
  `application/json` and no `Origin`, so they are unaffected. The PIR port
  (`:8645`) is public by design and is not guarded this way.
- `--proxy-upstream` hardening (ADR-0067): the upstream URL is never sent back
  to the caller (errors are fixed strings) and the startup warning prints only
  its scheme and host, because the URL may carry an API key; redirects are not
  followed, the connect/total timeouts are 5 s / 30 s, and a response over 8 MiB
  is refused; only `eth_*`, `net_*`, `web3_*` are forwarded, and
  `eth_sendTransaction`, `eth_sign*`, `eth_accounts`, `eth_coinbase` are
  refused with `-32601` (they matter only if the upstream is a local node with
  unlocked accounts).
- What the PIR server sees per query: LWE query vectors and which of its own
  endpoints you hit — never the address, and (by LWE hardness) nothing statistical
  about it either. The delta stream is identical bytes for every client.

## 3.5 Remote deployment (AWS EC2 or any VPS)

The shape that makes the privacy story *architecturally* true — server and client on
different machines, different owners possible:

```
┌── EC2 / VPS ────────────────────────────┐        ┌── your laptop ──────────────────┐
│ risepir-rpc mainnet --partial|--snapshot│  LWE   │ risepir-rpc client              │
│   --bind 0.0.0.0                        │◄──────►│   --pir-url http://<server>:8645│
│   (PIR transport :8645 exposed;         │ vectors│   (hint + rewind + JSON-RPC     │
│    :8545 stays for local debugging)     │ deltas │    :8545 → cast / MetaMask)     │
└─────────────────────────────────────────┘        └─────────────────────────────────┘
```

The queried address is **never sent in the clear, hashed or truncated** — the wire
carries LWE query vectors (which encode it under a key only the laptop holds),
responses, and the (public, identical-for-everyone) delta stream. That hides it
from an honest-but-curious server only (threat model §4.1, §4.3).
The client learns whether the server is complete or partial from `GET /mode` (its
`NotFound` policy is fetched, never guessed) and downloads the setup bundle once
(~100 MB per 1 M accounts; a few GB at the complete set — the inherent
SimplePIR-class client footprint; server restarts keep it valid via the state
file's bit-identical `A`/hints).

**EC2 steps** (assumes `aws-cli` configured; same recipe works on any VPS):

1. **Instance.** Partial demo: any 2 GB box (`t4g.small`). Complete set: 16 GB
   floor — `r7g.large` (2 vCPU/16 GB Graviton, ~$0.11/h on-demand, ~⅓ that on
   spot) or `r8g.xlarge` (32 GB) for comfort. Graviton/arm64 is fine — this
   project develops on Apple ARM; build with `target-cpu=native` on the box.
   30 GB gp3 EBS (snapshot shards + state file) ≈ $2.4/mo. **Spot is a
   reasonable fit**: the state file + catch-up replay make an interruption cost
   minutes, not a re-bootstrap.
2. **Security group.** Inbound: SSH (22) from your IP; **8645 only if** running
   the split client, ideally restricted to your IP. Do **not** expose 8545
   publicly — it is plain HTTP with no auth or rate limiting; for remote use of
   the co-located front end, tunnel instead: `ssh -L 8545:localhost:8545 <box>`
   (zero flags needed — the default loopback bind then just works).
3. **Build on the box** (cross-compiling from macOS to Linux is avoidable
   friction): install rustup + git, clone over HTTPS, and `cargo build
   --locked --release -p risepir-rpc` — both this repo and the pinned IKPIR dep are
   public now, so the box needs no GitHub credentials. On a 2 GB instance add
   swap first (`fallocate -l 4G /swapfile …`) or build once on a larger spot
   box and copy the binary (same arch).
4. **Run** under `nohup`/`tmux`/systemd:
   `./risepir-rpc mainnet --partial --bind 0.0.0.0` (demo) or the full
   `--snapshot … --state …` form (§2.2). Then on the laptop:
   `./risepir-rpc client --pir-url http://<server-ip>:8645` and point
   `cast`/MetaMask at `http://127.0.0.1:8545`.
5. **Caveats to accept knowingly** (PoC): the PIR transport is plain HTTP —
   the query's *content* is protected by the crypto, but transport metadata (your
   IP, query *timing*) is visible on the wire, and an on-path attacker can *be*
   the operator: swap `/setup` and serve answers of their own, including wrong
   balances the client cannot detect (threat model §4.2). Front it with a TLS
   proxy (caddy) for anything beyond a local test. One `answer` round trip costs ~queries+responses of a few hundred
   KB at large scale (`docs/numbers.md` §4), so latency is network-dominated.

**Verified 2026-07-19** (two processes on this machine, same topology as above):
server `mainnet --partial --bind 0.0.0.0`, separate `client --pir-url` process —
setup bundle + `/mode` fetched over HTTP, then **5/5 private queries through the
split client byte-exact** vs publicnode, and strict not-found propagated through
it verbatim.

### 3.6 GCP walkthrough (written for someone who knows EC2, not GCP)

*(Unlike §1/§3.5's recorded runs, these commands could not be executed from the dev
environment — no GCP credentials exist there. They follow GCP's documented CLI
surface; expect to adjust names, nothing structural.)*

Concept map first — GCP is EC2 with different nouns:

| you know (AWS) | GCP equivalent | note |
|---|---|---|
| account | **project** | everything (VMs, buckets, BigQuery jobs) lives in a project; billing attaches to it |
| EC2 / instance | **Compute Engine** / VM instance | |
| instance type | **machine type** (`e2-standard-4` = 4 vCPU/16 GB) | |
| AMI | **image family** (`debian-12`) | |
| security group | **VPC firewall rule**, applied via instance **tags** | project-wide rules matched by tag |
| .pem key pairs | none — `gcloud compute ssh` generates/pushes keys itself | genuinely nicer |
| aws-cli | `gcloud` (+ `bq`, `gcloud storage` in the same SDK) | one install covers VM + BigQuery + GCS |
| spot | Spot VMs (`--provisioning-model=SPOT`) | same idea; our state file makes preemption cheap |

**One-time setup (on the MacBook):**

```bash
brew install --cask google-cloud-sdk
gcloud init                    # browser login; create project e.g. "<your-project-id>"; pick us-central1-a
```

Activate the **$300/90-day free trial** in the console (console.cloud.google.com —
it asks for a card for identity; when the trial ends resources are *stopped*, not
silently billed, unless you explicitly upgrade).

**Then link billing to the project — the step everyone trips on.** A billing
account is its own object in GCP: *every* project (in an organization or under
"No organization" — either is fine) must be explicitly linked to one, or
`services enable compute` fails with
`FAILED_PRECONDITION: Billing account … not found` (verified: exactly this
happened on first setup, 2026-07-19):

```bash
gcloud billing accounts list          # note the ACCOUNT_ID with OPEN: True
gcloud billing projects link <your-project-id> --billing-account=<ACCOUNT_ID>
```

(Older SDKs spell it `gcloud beta billing …`. Empty list ⇒ the trial was never
activated — do that first. A permission error on linking ⇒ the billing account
belongs to your organization and restricts outside projects — either link via
the console as the org admin, or Manage Resources → select the project →
Migrate it into the organization, then link.) Now:

```bash
gcloud config set project <your-project-id>
gcloud config set compute/zone us-central1-a     # us-central1: same multi-region as the BigQuery public data
gcloud services enable compute.googleapis.com
```

`us-central1` is deliberate: `bigquery-public-data` lives in the US multi-region,
so the GCS export bucket and the VM sit next to the data and the shard download to
the VM is free-to-pennies instead of internet egress.

**The VM** (partial demo: `e2-medium`, 4 GB, ~$24/mo-rate; complete set:
`e2-standard-4`, 16 GB, ~$98/mo-rate — both burn credit, not cash, for ~3 months):

```bash
gcloud compute instances create risepir \
  --zone=us-central1-a \
  --machine-type=e2-standard-4 \
  --image-family=debian-12 --image-project=debian-cloud \
  --boot-disk-size=50GB --boot-disk-type=pd-balanced \
  --tags=risepir
gcloud compute ssh risepir --zone=us-central1-a   # no key file to manage
```

(The explicit `--zone` makes these commands work even if the `config set
compute/zone` default above was skipped — without either, gcloud stops at an
interactive 130-zone menu, as first setup discovered. With the default set, the
flag is redundant but harmless. Operator note: from Southeast Asia,
`asia-southeast1-a` cuts interactive query latency ~5× at the cost of ~\$0.50 of
credit on the one-time cross-continent snapshot copy — either region works.)

**Firewall** — nothing needed for the SSH-tunnel shape (`gcloud compute ssh
risepir -- -L 8545:localhost:8545`, then cast against localhost). Only for the
split-client shape open the PIR port, restricted to your IP:

```bash
gcloud compute firewall-rules create risepir-pir \
  --allow=tcp:8645 --target-tags=risepir --source-ranges="$(curl -s ifconfig.me)/32"
```

(As on AWS: never open 8545 to the world.)

**On the VM** — identical to §3.5's build-on-box recipe: `sudo apt-get update &&
sudo apt-get install -y build-essential git curl pkg-config tmux`, install
rustup, clone over HTTPS (no GitHub credentials needed — both this repo and
the pinned IKPIR dep are public), `cargo build --locked --release -p risepir-rpc`, run
in `tmux` with `--state`. **On a GCP E2 instance, build with
`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v3"
cargo build --locked --release -p risepir-rpc` instead of plain `RUSTFLAGS`** — E2
can land on a different CPU generation at every restart, and a plain
`native` build can `SIGILL` the moment it does; the target-scoped form
also avoids breaking a later wasm build (§5.13; the live deployment has
been an `e2-highmem-8` since 2026-09-24). The instance-create warning
about disk size vs 10 GB image size is expected and harmless — Debian grows
the root partition on first boot (`df -h /` shows the full disk). Pull the snapshot shards straight
from the export bucket: `gcloud storage cp 'gs://<your-bucket>/balances-*.csv.gz' .`
(if the VM's default service account lacks bucket read, the two-minute fix is
`gcloud auth login` on the VM and retry).

**Verified on GCP, 2026-07-19** (project `<your-project-id>`, `e2-medium`/Debian 12 in
`us-central1-a`, repo at 58cf7a5): clean-VM build in 4m09s; `mainnet --partial
--state` bootstrapped at finalized block 25,565,340 and followed live bursts;
**6/6 private queries byte-exact** vs publicnode *while the head advanced under
the check* (references at four successive heads, all exact); strict not-found
errored as designed; in-loop reconcile 8/8 exact. Setup quirks hit and folded
into this doc: the billing-link precondition, the interactive zone menu, the
one-repo deploy-key limit, and a passphrase-protected
`~/.ssh/google_compute_engine` blocking non-interactive `gcloud compute ssh`
(fix: regenerate the key passphrase-less, or `ssh-add` it).

**Graceful stop (learned the hard way, 2026-07-19):** launch the server with
`tmux new-session -d -s risepir "cd … && exec ./target/release/risepir-rpc …"`
— the `exec` makes the binary the pane process — and stop it with the anchored
`pkill -INT -f "^\./target/release/risepir-rpc"`, waiting for
`state saved; exiting` in the log before `instances stop`. A broad
`pkill -f risepir-rpc` also hits the tmux wrapper shell; tmux then SIGHUPs the
pane group and the server dies mid-save (0-byte `.tmp`; atomic tmp+rename means
the previous good state survives, and partial mode loses nothing — but a
complete-set deployment would lose its fast restart).

**Supervision (preferred over tmux):** [`ops/systemd/risepir.service`](../ops/systemd/risepir.service)
runs the same command under systemd — survives reboots, restarts on failure,
and encodes the graceful stop above as `KillSignal=SIGINT` +
`TimeoutStopSec=900`, so `systemctl stop risepir` *is* the
wait-for-`state saved; exiting` recipe with no wrapper shell to mis-signal.
The unit runs as a dedicated non-login user with read-only code and a strict
sandbox (ADR-0071); install it as in "Hardened systemd install" below, not by
editing a login name into it. Logs via `journalctl -u risepir -f`. The
tmux recipe stays valid for throwaway runs; anything that should outlive a
reboot belongs under the unit. A health probe is served at
`GET /healthz` on `:8645`: `200` with first line `ok <head-block>` when
healthy, **`503`** with first line `unhealthy <reason> <head-block>` when the
follow loop has stopped, died, or stalled (ADR-0053; the full contract is in
§4). The follow loop is supervised *inside* the process: when it stops — an
`apply_block` failure, a reconcile mismatch, a panic — the process
deliberately **stays up** and reports it, rather than exiting. `Restart=`
would otherwise loop a state load (about 77 minutes on the deployed host) for
a failure the restart cannot fix, and would burn the start limit; staying up
keeps `GET /healthz` and `GET /metrics` readable. So "the unit is `active`"
no longer means "following": point the external probe at `GET /healthz` and
alert on a non-`200` (or on the host being unreachable); the repo ships that
probe, a timer and an `OnFailure=` hook ("Monitoring and alerting" below,
ADR-0072). An *integrity* stop
goes further (ADR-0054): the process stays up but answers `503` on the data
routes, writes no more state, and leaves a `<state>.halted` marker that makes
the next start refuse with **exit status 78** — which the unit lists under
`RestartPreventExitStatus=78`, so systemd does not spin on it (§4 has the
recovery).

### Hardened systemd install (ADR-0071, #67)

The server used to run as the sudo-capable login user, owning the binary, the
`web/` assets it serves and its own `~/.ssh` and shell files, under a unit with
two sandbox directives (`systemd-analyze security`: **8.7 EXPOSED**). Any bug
that gave code execution or an arbitrary file write inside `risepir-rpc` then
reached the served client (rewrite it and every visitor runs the attacker's
page), persistence (`authorized_keys`, `.bashrc`) and root at the operator's
next `sudo`. The shipped unit now runs as a dedicated `risepir` account with no
login shell, no home and no sudo, and lets it write exactly one directory.

**Layout.**

| path | owner, mode | what | service can |
|---|---|---|---|
| `/opt/risepir/bin/risepir-rpc` | `root:root` 0755 | the binary | read, execute |
| `/opt/risepir/web/**` | `root:root` 0644 (dirs 0755) | the served client: the 11 files of `risepir-http/src/web.rs` plus `fonts/*.woff2` | read |
| `/var/lib/risepir/` | `risepir:risepir` 0700 (`StateDirectory=risepir`) | the state file and every sibling the server writes next to `--state` | read and write |
| `/etc/risepir/state.key` | `root:root` 0400 | the optional state key (ADR-0069), handed over by `LoadCredential=` | nothing directly |

Everything else is read-only or invisible to the process: `ProtectSystem=strict`
makes the whole file system read-only except the state directory, `ProtectHome=yes`
hides `/home` and `/root`, `PrivateTmp`/`PrivateDevices` give it its own `/tmp`
and a minimal `/dev`.

**What the server writes (the sandbox allows exactly this).** All of it is next
to `--state` (here `/var/lib/risepir/risepir-state.bin`), and each name replaces
the `.bin` extension, so for the live file name they are `risepir-state.tmp`,
`.journal`, `.journal.tmp`, `.lock`, `.audit`, `.audit.tmp`, `.halted`,
`.halted.tmp`, `.quarantine`, `.quarantine.tmp`, `.mac` and `.mac.tmp`, plus the
state file itself. Files are created and renamed in that directory (atomic
tmp+rename, then an `fsync` of the directory), which is why the *directory*, not
one file, is the writable unit. The one optional output besides these is
`--block-metrics-csv <path>` (off by default): put it inside `/var/lib/risepir`.
`--web <dir>` is read once at startup into memory from a fixed list of files;
nothing under `/opt/risepir` is ever written. A re-bootstrap (`--snapshot`,
`--hard-refresh`) and the offline tools (`state-sign`, `state-verify`,
`time-setup`, `probe`) are operator runs, not part of the service: run them as
the operator or as root, and `chown -R risepir:risepir /var/lib/risepir` after
any that wrote there.

**What the sandbox does not do.** The process still holds its assets in memory
once started, so an attacker already executing inside it can alter what *that
process* serves until the next restart; read-only assets stop the persistent
version (a rewritten file that every later start and every `Restart=` would
serve) and the escalation through the login files. Outbound network is not
restricted (the server must reach its providers). Hardening shrinks the blast
radius; it does not make the client delivery tamper-proof (TLS and the
DNS/CA row in `docs/threat-model.md` §8 are what protect that).

**Fresh install (a new host).**

```bash
# as the normal operator user, build from a verified main commit (§3.8), then:
sudo useradd --system --user-group --no-create-home \
     --home-dir /var/lib/risepir --shell /usr/sbin/nologin risepir
sudo install -d -m 0755 /opt/risepir/bin /opt/risepir/web/fonts
sudo install -m 0755 target/release/risepir-rpc /opt/risepir/bin/
sudo install -m 0644 web/index.html web/app.js web/pir.js web/style.css web/client.wasm \
     web/status.html web/status.css web/status.js /opt/risepir/web/
sudo install -m 0644 web/fonts/*.woff2 /opt/risepir/web/fonts/
sudo cp ops/systemd/risepir.service /etc/systemd/system/risepir.service
# edit ExecStart's flags if needed, then:
systemd-analyze verify /etc/systemd/system/risepir.service
sudo systemctl daemon-reload && sudo systemctl enable --now risepir
```

Check the asset list against `risepir-http/src/web.rs` (`WebAssets::load`) for the
commit you built; a file the server expects and cannot read is a startup error,
not a silent omission. `StateDirectory=` creates `/var/lib/risepir` itself.

**Migrating the live host (operator runbook; the live unit is the sudo-capable
`ubuntu` one).** Do it in this order. Nothing before step 4 touches the running
service; a sandbox mistake shows up as `EPERM` or a restart loop, never as state
damage (saves are atomic tmp+rename).

```bash
# 0. Pre-flight, no downtime. Copy the live flags and any ExecStartPre guards:
systemctl cat risepir
sudo useradd --system --user-group --no-create-home \
     --home-dir /var/lib/risepir --shell /usr/sbin/nologin risepir
getent passwd risepir          # shell /usr/sbin/nologin
sudo -l -U risepir             # "User risepir is not allowed to run sudo"

# 1. Install the code, root-owned, from a verified main commit (§3.8):
sudo install -d -m 0755 /opt/risepir/bin /opt/risepir/web/fonts
sudo install -m 0755 target/release/risepir-rpc /opt/risepir/bin/
sudo install -m 0644 web/index.html web/app.js web/pir.js web/style.css web/client.wasm \
     web/status.html web/status.css web/status.js /opt/risepir/web/
sudo install -m 0644 web/fonts/*.woff2 /opt/risepir/web/fonts/
sha256sum /opt/risepir/bin/risepir-rpc /opt/risepir/web/client.wasm   # record in the deploy notes

# 2. Put the new unit in a scratch location and merge the live flags into it
#    (only the three paths change: binary, --state, --web):
cp ops/systemd/risepir.service /tmp/risepir.service
$EDITOR /tmp/risepir.service
systemd-analyze verify /tmp/risepir.service
```

*Step 3, the side-by-side smoke test (still no downtime).* It runs a small
partial-mode copy of the new unit on other ports and another state directory,
next to the live server, so the sandbox is exercised against the real network
and file system before the cutover:

```bash
sudo sed -e 's#^Description=.*#Description=RisePIR sandbox smoke test#' \
     -e 's#^StateDirectory=risepir$#StateDirectory=risepir-test#' \
     -e 's#^WorkingDirectory=.*#WorkingDirectory=/var/lib/risepir-test#' \
     -e 's#^ExecStart=.*#ExecStart=/opt/risepir/bin/risepir-rpc mainnet --partial --partial-capacity 10000 --state /var/lib/risepir-test/s.bin --web /opt/risepir/web --pir-port 18645 --rpc-port 18545#' \
     /tmp/risepir.service | sudo tee /etc/systemd/system/risepir-test.service >/dev/null
sudo systemctl daemon-reload && sudo systemctl start risepir-test
curl -fsS http://127.0.0.1:18645/healthz   # "ok <head>": provider HTTPS and DNS work under the filter
sudo systemctl stop risepir-test           # the graceful path: save, journal, lock, rename in the state dir
sudo ls -l /var/lib/risepir-test           # s.bin, s.journal, s.lock ... all owned by risepir
journalctl -u risepir-test | grep -i -E 'denied|permission|syscall|SIGSYS|not permitted'   # expect nothing
sudo systemctl disable --now risepir-test; sudo rm -r /var/lib/risepir-test /etc/systemd/system/risepir-test.service
sudo systemctl daemon-reload
```

If the smoke test fails, the log names the denial; fix the unit (the likeliest
edits are `AF_NETLINK` in `RestrictAddressFamilies=`, or dropping `ProcSubset=pid`)
and repeat. Do not go on to step 4 with a failing smoke test.

*Step 4, cutover (the only downtime is the state load: about 190 s on a warm
volume, up to ~77 min the first time a volume restored from a snapshot is read).*

```bash
sudo systemctl stop risepir                 # waits for "state saved; exiting"
sudo cp /etc/systemd/system/risepir.service /root/risepir.service.pre-hardening   # rollback copy
sudo install -d -o risepir -g risepir -m 0700 /var/lib/risepir
findmnt -T /home/ubuntu -o TARGET; findmnt -T /var/lib/risepir -o TARGET   # same file system => mv is an instant rename
# the state file and every sidecar that exists (note: the sidecars REPLACE the .bin extension):
for x in bin journal quarantine mac audit halted; do
  f=/home/ubuntu/risepir-state.$x; [ -e "$f" ] && sudo mv -v "$f" /var/lib/risepir/
done
sudo rm -f /home/ubuntu/risepir-state.tmp /home/ubuntu/risepir-state.lock   # never carry a .tmp or .lock
sudo chown -R risepir:risepir /var/lib/risepir
sudo chmod 0700 /var/lib/risepir; sudo chmod 0600 /var/lib/risepir/*
sudo cp /tmp/risepir.service /etc/systemd/system/risepir.service
sudo systemd-analyze verify /etc/systemd/system/risepir.service
sudo systemctl daemon-reload && sudo systemctl start risepir
journalctl -u risepir -f                    # "state loaded in ..." then block following
```

If the old `<state>.halted` marker is among the files, the server refuses to
start with exit 78 and stays down (`RestartPreventExitStatus=78`); that is the
documented behaviour (§4), not a migration fault. If the live unit passes
`--state-key-file`, uncomment the `LoadCredential=` line and the flag in the new unit
(step 2) before this step.

*Step 5, verify.*

```bash
ps -o user=,comm= -C risepir-rpc                      # risepir risepir-rpc
grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/$(pgrep -x risepir-rpc)/status   # CapEff 0, NoNewPrivs 1, Seccomp 2
systemd-analyze security risepir.service              # record the score; target below 4.0 (was 8.7)
sudo -u risepir touch /opt/risepir/web/x              # must FAIL: read-only to the service
sudo -u risepir sh -c 'cat /home/ubuntu/.ssh/authorized_keys'   # must FAIL
sudo -l -U risepir                                    # not allowed to run sudo
curl -fsS https://demo.risepir.org/healthz            # ok <head>
```

then run the usual live check (the byte-exact comparison script) and record the
score and the SHA-256 values from step 1 in the deploy notes.

*Rollback (a file copy).* `sudo systemctl stop risepir`, copy
`/root/risepir.service.pre-hardening` back to `/etc/systemd/system/risepir.service`,
move the state and its sidecars back to the old directory, `chown ubuntu:ubuntu` them,
`sudo systemctl daemon-reload && sudo systemctl start risepir`. The old build
directory and the old start scripts stay in place for a soak week; remove them
(and `/etc/logrotate.d/risepir`, if it was installed) only afterwards. The
`ubuntu` account keeps its own sudo: that is the operator account; the finding
is about the *service* identity.

**The first operator step is `systemd-analyze verify`.** `systemd-analyze` is
Linux-only, and the unit was checked here by hand against `systemd.exec(5)` and
`systemd.service(5)`, not by running it; the verify and the smoke test above are
what proves it on the host. Once installed, logs are in the journal: the file
log, `~/server-complete.log`, and its `logrotate` stanza are obsolete.

After the move, the backup and transfer commands below act on
`/var/lib/risepir/` (read it as root, or `sudo -u risepir`) instead of `~`.

**State-file backup & restore (drill it once before trusting it):** the
state file is atomic-by-rename and, as of `RPST2`, carries a whole-file
xxh3 checksum, so a copy is a valid backup exactly when `load` accepts it.
(`RPST3` is the current format; with a state key configured the set also
includes `<state>.mac`, see "Authenticating the persisted state" below.)

```bash
# back up (server running is fine — copy the *state* file, its *.journal*
# sidecar and its *.quarantine* sidecar (ADR-0056; absent when nothing is
# quarantined) together, never the .tmp; the autosave, ADR-0025, replaces the
# state file atomically by rename, so a copy taken at any moment is a
# complete file — either the previous save or the new one):
gcloud --quiet compute ssh risepir --command='cp ~/risepir-state.bin ~/risepir-state.bak && cp ~/risepir-state.journal ~/risepir-state.journal.bak'
# with a state key (ADR-0069) add the two authenticating sidecars to the set:
#   cp ~/risepir-state.mac ~/risepir-state.mac.bak && cp ~/risepir-state.quarantine ~/risepir-state.quarantine.bak
# restore = stop server, put the backup in place, start; the server replays
# saved_block+1..finalized from the feed — the backup's age only costs
# replay time (~1–2 s/block), never correctness:
gcloud --quiet compute ssh risepir --command='cp ~/risepir-state.bak ~/risepir-state.bin && cp ~/risepir-state.journal.bak ~/risepir-state.journal'
```

The journal half of that copy is opportunistic, not required: a state file
alone always loads and follows correctly (ADR-0026 is additive). But a
`.journal` copied *separately in time* from its `.bin` is not necessarily
useless — its header's `base_digest` either matches the restored `.bin` (in
which case it is exactly as usable as it always was) or it does not, and a
mismatch is refused loudly at load, never trusted partially. Copying them
together is simply what guarantees a match every time, so backups restore
with whatever replay-avoidance the journal was providing rather than losing
it to a race between the two `cp`s.

A corrupt file (including a single flipped bit — the checksum catches what
structural checks cannot) is **rejected at load**; partial mode then
re-bootstraps empty, loss-free, while a complete-set deployment restores
the backup or re-runs the snapshot bootstrap. Legacy `RPST1` and `RPST2`
files are **refused** by name (the primitive's item hash changed, so their
cells no longer describe a filter this binary can read): move the file aside
and re-bootstrap, do not restore them from backup.

### Monitoring and alerting (ADR-0072, #70)

`GET /healthz` answers `503` when something is wrong (ADR-0053), but nothing
used to *ask* it, and a service that is down answers nothing at all. Three
independent watchers close that, none of them inside the process:

1. **A probe on the host** (`ops/healthcheck/`, a `systemd` timer): asks `/healthz`
   every minute and runs your alert command on a bad verdict or no answer.
2. **A failure hook** (`OnFailure=` on `risepir.service`): fires once when the unit
   enters the `failed` state, which is where `StartLimitBurst=3` in an hour and exit
   status 78 (a `.halted` marker refuses the start, ADR-0054) both end.
3. **Checks from outside the host** (the operator items below): the probe on the
   host dies with the host.

**Install (as root; after the hardened install above).**

```bash
install -d -m 0755 /usr/local/lib/risepir
install -m 0755 ops/healthcheck/risepir-healthcheck.sh /usr/local/lib/risepir/
cp ops/systemd/risepir-healthcheck.service ops/systemd/risepir-healthcheck.timer \
   'ops/systemd/risepir-alert@.service' /etc/systemd/system/
# the alert command: root-owned, mode 0600, never committed (it holds the webhook secret)
install -d -m 0755 /etc/risepir
install -m 0600 /dev/null /etc/risepir/alert.env
$EDITOR /etc/risepir/alert.env                 # see the examples below
systemd-analyze verify /etc/systemd/system/risepir-healthcheck.service \
                       /etc/systemd/system/risepir-alert@.service
cp ops/systemd/risepir.service /etc/systemd/system/risepir.service   # re-merge your live ExecStart flags first
systemctl daemon-reload
systemctl enable --now risepir-healthcheck.timer
systemctl start risepir-healthcheck.service && journalctl -u risepir-healthcheck -n 3   # "ok <head> degraded=..."
```

`alert.env` is read by `systemd` as root and handed to the sandboxed probe, so the
probe's user never needs read access to `/etc/risepir`. It sets `ALERT_CMD`, a shell
command run as `sh -c "$ALERT_CMD" risepir-alert "<text>"`: the text is `"$1"`, also
in `$ALERT_MESSAGE` and on stdin. Keep `"$1"` quoted. Single quotes keep `$1` literal
in an `EnvironmentFile`:

```bash
# ntfy (a topic name is the secret; use a long random one, or a token header)
ALERT_CMD='curl -fsS --max-time 15 -d "$1" https://ntfy.sh/risepir-REPLACE-ME'
# Slack incoming webhook
ALERT_CMD='curl -fsS --max-time 15 -H "Content-Type: application/json" --data-binary "{\"text\":\"$1\"}" https://hooks.slack.com/services/REPLACE/ME/NOW'
# optional overrides
#RISEPIR_HEALTH_PORT=8645
#DOWN_REPEAT_MINUTES=60
#DEGRADED_REPEAT_MINUTES=1440
```

(The Slack form puts `$1` inside JSON: a `"` or `\` in the text would break the
body. The text is the first line of `/healthz` and a fixed sentence, so it carries
neither; use `jq -n --arg t "$1" '{text:$t}' | curl --data-binary @- ...` if `jq` is
installed and you want to be robust.) Check it end to end without breaking anything:
`/usr/local/lib/risepir/risepir-healthcheck.sh --notify "test alert"` run as root with
`set -a; . /etc/risepir/alert.env; set +a` first.

**What each verdict means and what the probe does.**

| `/healthz` | meaning | alert |
|---|---|---|
| `200`, `ok <head>`, `degraded=none` | healthy | none; clears the "down" stamp, so the next outage alerts at once |
| `200` with `degraded=` naming `quarantine`, `reference_behind`, `crosscheck_dark` or `journal_broken` | following and answering, but an integrity-relevant signal is on (an unplaceable key, a lagging or silent reference, a journal that stopped recording) | `healthy but degraded=...`, **at most once per `DEGRADED_REPEAT_MINUTES` (24 h)**, sooner only if a reason the last alert did not carry appears |
| `200` with `degraded=reconcile_catchup` / `reconcile_dark` / `reconcile_not_configured` | catch-up lag, a provider outage, or reconcile switched off | none: a long catch-up must not page (read the line in the journal) |
| `503`, `unhealthy <reasons> <head>` | an integrity halt, a stopped, dead or stalled follow loop, or a request timeout (§4 lists every reason) | `/healthz 503: <first line>`, at most once per `DOWN_REPEAT_MINUTES` (60 min) per distinct reason set; the probe exits nonzero |
| no answer, or any other status or body | the process is down, still loading state (up to ~77 min after a snapshot restore), or something else holds the port | `/healthz unreachable` / `/healthz <code>: ...`, same rate limit |
| unit `risepir.service` `failed` | start limit hit, or exit 78 (halted marker) | `unit risepir.service entered the failed state ...`, once, from the hook |

Only the first line and the `degraded=` line of the body are ever logged or sent;
the halt reason, which names accounts and values, stays in `/healthz` itself.
A crash that `Restart=on-failure` recovers never reaches `failed`, so the hook is
silent for it; the probe is what notices the minute of silence. During planned work
(graceful stop, state load, re-bootstrap) run `systemctl stop risepir-healthcheck.timer`
first and `systemctl start` it afterwards, or the first minute of silence pages.
`systemctl is-failed risepir-healthcheck.service` is `failed` exactly while the last
probe was unhealthy.

**`/metrics` rules, if a Prometheus is ever attached** (`/metrics` is operator-only:
Caddy answers it `404`, so scrape `127.0.0.1:8645` from the host or over a tunnel;
there is none today and nothing here needs one):

| series | alert when |
|---|---|
| `risepir_healthy` | `== 0` for 2 min (the same verdict as the probe) |
| `risepir_block_lag` | high for a long time and not shortly after a start, e.g. `> 600` for 30 min (`/healthz` is deliberately not lag-based) |
| `risepir_integrity_halted` | `== 1` (any halt; the data routes answer `503`) |
| `risepir_journal_broken` | `== 1` for 10 min |
| `risepir_quarantined_keys` | `> 0`, and any increase (a capacity or attack signal, ADR-0056) |
| `risepir_overload_refusals_total` | `rate(...[5m]) > 0` for 15 min (admission control is refusing real clients, ADR-0068) |
| `risepir_setup_live_generations` | at its bound for 15 min (`/setup` is saturated) |

**Operator items that cannot live in this repo.**

- **An external uptime monitor** on `https://demo.risepir.org/healthz` (any free
  service, from outside AWS). Alert on the **status code** (`200`), not the body.
  `/healthz` is public through Caddy; `/metrics` and `/status*` are not
  (`404`), so a monitor cannot scrape the rest. This is the only check that sees a
  dead host, a dead Caddy, an expired certificate and DNS.
- **A CloudWatch alarm on the EC2 status checks** (`StatusCheckFailed` for the
  instance, with an auto-recover or SNS action). The host's own probe cannot report
  a host that is gone; a spot instance reclaim shows up here and at the uptime monitor.
- **An AWS Budget alarm** (monthly cost, with a forecast threshold and an SNS or
  email action). The deployment is cheap only while the instance is stopped when idle
  (§3.7); a forgotten large instance is the expensive failure that no health check sees.
- **Creating `/etc/risepir/alert.env`** and testing it (`--notify`, above), and
  reconciling the live unit's `StartLimit*` and `OnFailure=` with the repo unit when
  re-merging the live `ExecStart` flags.

### Authenticating the persisted state (optional, ADR-0069)

The state file, its journal and the quarantine sidecar are checked on load by
unkeyed checksums, which catch a disk and not a forger. When the state moves
between hosts (a migration, a restored volume, a shared bucket) give them a
key. Nothing changes unless you do: without `--state-key-file` the server
behaves exactly as before.

**Generate a key** (32 bytes as 64 hex characters, owner-only; there is no
keygen code, and the key is never accepted on the command line):

```bash
umask 077; head -c32 /dev/urandom | xxd -p -c64 > ~/risepir-state.key; chmod 400 ~/risepir-state.key
```

Under systemd prefer a credential, so only the service can read it
(`ops/systemd/risepir.service` has the commented lines):
`LoadCredential=state-key:/etc/risepir/state.key` and
`--state-key-file ${CREDENTIALS_DIRECTORY}/state-key`. The flag also has the
environment form `RISEPIR_STATE_KEY_FILE=<path>`. A key file that is not 64 hex
characters, or is readable by group or others, is refused at startup (exit 2).

**What it enforces.** With a key, startup refuses a state file without a valid
`<state>.mac`, a journal that is not `RPJL2` with valid tags (an `RPJL1` journal
is ignored with a warning: the next save writes an `RPJL2` one), and a missing
or unauthenticated `<state>.quarantine` (a keyed save writes it even when
empty, so a deleted one is not mistaken for an empty set). A key with no sidecar
is a hard error by design, never a silent downgrade: an attacker who can edit
the file can delete the sidecar. Without a key a leftover `.mac` only produces a
warning that authenticity was not checked.

**Transferring a state to another host:**

```bash
# on the source (server stopped, or just take the files a save has finished):
risepir-rpc state-sign --state ~/risepir-state.bin --state-key-file ~/risepir-state.key
# copy the whole set together, never the .tmp:
scp risepir-state.bin risepir-state.mac risepir-state.journal risepir-state.quarantine dest:
# on the destination, before starting (one streaming read of the file, no parsing):
risepir-rpc state-verify --state ~/risepir-state.bin --state-key-file ~/risepir-state.key --journal
# then start with --state-key-file
```

`state-sign` claims the state path's lock, so it refuses to run while a server
holds it; the operator vouches for the files it signs. It writes `<state>.mac`
and authenticates (or creates, empty) the quarantine sidecar; the journal is not
signed, since the next save rotates a keyed one. A server running with a key
signs every save itself, so after the first keyed start `state-sign` is only for
transfers of an unkeyed or foreign file. Take the sidecar from the same moment
as the `.bin`: it lists the file it vouches for and the one it replaced, so a
copy that straddles a save fails `state-verify` loudly rather than loading
something unvouched.

**Enabling it on the live host (no re-bootstrap, no wire or format change).**
Either (a) stop the service, run `state-sign` once (one read of the 24 GB file;
measured HMAC throughput is in ADR-0069), add the key and the flag, start; or
(b) add the key and flag and restart: the first start **hard-errors by design**
(a key and no sidecar), so run `state-sign` before that restart, or start once
without the flag and let the next autosave (at most `--save-interval`, 6 h by
default) produce the first MAC'd file. The `RPST3` bytes are identical with or
without a key, so rolling back to an older binary is free: it loads the state
file and ignores the sidecar (it does refuse the version-2 quarantine
sidecar a keyed server writes, as an unsupported version: a rollback with an
empty quarantine set deletes the sidecar, since absent means empty without a
key; with quarantined keys it needs a re-bootstrap).

**What it does not do:** protect against anyone who can read the key, against a
rollback to an older genuine set, or against deleting `<state>.halted` (the halt
marker is not authenticated; threat model §3).

**TLS (required the moment either port leaves localhost):** plaintext HTTP
means anyone on-path can *be* the operator (threat model §4.2), and the
browser front end additionally needs TLS for a non-localhost origin. Don't
teach the binary TLS — put a reverse proxy in front and keep the listeners
loopback-only. This is **deployed** as of 2026-07-26; the recipe below is
what runs, and §3.7 records it end to end.

```bash
sudo apt-get install -y caddy       # auto-provisions Let's Encrypt
sudo cp ops/caddy/Caddyfile /etc/caddy/Caddyfile   # edit the hostname first
caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile
sudo systemctl restart caddy        # never `reload`: there is no admin API (§3.7)
```

Serve **only** the PIR port (`:8645`) this way — it is what remote clients
and the browser front end need. `:8545` stays loopback/SSH-tunnel: it
answers *plaintext account queries* by design, so exposing it publicly
hands every visitor's queried address to the network (ADR-0012's warning,
one layer up).

**Cost hygiene:** this matters far more since the box became an `e2-highmem-8`
for the complete set — it burns **~$8.60/day** running, against ~$25/mo for the
250 GB pd-balanced disk when stopped. `gcloud compute instances stop
risepir-c3d` when idle (always `Ctrl-C` the server first and wait for
`state saved; exiting`, so the restart is a file load rather than a
re-bootstrap). A missed Ctrl-C is cheaper than it once was: with
`--journal-restore` on by default (ADR-0037), a restart replays only the
journal's tail — well under a second per block — rather than the whole
`--save-interval`, which itself now defaults to 21600 s (6 h) with restore
on, not the 1800 s (30 min) ADR-0025 originally set; `…delete` to zero it;
`gcloud billing projects describe <your-project-id>` / the console's Billing page shows
credit burn-down. After the credit: switch the same VM to Spot (~$95–130/mo at
64 GB) — Oracle's free tier is no longer an option at this size.

### Which cloud, if the goal is spending nothing

Re-costed 2026-07-26 against the working set the live deployment actually runs
at today (~38 GB, pre-ADR-0034 `(3,4)`, §2.3). **The complete set still has no
$0 option** — but the margin changed completely under ADR-0034's `(2,4)`
retune: that geometry's working set computes to **~24.7 GB** (§2.3), against a
24 GB Always-Free ceiling. The conclusion survives — 24.7 > 24, with nothing
left over for the OS, Caddy, or a save-time `.tmp` copy of the state file — but
it is now a **margin call, not the 1.6× overshoot** the old `(3,4)` working set
was. The rows below are what it actually costs, at whichever geometry is the
one being sized:

| option | complete-set cost | notes |
|---|---|---|
| GCP `e2-highmem-8` (8 vCPU/64 GB) + $300 credit | ≈ $0.36/h ≈ **$260/mo**, so ~5 weeks on the credit | **what this deployment ran on until the 2026-09-02 migration, and again since 2026-09-24** (was `c3d-highmem-16` in `us-central1-a` in between, ≈$0.98/h; §5.11/§5.12/§5.13); comfortable headroom at either geometry; you need GCP for the BigQuery export anyway, and same-region GCS→VM snapshot copy is free |
| GCP `e2-highmem-8`, stopped when idle | ~$25/mo disk only | the honest way to run a demo box: start it for a session, `Ctrl-C` to save state, stop it |
| AWS on-demand (`r7g.2xlarge`, 64 GB) | ≈ $0.43/h ≈ $310/mo | no free tier remotely near this RAM |
| AWS spot (`r7g.2xlarge`) | ≈ $95–130/mo | interruptions are cheap here (state file + catch-up replay) |
| Oracle Cloud Always Free (4 OCPU/**24 GB**) | $0 | **still not sufficient, but now only just** — the `(2,4)` working set is ~24.7 GB, ~0.7 GB over a 24 GB ceiling (was ~14 GB over, at the old `(3,4)` set's ~38 GB) — no headroom left for the OS or a save-time `.tmp` copy, so still a real no, just no longer a 1.6× one |
| this MacBook (16 GB) | $0 | partial mode only; the complete set is ~1.5× its total RAM at the deployed `(2,4)` geometry (was ~2.4× at `(3,4)`) |

The partial demo runs on anything ≥2 GB, including AWS free-tier-class instances.

## 3.7 Public HTTPS deployment (live, 2026-07-26)

The browser front end is reachable on the open internet at
**<https://demo.risepir.org>** — one hostname serving both the page and the
PIR transport, which is what ADR-0019's same-origin `connect-src 'self'` CSP
requires. Every command below was executed as written.

> **Note (added after the fact, 2026-09-02, updated 2026-09-03 and
> 2026-09-24): the specific IP, zone and instance name recorded in this
> section are pre-migration evidence, left exactly as written.** The
> deployment moved off this VM (`risepir`, `us-central1-a`,
> `136.115.93.177`) to `risepir-c3d` (`c3d-highmem-16`, `us-east4-a`,
> `35.199.37.209`) for a measurement campaign, then back to `risepir-c3d` in
> **`us-central1-a`, under the same `136.115.93.177` this section names**
> — see §5.11/§5.12. On **2026-09-24** the same VM (name unchanged) was
> switched in place to an `e2-highmem-8` — see §5.13 and `CLAUDE.md`'s "The
> live GCP deployment" section for the current host. The `demo.` DNS
> record never needed repointing across any of these: it names
> `136.115.93.177`, which this VM has held throughout. The mechanics below
> (the Cloudflare zone setup, CAA, Caddy TLS, the same-origin requirement)
> are unaffected and still describe how the public origin works.

**Both the page and the transport must stay on one hostname.** Splitting them
(`app.` for the page, `pir.` for `/setup` and queries) would force the CSP
open and hand the client a second origin to trust; the same-origin shape is
load-bearing, not incidental.

The original origin, `private-eth-getbalance.duckdns.org`, is **no longer
served** (ADR-0066): it was kept alongside `demo.` for a while so old links
would keep working, but its single bearer token (the DuckDNS update token)
made it a weaker path for delivering the same cryptographic client, and the
threat model already listed it as retired. The shipped `ops/caddy/Caddyfile`
has one site block, `demo.risepir.org`. The name appears throughout the
dated records below (§5.x, "Verified on the public origin") as the history it
is; those commands were run against it and are not to be re-run. See "Edge
hardening" below for the host-side cleanup.

Nothing else is exposed: the firewall opens **only 80/443**, both listeners stay
on `127.0.0.1`, and Caddy has no route to `:8545`.

**1. A registered domain and a static IP** (2026-08-17; `risepir.org`,
registered at Cloudflare, which is also the zone's DNS). The address is
reserved, so it survives stop/start:

```bash
gcloud compute addresses create risepir-ip --region=us-central1
gcloud compute instances delete-access-config risepir \
  --zone=us-central1-a --access-config-name="external-nat"
gcloud compute instances add-access-config risepir \
  --zone=us-central1-a --access-config-name="external-nat" \
  --address=136.115.93.177
```

Zone records:

| type | name | content | proxy |
|---|---|---|---|
| `A` | `demo` | `136.115.93.177` | **DNS only** |
| `CAA` | `@` | `0 issue "letsencrypt.org"` | — |
| `CAA` | `@` | `0 issuewild ";"` | — |

Three things about this are load-bearing:

- **`demo` is unproxied (grey cloud), deliberately.** Cloudflare's proxy would
  terminate TLS and put a third party in a position to serve a modified wasm
  client under this name — the code-delivery trust of ADR-0019 and threat
  model §4.2, widened by one party. Tempting, because `/setup` is 553.82 MB
  with no rate limiting behind it; the answer to *that* is roadmap C3/C5, and
  any CDN it brings must front the bundle without becoming the page's origin.
- **The CAA records** cut issuance for this name from "any public CA" to five,
  not to one, and the difference is invisible in the Cloudflare dashboard.
  Adding any CAA record to a Cloudflare-served zone makes Cloudflare inject
  further CAA records authorising its own CAs (Google Trust Services, SSL.com,
  Sectigo, DigiCert) so Universal SSL keeps working; they are not listed in the
  DNS UI and cannot be removed without disabling Universal SSL zone-wide. The
  `0 issuewild ";"` is inert for the same reason — CAA unions permissions
  rather than vetoing them. **Always read this policy with `dig CAA
  risepir.org`, never from the dashboard**; the two disagree (two records
  versus eleven). Threat model §4.2 carries the full accounting.
- **DNSSEC is on** at the zone, published to the `.org` registry by Cloudflare
  as both registrar and DNS.
- **Mail records** (SPF, DMARC and a null MX that make the domain hard-fail all
  mail) are an operator step, §3.10 (#82).

The static address costs **~$3.60/mo**, billed at the in-use rate even while
the VM is stopped (GCP counts an address attached to a stopped instance as in
use; an unattached reservation bills higher). What it buys is the removal of
the previous shape's sharpest failure mode: under DuckDNS the external IP
changed on every `instances start`, so `~/duckdns-update.sh` had to run
*before* Caddy needed the name, and forgetting it left the origin pointing at
whoever now held the old address. **That ordering rule no longer exists** —
the IP never changes, and there is no update script in the start path.

**2. Firewall — 80/443 only, never the listeners.**

```bash
gcloud compute firewall-rules create risepir-web \
  --allow=tcp:80,tcp:443 --target-tags=risepir --source-ranges=0.0.0.0/0
```

**3. Caddy, staging first.** Production ACME issuance is rate-limited and a
misconfigured loop can lock you out for up to a week, so validate the whole
path — DNS, `:80` reachability, proxy — against the staging CA, which is not
rate-limited (browsers will warn; expected). Then remove the `acme_ca` line and
**restart** for the real certificate — `systemctl restart caddy`, not
`reload`. (Since ADR-0066 `reload` cannot work at all: the Caddyfile sets
`admin off`, and `caddy reload` pushes the new config through the admin API.)
A reload would also not re-issue across a CA change: storage is split
per issuer on disk, but the in-memory cache is keyed by hostname and is not
re-checked, so the reload silently issues nothing at all — no error, no
attempt, just an empty journal (§5.9 measured 10+ minutes of it, then 5
seconds after a restart). `ops/caddy/Caddyfile` is the deployed config.

**4. The server, as usual.** Caddy 502s until it is up:

```bash
tmux new-session -d -s risepir "cd ~/private-eth-getbalance && exec \
  ./target/release/risepir-rpc mainnet --partial --partial-capacity 1000000 \
  --web web --state ~/risepir-state.bin >> ~/server.log 2>&1"
```

### Edge hardening (ADR-0066)

`ops/caddy/Caddyfile` is the whole edge. What it does, and the operator steps
that go with it (none of them can be done from the repo):

**Caddy version.** `request_body { max_size }` needs **Caddy >= 2.10**. Run
`caddy version` on the host first; the repo does not record what is installed.
If it is older, upgrade (`sudo apt-get install --only-upgrade caddy`), which
also picks up security fixes; the current stable release is 2.11.9 and the
shipped file was validated with it. The install
method, the build check and the other host-baseline items are in §3.10. A one-line `request_body max_size 2MB` is
silently accepted by the adapter *without* setting any limit, which is why the
file uses the block form; check the adapted JSON (`caddy adapt`) if you edit it.

**No admin API.** The global block sets `admin off`. The default admin
endpoint on `127.0.0.1:2019` is unauthenticated and reachable by every local
process, so a foothold in any of them could reconfigure the proxy or read the
TLS keys (#69). The consequence: **every config change is
`caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile`, then
`sudo systemctl restart caddy`.** Never `systemctl reload caddy` — the
packaged unit's `ExecReload` runs `caddy reload`, which needs the admin API;
it fails with connection refused and leaves the running config untouched. A
restart takes a few seconds; certificates persist in Caddy's data dir.

**HSTS.** `demo.risepir.org` sends
`Strict-Transport-Security: max-age=63072000; includeSubDomains` (#66), so a
browser that has seen it once will not speak plain HTTP to the name and an
on-path attacker can no longer strip TLS to serve a modified client. Two
costs to know about. First, the pin is two years: **if the certificate ever
lapses** (renewal needs the VM up; see "Certificate renewal" below), browsers
that have the pin hard-fail with no click-through. That is the point for a
code-delivery origin, but it makes a stopped-for-weeks VM visible rather than
merely dead. If you want a staged rollout, set `max-age=300` for the first
deploy and raise it afterwards. Second, there is no `preload` on `demo.`: the
preload list is keyed on the registrable domain, so it is an apex decision
(hstspreload.org says removal takes months), and the first-visit gap stays
open for browsers that have never seen the header. `site/_headers` sends HSTS
for the apex without `includeSubDomains` or `preload`.

**Operator-only `/metrics` and `/status`.** Caddy answers `404` for
`/metrics`, `/status`, `/status.js` and `/status.css` (#75); `/healthz` stays
public. Read them on the host:

```bash
ssh <host> curl -s http://127.0.0.1:8645/metrics
# or tunnel and open /status in a browser:
ssh -L 8645:127.0.0.1:8645 <host>      # then http://127.0.0.1:8645/status
```

**One site, per-route limits.** Only `demo.risepir.org` is served. `/answer`,
`/setup` and everything else are separate `handle` blocks with their own
upstream pool, dial and response-header timeouts and `max_conns_per_host`
(8 / 16 / uncapped), and global `servers { timeouts }` bound slow header and
body readers (`read_header 10s`, `read_body 60s`, `write 30m`, `idle 2m`), plus
a 2 MB request-body cap against the ~435 KB `/answer` body (#74, edge half;
the server-side admission control is the next section). `/setup` is
deliberately *not* given a low connection cap: Go's transport queues surplus
requests without bound, so a few slow readers on a cap of 2-4 would starve
every new bootstrap until the `write` timeout.

**Rate limiting.** Standard Caddy has no rate-limit directive. The plugin
(`caddy-ratelimit`) needs a custom binary (`xcaddy build`) on the host that
holds the TLS keys; that is a supply-chain decision for the operator, not
something this repo makes (source, version and signing of the build need
vetting first), and it is not in the shipped config. Plugin-free options:

1. the per-route caps and timeouts above (they bound in-flight work per
   route, not per client);
2. per-source-IP connection limits at the host firewall, e.g. an nftables
   `ct count over N` drop on new connections to 443 keyed on `ip saddr` (and
   `ip6 saddr` at /64). This bounds connections per address, not bytes
   (HTTP/2 multiplexes many streams on one connection). The rule syntax is
   not tested on this repo's host; treat it as an operator-owned step;
3. an AWS Budgets alarm on data transfer: looping `/setup` is ~553 MB of
   egress per download, about $0.05 each on a credit-funded account.

**Post-deploy checks** (run from a machine that is not the host):

```bash
curl -sI https://demo.risepir.org | grep -i '^strict-transport-security'  # max-age=63072000; includeSubDomains
curl -s -o /dev/null -w '%{http_code}\n' https://demo.risepir.org/metrics        # 404
curl -s -o /dev/null -w '%{http_code}\n' https://demo.risepir.org/METRICS        # 404 (case variant)
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is 'https://demo.risepir.org/%6detrics'  # 404 (encoding variant)
curl -s -o /dev/null -w '%{http_code}\n' https://demo.risepir.org/status         # 404
curl -s -o /dev/null -w '%{http_code}\n' https://demo.risepir.org/healthz        # 200
curl -s -m 5 http://demo.risepir.org:2019/config/ ; echo "exit=$?"                 # refused, not 200 (and on the host: curl 127.0.0.1:2019 -> refused)
curl -sv https://private-eth-getbalance.duckdns.org 2>&1 | grep -i -E 'alert|handshake|ssl'  # TLS failure: no certificate for the name
```

**Retiring the DuckDNS name on the host** (operator-only; #71, #72):

1. `sudo systemctl restart caddy` with the new Caddyfile; Caddy stops serving
   and renewing the name.
2. Remove the stored certificate *and its private key*:
   `sudo rm -r /var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/private-eth-getbalance.duckdns.org`
   (the path is the Debian package default; confirm with `ls` first).
3. At duckdns.org, delete the record and retire or rotate the token.
4. On the box, delete `~/.duckdns-token` and `~/duckdns-update.sh`, and scrub
   any unencrypted AMI/snapshot that captured them (#72).

### Admission control on the PIR port (ADR-0068, #74)

The server bounds the work a cheap request can cause, independent of Caddy
(it holds for a port exposed directly with `--bind 0.0.0.0`). Nothing to
configure; the numbers are constants in `risepir-http/src/node.rs`.

| route | bound | when exceeded |
|---|---|---|
| `POST /answer` | 2 scans running (`ANSWER_MAX_RUNNING`), 16 waiting (`ANSWER_MAX_QUEUED`), scans on blocking threads off the runtime workers; body limit = exact query length + 4 KiB (~0.44 MiB at the deployed geometry, derived from the geometry, not configured) | **`503`, `Retry-After: 2`**, `Cache-Control: no-store`. Malformed bodies are `400` before they can take a queue place; a request whose client left while queued is not scanned |
| `GET /sync` | 2 coalesce-and-encode jobs running (`SYNC_MAX_RUNNING`), off the store's lock; last 4 encoded responses memoized by `(from, to)` | waits for a slot (bounded by the 30 s request timeout, `408`); the `409` (outside the retained window, epoch) is unchanged and is decided before the memo |
| `GET /setup` | 3 encoded bundles alive at once (`MAX_LIVE_SETUP_GENERATIONS`): the cached one plus any a slow reader, or a `Range` slice, still pins | a request that needs a regeneration gets **`503`, `Retry-After: 300`** instead of another ~553 MB buffer; existing downloads, other routes and `304`/`206` of the cached bundle are unaffected |

What a `503` means for a client: the server is shedding load, nothing is
wrong with the data; retry after the `Retry-After` seconds. The browser and the
Rust client treat any non-2xx as an error and show it; they do not retry
automatically. Behind Caddy the `/answer` pool is capped at 8 connections, so
the server-side `503` mostly fires only if the port is reached some other way;
what the cap buys behind Caddy is that scans no longer stall the runtime.

New `/metrics` series (operator-only, ADR-0066): `risepir_answer_running`,
`risepir_answer_queued`, `risepir_sync_running`, `risepir_setup_live_generations`
(gauges) and `risepir_overload_refusals_total{route="answer"|"setup"}` (counter;
refusals are also in `risepir_request_errors_total{class="Overloaded"}`).
Worth alerting on: a rising refusal counter, and `risepir_setup_live_generations`
sitting at 3 (a reader is pinning old bundles; the edge `write 30m` timeout cuts
it).

**Not covered, operator-owned:** per-client rate limits and quotas, and egress
cost. Looping `/setup` is about $0.05 per download. Set an **AWS Budgets alarm**
on data transfer for the account that runs the VM (a few minutes in the
console, catches abuse within hours) and, optionally, the per-source connection
limits above.

### Verified on the public origin (2026-07-26, block 25616255–25616318)

The first time the page had ever run anywhere but `127.0.0.1`:

- `node web/test/browser.mjs https://private-eth-getbalance.duckdns.org` —
  **13/13**, including no CSP violations and no uncaught page errors, a real
  mainnet balance rendered (`0xfff064e0…c463` → 194008956570617841 wei), and an
  untracked address rendering as an error rather than `0`.
- `node web/test/e2e.mjs` against the served assets — **20/20**; the publicly
  served `client.wasm` hashes byte-identical to the VM's build
  (`4dee32bb…6617d`).
- `risepir-rpc client --pir-url https://private-eth-getbalance.duckdns.org` on
  a laptop — `0xfdd7992d…59fb` = 1791075509720685 wei, byte-exact against
  publicnode at the same explicit height; untracked → `-32000`.
- Certificate: Let's Encrypt, valid 2026-07-26 → 2026-10-24. `http://` → 308 →
  `https://`. `/setup` = 48,960,201 bytes in ~10 s (curl) / ~49 s (in-browser,
  cross-Pacific). Direct `:8645` and `:8545` from outside: unreachable.

One harness bug surfaced here and is fixed in the same change:
`web/test/browser.mjs` evaluated into the page while the initial navigation was
still in flight, so the execution context was destroyed under it and a *working*
page reported as a boot failure with no detail. It now waits for
`document.readyState === "complete"` and surfaces devtools-level errors instead
of returning `undefined`. On loopback the race never fired.

### What this deployment costs, and what it does not survive

Nearly free beyond the VM hours: **~$11.20/yr** for `risepir.org` (Cloudflare
Registrar sells at registry wholesale, with no renewal premium) and
**~$3.60/mo** for the static IP — about **$54/yr fixed**, against $8.60 per
*day* whenever the VM runs. Let's Encrypt, Caddy and Cloudflare DNS are free,
and a handful of visitors is well under a gigabyte of egress. The cost control
that matters is unchanged: stop the instance when idle.

It is sized for **a link sent to a few colleagues**, not for public traffic.
Cold visitors now share a single cached `/setup` encode and get a refcounted
clone of it rather than one encode and one buffer each (ADR-0028), so
concurrent bootstraps cost bandwidth rather than multiplying memory — the
per-route `SETUP_MAX_CONCURRENT = 2` cap that used to sit here is gone, having
been measured not to bound what it claimed (tower released its permit when the
handler returned, not when the transfer finished). What remains undefended is
unchanged and is the part that matters: there is **no rate limiting at all**,
and the egress of a large `/setup` bundle per cold visitor is still entirely
real (threat model §3 names volumetric DoS as undefended) — **553.82 MB** per
cold visitor today (`content-length: 553819345`, measured on the wire
2026-08-17, §5.9). This paragraph previously said 830.73 MB on the grounds
that the origin had not been re-bootstrapped since ADR-0034; it has been
twice since (§5.4 and §5.8), so `(arity 2, bucket_size 4)` is what it
actually serves. `/setup` behind a CDN plus per-IP quotas is roadmap
C5/C3 — do that before sharing the link wider.

**Certificate renewal needs the VM up occasionally.** Caddy renews from ~30 days
before expiry over `:80`. Since this VM is stopped between demos, a gap longer
than that window lets the certificate lapse and visitors get a hard TLS error;
starting the VM for any demo inside the window fixes it automatically.

This is why **`demo.` is the wrong hostname to cite in a paper.** A reader who
clicks a printed URL during one of the many days the VM is stopped gets a
connection or TLS failure, and a dead demo link reads as abandoned work. The
intended shape is an always-on static page at the apex `risepir.org` — served
by something that is not this VM, describing the system with screenshots and
numbers, and linking onward to `demo.risepir.org` with a plain statement that
the live instance runs during demos and on request.

**That page is now live** (2026-08-17, ADR-0043). `risepir.org` and
`www.risepir.org` are served by **Cloudflare Pages**, which is free, always on,
and adds no party that could not already redirect this name — Cloudflare is
already the zone's registrar and DNS. It carries no cryptographic client and
makes no PIR queries; it is prose, the measured numbers, screenshots of a real
lookup taken while the demo was up, ADR-0019's residual-trust disclosure, and a
link onward. Verified serving with a valid certificate **while the VM was in
`TERMINATED` state** — which is the whole point of it:

```
$ gcloud compute instances describe risepir --zone=us-central1-a --format='value(status)'
TERMINATED
$ curl -sS -o /dev/null -w '%{http_code}\n' https://risepir.org/
200
$ echo | openssl s_client -connect risepir.org:443 -servername risepir.org 2>/dev/null \
    | openssl x509 -noout -issuer -subject -dates
issuer=C=US, O=Google Trust Services, CN=WE1
subject=CN=risepir.org
notBefore=Aug 17 09:28:01 2026 GMT / notAfter=Nov 15 10:27:59 2026 GMT
$ curl -sS -o /dev/null --max-time 12 https://demo.risepir.org/mode
curl: (28) Connection timed out after 12004 milliseconds
```

Note the apex certificate comes from **Google Trust Services** (Cloudflare
Universal SSL), not Let's Encrypt — permitted by the `pki.goog` CAA record
Cloudflare injects into any zone it serves that has CAA at all, which §3.7's
CAA note above already explains. The `demo.` record is untouched: still a
DNS-only `A` at `136.115.93.177`, never proxied.

**So cite `risepir.org`, not `demo.risepir.org`.** The apex resolves whether or
not anyone is paying for the VM that week; `demo.` remains the
intermittently-available origin, and the apex says so in plain words rather
than letting a reader discover it by clicking.

**The trust chain is narrower than it was, and still not empty.** Whoever
controls DNS for this name can obtain a valid certificate for it — DNS control
is all Let's Encrypt checks — and serve a modified wasm client under it. That
is inherent to web delivery, not a property of the registrar, and it is the
same category as ADR-0019's disclosed code-delivery trust. What the registered
domain changed is *who* that is: a Cloudflare account with 2FA and a registrar
lock, rather than a free-subdomain provider and a bearer token with neither,
plus DNSSEC and CAA that a free subdomain could not carry. See threat model
§4.2 and §8.

## 3.8 Deploying a build: merged, signature-checked, `--locked` (ADR-0070, #65)

**The rule: deploy only a commit that is on `main` of this repo — never a
feature branch and never a fork branch.** A commit on `main` has been through a
pull request and the CI gates (`clippy + tests`, conformance, browser, cargo-deny,
PGR-004/ADR-0021); a commit on a personal branch has not, and nothing else
stands between it and the public origin. (The first public deployment ran
`71019b9` from an unmerged fork branch; it reached `main` afterwards through a
sync PR, which is a review after the fact. #65.)

Every production build is `--locked`: it builds exactly the dependency graph
`Cargo.lock` records, including the commit of `bao-ninh-orochi/IKPIR` the lock
pins, and fails instead of re-resolving if the lock is stale. Never run a deploy
build without it.

**Recipe** (on the build host, in the checkout; `<sha>` is a commit you chose
from the merged history, normally the tip of `origin/main`):

```bash
git fetch origin
git switch --detach <sha>                      # a detached HEAD: no branch to drift
git merge-base --is-ancestor HEAD origin/main \
  && echo "on main" || { echo "NOT on main: do not deploy"; exit 1; }
git verify-commit HEAD || { echo "signature not verified: do not deploy"; exit 1; }
cargo build --locked --release -p risepir-rpc
cargo run --locked -p xtask --release -- web
# the deploy record (paste into the deploy notes, see below):
git rev-parse HEAD
sha256sum Cargo.lock web/client.wasm target/release/risepir-rpc
```

The same recipe with the E2 flag from §1 (`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS`)
on a GCP E2 host. On macOS use `shasum -a 256` for `sha256sum`. Never `git pull`
on a deploy host: it merges whatever branch happens to be checked out.

**The signature check has to be set up once per host.** `git verify-commit`
exits non-zero for a commit whose key it does not know, so an unset-up host
fails closed, which is the intent. Commits on `main` are squash-merged by
GitHub's web interface and carry GitHub's web-flow GPG signature (git reports
key `B5690EEEBB952194` at the time of writing). To make them verifiable:

```bash
curl -fsSL https://github.com/web-flow.gpg | gpg --import
gpg --fingerprint B5690EEEBB952194     # compare with GitHub's published web-flow key
```

Commits signed over SSH (a maintainer's own) verify through an allowed-signers
file instead: `git config gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers`,
with one line per maintainer, `<email> namespaces="git" <ssh-public-key>`.
Fetch each public key from a channel you already trust (the maintainer in
person, or `https://github.com/<login>.keys` for an account you have verified),
not from the repository being deployed. If the host cannot be set up this way,
run `git verify-commit <sha>` on a machine that can and record the result in the
deploy notes; do not skip the step.

**Deploy notes.** Record, per deployment: the date, the deployed commit SHA, the
`sha256` of `Cargo.lock` (it moves with every dependency-advisory refresh, #64,
and a running server only picks one up after a rebuild), the `sha256` of
`target/release/risepir-rpc`, and the `sha256` of `web/client.wasm`. The last one
is the browser-side code every visitor runs (#27/#28); anyone can check that the
origin serves the build you recorded:

```bash
curl -fsS https://<origin>/client.wasm | sha256sum    # must equal the recorded web/client.wasm hash
```

**Operator checklist: items that cannot be done from this repo (#65).**

- [ ] Protect `bao-ninh-orochi/IKPIR`'s release tags with a ruleset, so a tag
  such as `v0.2.0-perf` cannot be moved or deleted. Run once as the repo owner
  (IKPIR is public, so a free ruleset is available):

  ```bash
  gh api -X POST repos/bao-ninh-orochi/IKPIR/rulesets --input - <<'JSON'
  {"name":"protect-release-tags","target":"tag","enforcement":"active",
   "conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}},
   "rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"update"}]}
  JSON
  gh api repos/bao-ninh-orochi/IKPIR/rulesets --jq '.[].name'    # verify
  ```

  Optionally the same for the `perf/optimized` branch: `"target":"branch"`,
  `"include":["refs/heads/perf/optimized"]`, rules `deletion` and `non_fast_forward`.
- [ ] Know what you depend on. IKPIR, the cryptographic core, is a git
  dependency in a **single personal account** (`Cargo.toml` pins the tag
  `v0.2.0-perf`; `Cargo.lock` pins the exact commit). That is a custody risk: a
  compromised account could publish a new commit and move the tag. `--locked`
  means this repo's builds are unaffected until someone changes `Cargo.lock` in
  a reviewed PR, and `deny.toml` `[sources]` already refuses any other git
  source; the tag ruleset above and two-factor authentication on the account are
  the remaining controls. Vendoring the dependency is the stronger option and is
  not done.
- [ ] If the host has a provisioning script of its own (none lives in this
  repo), its `cargo build` / `cargo run` lines get `--locked` and its deploy step
  follows the recipe above.
- [ ] Set up commit-signature verification on each build host, as above.

## 3.9 Repository protections (operator steps, ADR-0073, #79)

None of these is a file in the repo; each is a setting on GitHub. State as of
the day #79 was fixed: `bao-ninh-orochi/private-ETH-getBalance` is a **private
personal** repository on the free plan, and GitHub Actions is **disabled** on it
(the minutes quota). Until the steps below are done, the control is the
convention: no direct pushes to `main`, no merge on red or pending checks, every
change through a PR.

- **Branch protection.** On a private personal repo this needs GitHub Pro; on
  the free plan both classic rules and rulesets return HTTP 403. Once on Pro,
  run it once, with the four required checks named exactly as the `name:` values
  in `.github/workflows/ci.yml`:

  ```sh
  cat > protection.json <<'JSON'
  {
    "required_status_checks": {
      "strict": true,
      "contexts": [
        "clippy + tests",
        "conformance (byte-exact vs ground truth)",
        "browser (wasm client + headless Chromium)",
        "cargo-deny (advisories, licenses, sources)"
      ]
    },
    "enforce_admins": false,
    "required_pull_request_reviews": null,
    "restrictions": null,
    "allow_force_pushes": false,
    "allow_deletions": false
  }
  JSON
  gh api -X PUT repos/bao-ninh-orochi/private-ETH-getBalance/branches/main/protection \
    --input protection.json
  ```

  `required_pull_request_reviews` is `null` because the owner self-merges;
  `enforce_admins: false` leaves the owner able to merge a PR whose checks
  are green and to recover from a broken `main`. The checks only exist as
  contexts once the workflow has run, so re-enable Actions first. The public
  upstream copy is a separate repository and needs the same rule.
- **Re-enable Actions** when the quota resets: `gh workflow enable CI` and
  `gh workflow enable nightly` (add `-R <owner>/<repo>` outside the checkout).
  Until then the gates run locally (`CLAUDE.md`, "Build & test") and every merge is
  preceded by `cargo deny check`.
- **Dependabot alerts and security updates** need no Actions and no file; turn
  them on:

  ```sh
  gh api -X PUT repos/bao-ninh-orochi/private-ETH-getBalance/vulnerability-alerts
  gh api -X PUT repos/bao-ninh-orochi/private-ETH-getBalance/automated-security-fixes
  ```
- **Dependabot version updates** are configured by `.github/dependabot.yml`
  (weekly, grouped, no auto-merge). They run on GitHub's own infrastructure,
  and GitHub's documentation says that does not count against included Actions
  minutes and is not stopped by disabling Actions on the repository. That is
  **unverified under a billing lock**: after the file lands, confirm that the
  first run appears under Insights, Dependency graph, Dependabot. While Actions
  is off, the PRs Dependabot opens get no CI, so each one needs the local gates
  and `cargo deny check` before it is merged.
- **Secret scanning and push protection:** enable both in Settings, Code
  security where the plan offers them (free for public repositories; a private
  repository needs GitHub Secret Protection).
- **Private vulnerability reporting** is unavailable on a private repository.
  When the repository (or the public upstream copy where reports should land)
  is public, enable it:
  `gh api -X PUT repos/<owner>/<repo>/private-vulnerability-reporting`, then
  update `SECURITY.md`.
- **Advisories between PRs:** `nightly.yml` runs `cargo deny --locked check
  advisories` every night once Actions is on. Until then, run it by hand
  weekly.

## 3.10 Host and account baseline (operator steps, #68 #72 #76 #82)

Nothing in this section is a file in the repo or a code change: each item is a
setting on the workstation, the AWS account, the host, or the Cloudflare zone.
Every block is marked with where it runs. **OPERATOR** means a human runs it
there; no one else (no agent, no CI) has run any of it, and each block ends
with a one-line `# verify` you can paste to confirm the result. Region is
`us-east-1` throughout. The `Host pegb-aws` name is the operator's own
`~/.ssh/config` alias for the demo host; substitute yours.

State of the audit (2026-11): the live host is a spot instance in `us-east-1`
behind an Elastic IP, serving `demo.risepir.org` (§3.7). The items below are
what the audit found open on it.

### #68: no SSH agent forwarding to the demo host

The demo host needs no credentials of its own. It builds from public
repositories over HTTPS (§3.5 step 3) and takes its code through the verified
deploy recipe (§3.8, ADR-0070: a read-only HTTPS fetch of a merged,
signature-checked commit). So there is nothing for an agent to do on it, and a
forwarded agent is pure exposure: while you are connected, anyone with root on
the host can use the socket to sign as every key in your agent, including the
key that has write access to your GitHub account and the repositories that
protect the release tags (agent hijack, the 2019 matrix.org incident pattern).
A compromise of the public host would become a compromise of your GitHub
account.

**OPERATOR, on the workstation.** In `~/.ssh/config`, the host block must come
*before* any `Host *` block (OpenSSH uses the first value it finds), and no
`Host *` block may set `ForwardAgent yes`:

```
Host pegb-aws
    HostName demo.risepir.org
    User ubuntu
    IdentityFile ~/.ssh/<host-only-key>
    IdentitiesOnly yes
    ForwardAgent no
```

```bash
# OPERATOR (workstation)
ssh -G pegb-aws | grep -i '^forwardagent'          # verify: prints "forwardagent no"
ssh pegb-aws 'echo "agent socket: ${SSH_AUTH_SOCK:-none}"'   # verify: prints "agent socket: none"
```

If you need to reach the host through another machine, use `ProxyJump`, never
agent forwarding. If a key must live on the host (it should not), make it a
**read-only deploy key scoped to one repository**, never an account key:

```bash
# OPERATOR (host): generate a key that exists only here
ssh-keygen -t ed25519 -N '' -C 'risepir-host-readonly' -f ~/.ssh/deploy_readonly
# OPERATOR (workstation, after copying the .pub over): read-only is the default
gh repo deploy-key add ./deploy_readonly.pub -R bao-ninh-orochi/private-ETH-getBalance -t risepir-host-readonly
gh repo deploy-key list -R bao-ninh-orochi/private-ETH-getBalance   # verify: read-only (not "allow write") entry present
```

Review what is registered on the account, and make your GitHub key ask before
each use:

```bash
# OPERATOR (workstation)
gh api user/keys --jq '.[]|[.id,.title,.created_at]'     # verify: every row is a key you recognise
ssh-add -c ~/.ssh/<github-key>                            # verify: ssh-add -l shows it; each use now prompts
```

If the host was ever treated as possibly compromised while a forwarded agent
was connected, rotate the GitHub key (add the new one, then delete the old with
`gh api -X DELETE user/keys/<id>`).

- [ ] `ForwardAgent no` for the demo host; `ssh -G` verified
- [ ] GitHub account keys reviewed; confirm-on-use enabled for the GitHub key

### #72: cloud hygiene

**1. Delete open and unused security groups.** `launch-wizard-1` allows
`tcp/22` from `0.0.0.0/0`. It is not attached today, but it invites an attach by
accident. A stale `/32` group lingers too.

```bash
# OPERATOR (AWS): find any group that opens 22 to the world
aws ec2 describe-security-groups --region us-east-1 \
  --query "SecurityGroups[?IpPermissions[?FromPort==\`22\` && contains(IpRanges[].CidrIp,'0.0.0.0/0')]].[GroupId,GroupName]" --output text
# list every group, and the groups actually in use, to spot the stale /32 one
aws ec2 describe-security-groups --region us-east-1 --query 'SecurityGroups[].[GroupId,GroupName]' --output text
aws ec2 describe-network-interfaces --region us-east-1 --query 'NetworkInterfaces[].Groups[].GroupId' --output text
# delete each unused one (AWS refuses, harmlessly, if it is still attached)
aws ec2 delete-security-group --region us-east-1 --group-id <sg-id of launch-wizard-1>
aws ec2 delete-security-group --region us-east-1 --group-id <sg-id of the stale /32 group>
# verify: prints nothing
aws ec2 describe-security-groups --region us-east-1 --filters Name=group-name,Values=launch-wizard-1 --query 'SecurityGroups[].GroupId' --output text
```

The live instance's group must stay as it is: inbound 80 and 443 for the
public origin, and 22 only from your own address.

**2. Remove the stale GitHub key `risepir-gcp-vm`.** It belongs to the deleted
GCP VM and is still registered with write access.

```bash
# OPERATOR (workstation)
gh auth refresh -s admin:public_key
gh api user/keys --jq '.[]|select(.title=="risepir-gcp-vm")|.id'
gh api -X DELETE user/keys/<id from the line above>
# verify: prints nothing
gh api user/keys --jq '.[]|select(.title=="risepir-gcp-vm")|.id'
```

**3. Encrypt storage, and keep secrets out of images.** The root volume, the
AMI `ami-012ec4258803cf881` and its snapshot are unencrypted, and they contain
the TLS private key, the ACME account key, the SSH host keys and the DuckDNS
token. Turn on default encryption first, so nothing new is created unencrypted:

```bash
# OPERATOR (AWS)
aws ec2 enable-ebs-encryption-by-default --region us-east-1
aws ec2 get-ebs-encryption-by-default --region us-east-1 --query EbsEncryptionByDefault --output text   # verify: True
```

Then delete the old image and its snapshot. Look the snapshot up from the image
before deregistering it, and rotate the DuckDNS token regardless (§3.7: that
name is retired, but the token was on the image):

```bash
# OPERATOR (AWS)
aws ec2 describe-images --region us-east-1 --image-ids ami-012ec4258803cf881 \
  --query 'Images[].BlockDeviceMappings[].Ebs.SnapshotId' --output text    # note the snap-... id
aws ec2 deregister-image --region us-east-1 --image-id ami-012ec4258803cf881
aws ec2 delete-snapshot --region us-east-1 --snapshot-id <snap-id from above>
# verify: both report "does not exist" / InvalidAMIID.NotFound / InvalidSnapshot.NotFound
aws ec2 describe-images --region us-east-1 --image-ids ami-012ec4258803cf881
```

The **live root volume stays unencrypted until the host is rebuilt**
(encryption cannot be switched on in place). Do that rebuild when applying the
host changes of #67 and #76: launch the replacement with the flag below and
restore the state from an encrypted copy of a snapshot. Budget the lazy
hydration time: the first load from a snapshot volume took 77 minutes on
2026-11-07.

```bash
# OPERATOR (AWS): the encryption flag on a launch, in addition to your usual run-instances arguments
#   --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":100,"VolumeType":"gp3","Encrypted":true,"DeleteOnTermination":false}}]'
# an encrypted copy of a snapshot you need to restore from:
aws ec2 copy-snapshot --region us-east-1 --source-region us-east-1 --source-snapshot-id <snap-id> --encrypted --description 'risepir state, encrypted'
# verify: Encrypted is True on the new volume
aws ec2 describe-volumes --region us-east-1 --volume-ids <new-vol-id> --query 'Volumes[].Encrypted' --output text
```

Prefer not to image the host at all: the state file is the only thing worth
keeping (§4 backups), and everything else is rebuilt from the repo (§3.8). If an
image is unavoidable, make it encrypted *and* strip the secrets first:

```bash
# OPERATOR (host), before creating an image
sudo systemctl stop caddy risepir          # risepir stops gracefully and saves
sudo rm -rf /var/lib/caddy/.local/share/caddy   # TLS keys and the ACME account key; reissued on next start
sudo rm -f /etc/ssh/ssh_host_*                  # host keys; cloud-init regenerates them on a new instance
sudo cloud-init clean --logs
# remove the DuckDNS token from wherever it was kept (crontab, a script, ~/.bash_history), then:
history -c
# verify: nothing is left
sudo ls /var/lib/caddy/.local/share/caddy /etc/ssh/ssh_host_* 2>&1 | head
```

**4. Replace the long-lived static IAM key.** The IAM user `cans-bench-agent`
uses a static access key that is months old on the workstation. If it were
stolen the attacker could run instances (cost abuse) and, worse, re-point the
demo's Elastic IP to a host they control, which passes HTTP-01 for
`demo.risepir.org` and then serves a malicious client under the name. Rotate it,
move to short-lived credentials, and scope what the identity may do to the
address:

```bash
# OPERATOR (workstation): rotate now
aws iam list-access-keys --user-name cans-bench-agent
aws iam create-access-key --user-name cans-bench-agent        # put the new pair in ~/.aws/credentials
aws sts get-caller-identity                                   # verify: succeeds with the NEW key
aws iam update-access-key --user-name cans-bench-agent --access-key-id <old-key-id> --status Inactive
# after a day with nothing broken:
aws iam delete-access-key --user-name cans-bench-agent --access-key-id <old-key-id>
aws iam list-access-keys --user-name cans-bench-agent --query 'AccessKeyMetadata[].[AccessKeyId,Status]' --output text   # verify: one active key
```

Then stop using a static key at all on any workstation that can re-point the
address: use `aws configure sso` (or `aws sts assume-role` into a role with a
one-hour session) and delete the user's access keys. Scope the identity so that
only the demo's address and instance can be associated, disassociated or
released (fill in the two ARNs; an administrator attaches it, because the key
cannot read its own policy):

```bash
# OPERATOR (AWS, as an administrator)
aws iam put-user-policy --user-name cans-bench-agent --policy-name deny-eip-except-demo --policy-document '{
  "Version":"2012-10-17",
  "Statement":[{"Effect":"Deny",
    "Action":["ec2:AssociateAddress","ec2:DisassociateAddress","ec2:ReleaseAddress"],
    "NotResource":["arn:aws:ec2:us-east-1:<account-id>:elastic-ip/<demo-eipalloc-id>",
                   "arn:aws:ec2:us-east-1:<account-id>:instance/<demo-instance-id>"]}]}'
# verify: the demo allocation is allowed, any other is explicitly denied
aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::<account-id>:user/cans-bench-agent \
  --action-names ec2:AssociateAddress --resource-arns arn:aws:ec2:us-east-1:<account-id>:elastic-ip/eipalloc-0000000000000000 \
  --query 'EvaluationResults[].EvalDecision' --output text
```

**5. Detection.** Confirm CloudTrail and GuardDuty are on; if either list is
empty, enable it (the first CloudTrail trail of management events is free;
GuardDuty has a 30-day trial).

```bash
# OPERATOR (AWS)
aws cloudtrail describe-trails --region us-east-1 --query 'trailList[].[Name,IsMultiRegionTrail]' --output text
aws guardduty list-detectors --region us-east-1
# only if empty:
aws cloudtrail create-trail --name mgmt-events --s3-bucket-name <log-bucket> --is-multi-region-trail --region us-east-1
aws cloudtrail start-logging --name mgmt-events --region us-east-1
aws guardduty create-detector --enable --region us-east-1
# verify: logging is on, and a detector id is listed
aws cloudtrail get-trail-status --name mgmt-events --region us-east-1 --query IsLogging
```

**6. Teardown order for the address and the name.** If the Elastic IP is
released while a DNS record still points at it, the next holder of that IP can
answer Let's Encrypt's HTTP-01 challenge and obtain a certificate for the name
(a dangling-record takeover). So the order is fixed: **DNS first, then the
address, then the instance, then the data.**

```bash
# 1. OPERATOR (Cloudflare dashboard, zone risepir.org, DNS): delete the A record "demo"
#    (or repoint it at the replacement host's address first). Note the TTL it had.
dig +short A demo.risepir.org @1.1.1.1                 # verify: empty (or the replacement address)

# 2. OPERATOR (workstation): clear and delete the DuckDNS name (retired, ADR-0066)
read -rs DUCKDNS_TOKEN && export DUCKDNS_TOKEN         # not in your shell history
curl -fsS "https://www.duckdns.org/update?domains=private-eth-getbalance&token=${DUCKDNS_TOKEN}&clear=true"; echo
unset DUCKDNS_TOKEN                                    # then delete the name in the DuckDNS web UI and rotate the token
dig +short A private-eth-getbalance.duckdns.org @1.1.1.1   # verify: empty or NXDOMAIN

# 3. wait one full TTL (resolver caches), then OPERATOR (AWS):
aws ec2 describe-addresses --region us-east-1 --query 'Addresses[].[AllocationId,AssociationId,PublicIp,InstanceId]' --output text
aws ec2 disassociate-address --region us-east-1 --association-id <eipassoc-...>
aws ec2 release-address --region us-east-1 --allocation-id <eipalloc-...>
aws ec2 describe-addresses --region us-east-1 --query 'Addresses[].PublicIp' --output text   # verify: the address is gone

# 4. only then: terminate the instance, then delete its volumes and snapshots
aws ec2 terminate-instances --region us-east-1 --instance-ids <i-...>
aws ec2 describe-instances --region us-east-1 --instance-ids <i-...> --query 'Reservations[].Instances[].State.Name' --output text   # verify: terminated
```

The state file is the one thing to copy off (to encrypted storage) before step
4; it is not secret, but it is hours of replay.

- [ ] Open and unused security groups deleted
- [ ] `risepir-gcp-vm` GitHub key removed
- [ ] EBS default encryption on; old AMI and snapshot deleted; DuckDNS token rotated
- [ ] Live host rebuilt on an encrypted volume (together with #67 and #76)
- [ ] Static IAM key replaced by short-lived credentials; address actions scoped
- [ ] CloudTrail and GuardDuty confirmed on
- [ ] Teardown order known and followed for any future host move

### #76: keep Caddy, the SSM agent and the OS patched

**Caddy.** Install it from Caddy's own signed apt repository, not from a
distribution-frozen package or a hand-copied binary, so that
`unattended-upgrades` (below) keeps it current. The repository requires
**Caddy >= 2.10** for the `request_body { max_size }` block (ADR-0066, §3.7);
the audit found 2.11.7 deployed and **2.11.9** (2026-11-05) the current
release. Treat 2.11.9 as the floor today and re-check
`gh release list --repo caddyserver/caddy` when you touch the host; this paragraph
records the method plus a last-verified date (2026-11-22), not a version to
keep forever.

```bash
# OPERATOR (host): first time only, install from the official apt repository
sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt-get update && sudo apt-get install -y caddy
# already apt-installed: just upgrade
sudo apt-get update && sudo apt-get install --only-upgrade -y caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl restart caddy
# verify: installed by dpkg (not a stray binary), version >= 2.11.9, and the Go it was built with
dpkg -S "$(command -v caddy)"
dpkg --compare-versions "$(caddy version | awk '{print $1}' | tr -d v)" ge 2.11.9 && echo "caddy ok"
caddy build-info | grep -E '^(go|path|mod)\b' | head
systemctl is-active caddy
```

If `dpkg -S` reports no owning package, the binary was copied by hand: the apt
install above replaces it. A host whose Caddy was built with a Go release that
predates the HTTP/2 server fixes is the case this check exists for; compare the
`go` line with the current stable Go and rebuild or upgrade if it is behind.

**SSM agent.** `amazon-ssm-agent` runs as a snap on the Ubuntu image. The
instance has no IAM instance profile, so the agent has no role and nothing uses
it. Remove it; if you want Session Manager later, attach a role scoped to
`AmazonSSMManagedInstanceCore` first and keep the snap current.

```bash
# OPERATOR (host)
snap list amazon-ssm-agent
sudo snap remove --purge amazon-ssm-agent
snap list amazon-ssm-agent                  # verify: "no matching snaps installed"
# or, if you are keeping it with a role attached: sudo snap refresh amazon-ssm-agent
```

**OS updates.** The audit found 21 pending updates with `unattended-upgrades`
enabled, which means security updates may not be applying.

```bash
# OPERATOR (host)
systemctl is-enabled unattended-upgrades                    # verify: enabled
sudo unattended-upgrade --dry-run -d 2>&1 | tail -20
sudo tail -50 /var/log/unattended-upgrades/unattended-upgrades.log
apt list --upgradable 2>/dev/null | head -30
sudo apt-get update && sudo apt-get upgrade -y              # apply the pending updates now
apt list --upgradable 2>/dev/null | grep -ci security       # verify: 0 pending security updates
# a kernel or libc update asks for a reboot; save the state first, then reboot:
test -f /var/run/reboot-required && echo "reboot needed: sudo systemctl stop risepir (graceful save), then sudo reboot"
```

**Rust toolchain.** `rust-toolchain.toml` pins `1.96.0`, and its comment says to
bump deliberately in its own commit because `docs/numbers.md` is
toolchain-sensitive. Later point releases carry miscompilation fixes, so a bump
to the latest stable patch is recommended; it is a separate repo PR (re-run the
gates and the conformance check, and note whether any number moves), not part of
this section.

- [ ] Caddy >= 2.11.9 from the official apt repository; `caddy build-info` checked
- [ ] SSM agent removed (or given a scoped role)
- [ ] `unattended-upgrades` verified; pending security updates applied
- [ ] Rust toolchain patch bump scheduled as its own PR

### #82: `risepir.org` publishes no mail records

The domain sends and receives no mail, but publishes no SPF, DMARC or MX, so
anyone can send mail claiming to be `@risepir.org` and it will not fail sender
authentication. For a project that asks readers to trust its domain, spoofed
mail "from" it is a phishing aid. Publish hard-fail records.

**OPERATOR (Cloudflare dashboard, zone `risepir.org`, DNS, Add record; all DNS
only):**

| type | name | content |
|---|---|---|
| `TXT` | `@` | `"v=spf1 -all"` |
| `TXT` | `_dmarc` | `"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"` |
| `MX` | `@` | priority `0`, mail server `.` (the null MX, RFC 7505: "this domain accepts no mail") |

```bash
# OPERATOR (workstation)
dig +short TXT risepir.org @1.1.1.1            # verify: "v=spf1 -all"
dig +short TXT _dmarc.risepir.org @1.1.1.1     # verify: "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"
dig +short MX risepir.org @1.1.1.1             # verify: 0 .
```

Add `rua=mailto:<address>` to the DMARC record only if you have a mailbox that
will read the reports. If Cloudflare Email Routing (or any real mail) is ever
enabled for this domain, revise all three records together, or you will reject
your own mail. The security contact in `SECURITY.md` is on a different domain
(`orochi.network`), whose mail authentication is not controlled from this zone.

- [ ] SPF, DMARC and null MX published; the three `dig` checks pass

## 4. Operational notes (the never-wrong-answer contract, operationally)

- **`CRITICAL` in the log** (apply failure, reconcile mismatch or
  verified-read error, corrupt store, a panicked follow task): following has
  stopped, and `GET /healthz` is `503` with `follow_exit_kind` and
  `follow_exit_reason` saying which. `CRITICAL` is reserved for exactly the
  things that stop following, stop answering, or detect corruption (ADR-0053),
  so alerting on a `CRITICAL` line is (nearly) free of false positives. What
  it means depends on the kind:
  - `follow_exit_kind=dead` — the store is consistent at its head (an
    `apply_block` failure such as `QuarantineFull` is all-or-nothing and
    changed nothing; a full table by itself no longer stops following, see
    the quarantine bullet below). It keeps answering at that block,
    increasingly stale. Fix = re-bootstrap from a fresh snapshot
    (delete/replace the state file).
  - `follow_exit_kind=integrity` — state already applied may be wrong (a
    reconcile mismatch that survived its re-check, a corrupt stored value, a
    panicked follow task, a prefetch block-number inconsistency). The server
    **fails closed** (ADR-0054): `/answer`, `/sync`, `/delta/{block}`,
    `/setup`, `/head` and `/recent` answer `503` with `Retry-After: 3600` and
    the body `halted: <kind> at block <n>` (`/healthz`, `/mode`, `/metrics`
    and the status page stay up; `/healthz` carries `integrity_halt_*` lines
    with the cause); the JSON-RPC front end returns `-32000 "server
    halted: ..."`; no state or journal is written again, the shutdown save
    included; and a `<state>.halted` marker is written beside the state file.
    **Recovery is a re-bootstrap:** delete the state file and restart. The
    marker is then cleared automatically (a marker with no state file beside
    it is stale). While the marker *and* the state file both exist a start
    prints the marker and exits with status 78 (`RestartPreventExitStatus=78`
    in the systemd unit stops a restart loop on it). After an investigation
    that concludes the halt was spurious, an operator may instead delete the
    marker alone — deliberately, never by a restart-and-hope. Do not copy a
    halted state file or its journal aside as a backup to restore from: it
    holds the suspect block. A confirmed mismatch means downtime until the
    re-bootstrap finishes; that is the price of never serving a store known
    to disagree with an independent provider. A mismatch is re-checked once
    (the reference is fetched again and our store re-read) before it halts,
    so a single transient provider disagreement logs `DEGRADED` and does not.
- **Quarantined keys (ADR-0056).** A key the server cannot place (a full
  candidate bucket pair, forceable by a grind of at least 2^49) or cannot tell
  apart from another (an identity alias, about 2^44.5) no longer stops
  following. It goes into a public, capped (1024) quarantine set and every
  client refuses to answer for it. What you see:
  - a `CRITICAL ... quarantined key 0x<hash> ...` log line **for every
    insertion** — an attack or capacity signal, so page on it; the bootstrap
    ingest logs the same for rows it quarantines;
  - `GET /healthz` is still `200` with `degraded=quarantine` and
    `quarantined_keys=<n>`; `GET /metrics` has `risepir_quarantined_keys`;
  - `GET /quarantine` lists the hashes (`count:u32-le ‖ count × 32B`), and
    `/answer`, `/head`, `/setup`, `/sync` carry `x-risepir-quarantine: <n>`;
  - past 1024 keys the block is rejected (`QuarantineFull`) and following
    stops as `follow_exit_kind=dead`; re-bootstrap after looking at the list.

  The set lives in a `<state>.quarantine` sidecar beside the state file
  (`"RPQ" ‖ version ‖ count:u32-le ‖ count × 32B`). It is written atomically
  and fsynced **before** the journal record of any block that added entries
  and before every base save, so it is never older than base plus journal.
  **Copy it with the state file and journal** when taking a backup, and
  restore the three together: a base without its sidecar would serve a
  quarantined key as an ordinary account. A malformed sidecar makes the next
  start refuse with a message naming the file; do not delete it to get past
  that unless you mean to re-bootstrap. When the state file is gone the
  sidecar is stale and is removed at the next start, and the snapshot ingest
  recomputes the set. The saver writes nothing while the deployment is
  integrity-halted. A quarantined key stays so until a re-bootstrap. Ship the
  current wasm: an old page ignores the header and is unsafe only for a
  quarantined key. The ingest now runs every row through the verified
  fp ∧ `key_tag` scan (one extra bucket scan per row, small next to the
  16-minute ingest).
- **A `reconcile BLOCK MISMATCH` halt (ADR-0060)** means the reference's copy of
  a checkpointed block differs from the feed's in the named way (`hash`,
  `parentHash`, `transactions`, `withdrawals`, or `sender completeness`), and
  still did after one re-fetch. It halts exactly like a balance mismatch
  (`503`, `<state>.halted`, exit 78 on restart): re-bootstrap from a different
  feed. A `null`, failed or slow reference block is never a halt; look for
  `block cross-check` lines and `degraded=reference_behind` instead.
- **`--reconcile-every N` is a mean interval, not a cadence (ADR-0059).** Each
  applied block independently runs a checkpoint with probability `1/N`, so the
  checked blocks are unpredictable (a fixed cadence told a lying feed which
  blocks to behave on); `1` checks every block, `0` turns the check off. A
  checkpoint compares `--reconcile-samples` accounts drawn uniformly from the
  block's touched set (not the lowest addresses), plus one withdrawal recipient
  on a complete set. The defaults moved from `30` / `8` to `8` / `2`: about 900
  checkpoints a day and 0.375-0.5 reference requests per block (partial /
  complete), against 0.27 before: 0.25-0.375 balance requests plus, since
  ADR-0060, one `eth_getBlockByNumber(n, true)` per checkpoint (a ~0.3-1 MB body, so
  roughly 0.3-0.9 GB a day of extra download from the keyless reference;
  up to 0.625-0.75 per block while the deferred reservoir drains). Expect more, shorter `reconcile at block ...`
  lines (one per checkpoint) at irregular spacing. Raise `N` (e.g. `12`) to cut
  the request rate to roughly the old one; the count of checkpoints per
  `DEGRADED` escalation is unchanged, so the escalation now fires after ~32 min
  of dark checkpoints on average rather than ~2 h.
- **`DEGRADED` in the log** (ADR-0053) is the reconcile backstop being dark
  for a long streak — a safety net is down, following and answering
  continue. It was `CRITICAL` before ADR-0053, which is why the live log held
  hundreds of benign `CRITICAL` lines from every catch-up. A streak made only
  of catch-up *deferrals* (the deployment is further behind `finalized` than
  the keyless reference provider serves) now logs one `INFO` line and is not
  repeated. Grep `CRITICAL` to page; grep `DEGRADED` to look.
- **`GET /healthz` now also reports the reconcile check's own health**
  (ADR-0027) — watch it, because the check can go completely dark (the
  independent provider refusing every fetch) without a single mismatch ever
  firing, and that looks like silence, not an alarm, unless something is
  reading these fields. Example body:
  ```text
  ok 25617400
  reconcile_configured=1
  reconcile_last_checkpoint_block=25617400
  reconcile_last_checkpoint_unix=1785079800
  reconcile_last_success_block=25617400
  reconcile_last_success_unix=1785079800
  reconcile_comparisons_total=1848
  reconcile_checkpoints_total=231
  reconcile_consecutive_dark=0
  reconcile_halted=0
  ...
  follow_configured=1
  follow_alive=1
  follow_last_tick_unix=1785079806
  follow_last_poll_unix=1785079806
  follow_last_apply_unix=1785079800
  follow_exit_kind=none
  follow_exit_reason=none
  degraded=none
  integrity_halted=0
  integrity_halt_kind=none
  integrity_halt_block=0
  integrity_halt_unix=0
  integrity_halt_reason=none
  quarantined_keys=0
  ```
  The first line is `ok <head>` whenever the deployment is healthy, unchanged;
  everything below it is additive `key=value` lines, every one always
  present. The signal to watch for the reconcile check is a climbing
  `reconcile_consecutive_dark` alongside a `reconcile_last_success_unix` that
  stops advancing — the log itself escalates at 20 consecutive dark
  checkpoints (~2h at the original one-per-30-blocks cadence, ~32 min at the
  ADR-0059 default of one per 8 blocks on average, `DARK_ESCALATION_THRESHOLD`) with a `DEGRADED` line, so
  this need not be polled continuously, but a dashboard on these fields
  catches it sooner.
- **`GET /healthz` is a tri-state probe (ADR-0053).** Alert on the status
  code, not the body:
  - **`200`, first line `ok <head>`** — healthy. The `degraded=` line may
    still name something to look at without failing the probe:
    `reconcile_dark` (a dark streak of failed fetches at the escalation
    threshold), `reconcile_catchup` (the streak is only catch-up deferrals),
    `reference_behind` (the reference answered `null` for 5 consecutive
    checkpointed blocks the feed calls finalized: a lagging reference or a lying
    feed, ADR-0060), `crosscheck_dark` (the reference-block cross-check could not
    complete for 20 consecutive checkpoints),
    `journal_broken`, `quarantine` (a non-empty quarantine set, ADR-0056),
    `reconcile_not_configured` (a follow deployment run with
    `--reconcile-every 0`). `degraded=none` otherwise.
  - **`503`, first line `unhealthy <reason>[,<reason>…] <head>`** — any of:
    `reconcile_halted` (a reconcile mismatch or verified-read error) or
    `integrity_halted` (any other integrity halt, ADR-0054 — the data routes
    answer `503` too; the `integrity_halt_*` lines below `degraded=` say
    which kind, at which block, and why);
    `follow_stopped_dead` / `follow_stopped_integrity` (the loop stopped, see
    `follow_exit_kind` / `follow_exit_reason` and the `CRITICAL` bullet above);
    `follow_not_alive` (the loop ended or panicked); `apply_stalled` (behind
    `finalized`, and no block applied for 900 s); `finalized_poll_stale` (caught
    up, and no successful `finalized` poll for 900 s). A request that cannot
    take the store's read lock in time also fails (the existing request
    timeout).
  - It is deliberately **not lag-based**: a legitimate catch-up, hours behind
    `finalized` but applying blocks all the while, stays `200`. Alert on lag
    from `GET /metrics` instead (`risepir_block_lag` high for a long time and
    not shortly after a start). The 900 s windows sit above the 2-3 minute
    inline state saves; a fresh process is measured from its own start until
    its first poll/apply, so it is not born unhealthy.
  - `mock` / `demo` run no follow loop, so every follow check is skipped:
    `follow_configured=0`, `GET /healthz` stays `200`.
  - `GET /metrics` mirrors this: `risepir_follow_configured`,
    `risepir_follow_alive`, `risepir_follow_last_apply_unix`,
    `risepir_follow_last_poll_unix`, and `risepir_healthy` (1 exactly when
    `/healthz` would answer `200`); `risepir_integrity_halted` (ADR-0054) is 1
    once the data routes answer `503`, whatever raised the halt, while
    `risepir_reconcile_halted` stays 1 only for a reconcile-raised one;
    `risepir_quarantined_keys` (ADR-0056) is the quarantine set's size.
  - **Zero-by-absence confirmation (ADR-0061).** An account the feed's trace
    lists in `pre` and omits from `post` is set to `0`; the follow loop confirms
    it against the reference before applying the block. `GET /metrics` counts
    them: `risepir_feed_zeroed_by_absence_total` (the real frequency of the rule,
    measured at roughly 5 per 100 blocks on 2026-11-22, all pre-funded same-transaction create-and-destroy addresses),
    `risepir_feed_zeroed_confirmed_total`, `risepir_feed_zeroed_contradicted_total`
    (the block was held back; rising while `risepir_follow_last_apply_unix` stands
    still means a backend traces differently from the reference),
    `risepir_feed_zeroed_unconfirmed_total` and the gauge
    `risepir_feed_zeroed_priority_queue_len` (zeros applied while the reference
    was dark or too far behind, waiting for the next checkpoint). Each zeroed
    address also logs one `INFO: feed: block N: 0x.. zeroed by absence, <verdict>`
    line. Three contradictions at one height stop following as `dead` (the store is
    consistent; reorder the feed endpoints and restart, no re-bootstrap); a queued
    zero the reference later contradicts is a reconcile mismatch and halts.
- **`GET /metrics` and `GET /status` (ADR-0039)** answer "is the follow loop
  behind, and by how much" without SSH-ing in and tailing a log — the gap
  that took 35 minutes to close by hand on 2026-07-28. `/metrics` is
  Prometheus text exposition (`text/plain; version=0.0.4`, hand-rolled, no
  new dependency): `risepir_head_block`/`risepir_finalized_block`/
  `risepir_block_lag` (the single most useful number — the follow loop's
  own `finalized` poll, previously discarded every iteration, now
  published), an answer-latency histogram, per-route request/error
  counters (`class` is always a fixed `ServerError`/`WireError` variant
  name, never a formatted message), store occupancy, `/setup` cache
  regenerations, state-save/journal outcomes, and every `reconcile_*`
  field above, as proper gauges/counters instead of `key=value` text.
  `curl -s http://127.0.0.1:8645/metrics` on the host works. `/status`
  (served only with `--web`, same mechanism as the browser front end) is the
  same data as a small page that polls `/metrics` every 5 s — open it in a
  browser over an SSH tunnel instead of reaching for `curl`. **Both are
  operator-only (ADR-0066, amending ADR-0039):** the server itself still
  serves them on the PIR port, but `ops/caddy/Caddyfile` answers `404` for
  them at the edge, because the per-route request counters and latency
  histogram would otherwise let anyone who polls them count and time other
  users' queries (`docs/threat-model.md` §5/§8). Without Caddy in front (a
  bare `:8645` bind exposed some other way) they are public again; anything
  that exposes the PIR port must keep that rule (post-deploy checks, §3.7).
- **Transient feed errors** (rate limits, truncated bodies) retry the same block
  forever and are routine on keyless tiers; only evidence of *drift* halts.
  Every feed request is bounded (ADR-0057): a total deadline (trace 120 s, block
  60 s, everything else 15 s) and a body cap (trace 128 MiB, block 32 MiB,
  everything else 256 KiB). A trickling provider logs `timed out (total
  deadline ...)`; an oversized one logs `response exceeded N bytes`. Either
  falls through to the next configured endpoint like any other failure. A
  trace body over 10 MB also logs its size (`risepir-feed: debug_traceBlockByNumber
  body from <url> was N bytes`): if you see that line, check it against the cap before
  raising `--prefetch`. A reconcile checkpoint stops fetching after 60 s
  (a slow reference provider shows up as a dark checkpoint).
- **Replay safety**: tx-derived changes are absolute post-state values, so
  re-applying an already-included block is harmless — with one exception:
  withdrawal credits are relative, which is why `--snapshot-block` must not
  *overstate* the snapshot (§2.1) and why reconciliation samples run
  continuously. If a join-time reconcile flags exactly the ~32 k withdrawal
  recipient addresses, the recorded remedy is a one-time absolute refresh of that
  bounded set against an archive RPC (`docs/sync.md`) — not yet automated in this
  PoC.
- **Client fell behind the delta window** (`-32000 "server is resyncing"`): the
  in-process front-end client resyncs from `/setup` on next use; external PIR
  clients do the same.
- **One process per `--state` path, enforced**: the server holds an advisory
  lock on `<state>.lock` for its lifetime; a second start on the same path
  (the classic double-`tmux` accident) fails fast with "another process
  already holds …" instead of both writers interleaving into the same
  `<state>.tmp` and destroying the good multi-GB file (36 GB at the live
  `(3,4)` deployment today, ≈24 GB once re-bootstrapped to the deployed
  `(2,4)` geometry — ADR-0034). The `.lock` file itself
  is empty and harmless — advisory locks die with the process, so it never
  blocks a restart and needs no cleanup or backup.
- **Lineage epochs (ADR-0033)**: `/sync`, `/answer`, and `/delta/{block}` now
  require the `?epoch=` token clients read off `/setup` (`x-risepir-epoch`),
  and refuse (`409`/`404`) across a mismatch — so a client that survived a
  server re-bootstrap can never be fed the new lineage's deltas against its
  old hint (which could decode to a silent wrong `0x0` in complete mode).
  Operationally: the **first redeploy that crosses this change logs one wave
  of 409s** from pre-existing clients — open browser tabs show their normal
  "reload the page" guidance, older CLI builds re-bootstrap once and then
  error honestly; both heal by re-fetching `/setup` with current code. A
  restart from the *state file* keeps its epoch (the LWE seeds are
  persisted), so routine restarts do not invalidate anyone; only a genuine
  re-bootstrap (fresh snapshot ingest) mints a new lineage — which is
  exactly when old clients *must* be refused.
- **Measurement-campaign flags (off by default, additive, no behavior
  change when unset)**:
  - `--block-metrics-csv <path>` (`mainnet`): appends one row per
    successfully applied block to a plain CSV — mutation counts split
    insert/update/delete/no-op-delete, the three apply stages
    (store/fold/patch) plus the whole apply and lock-wait times, delta
    bytes published, and an `/answer`-traffic interference indicator; see
    `crate::block_metrics_csv`'s module docs for the exact 19 columns. The
    header is written once (file creation or an empty existing file) and
    every row is flushed immediately. No address, no balance, ever.
  - `--answer-timing-header` (`mainnet`/`mock`): adds
    `x-risepir-answer-compute-ns` / `x-risepir-answer-handler-ns` response
    headers to `POST /answer` — both data-independent by construction
    (ADR-0039's timing-side-channel analysis: the matvec folds over the
    whole segment regardless of query content), so exposing them adds no
    new side channel. The browser page shows `x-risepir-answer-compute-ns`
    as "Server compute" in its wire panel when present, and the public demo
    has run with the flag since 2026-10-06 (ADR-0039 §2 amendment).
  - `risepir-rpc time-setup --state <file> [--out <json-path>]`: loads a
    state file exactly like `mainnet --state` does, times a full PIR setup
    recompute over it (`setup_seconds`, the C13 number), and — the
    load-bearing check — reproduces the persisted hints **exactly**
    (`Aᵀ·D`, from the persisted seed via the public deterministic
    `expand_hint_material` expander and a whole-store patch transcript,
    never a raw setup with a fresh random seed) and asserts byte-for-byte
    equality against what is actually persisted
    (`persisted_hints_exact_match`, its own `exact_check_seconds` timer).
    Two further fields (`persisted_hints_decode_ok`/
    `rebuilt_hints_decode_ok`) are sampled-row decode diagnostics, never
    ANDed together and never part of the exit code. Prints one line per
    fact and optionally writes the same as JSON (accounts, geometry,
    `cells_bytes`/`hint_bytes`, `rayon_threads`, …). Exits non-zero only
    if `persisted_hints_exact_match` is `false` — see
    `risepir_rpc::time_setup`'s module docs for the full derivation.
  - `GET /metrics` (ADR-0039) additionally exposes
    `risepir_store_operations_total{kind}` (insert/update/delete calls,
    not `SlotMutation`s), `risepir_block_apply_seconds_total`
    / `risepir_block_apply_total`, `risepir_block_delta_bytes_total`,
    `risepir_store_cells_bytes`, `risepir_hint_bytes`, and
    `risepir_process_rss_bytes` (Linux only; `0` elsewhere) — all cheap
    aggregates or live gauges, same privacy discipline as every other
    `/metrics` field.
- **A long catch-up replay: `--prefetch <k>` (ADR-0047)**. The follow loop
  spends nearly all of a replay waiting on the feed (~1–2 s per
  `debug_traceBlockByNumber`, plus dRPC's `408` refusals) against a ~4 ms
  apply — measured 2026-09-02, ~1.1 blocks/s, so a week-old state file
  (~52,000 blocks) is ~13 h of catch-up. `--prefetch <k>` fetches up to `k`
  blocks concurrently while still applying them in strictly increasing block
  order, never past `finalized`, retrying a failed block exactly as before
  and skipping nothing. It defaults to **1** — the old call sequence and
  retry semantics; a panicking fetch is now contained and retried rather
  than stopping the loop — and is capped at **32**; the startup log always
  names the depth in force (`block prefetch: ...`). Use single digits and
  only for a catch-up: the other end is a keyless free tier that
  rate-limits, each in-flight fetch holds a block's raw JSON, and once
  caught up `finalized` is a block or two ahead so the lookahead collapses
  to 0–1 and the flag does nothing. **Start a big catch-up at
  `--prefetch 4` and raise to 8 only after checking the fetch-failure rate
  and which endpoint names appear in the `fetch failed` lines** —
  concurrency pushes more blocks onto the fallback provider (ADR-0024)
  precisely while reconcile is deferred by lag (ADR-0036), so the two
  quietest signals you have are that rate and that name. It changes no
  apply, reconcile, autosave or journal behaviour — only when the
  *fetches* are issued.
- **Measuring a deployment from the client: `risepir-rpc probe`.** One
  long-lived product session (one `/setup`, never garbage-collected — the
  same operating point a real client sits at, ADR-0003) against a running
  deployment, writing two CSVs: one row per private query and one per delta
  fetch. It measures end-to-end latency, the query build, each network call's
  wire time, the server's own reported answer time where the server publishes
  it, decode broken into ADR-0003's four rewind steps, bytes each way, the
  per-block delta cost, the hint download, and client RSS — with the latency
  budget closing *by construction* (`t_total = build + wire + finish +
  residual`, residual defined as the subtraction, never distributed). Every
  trial's decoded balance is compared byte-exactly against `--confirm-url`'s
  `eth_getBalance` **at the same explicit block height**, never
  `"latest"`-vs-`"latest"` (ADR-0007), and a disagreement is loud. Its
  privacy stance is the same as `client`'s for the query path — the PIR server
  sees only LWE query vectors — and the address never enters a CSV, a log line,
  or an error message either; the only answer-derived fields are `found`,
  `provider_match` and `provider_hex_match`, one bit each, and every error
  column is a fixed variant name rather than a message that could quote a
  provider's body. The correctness check is the deliberate exception: it asks
  `--confirm-url` for `eth_getBalance(address, block)` **in plaintext**, because
  there is no way to ask an independent operator whether an answer is right
  without telling it what was asked. That happens after the trial's clock has
  stopped, goes to a different operator from the one serving the PIR (so neither
  sees both halves), and `--no-confirm` disables it entirely.
  `--resolve host:port:ip` (curl syntax, TLS validation unchanged) lets the
  origin be measured while public DNS still points elsewhere. Exit code 3 means the run finished but at least one
  answer disagreed with the independent provider.
- **A cloned or migrated disk's `target/` is stale for the new CPU, and
  cargo cannot tell.** `target-cpu=native` (`.cargo/config.toml`) is outside
  cargo's own fingerprinting, so a disk snapshot's `target/` — built for the
  *old* host — gets silently reused rather than recompiled (a 9 s
  incremental build kept the wrong-CPU kernels during the 2026-09-02
  migration, §5.11). Always `cargo clean` (or clone fresh) before the first
  build on a new machine.
- **A fresh clone has no `web/client.wasm`.** It is a build artifact
  `.gitignore` excludes, so `--web web` fails at startup
  (`web/client.wasm: No such file`) until `cargo run --locked -p xtask --release --
  web` runs once (needs the `wasm32` target; the deployed VM's pinned
  toolchain already carries it).
- **Before deploying a binary that tightens the state-file loader (#78), prove
  it accepts the real file.** The loader now cross-checks the stored backend
  parameters against the geometry (it re-derives the reshape dimensions), and
  requires the file length to equal exactly what its own header implies. No
  byte on disk changes and a good file passes, but a too-strict check would
  refuse the live state at the next restart, so test it first: with the server
  **stopped**, run the new binary's `risepir-rpc time-setup --state <live file>`
  (it loads exactly as `mainnet --state` does, then recomputes and compares the
  hints, so budget its usual 10+ minutes at the deployed size). If it loads and
  reports `persisted_hints_exact_match: true`, deploy; if it refuses the file,
  keep running the previous binary and report the message. Keep the previous
  binary in place for rollback either way.

### Log timestamps and rotation

**Every runtime log line carries an RFC 3339 UTC timestamp** (since
2026-07-30). The message text after it is byte-identical to what the same
line printed before, prefixes included, so existing greps still match:

```text
2026-07-30T04:12:33Z risepir-rpc mainnet: state saved (autosave): block 25637839, 24.18 GB in 175.6s (138 MB/s)
```

The one thing this breaks is a **`^`-anchored** pattern against a log line —
`grep "^risepir-rpc mainnet: ..."` must drop its anchor. Timestamps come from
`crates/risepir-rpc/src/logging.rs` (`logln!`), which is dependency-free for
the same reason ADR-0039's metrics exposition is hand-rolled.

Note the deliberate split: **log records are timestamped, CLI output is not.**
The startup banner, the usage text and argument errors all still print plain
on stdout — they are interactive feedback, not a record anyone greps later.

Why this mattered enough to add: reading this deployment's log on 2026-07-29
meant answering "when did the dark-reconcile window end" and "how long did
that `--hard-refresh` take" by correlating block numbers against file mtimes.
Block height is a fine clock *inside* the chain and useless for joining
against anything outside it — a provider's status page, a `dmesg`, an
autosave.

**Rotation is not automatic in the tmux shape.** The log is a plain file the
shell opened with `>> ~/server-complete.log 2>&1`; nothing truncates it. It
reached **66.79 MB** before the first rotation setup, of which 67,791 lines
were a single pre-ADR-0041 failure mode. Install the provided config:

```bash
sudo cp ops/logrotate/risepir /etc/logrotate.d/risepir
sudo logrotate --debug /etc/logrotate.d/risepir   # dry run
sudo logrotate --force /etc/logrotate.d/risepir   # rotate once, now
```

**`copytruncate` in that config is load-bearing, not a style choice.** The
server never opens its own log — the shell opens it before `exec`ing the
binary, so the process holds one descriptor for its whole run and never
reopens. Under logrotate's default rename-then-create the process would keep
writing to the *renamed* inode forever: `server-complete.log` would sit at
0 bytes while `server-complete.log.1` grew, which reads exactly like "the
server stopped logging". And do **not** reach for the usual
`create` + `postrotate kill -HUP` remedy: this binary installs no SIGHUP
handler, so the default disposition applies and the signal would *terminate*
the server — an ungraceful stop, which at the complete set means a journal
replay on the way back up.

If you run the systemd unit (`ops/systemd/risepir.service`) instead, none of
this applies: journald rotates on its own, and the service user cannot write
`~/server-complete.log` anyway (ADR-0071).

### Migration: the `xxh3_128` pin bump — REQUIRED, and NOT YET RUN

> **Note (added after the fact, 2026-09-03, updated 2026-09-24): this
> migration WAS run, on 2026-07-31 (§5.8) — the heading and the "planned, not
> executed" framing below are pre-migration evidence, left exactly as
> recorded.** The `RPST3` state it produced was itself superseded three times
> more: an undocumented re-bootstrap on 2026-08-19, the 2026-09-02 migration
> to `c3d-highmem-16` (briefly in `us-east4-a` for a measurement campaign,
> back in `us-central1-a` from 2026-09-03, §5.11/§5.12), and a re-bootstrap on
> 2026-09-24 after the same VM switched to an `e2-highmem-8` (§5.13). See
> `CLAUDE.md`'s "The live GCP deployment" section for the current host and
> account count (207,747,454 as of the 2026-09-24 re-bootstrap, with the
> fuller lineage).

**Status: planned, not executed.** The VM has been `TERMINATED` since
2026-07-29 (block 25,638,894) and was deliberately left alone while this
landed. Nothing below has been run against it; every figure is a projection
from measured local numbers and the §5.4 round, and is labelled as such.

**Why a restart will not do.** The pin moved to `0f3b99b`, which changes the
primitive's item hash from `xxh3_64` to `xxh3_128`. Every key now lands in a
different bucket. The **geometry is unchanged** — ADR-0042 kept
`fingerprint_bits = 32`, and `plaintext_bits` is still 8, `cells_per_slot`
still 22, server DB still 23.62 GB — so the usual guards are blind to this by
construction: they compare parameters, and the parameters are correct. The
state file's format version is what carries the hash lineage now, so the
existing `~/risepir-state.bin` (an **`RPST2`** file) is refused by name:

```
state file is RPST2, written before the primitive's item hash changed from
xxh3_64 to xxh3_128 — every key hashes to a different bucket now, so these
cells no longer describe a filter this binary can read, and loading them
would miss on every lookup (answering 0x0 for accounts that exist). This is
not disk corruption, and the geometry is unchanged, which is exactly why
nothing cheaper catches it; move the --state file aside and re-bootstrap
from a fresh snapshot (do not restore from backup, the file itself is fine)
```

That refusal is the whole point: without it the server would have come up
clean and answered `0x0` for every account.

**The sequence.** No DNS step: since 2026-08-17 the external IP is the reserved
`136.115.93.177` and does not move across stop/start (§3.7).

```bash
gcloud compute instances start risepir
# <sha> is a commit on origin/main, checked per §3.8 (never `git pull`):
gcloud --quiet compute ssh risepir --command='cd ~/private-eth-getbalance && \
  git fetch origin && git switch --detach <sha> && \
  git merge-base --is-ancestor HEAD origin/main && git verify-commit HEAD && \
  cargo build --locked --release -p risepir-rpc && \
  cargo run --locked -p xtask --release -- web'
# The state file must move aside, or --snapshot is silently ignored:
gcloud --quiet compute ssh risepir \
  --command='mv ~/risepir-state.bin ~/risepir-state.bin.rpst2-20260731'
gcloud --quiet compute ssh risepir --command='~/bootstrap-complete.sh'
```

**Projected cost** (PROJECTION — the only measured anchor is §5.4's own
`(2,4)` bootstrap):

| step | expectation | basis |
|---|---|---|
| bootstrap | **~16 min** (8 min ingest + ~6 min PIR setup + 2 min save) | §5.4, measured, same geometry |
| server DB | **23.62 GB**, unchanged | `numbers.md` §4b, geometry did not move |
| state file | **~24.18 GB**, unchanged | §5.4; only placements move, not sizes |
| snapshot → head replay | **~1 s/block** — the expensive part | §5.4 |
| replay depth | stopped at 25,638,894; **budget hours**, and growing daily | — |
| meter | **~$8.60/day** while running | §2.3 |

The replay dominates and grows with every day the box stays down; the
snapshot's own age adds to it (deploy.md §2.1). Nothing about this is urgent
— the deployment is *stopped*, not serving wrong answers — so the honest
framing is that the cost rises slowly until someone chooses to spend it.

**The rollback story, honestly.** There is none that is a restart. The
superseded `RPST2` file cannot be loaded by any binary built from this tree —
that is exactly what the version check guarantees — so "roll back" means
reverting the pin to `3d60fa7` *and* re-bootstrapping anyway, since the
`RPST2` file will by then be stale by however long the box ran. Keep the moved
file only as evidence, not as a recovery path, and delete it once the new one
is verified (the `(3,4)` file's 33.77 GB were reclaimed on the same reasoning,
§5.4). Plan forward, not backward.

**Verify after, before declaring it done**: `GET /mode` returns `1`
(complete); a handful of `eth_getBalance` answers byte-match an independent
provider at an explicit height (never `"latest"`-vs-`"latest"`, ADR-0007); the
in-loop reconciler reports exact at its checkpoints; and only 80/443 are
reachable from outside.

## 5. Recorded live evidence (2026-07-19, this repo at 64b8f9f)

Partial-mode deployment on a laptop, keyless dRPC + publicnode, real LWE
parameters (`lwe_dim` 1275):

- Bootstrapped empty at finalized block 25,563,526; followed live bursts through
  25,563,546+ (traces + withdrawal credits applied each block).
- **8/8 private `eth_getBalance` queries** for tx-senders from a just-applied
  block returned balances **byte-exact** against publicnode at the same height —
  the full PIR path (query → answer at head → response rewind → joint-mask scan)
  on real mainnet data.
- In-loop reconciliation: `reconcile at block 25563530/25563535/25563540/25563545:
  4 account(s) exact vs independent provider` — every checkpoint exact.
- Strict not-found: an untouched address answered
  `-32000 account not in tracked set…`, never `0x0`.
- `Ctrl-C` wrote a 51 MB state file; restart loaded it in <0.1 s at the same
  block, PARTIAL flag preserved, and resumed following.
- A truncated dRPC response mid-run was retried and recovered automatically.

### 5.1 Browser front end, live (2026-07-21)

`mainnet --partial --partial-capacity 1000000 --web web` on a laptop, keyless dRPC
feed, real LWE parameters — the whole lookup performed **inside a browser page**:

- Bootstrapped empty at finalized block 25,580,831; the page loaded the 49 MB hint
  and answered from it while the server kept advancing (the rewind, not a
  re-download: hint pinned at 25,580,894, client caught up to 25,580,895, 7,606
  delta cells pending).
- `0xffda2922535c1d5c12b6fec01b15186be39787af` → **44033478848147061 wei** at
  finalized block 25,580,895, displayed in the page. Independently confirmed
  **byte-exact** by `rpc.flashbots.net` at that same height.
- `0xfffc65b9c0fc94a34f1e5d9f2a78623f37f47fc8` → **3148629001800 wei** at block
  25,580,844, likewise byte-exact against `rpc.flashbots.net` (`1rpc.io` had
  already pruned that state — unavailable, not disagreeing).
- What crossed the wire for that lookup: **39,335 bytes** of LWE query, 38,419
  bytes of response, 22,525 bytes of public delta. No address was sent in the clear
(the query is an LWE ciphertext).
- An untracked address rendered as an **error** explaining why it will not answer
  `0`, never a zero balance.
- Gates, both green against this deployment: `node web/test/e2e.mjs` (18 checks,
  including "the wasm module's only import is the entropy shim" and "two queries
  for one address ship different ciphertext of identical length") and
  `node web/test/browser.mjs` in headless Brave (12 checks, including no CSP
  violations and no uncaught page errors).
- Full lookup round trip: **41 ms** over loopback, of which ~10 ms is client
  crypto.

### 5.2 Public HTTPS origin, live (2026-07-26)

The same front end on the open internet at
`https://private-eth-getbalance.duckdns.org`, TLS terminated by Caddy in front
of a loopback-only `:8645`. Evidence, commands and caveats are recorded inline
with the runbook in **§3.7** rather than duplicated here — including the two
gates re-run against the public origin (13/13 and 20/20), the CLI client driven
over the public URL, and the harness race that only a non-loopback origin
exposed.

### 5.3 The COMPLETE mainnet set, live (2026-07-26)

> **Note (ADR-0034, added after the fact): this section is pre-ADR-0034
> evidence, left exactly as recorded.** Every figure below — 35.43 GB,
> `100663296` buckets, load 0.498, 1236.5 s setup, a 36.26 GB state file,
> `arity=3 setup=830.73 MB` on the wire, ~1.66 GB in the browser — describes
> the `(arity 3, bucket_size 4)` bootstrap **as it actually happened**. It is
> **no longer what the live server serves**: the box was re-bootstrapped onto
> `(arity 2, bucket_size 4)` on 2026-07-27, and the measured numbers for that
> are in **§5.4**. Read this section as the `(3,4)` baseline the ADR-0034
> figures are compared against, not as the current deployment.

**Stage 1.d, done.** The deployment at `https://private-eth-getbalance.duckdns.org`
serves the complete nonzero-balance set — every one of mainnet's 200,503,969
funded accounts — not the partial demo. `GET /mode` returns `1`.

Machine: GCP `e2-highmem-8` (8 vCPU / 62 GB usable, 250 GB pd-balanced),
upgraded in place from the `e2-medium` that ran the partial demo.

**Bootstrap, end to end (~33 min of CPU):**

| step | measured |
|---|---|
| gate query | 200,503,969 nonzero accounts; snapshot block 25,613,233; dataset head `2026-07-25 23:59:59` |
| export | 321 shards, 5.64 GiB gzipped; GCS→VM in **13 s at 669 MiB/s** |
| geometry (printed before allocating) | `100663296 buckets, server DB 35.43 GB, load 0.498` |
| snapshot ingest | **734 s** — 200,503,969 rows, 200,503,969 nonzero, **0 zero skipped**, max balance 88,453,361,538,334,634,086,007,430 wei |
| PIR setup (one-time) | **1236.5 s** at block 25,613,233 — all 8 cores busy (load avg 7.99), RSS 32.5 GB |
| state file | **36,264,209,243 B (36.26 GB)** |
| peak RSS | **~37 GB** of 62 GB |
| restart from state | **135.8 s** — "block 25613849, 200510802 accounts, complete set" |

**Caught up to the head.** The snapshot→head replay closed the full
~3,500-block gap and the server reached **finalized exactly** (`GAP=0` at block
25,617,400). Once inside publicnode's recent window its own in-loop backstop
came back: `reconcile at block 25617390: 8 account(s) exact vs independent
provider`, with **zero `CRITICAL` and zero mismatch lines** across the entire
run.

**Correctness, against an independent provider.** `rpc.flashbots.net` — neither
the feed (dRPC/merkle) nor the in-loop reconciler (publicnode), and the only
surveyed keyless endpoint serving *archive* `eth_getBalance`, which is what a
still-catching-up server has to be checked against:

- **11/11 private `eth_getBalance` byte-exact**, all at the single explicit
  height 25,617,400, through a `risepir-rpc client` doing the real PIR path
  (query → answer → rewind → joint-mask scan). Re-run mid-catch-up against
  bracketed heights it was likewise 11/11.
- Two of those were accounts **absent** from the set, answering exactly `0x0`
  and matching the provider's `0x0` — and a never-funded address likewise
  `0x0`. This is the complete-set semantic the partial deployment is forbidden
  to offer (ADR-0015/0017), demonstrated live.

**Both browser gates green against the public origin** (Node ≥ 22 required, §1.5):

- `e2e.mjs`: **0 failing checks**, reporting `mode=COMPLETE pinned=25613989
  arity=3 setup=830.73 MB` — the computed §4c figure, confirmed on the wire.
- `browser.mjs`: **11/11**, including "an absent address in a complete set
  shows 0 and explains that absence means zero", no CSP violations and no
  uncaught page errors. The page boots in **153 s** over the public internet at
  this scale (vs seconds at 49 MB), and holds ~1.66 GB — it works, and it is
  emphatically the point at which the CLI client is the better tool.

**Two things that went wrong, both now fixed in code:**

1. **The follow loop wedged permanently at block 25,613,828** — dRPC's free
   plan refuses that block deterministically (`HTTP 408`), and since a block
   may never be skipped the loop retried it 55 times and stopped advancing.
   Fixed by ordered feed fallbacks (ADR-0024, PRs #7/#8). The first cut of that
   fix then aborted startup on a transient fallback `403`, on a server holding
   the 36 GB state file — hence the by-position strictness now documented in
   the ADR.
2. **The co-located `:8545` front end stalled during catch-up** with
   `server is resyncing (the client fell behind the server's retained delta
   window)`. Fast replay outruns the delta ring, and the bootstrapped-at-startup
   client never recovers. It fails loudly rather than answering wrongly — the
   contract holds — but **a long catch-up leaves the co-located front end
   unusable until restarted**. A freshly started client (CLI or a browser
   reload) is unaffected, which is how the verification above was run.

**Also worth knowing:** in-loop reconciliation is *silently unavailable*
throughout a catch-up from an old snapshot — publicnode's keyless tier refuses
archive depths, so every checkpoint logs a fetch failure rather than a
comparison (685 of them in the first hour). No mismatch was ever reported, but
"no mismatch" means "not checked" here, not "checked and agreed". The
independent verification above exists precisely because that backstop was down.

### 5.4 Re-bootstrapped onto `(arity 2, bucket_size 4)`, live (2026-07-27)

The operation §5.3's note said had not happened yet, done on the live box, from
the same 321 shards §5.3 used. Sequence: graceful `SIGINT` (state saved, 36 GB),
`instances stop` → `TERMINATED`, `instances start`, `duckdns-update.sh` **first**
(the external IP moved to a new ephemeral address), then `git` `49052b3 → c274737`
(16 commits), rebuild, move the old state file aside, `~/bootstrap-complete.sh`.

**The refusal fires first, and by name.** Pointing the new binary at the existing
36.26 GB state file, before touching anything else:

```
risepir-rpc mainnet: loading state from /home/admin/risepir-state.bin.arity3-20260727 ...
risepir-rpc mainnet: fatal: loading …: state file rejected: state file geometry
is arity 3 but this binary is compiled for arity 2 (ADR-0034) — this is not disk
corruption, it is an intact state file from a previous geometry lineage; move the
--state file aside and re-bootstrap from a fresh snapshot (do not restore from
backup, the file itself is fine)
```

`exit 1`, immediately after the header decodes and before any of the multi-GB
cells section is read (ADR-0034 §6). A restart across a geometry change fails
loudly rather than serving the wrong lineage — verified, not assumed.

**Bootstrap, end to end:**

| step | `(3,4)` 2026-07-26 | `(2,4)` 2026-07-27 |
|---|---|---|
| geometry (printed before allocating) | `100663296` buckets, 35.43 GB, load 0.498 | **`67108864` buckets, 23.62 GB, load 0.747** |
| snapshot ingest | 734 s | **483 s** |
| PIR setup | 1236.5 s | **≈361 s** (derived) |
| final save | — | **115.2 s** |
| state file | 36,264,209,243 B | **24,176,139,523 B** |
| whole bootstrap | ~33 min | **959 s (16 min)** |
| peak RSS | ~37 GB | **~24.6 GB** of 62 GB |

Ingest rows matched §5.3 to the byte — 200,503,969 rows, 200,503,969 nonzero,
**0 zero skipped**, max balance 88,453,361,538,334,634,086,007,430 wei — which is
the cheapest available check that the two lineages ingested the same set. Setup
time is *derived* (bootstrap start → state-file mtime, minus logged ingest and
save), not logged directly; the others are logged.

**On the wire.** `GET /setup` = **553,819,345 B**: the computed 553,819,200 B
hint (§4c) plus 145 B of framing, served in **0.208 s** on loopback — ADR-0028's
single shared encoded response, not a per-client encode.

**Both browser gates green against the public origin** (run from a Mac on Node 24;
the VM's Node 18 is too old for them):

- `e2e.mjs`: **0 failing checks**, reporting `mode=COMPLETE pinned=25613520
  arity=2 setup=553.82 MB` — the computed §4c figure confirmed on the wire, at
  the new arity. Also covers ADR-0033's lineage epoch being exposed, and
  ADR-0032's capacity preflight admitting a `deviceMemory=4` phone at the
  ADR-0034 hint size that the pre-ADR-0034 size refused.
- `browser.mjs`: **11/11** in real headless Brave, no CSP violations, no uncaught
  page errors.

TLS verifies on the public origin after the stop/start, and `:8545`/`:8645` both
still refuse connections from off-box (re-verified 2026-07-27).

**Three things that were broken in §5.3 and are observably fixed here**, all in
the same catch-up rather than in a test:

1. **The co-located `:8545` front end no longer wedges.** §5.3's second failure
   was fast replay outrunning the delta ring, leaving it unusable until
   restarted. It happened again — and ADR-0029 handled it:
   `risepir-rpc: re-bootstrapped after falling out of the server's retained
   delta window (pinned block 25614119 -> 25614998, mode complete)`. It answered
   continuously across that, which is *how* the byte-exact checks above were
   run through it.
2. **The blind reconciler now says so.** publicnode still refuses archive
   depths, so a catch-up from an old snapshot still cannot reconcile — but
   ADR-0027 turns that from silence into
   `reconcile: WARNING: … 236 failed (dark checkpoint #7 in a row); no
   successful comparison yet this run`. "Not checked" no longer reads like
   "checked and agreed".
3. **State no longer depends on a clean shutdown.** ADR-0025's autosave ran on
   schedule during the replay (`state saved (autosave): block 25616711,
   24.18 GB in 123.4s (196 MB/s)`), and ADR-0026's journal sidecar is being
   written at `~/risepir-state.journal` with `--journal-restore` OFF — the
   soak configuration, reporting rather than restoring, exactly as intended
   before that switch is trusted.

#### The snapshot is not exact at its own boundary — and the replay is what fixes it

Verifying byte-exactness against independent archive providers mid-catch-up
turned up mismatches, and running them down produced a result worth recording,
because it bears directly on the never-wrong-answer contract and it is a property
of **the exported ground truth**, not of the PIR path. It applied identically to
the `(3,4)` deployment; the geometry change did not cause it.

Method: compare the exported CSV rows *themselves* — not the server — against
`gateway.tenderly.co/public/mainnet` and `eth-mainnet.public.blastapi.io`
(neither is the feed, dRPC/merkle, nor the in-loop reconciler, publicnode) **at
the snapshot block 25,613,233**, whose timestamp is `2026-07-25T23:59:59Z`,
exactly the export's dataset head. `rpc.flashbots.net`, used for this in §5.3,
returned `504` all day and was unusable.

- **Accounts drawn at random: 40/40 byte-exact.** For the overwhelmingly dormant
  bulk of 200 M accounts, the export is right.
- **Accounts active in the blocks immediately before the boundary: 6 of the 27
  present were wrong**, by `−424.64`, `+33.72`, `−4.14`, `−2.78`, `−0.88` and
  `−0.04` ETH. Sign varies, so this is not a uniformly-missing-credit story.
- **One funded account was missing from the export outright** — from a separate
  25-address draw of the same population, then confirmed by a clean single pass
  over all 321 shards: `0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7`, holding
  **2,790.43 ETH** at the snapshot block, had no row at all. In a *complete* set
  an absent account is not "unknown", it is a definitive `0x0` (ADR-0015/0017) —
  so that is the worst-shaped wrong answer this system can give, and it came
  from the data, not the code.

**What saves it is that the replay writes absolute post-state, not deltas.** The
prestate tracer gives the true balance for every account a block touches, so a
wrong row is corrected the first time that account is touched — and a *missing*
row is inserted. Both halves were observed directly during the catch-up:

| account | served from snapshot | after replay touched it | independent provider |
|---|---|---|---|
| `0xd8dA…6045` | `0x5c03cea37fe9d896` (wrong) | `0x5c0aabfdffd2d737` | `0x5c0aabfdffd2d737` ✓ |
| `0x3b4d…5ca7` | absent → `0x0` (wrong) | `0x94ca9c9f9fdd198c00` (2,744.72 ETH, at block 25,616,237) | `0x94ca9c9f9fdd198c00` ✓ |

Because the wrong rows are, by construction, the *active* ones, most heal within
the first hours of replay. The residual exposure is precise and worth stating:
**an account whose export row is wrong and which is then never touched again
stays wrong**, and nothing in the current design will notice — the in-loop
reconciler samples too few accounts to find it, and (see §5.3) it is blind
altogether at archive depths during a catch-up. ADR-0027's health line now at
least makes that blindness visible while it lasts:

```
reconcile: WARNING: block 25613430: 236 fetch(es) attempted against the
independent provider, 236 failed (dark checkpoint #7 in a row); no successful
comparison yet this run
```

The honest summary is that a complete-set deployment is only as correct as its
snapshot, that this snapshot is measurably not exact at its own boundary, and
that the system's self-healing turns that from a permanent error into a
transient one for every account that keeps transacting. `docs/HANDOFF.md` carries
the remedy.

#### Caught up, and the backstop came back

The snapshot→head replay closed the whole **13,004-block** gap — 25,613,233 →
**25,626,237** — in **4 h 20 min** at a steady **0.83 blocks/s**, serving the
whole time, labelled with the block it was as of. The same ten-account check
was re-run as each of the three wrong accounts was touched, and the score moved
exactly as the healing model predicts:

| server head | byte-exact | what had just healed |
|---:|---|---|
| 25,614,119 | 7 / 10 | — (the three snapshot errors, all still wrong) |
| 25,616,790 | 8 / 10 | `0xd8dA…6045` |
| 25,619,061 | 9 / 10 | `0x0000…dEaD` |
| 25,623,043 | 10 / 10 | `0x742d…f44e` |
| **25,626,237 (head)** | **10 / 10** | — |

The final run is at the single explicit height **25,626,237**, against both
independent providers: six funded accounts byte-exact, and four absent ones
answering exactly `0x0` — the complete-set semantic a partial deployment is
forbidden to offer, demonstrated live again on the new geometry.

**The in-loop backstop returned the moment it could**:
`reconcile at block 25626210: 8 account(s) exact vs independent provider`. It
had been dark for **432 consecutive checkpoints**, and ADR-0027 escalated that
from `WARNING` to **21 `CRITICAL` lines** on the way (since ADR-0053 that
escalation logs `DEGRADED`, or one `INFO` line for a pure catch-up, and
`CRITICAL` is reserved for what stops following) — which is the point of
that ADR: §5.3's run produced 685 silent fetch failures and read as clean.
Across the entire run: **zero balance mismatches, zero halts.** Every one of
those 21 `CRITICAL`s is about the *checker* being unavailable, never about an
answer being wrong.

`e2e.mjs` was re-run against the public origin once caught up and passes there
too (**0 failing checks** at block 25,626,269), so the gates cover both ends of
the replay, not just the bootstrap.

Housekeeping: the superseded 36.26 GB `(3,4)` state file was kept on the box as
`~/risepir-state.bin.arity3-20260727` (disk was at 70 G of 246 G) as the
rollback if `(2,4)` ever needed reverting.

**Deleted 2026-07-29** — disk went **92 G → 58 G of 246 G** (39% → 25%), with
the live 24,176,139,523 B state file verified byte-for-byte unchanged either
side of the `rm`. The rollback it offered was always weaker than it sounded:
`STORE_ARITY` (ADR-0034 §6) means *no* binary built from this tree can load a
3-ary file, so reverting was never "point `--state` at it and restart" — it was
a code revert to the 3-ary lineage *and* a replay onto a file that grows staler
every day (it was pinned at block 25,613,233 + change, days behind head by the
time it was removed). `~/bootstrap-complete.sh` regenerates the `(2,4)` set in
~16 min; regenerating a `(3,4)` set would need the old geometry constants back
first. If `(2,4)` ever does need reverting, a fresh bootstrap is the honest
path, and this file would not have shortened it.

The same-lineage backup `~/risepir-state.bin.pre0728` (22.52 GB) is **kept** —
that one the current binary *can* load.

### 5.5 An autosave is invisible to serving, measured (2026-07-28)

ADR-0025 argues that a full state save cannot stall `/answer`, because the save
runs in the follow loop's own task under a read guard and the follow loop is
`NodeState`'s only writer, so no writer can queue behind it. Until now that was
an argument plus a unit test (`queued_writer_parks_new_readers`). It is now also
a production measurement, taken on the live box at the complete set while it
wrote the real 24.18 GB file.

Two probes against `https://private-eth-getbalance.duckdns.org`, one every 5 s
for 35 min: `GET /head`, and `POST /answer?epoch=<current>` with a deliberately
malformed 4-byte body — that second one matters because the handler takes the
state read lock *before* it decodes, so its round-trip measures exactly what a
real query would wait for, without needing a 553.82 MB hint to produce one.

| probe | samples | failures | max |
|---|---|---|---|
| `GET /head` | 414 | 0 non-200 | 1.71 s |
| `POST /answer` (garbage body → `400`) | 344 | 0 non-400 | 1.35 s |

The autosave in that window ran `04:10:46 → 04:12:55` UTC — 128.6 s, 24.18 GB at
188 MB/s. Twenty-five samples of each probe fall strictly inside it, and every
one answered in 0.7–0.9 s: no spike at the boundaries, no gap, nothing
distinguishing the save window from the rest of the run at all.

Recorded because the opposite is the expensive thing to believe by accident. A
user-reported "the page stopped answering after ~30 minutes" landed on the
autosave as its prime suspect — the interval matches exactly (1800 s), and the
reporting client's last synced block was one the server had begun a save at.
Both facts were coincidence; the real cause was an unbounded `fetch` in the
browser client (ADR-0035). Chasing it would have meant lengthening
`--save-interval` or reaching for the journal to "fix" a save that was never
costing anything.

Same run, unrelated and worth its own fix: `~/server-complete.log` carries
154,010 `skipping sample` lines and 432 `dark checkpoint` warnings, all from the
reconcile provider answering archive-depth `eth_getBalance` with
`HTTP 403 … Archive requests require a personal token`. Current-window
reconciliation still passes (8 accounts exact per checkpoint, continuously), so
the cross-provider safety net is up — but its deeper-history half has been dead
since publicnode tightened that policy.

### 5.6 The five-problem round: redeploy, the journal drill, and the snapshot correction (2026-07-28)

Repo at `7fcc392` — PRs #31–#35 (ADR-0036 … ADR-0040) merged and deployed in one
pass. What follows is the recorded output, not a summary of it.

#### The export is wrong, the deployment much less so, and the gap is the whole story

§5.4 recorded that the BigQuery export is "not exact at its own boundary" and
guessed the suspect population was small and boundary-local. Both halves of that
guess were wrong, and `bq show` says why: `crypto_ethereum.balances` is a
**materialized table, "updated daily"** (ethereum-etl, 453,102,032 rows,
`lastModifiedTime` 2026-07-27) with **no block-number column**. It has one
effective height per daily rebuild, and §2.1's gate query merely *assumes* that
height is the previous UTC day's close. The assumption can fail **in either
direction**.

Method for everything below: for each block in a window ending at
B = 25,613,233, fold `debug_traceBlockByNumber` (prestate tracer, diffMode) to
each account's absolute post-state at its last touch ≤ B — that value *is* its
balance at B — then diff against the exported CSV rows. The fold was checked
against `gateway.tenderly.co`'s archive `eth_getBalance(a, B)` on 5 of 5 probed
accounts before being trusted.

| population | measured |
|---|---|
| 600 random **exported rows** vs chain at B (tenderly ∧ blastapi, both must agree; 0 dropped) | **2 wrong → 0.33%**, Wilson 95% CI [0.09%, 1.21%] |
| 1,346,000 accounts trace-touched in (B−20000, B] | **31,200 wrong rows + 14,442 funded-but-absent**, plus 12,004 withdrawal-only recipients |
| 200 random exported rows vs the **live server** at its head | **0 wrong of 200**, CI [0.00%, 1.88%] |
| 150 *known-wrong* window rows vs the live server | **28 still wrong** — 18.7%, CI [13.2%, 25.7%] |
| 100 *known funded-but-absent* accounts vs the live server | **22 still served as `0x0` while funded** — 22.0%, CI [15.0%, 31.1%] |

Wrong-rate by depth of last touch before B does **not** decay to zero: 27.99% at
depth ≤1, 16.28% at (5,10], 12.66% at (50,100], 7.83% at (250,500], 6.62% at
(500,1000], 3.04% across (1000,20000].

Those last three rows are the finding. **The export's error is not the
deployment's error**, and quoting one as the other overstates the live risk by
about an order of magnitude — but the residual is real, and a uniform sample
cannot see it: 0/200 is exactly what ~0.2% of 200.5 M looks like at n=200. One
explanation covers both:

- **Export ahead of B** — the row reflects state *after* B, so the account was
  touched in (B, h]; the ordinary forward replay re-applies absolute post-state
  over exactly that range and it **heals**. This is the ~80% that healed, and a
  rewind is irrelevant to it.
- **Export behind B** — the row reflects state *before* B, so the account changed
  in (h, B]; the forward replay from B+1 never revisits that range and the row is
  wrong **permanently**. This is the ~19–22% residual, and it is precisely and
  only what `--snapshot-rewind` reaches backward for.

Concretely, from the residual sample:
`0x67e11115a4173beda9ce1818de6dd2bbc57f7f80` was served as **0.017472 ETH** when
the chain says **0.000000** — emptied before B, in a range the replay never goes
back to. `0xcd7f7cc5e7d037ef9fc9940e64fd083800518c94` was served as `0x0` while
holding 0.000742 ETH.

Largest single export error found: the beacon deposit contract
`0x00000000219ab540356cbb839cbe05303d7705fa` — export 88,453,361.5383 ETH,
chain 88,593,844.4457 ETH, **+140,482.91 ETH**.

#### The journal recovery drill — proven, not assumed

ADR-0026 shipped `<state>.journal` in 2026-07 and nobody had ever switched
restoring on. ADR-0037 made it the default; this is the drill that justified it,
run on the live box against the real 24.18 GB state file.

```
# graceful stop first, so the base save is known exactly
risepir-rpc mainnet: state saved (shutdown): block 25630477, 24.18 GB in 121.4s (199 MB/s)
risepir-rpc mainnet: state saved; exiting

# restart on the new binary
risepir-rpc mainnet: state loaded in 25.1s — block 25630477, 200819779 accounts, complete set
risepir-rpc mainnet: journal matched the base but had nothing new to replay
State autosave: every 21600s while following (default for --journal-restore on — pass --save-interval to override; 0 disables).

# ... 32 blocks applied, then a deliberate `pkill -9` — no save, no chance to save
HEAD BEFORE KILL: ok 25630509
killed -9 (no graceful save)

# restart
risepir-rpc mainnet: state loaded in 12.3s — block 25630509, 200820858 accounts, complete set
risepir-rpc mainnet: journal replayed: 32 block(s) in 0.177s — resuming at block 25630509 (base was 25630477)
risepir-rpc mainnet: journal: 32 record(s), 318497 bytes since the base save (base state file is 24176139523 bytes)
```

It resumed at the last **applied** block (25,630,509), not the last **saved** one
(25,630,477). The 32 blocks cost **0.177 s** to replay from the journal against
roughly 32 s to re-fetch them from the feed, and the journal that bought it is
**318,497 bytes against a 24,176,139,523-byte state file** — a ~76,000× write
reduction for the same recovery point.

Write volume, the reason any of this matters: at the old unconditional 1800 s
interval the box rewrote 24.18 GB roughly every 32 minutes — ~45 saves/day,
**≈1.1 TB/day**. At the new 21600 s default it is 4 saves/day, **≈97 GB/day**,
plus a journal running about 10 KB/block (~72 MB/day). Recovery got *better* at
the same time, not worse.

#### The correction applied, and what it did not reach

The 20,000-block window's diff produced a 57,646-address list (funded-but-absent
first, then wrong rows by descending error, then withdrawal recipients), fed to
`--hard-refresh`. Its own report:

```
hard-refresh: done at block 25630606 — 57646 checked, 6833 agreed, 50813 skipped
(disagreement or fetch error), 4200 already correct, 2633 corrected,
3105078215573031991516 wei total absolute correction.
```

**2,633 accounts corrected, 3,105.08 ETH of absolute error removed** from the
served set — every one of them written only where `gateway.tenderly.co` and
`eth-mainnet.public.blastapi.io` independently returned the same value at the
same explicit height, and only where that value differed from what was stored.

Verified afterwards against **`ethereum-rpc.publicnode.com`** — a third provider,
neither of the two that produced the corrections — at block 25,630,669: the first
60 addresses of the list (the ones processed before throughput degraded) are
**60/60 byte-exact**.

**What it did not reach, stated plainly.** 50,813 of 57,646 addresses were
skipped, and 67,791 fetch failures were logged, essentially all
`HTTP 429 Too Many Requests` from both keyless providers: `--hard-refresh`
issues two reads per address at a fixed concurrency of 8 and has no backoff, so
against keyless public endpoints it spends most of its budget being refused. It
fails *safely* — no quorum means no write, never a wrong value — and it is
idempotent, so a re-run picks up what was skipped. But as shipped it is
inefficient against exactly the endpoints it defaults to, and that is a real
defect found by deploying it, not a tuning nicety. A sample of the *unprocessed*
remainder still shows 15 of 25 funded-but-absent and 10 of 25 wrong rows
disagreeing with publicnode, which is what an 88% skip rate looks like.

#### `Range` resume works through Caddy, in production

The interesting risk was the reverse proxy, not the handler. Against the public
origin:

```
etag="setup-a29c909422165ae4-25630605"

# matching If-Range
HTTP/2 206
content-range: bytes 100-131/553819345
content-length: 32

# stale If-Range — must NOT splice two regenerations
HTTP/2 200
content-length: 553819345
```

32 bytes instead of 553,819,345, and a stale validator correctly refuses the
range and serves the whole bundle. Two identical range requests returned
byte-identical data. `accept-ranges: bytes` is present on the full response.

The epoch was **unchanged across the whole redeploy** (`a29c909422165ae4`), so
every client holding a cached hint kept it — which is what ADR-0038's cache
exists for.

#### The hint cache, against the real 553.82 MB deployment

Mock cannot answer the question that actually mattered — whether a browser will
accept a **553 MB** IndexedDB write at all, or refuse it on quota. So
`web/test/browser.mjs` was run against the public origin, real Brave, real
complete set:

```
ok    a second visit boots successfully from the cached hint
ok    ...with no body-bearing GET /setup at all — the whole point of caching the hint
      cached reboot: 5050 ms wall clock (navigate → query box visible); page says:
      "Ready in 2.9 s — 553.8 MB of hint held locally (loaded from this browser's
       cache), pinned at finalized block 25630701."
ok    the ready line says the hint came from this browser's cache
ok    a lookup completes after the cached boot
ok    ...and matches the original session's answer for the same address exactly
ok    no Content-Security-Policy violations
PASS: 0 failing checks
```

**341.9 s on the original report, 2.9 s on return** — and zero bytes of hint on
the wire the second time. The quota question is answered: 553.8 MB was accepted,
not refused. The post-cache lookup returning byte-identical answers to the
pre-cache session is the check that matters for correctness, not speed.

#### Health at a glance, publicly

`GET /metrics` and `GET /status` are live on the public origin. First scrape
after the redeploy:

```
risepir_build_info{version="0.1.0",epoch="a29c909422165ae4",mode="complete"} 1
risepir_head_block 25630509
risepir_finalized_block 25630509
risepir_block_lag 0
risepir_store_items 200820858
risepir_store_load_factor 0.7481159940361977
risepir_state_save_configured 1
```

`GET /healthz`'s first line is still byte-for-byte `ok <block>`, now followed by
ADR-0036's three `reconcile_*` additions and ADR-0040's `snapshot_audit=` line.

One gauge worth knowing before reading the dashboard: with a 6 h save interval,
`risepir_state_save_last_*` all read `0` for hours after a restart, because no
save has happened yet in that process. `risepir_state_save_configured 1` is what
distinguishes that from "not configured".

#### An incidental observation, recorded because it looked like a fault and was not

For ~20 minutes mid-redeploy the server's head sat still at 25,630,637 with
`risepir_block_lag 0`. That is not a stall: `publicnode`, `tenderly`, `merkle`
and `drpc` all independently reported `finalized` = 25,630,637 while the public
`latest` was 25,630,729 — **Ethereum's own finality was 92 blocks behind**. This
deployment follows `finalized` by design (ADR-0007), so a finality lag looks
exactly like a stalled head unless you check. `risepir_finalized_block` is the
field that tells the two apart, and it is new in ADR-0039.

### 5.7 Three defects only a live deployment could show (2026-07-29)

A health check of the running box turned up three defects, all fixed, merged
and then verified against the redeployed binary (PRs #38–#40). They share one
cause worth stating first, because it is the reusable lesson: **CI runs the
gates against `mock`**, which has no real latency, no rate limits and no page
traffic. All three were green everywhere CI ran them and broken everywhere they
mattered.

**Starting state, all healthy:** up 1 d 22 h, head = finalized = 25,638,703
(`risepir_block_lag` 0), 201,022,150 items at load 0.749, `GET /mode` = 1,
reconcile 8/8 exact per checkpoint with `risepir_reconcile_consecutive_dark` 0
and zero mismatches ever, 47 saves and `risepir_state_save_failures_total` 0.
The 21 `CRITICAL` lines in the log are all §5.4's catch-up dark-reconcile
window, long since recovered (a build with ADR-0053 logs that as `DEGRADED`/`INFO`).

**(1) Eight front-end routes were served outside the metrics layer.**
`Router::layer` wraps only the routes registered *before* it is called, and
`router_with_web` attached the static assets *after*. Measured on the live box
before the fix — every request a 200, not one counter moved:

| request | status | counter |
|---|---|---|
| `GET /` | 200 | — none — |
| `GET /status` | 200 | — none — |
| `GET /status.css` | 200 | — none — |
| `GET /status.js` | 200 | — none — |
| `GET /index.html` | 404 | `unmatched` +1 (via the fallback) |

The exposition carried no `route="index"`, `"asset"` or `"status"` sample at
all after two days of serving a public page, so `route_label`'s arms for them
were unreachable code and `/status`'s own request table read zero page loads
for the page being read. After redeploying, five requests produced exactly
`asset` 3, `index` 1, `status` 1.

**(2) `--hard-refresh` was rate-limit-bound, not disagreement-bound**
(ADR-0041). The §5.6 pass reported 50,813 of 57,646 skipped and the log says
why without ambiguity: **all 67,791 fetch-failure lines were HTTP 429**, and
there were **zero** `providers disagree` warnings. Every skip was a fetch that
never landed. Retrying each fetch 4× with per-address-jittered backoff, then
re-running the same 57,646-address file at block 25,638,862:

| run | checked | skipped | rate |
|---|---|---|---|
| before (full pass, block 25,630,606) | 57,646 | 50,813 | **88.1%** |
| after | 1,000 | 80 | 8.0% |
| after | 3,000 | 208 | **6.9%** |

~12.8× better, and *improving* with run length rather than decaying, so it is
not an artifact of unexhausted quota. Per provider after 3,000 addresses:
`blastapi` 50,596 → 208, `tenderly` **17,195 → 0**. The backoff fully absorbs
tenderly's throttling. 1,013 corrections were found in the first 3,000
addresses, against 2,633 in all 57,646 before.

**(3) `web/test/e2e.mjs` crashed against a real deployment instead of
reporting.** The resume section builds its session with `stallTimeoutMs: 1200`
— chosen so its *abort stub* settles fast — then does a real `/answer` through
it. Live answer latency is p50 ≈ 0.37 s with a tail past 1 s (the `/metrics`
histogram that same day: 111 of 114 ≤ 0.5 s, one in (1, 2.5]), so the real
lookup blew the stub's budget. The `await` was unguarded, so the rejection
escaped the module and killed the process *before* the PASS/FAIL summary —
silently discarding 29 already-passing checks, including the real private
lookup:

```
0xfe0c760cbcb9da239b9ba805f0aeaed3be84f65a
  = 462867589957615167 wei (0.462867589957615167 ETH) at block 25638735
```

Because the crash was at the *last* check in the file, nothing after it had
ever run against a live deployment. With the budget restored and the call
guarded, the full gate reports `PASS: 0 failing checks` — confirming no second
live-only defect was hiding behind the first.

**Housekeeping.** The 33.77 GB `(3,4)` rollback file was deleted (§5.4), disk
92 G → 58 G of 246 G. The box was then stopped after a clean SIGINT save at
block 25,638,894 — 24.18 GB in 121.8 s (198 MB/s), `state saved; exiting`. Note
the shutdown probe trap from §5.4 fired again in a harmless form: `pgrep -f
"risepir-rp[c]"` still returned a PID after the server was gone, because the
bracketed pattern does not stop the `gcloud … --command` *wrapper* from
matching itself. `pgrep -af "^\./target/release/risepir-rpc"` is the probe that
answers the question actually being asked.

### 5.8 Re-bootstrapped onto the `xxh3_128` / `RPST3` lineage (2026-07-31)

The migration §4 describes, executed. Cause: the IKPIR pin moved to `0f3b99b`
(f = 64 / corrected Lemma 2), which changed the primitive's item hash
`xxh3_64` → `xxh3_128`. ADR-0042 kept this repo at `fingerprint_bits = 32`, so
**no geometry moved** — and that is exactly what made the state file dangerous
rather than merely stale.

**The refusal fired first, by name, on the production file.** Pointing the new
binary at the existing 24,176,139,523 B state file, before touching anything:

```
risepir-rpc mainnet: loading state (--journal-restore) from /home/admin/risepir-state.bin ...
risepir-rpc mainnet: fatal: loading …: state file rejected: state file is RPST2,
written before the primitive's item hash changed from xxh3_64 to xxh3_128 — every
key hashes to a different bucket now, so these cells no longer describe a filter
this binary can read, and loading them would miss on every lookup (answering 0x0
for accounts that exist). This is not disk corruption, and the geometry is
unchanged, which is exactly why nothing cheaper catches it; move the --state file
aside and re-bootstrap from a fresh snapshot (do not restore from backup, the
file itself is fine)
```

`exit 1`, in under a second, before any of the 24 GB was read. Neither
`STORE_ARITY` nor ADR-0042's `check_geometry_lineage` could have caught this —
both compare geometry, and the geometry was correct.

**A fresh snapshot was taken first**, because replaying from the 2026-07-26
snapshot would have been 36,660 blocks (~10.2 h). New gate query:

```
nonzero_accounts   201059658        # was 200,503,969
snapshot_block     25641938         # was 25,613,233
dataset_head_time  2026-07-29 23:59:59
```

`dataset_head_time` was one daily ETL rebuild behind (not "today" as §2.1
prefers). Proceeded because the `balances` and `blocks` tables agree internally
— `MAX(number)` capped at 25,641,938 *is* the block at that head, so
`snapshot_block` was not the "too high" case §2.1 warns is never safe. The
account count grew by 555,689; `xtask geometry` confirmed the geometry is
**unchanged** at it (67,108,864 buckets, pb 8, cells/slot 22, 23.62 GB), load
0.7469 → 0.7490. Export: 322 shards / 5.86 GB, pulled same-region at
**874.5 MiB/s in 10 s**; bucket and dataset deleted immediately after.

**Measured, end to end** (`--snapshot-rewind` left at its default 2000, so the
snapshot was treated as exact at 25,639,938):

| step | measured |
|---|---|
| snapshot ingest | **451 s** — 201,059,658 rows, 201,059,658 nonzero, **0 zero skipped** (was 734 s in §5.4) |
| PIR setup + first save | state saved at block 25,639,938, **24.18 GB in 115.2 s** |
| bootstrap, start → saved | **12 min 46 s** (03:50:34Z → 04:03:20Z) |
| catch-up replay | 10,816 blocks at a measured **1.72 blocks/s** — not the ~1 s/block the docs assumed |
| replay wall clock | **~1 h 42 min** |
| **total, start → caught up** | **~1 h 55 min** |
| state file | 24,176,139,523 B — byte-identical in size to the `RPST2` file it replaced |
| peak memory | 26 GB of 62; load average 0.12 once following |

**Verified:**

- `head -c 5 ~/risepir-state.bin` → **`RPST3`**.
- Caught up to finalized exactly: deployment head == `finalized` == 25,650,754.
- **`reconcile at block 25650750: 8 account(s) exact vs independent provider`** —
  and `/healthz` `reconcile_consecutive_dark=0`, `reconcile_comparisons_total=8`,
  `reconcile_reservoir_checks_total=2` (ADR-0036's backfill working).
- **Zero** `MISMATCH` / `halted` / `CorruptStoredValue` / `FingerprintAmbiguity` /
  `TableFull` / `panic` in the entire run.
- Public origin: `GET /setup` returns `content-length: 553819345` (the documented
  553.82 MB), `x-risepir-mode: 1`, `accept-ranges: bytes` + ETag.
  `x-risepir-epoch` is **new** (`46226713616e89da`) — the re-bootstrap re-seeded,
  so cached browser hints from the old deployment are correctly invalidated even
  though the geometry did not move, which is precisely the case ADR-0042 noted the
  epoch's *geometry* fold-in cannot see on its own.
- Only 80/443 reachable from outside; `:8545`/`:8645` refused.

**The complete-set patch time, finally measured.** `docs/numbers.md` §7 says
plainly it "has never been measured at the complete set" and extrapolates
~62 ms (55–75 ms). Directly logged here, at the deployment's own K:

| regime | mean | min | max | mean K |
|---|---|---|---|---|
| during catch-up replay | 8.23 ms → 8.81 ms | 2.51 ms | 20.14 ms | 311–326 |
| once following the head | **11.09 ms → 11.11 ms** | 0.66 ms | 29.20 ms | 303–323 |

**~11.1 ms following**, at the same K≈300 the bench table uses — roughly **5–7×
better than the extrapolation**, which means §6's rebuild÷patch ratio at
deployment scale is correspondingly higher than the ~2 × 10⁴ that section
derives. Two windows in each regime agree closely, so this is a stable figure,
not a single lucky sample.

**A third-party regression this round exposed.** The reconciler was dark for
**360 consecutive checkpoints** before its first success. Two distinct causes,
in sequence, and only the second is a problem:

1. While replaying, every checkpoint was *deferred* — ADR-0036 skipping the
   fetch because the applied block was deeper than the reference provider
   serves. Correct behaviour, and it cleared on its own.
2. Once close to the head, checkpoints *attempted* and every fetch returned
   **`HTTP 403: "Archive requests require a personal token"`** from
   `ethereum-rpc.publicnode.com`. Probed directly: its keyless window is now
   **~64–127 blocks** (serves at −64, refuses at −128). Reconcile only began
   succeeding once the deployment was inside that window.

So the keyless reconcile path now depends on the deployment staying within
~100 blocks of the head, which it is only when fully caught up. Any deep
catch-up runs unverified until it converges — loudly, which is the design
(ADR-0027), but the escalation used to blame the provider for the *deferred*
phase; PR #49 fixes that wording. A keyed endpoint would remove the
constraint entirely and is the obvious next step if this recurs.

**Superseded artifacts.** `~/risepir-state.bin.rpst2-20260731` (24.18 GB) and
`~/risepir-state.bin.pre0728` (24.18 GB) are both `RPST2` and therefore
**unloadable by any binary built from this tree** — that is what the version
check guarantees. They are evidence, not a rollback: reverting means reverting
the pin *and* re-bootstrapping anyway. Delete them to reclaim ~48 GB once this
round is trusted, on the same reasoning that reclaimed the 33.77 GB arity-3
file in §5.4.

### 5.9 The public origin moved to demo.risepir.org (2026-08-17)

The domain and static-IP change §3.7 describes — `risepir.org`, registered at
Cloudflare (also the zone's DNS), fronting the reserved address
`136.115.93.177` — was cut over on the live box and verified end to end: a
new Caddyfile, a staging-then-production certificate, a plain restart of the
complete-set server, both browser gates, and the boundary re-probed from
off-box. Steps below noted as re-run independently were re-run from the Mac,
off the VM, not merely captured once on it.

**Timeline (UTC):**

| time | event |
|---|---|
| 08:30:20 | VM `risepir` started (`gcloud compute instances start`) — static IP `136.115.93.177`, no DNS step |
| 08:35:38 | Caddy obtained **staging** cert for `demo.risepir.org` |
| 08:50:08 | server launched in tmux (`mainnet --state ~/risepir-state.bin --web web`) |
| 08:52:02 | state loaded — **113.7 s**, block 25650914, 201,283,514 accounts, complete set |
| 08:52:07 | Caddy obtained **production** cert for `demo.risepir.org` |
| ~09:45–10:05 | both gates and the port probes re-run from the Mac |

**Caddyfile.** The live path is `/etc/caddy/Caddyfile` — confirmed from
`systemctl cat caddy`: `ExecStart=/usr/bin/caddy run --environ --config
/etc/caddy/Caddyfile`. The original file (993 B, single-hostname) was backed
up to `/etc/caddy/Caddyfile.bak-20260817` before editing, then:

```
$ sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
Valid configuration
```

**This was the file's first real syntax check** — Caddy is not installed on
the dev Mac, so nothing short of the VM itself can validate a Caddyfile
before it goes live.

**Certificates — staging first, then production.** Staging (verified on the
VM):

```
issuer=C = US, O = Let's Encrypt, CN = (STAGING) Baloney Bulgur YE2
subject=CN = demo.risepir.org
notBefore=Aug 17 07:37:02 2026 GMT / notAfter=Nov 15 07:37:01 2026 GMT
```

Production, independently re-verified from the Mac:

```
issuer=C=US, O=Let's Encrypt, CN=YE1
subject=CN=demo.risepir.org
X509v3 Subject Alternative Name: DNS:demo.risepir.org
notBefore=Aug 17 07:53:35 2026 GMT / notAfter=Nov 15 07:53:34 2026 GMT
Verification: OK / Verify return code: 0 (ok)
```

The old DuckDNS name kept its own, separate production certificate, also
independently re-verified:

```
issuer=C=US, O=Let's Encrypt, CN=YE2
subject=CN=private-eth-getbalance.duckdns.org
notBefore=Jul 26 09:20:56 2026 GMT / notAfter=Oct 24 09:20:55 2026 GMT
```

**A Caddy hot reload does not re-issue across a CA change.** After removing
the `acme_ca` staging line and running `systemctl reload caddy`, **zero
issuance attempts appeared in the journal for 10+ minutes**, although the
staging path had issued near-instantly moments before. On-disk storage *is*
correctly split per issuer (`…/acme-staging-v02…-directory/demo.risepir.org`
existed, `…/acme-v02…-directory/demo.risepir.org` did not) — so the cause is
an in-memory certificate cache keyed by hostname that a hot reload does not
re-check for issuer. A single `systemctl restart caddy` triggered production
issuance within **5 seconds**.

**§3.7 step 3 already said "restart", and this round did not follow it** — it
reloaded, and lost ten minutes to a step the runbook had got right the first
time. What is new here is not the instruction but the *reason*, which the
runbook never gave: because Caddy's on-disk storage is split per issuer, a
reader can reasonably assume changing the issuer is picked up like any other
config change, and reload is the reflex for a config change. It is not
picked up, the failure is silent — no error, no attempt, just nothing in the
journal — and it is the step most likely to be misread as "ACME is broken".
Recording the mechanism is what turns that line of the runbook from a style
preference into a requirement.

**The server.**

```
08:50:08Z loading state (--journal-restore) from /home/admin/risepir-state.bin ...
08:52:02Z state loaded in 113.7s — block 25650914, 201283514 accounts, complete set
08:52:02Z journal matched the base but had nothing new to replay
08:52:02Z reconcile: every 30 block(s), 8 sample(s)/checkpoint against https://ethereum-rpc.publicnode.com
```

**113.7 s cold start → serving is a new measurement**: the runbook has never
before timed a plain complete-set *restart* — §5.8 timed a *bootstrap* (a
fresh snapshot ingest plus PIR setup), at 12 min 46 s. It is this fast
because the previous shutdown was clean, so the journal had nothing to
replay.

Origin headers, re-verified from the Mac:

```
GET /mode  → HTTP/2 200, content-length: 1, body byte 0x01   (complete set)
GET /setup → content-length: 553819345          (the documented 553.82 MB)
             x-risepir-mode: 1
             x-risepir-epoch: 46226713616e89da  (unchanged from §5.8 — no re-seed)
             accept-ranges: bytes
             etag: "setup-46226713616e89da-25651035"
             via: 1.1 Caddy
http://demo.risepir.org/ → 308 → https://demo.risepir.org/
```

**Both gates, re-run from the Mac, off the VM, against the new origin.**
`node web/test/browser.mjs https://demo.risepir.org --require-browser`,
driving Chrome for Testing 152.0.7977.42 on the Mac:

```
driving Google Chrome for Testing against https://demo.risepir.org (COMPLETE set)
  ok  the page boots and the private client initialises
  ok  a complete-set account shows an exact wei balance
      0x5555555555555555555555555555555555555555 -> 1345804390675688562 wei
  ok  the answer is labelled with the block it is as of
  ok  the wire panel reports LWE ciphertext and no addresses
  ok  real entropy was drawn in the browser
  ok  two browser queries for the same address send different ciphertext
  ok  an absent address in a complete set shows 0 and explains that absence means zero
  ok  a second visit boots successfully from the cached hint
  ok  ...with no body-bearing GET /setup at all
      cached reboot: 4842 ms wall clock
  ok  no Content-Security-Policy violations
  ok  no uncaught page errors
PASS: 0 failing checks          (16 checks, exit 0)
```

`node web/test/e2e.mjs https://demo.risepir.org`, also re-run from the Mac:

```
connecting to https://demo.risepir.org ...
  mode=COMPLETE pinned=25651035 arity=2 setup=553.82 MB
  ok  the query carried no address-sized plaintext
      0xff3c5c96b3a8e35ca9c67ee1366c66831404b622 = 1538770205383092 wei
      (0.001538770205383092 ETH) at block 25651039
  ok  an absent address is exactly 0x0 for a complete set
  ok  repeated queries for one address send different ciphertext
  ok  repeated queries keep a constant size (no length leak)
  ok  a truncated-then-resumed /setup boots successfully
  ok  the retry carried Range for exactly the missing tail
  ok  ...and If-Range naming the first response's own ETag
PASS: 0 failing checks          (51 checks, exit 0)
```

**The CLI client, driven from the Mac against the public origin** — the shape
`CLAUDE.md` calls "front end + rewind client on THIS machine against a remote
PIR server", where the queried address is never sent to the server in the clear:

```
2026-08-17T10:06:05Z risepir-rpc client: downloading setup bundle from https://demo.risepir.org ...
2026-08-17T10:07:52Z risepir-rpc client: setup downloaded in 107.0s — hint pinned at block 25651035
  PIR server:  https://demo.risepir.org
  JSON-RPC:    http://127.0.0.1:8546   (local — point your wallet here)
  data set:    COMPLETE nonzero-balance set (not-found answers 0x0)

eth_blockNumber                        → 0x1876760 = 25,651,040
eth_getBalance(0x5555…5555, "latest")  → 0x12ad41f68362ac72
                                       = 1345804390675688562 wei
```

**Two independent client implementations agree byte-for-byte.** The browser
gate's wasm client and this native CLI client returned the *same* balance for
the same address — `1345804390675688562` wei. They are built from one Rust
source but do not share a host: one runs in a wasm sandbox reached through
`web/pir.js` and the DOM, the other natively through the JSON-RPC front end.
Agreement across that boundary exercises the rewind path twice by different
routes, and costs nothing to record.

**The web gates need Node >= 22 — a pre-existing gap, invisible in CI.**
Under the VM's pre-installed Node 18.20.4, `e2e.mjs` fails before any network
I/O:

```
SyntaxError: Named export 'CAPACITY_VERDICT' not found. The requested module
'../pir.js' is a CommonJS module, which may not support all module.exports as
named exports.
```

Cause: the repo has **no `package.json` anywhere**, and `web/pir.js` is a
`.js` file carrying 17 ESM `export` statements. Node < 22 has no
module-syntax detection, so it loads that file as CommonJS and the named
imports fail; Node 22 (syntax detection on by default) loads it as ESM and
the gate passes 51/51. This is pre-existing, not introduced by this change,
and invisible in CI because CI's runner image ships a newer Node. Node
22.23.2 was installed on the VM at `~/node-v22.23.2-linux-x64/` from the
official `nodejs.org/dist` tarball, SHA-256 checked against
`SHASUMS256.txt` before extraction.

**The boundary — only 80/443 reachable, re-verified from the Mac.**

```
nc -z -w6 136.115.93.177 80   → OPEN            (positive control)
nc -z -w6 136.115.93.177 443  → OPEN            (positive control)
nc -z -w6 136.115.93.177 8545 → NOT REACHABLE
curl --max-time 8  http://136.115.93.177:8545/  → curl: (28) Connection timed out
curl --max-time 10 http://136.115.93.177:8645/  → curl: (28) Connection timed out (exit 28)
```

The positive control matters: the `:8545`/`:8645` timeouts are meaningful
only because `:443` answered from the same machine at the same time — a
probe that only tried the private ports could not distinguish "the firewall
is correctly closed" from "the whole VM is unreachable".

**The old DuckDNS name — was broken, now fixed.** It resolved to
**a third party's address**, not the VM — precisely the failure mode §3.7 documents
("forgetting it left the origin pointing at whoever now held the old
address"): the VM's old *ephemeral* address, released when the static IP was
attached, now held by someone else. Caddy and the certificate were correct
throughout; only DNS was wrong.

`~/duckdns-update.sh` was run once on the VM (`duckdns: OK`), then
independently re-checked from the Mac:

```
dig +short private-eth-getbalance.duckdns.org A @1.1.1.1 → 136.115.93.177
GET /mode → HTTP/2 200, body byte 0x01, via: 1.1 Caddy
```

Because the IP is now **reserved**, this is a one-time correction, not a
recurring step — there is no dynamic-DNS updater in the start path any more.

#### The deployment was verified while lagging — and the evidence says so

The state file was written 2026-07-31 at block 25650914. The server resumed
there and was at **block 25651035–25651039** during the gates above.
Finalized head at the time was **25,773,642**, captured on the live
`/status` page — **lag ≈ 122,700 blocks (~17 days).** None of the checks
above ran against a current chain state; this is said plainly rather than
letting a clean certificate, clean CSP, and passing gates be misread as the
deployment being current.

**The lag was deliberate, not an oversight.** Catching up would have cost
~122,700 blocks at §5.8's measured 1.72 blocks/s — about **20 h and ~$7 of
VM time** — and every property this cutover needed to demonstrate
(certificate, routing, CSP, same-origin wasm delivery, a byte-exact PIR
answer) is independent of chain height. Every answer above is labelled with
the block it is as of, so the box was verified **while lagging, and the
evidence says so**, rather than implying it was current.

Catch-up would not have converged during this window regardless: both feed
endpoints were refusing throughout —

```
dRPC:      HTTP 408 "Request timeout on the free plan"
merkle.io: HTTP 429
```

— so the server advanced only ~125 blocks in ~70 minutes (~0.03 blocks/s).

`/healthz` at 10:00Z:

```
ok 25651038
reconcile_configured=1
reconcile_checkpoints_total=4
reconcile_consecutive_dark=4
reconcile_deferred_total=4      <- deferred, not failed
reconcile_halted=0
reconcile_comparisons_total=0
snapshot_audit=checked=183 disagreed=2 block=25641938 rate=1.09% ci=[0.30%,3.90%]
```

`deferred == checkpoints` with `halted=0` is the designed behaviour for a
deployment deeper than the reference provider serves (ADR-0036) — the
deferred/failed wording fix in PR #49 is why this reads as deferral, not as
blaming the provider. The `snapshot_audit` rate of 1.09% (CI [0.30%, 3.90%])
is consistent with the already-documented ~0.33% population-wide BigQuery
export gap (ADR-0040), not a new defect.

**The stop.** The anchored pattern from §3.6
(`pkill -INT -f "^\./target/release/risepir-rpc"`), then the save:

```
2026-08-17T10:11:11Z risepir-rpc mainnet: state saved (shutdown): block 25651040, 24.18 GB in 119.5s (202 MB/s)
2026-08-17T10:11:11Z risepir-rpc mainnet: state saved; exiting
```

No `.tmp` was left behind, `head -c 5 ~/risepir-state.bin` still reads
**`RPST3`**, and the file is 24,176,139,523 B — the size it went in at.
`gcloud compute instances stop risepir` then reported `TERMINATED`, with
`risepir-ip` still `IN_USE`: a reserved address stays attached to a stopped
instance, which is the whole point of reserving it.

**The shutdown-probe trap fired a third time — self-inflicted, and the
existing guidance was already right.** §5.4 first recorded it and §5.7 saw it
again; both concluded that `pgrep -af "^\./target/release/risepir-rpc"` is
"the probe that answers the question actually being asked". This round used
the *bracketed* form instead (`pgrep -f "risepir-rp[c]"`), which went on
reporting a live PID after the server had exited — so a wait-for-exit loop
built on it never saw the exit, and the result briefly read as a server
ignoring SIGINT.

Worth stating why the documented form is the robust one, since two rounds of
notes describe the symptom without quite naming the mechanism. Bracketing
only prevents the probe from matching *its own pattern text*. It does nothing
about a **different, unbracketed occurrence of `risepir-rpc` elsewhere in the
same command** — and a stop script necessarily contains one, in its own
`pkill -INT -f "^\./target/release/risepir-rpc"` line. The wrapper shell's
command line therefore contains the literal string the bracketed probe is
looking for. The **`^` anchor**, not the bracket, is what fixes this: the
wrapper's command line begins `bash -c …`, so an anchored pattern cannot
match it, whatever the script quotes further along.

So: use the anchored form §5.4 already prescribes, not a bracketed one. Where
a probe must be certain regardless of what the surrounding script says, one
that does not pattern-match the command line at all removes the question:

```
ps -eo pid,comm,args | grep -E "target/release" | grep -v grep
```

**Cost.** The VM went up at 08:30:20Z and was stopped at ~10:20Z — **1 h
50 min**; at `e2-highmem-8` that is $8.60/day ($0.358/h). The whole
verification round — start, both certificate issuances, both gates, the CLI
client, the DuckDNS fix, and the stop — cost roughly **$0.66**, against the
~$7 a full catch-up alone would have added.

### 5.10 `--prefetch` measured against real mainnet (2026-09-02)

The ADR-0047 lookahead, exercised on a laptop against the real feed rather
than a mock. A `--partial` deployment (`--partial-capacity 500000`)
bootstrapped at finalized **25,891,222**, followed to **25,891,233**,
reconciled clean against publicnode (`8 account(s) exact vs independent
provider`) and saved a 116,526,275 B state file on Ctrl-C. That one file was
then copied and replayed three times, at different prefetch depths, with
`--reconcile-every 0` so only the fetch/apply path was being timed:

| run | depth | replayed | wall | blocks/s |
|---|---|---|---|---|
| 1 | `--prefetch 1` | 25,891,233 → 25,891,318 (85 blocks) | 123 s | 0.69 |
| 2 | `--prefetch 8` | 25,891,233 → 25,891,318 (85 blocks) | 66 s | 1.29 |
| 3 | `--prefetch 8` | 25,891,233 → 25,891,318 (85 blocks) | 61 s | 1.39 |
| 4 | `--prefetch 1` | 25,891,233 → 25,891,350 (117 blocks) | 155 s | 0.75 |

**≈1.86× at depth 8**, and the order was reversed between the pairs
deliberately: a provider-side cache warmed by the first run would have
inflated the second, and it does not — depth 1 is the slower of the two
whichever runs first (0.69 / 0.75 vs 1.29 / 1.39). It is not 8×, because
the endpoint's own concurrency limits and per-call latency are what the
window is bounded by; the useful reading is that a 13-hour catch-up becomes
a ~7-hour one, not a 100-minute one.

**The part that matters more than the speed.** Runs 1, 2 and 3 all stopped at
the same block, and their three saved state files are **byte-identical** —
`sha256 0b550ff4c9a5403e7d8722e54f17e8f81d9fbb0543cc92716e29876d838bcce9`,
116,526,275 B each. Same cells, same encoded hints, from a sequential replay
and from two 8-deep concurrent ones. Prefetching moved when the fetches were
issued and nothing else.

### 5.11 Migrated to a c3d-highmem-16 in us-east4 (2026-09-02)

**Why.** The measurement campaign in issue #4 wanted a host on the paper's
own microarchitecture family — Zen 4, matching the r7a.xlarge (EPYC 9R14)
the paper's own benchmarks ran on — with double the old box's cores and
memory. `c3d-highmem-16`/`-8` were **stocked out in every `us-central1`
zone** (`a`/`b`/`c`/`f`, checked 17:20–17:30 UTC); `c3d-highmem-30` sits
over the project's C3D quota. `us-east4-a` had capacity, so the move became
cross-region rather than a same-zone resize. An initial `us-central1-a`
instance record (also named `risepir-c3d`) was created and deleted once the
stockout was confirmed there.

**Migration vehicle: a disk snapshot, not a fresh bootstrap.**
`risepir-pre-migration-20260903`, a snapshot of the old boot disk, was
restored to a new disk in `us-east4-a` and attached to the new VM — carrying
the 24.18 GB `RPST3` state file, the Caddy install and its certificate, the
toolchain, and the repo checkout across in one step, with no BigQuery
re-export. The snapshot doubles as the backup the old host's retirement
needs: `risepir` was already `TERMINATED` when this work began, its
reserved address (`risepir-ip`) detached; its disk deletion is deferred
until this deployment is verified end to end.

**New VM: `risepir-c3d`, `c3d-highmem-16`** (AMD EPYC 9B14, Zen 4, 8 cores /
16 vCPU, 128 GB, 250 GB pd-balanced), `us-east4-a`, reserved address
**`risepir-ip-east4` = `35.199.37.209`**. Every `gcloud … ssh` example
elsewhere in this repo that named `risepir` now reads `risepir-c3d --zone
us-east4-a` — the zone flag is required once the VM is outside the
project's default zone.

**Trap 1 — a cloned disk's `target/` is stale for the new CPU, and cargo
cannot tell.** The snapshot's `target/` held kernel crates built with
`target-cpu=native` for the *old* host; `cargo build` on the new host
reused them without recompiling — a 9 s incremental build that silently
kept the old CPU's tuned kernels on a Zen 4 machine. `target-cpu=native` is
a `.cargo/config.toml` flag outside cargo's own fingerprinting, so nothing
short of a clean rebuild catches it. **Always `cargo clean` (or clone
fresh) before the first build on a new machine** — the campaign binary was
built this way.

**Catch-up replay.** The state file (block 25,838,386, saved cleanly
2026-08-26) loaded on the new host in **113.4 s** and reported
**203,879,841 accounts** — not the 201,059,658 that every other figure in
this repo's docs carries: the box had been re-bootstrapped once more on
2026-08-19 (`~/bootstrap-complete-20260819.sh`, `~/snapshot-20260819/`,
`~/risepir-state.bin.pre-20260819` are on the disk as evidence), a round
this repo's docs never recorded. The gap to `finalized` was then ~52,000
blocks. At the pre-`--prefetch` loop, the replay ran at **~1.0–1.2
blocks/s**, dRPC-bound: 1,293 fetch failures (`408`/`429`) in the first 7
minutes, and dRPC is the only keyless endpoint that serves
`prestateTracer` at all (blastapi, llamarpc, blockpi, merkle, mevblocker
and nodies were probed and do not). At that rate the catch-up would have
cost ~13 h, so issue #5's bounded prefetch (ADR-0047, PR #7, merged as
`e780dfc`) was implemented and merged same-day specifically to shorten it —
a skipped block is a wrong balance, so this one ran under closer review
than routine work gets.

| depth | measured rate | note |
|---|---:|---|
| 1 (pre-`--prefetch`) | ~1.0–1.2 blocks/s | dRPC-bound; 1,293 fetch failures in the first 7 min |
| 4 | 3.7–4.1 blocks/s, sustained | flat failure count |
| 8 | 2–4.5 blocks/s, degrading over the window | +156 dRPC `408`s and `merkle.io` `429`s over 20 min; no better than depth 4 |

Depth 8 pushed more fallback traffic onto the reconcile-starved window for
no net gain over depth 4 — exactly the risk the prefetch PR's review had
flagged — so the catch-up ran at **`--prefetch 4`** for the remainder
(switched to depth 8 at 19:15 UTC, back to depth 4 at 19:40 UTC). While
deep in catch-up, `GET /healthz`'s reconcile fields sat dark long enough to
repeatedly hit ADR-0027's escalation (then logged `CRITICAL`, now
`DEGRADED`/`INFO`, ADR-0053) — expected during a deep
catch-up (the loop never halts on it), not a regression; reconcile is not
treated as verified until it is seen green with the deployment at the head.

**Trap 2 — `web/client.wasm` is a build artifact, and a fresh clone does
not have one.** The catch-up was restarted on the prefetch binary from a
fresh clone at `~/build-4`: the old (depth-1) server was stopped with the
anchored `pkill -INT -f "^\./target/release/risepir-rpc"` at 19:05:12 UTC
(`state saved (shutdown): block 25844151, 24.18 GB in 121.6s` at 19:07:13),
and the first start against the new checkout failed immediately —
`--web web: web/client.wasm: No such file` — because that file is a build
artifact `.gitignore` excludes, and nothing had produced one in `~/build-4`
yet. Fixed live by copying the wasm from the original checkout; the
durable fix, and the one to reach for on the next fresh clone, is
`cargo run --locked -p xtask --release -- web` (the VM's pinned toolchain already
carries the `wasm32` target).

**Timeline (UTC), this migration's own events** — the fuller
instrumentation-PR timeline is a separate story, not repeated here:

| time | event |
|---|---|
| 17:20–17:30 | `c3d-highmem-16`/`-8` confirmed stocked out in `us-central1-a/b/c/f`; `us-east4-a` chosen |
| 17:45 | new host up; state loaded in 113.4 s, 203,879,841 accounts; catch-up begins at depth 1 |
| 17:55 | price verified against the Cloud Billing catalog (below) |
| 19:05:12 | depth-1 server stopped, anchored `pkill -INT`; save completed 19:07:13 |
| 19:08 | server restarted from `~/build-4` on the prefetch binary, `--prefetch 4`, after the wasm-artifact fix |
| 19:15:13 | catch-up switched to `--prefetch 8` |
| 19:25 | PR #7 (prefetch, issue #5, `e780dfc`) merged to `upstream main` |
| 19:40 | catch-up switched back to `--prefetch 4` after depth 8 showed no net gain and rising `408`/`429` pressure |
| 20:00 | instrumentation PR (#8, part 1 of #4) opened as a draft |

**Price, verified against the Cloud Billing catalog** (service
`6F81-5844-456A`, USD, on-demand, `us-east4`): `c3d-highmem-16` = 16 ×
$0.029563 (core) + 128 × $0.003959 (GiB RAM) = **$0.9798/h ≈ $23.5/day**
while running — about 2.7× the old `e2-highmem-8`'s **$0.3616/h ≈
$8.68/day** (matches this repo's existing ~$8.60/day figure), for roughly
double the vCPUs and RAM.

**DNS is not yet flipped.** `demo.risepir.org` still resolves to the *old*
reserved address; Cloudflare DNS is a dashboard-only operation with no API
path this repo drives (§3.7, §5.9), so the record has to be changed by
hand to **35.199.37.209**, **unproxied (grey cloud)** — never orange, per
ADR-0019 and threat model §4.2's code-delivery reasoning. The Caddy
certificate on the cloned disk is already valid for `demo.risepir.org`
(until ~2026-11-15), so no re-issuance is needed; per §5.9's own finding,
the safe move after the DNS flip is a `systemctl restart caddy`, never
`reload`.

**Where things stand at the end of this record.** The server runs from
`~/build-4` (campaign commit `b37e4ee`) in tmux session `risepir`, logging
to `~/server-complete.log`, state at `~/risepir-state.bin`. The old host
stays `TERMINATED`, its snapshot kept as this migration's own backup. The
measurement campaign itself — the client probe, the per-block CSV,
`time-setup`'s C13 check — runs after this record ends; its numbers belong
in a later revision of this repo's docs, not here.

### 5.12 The measurement campaign and the move back to us-central1 (2026-09-03)

> **Note (added after the fact, 2026-09-24): the placement this section
> verifies — `c3d-highmem-16` in `us-central1-a` — held until 2026-09-24, when
> a renewed C3D stockout in the same zone moved the same VM (name unchanged)
> to an `e2-highmem-8`, in place, with a fresh re-bootstrap. See §5.13.**

Issue #4's measurement campaign — the client-side numbers now in
`docs/deployment-numbers.md` — ran on the `risepir-c3d` host §5.11 migrated to
`us-east4-a`, immediately after that migration's catch-up reached head. This
record covers the campaign switch, the vantage change mid-campaign, an
unplanned side effect of the original migration attempt, and the move back
to `us-central1-a` that followed the window's close. The measured numbers
themselves are not repeated here — `docs/deployment-numbers.md` is the one
place they live.

**The campaign switch (22:52–22:54:46 UTC, 2026-09-02).** The catch-up
server reached finalized head (block 25,892,623) at 22:51:58, and reconcile
went green at that head (8/8 exact). It was stopped with the anchored
`pkill -INT -f "^\./target/release/risepir-rpc"`:

```
state saved (shutdown): block 25892623, 24.18 GB in 123.5s
```

The state file was copied aside (`cp ~/risepir-state.bin
~/risepir-state.campaign-start.bin`) so C13 could run on it after the window
closed without the live server needing to be stopped again. The campaign
binary — `~/build-4` at `b37e4ee`, sha256 `77e2f06e…`, the two ADR-0048
measurement flags added — started at 22:54:46:

```
tmux new-session -d -s risepir "cd ~/build-4 && exec ./target/release/risepir-rpc mainnet \
  --state ~/risepir-state.bin --web web \
  --answer-timing-header --block-metrics-csv ~/campaign/server-blocks.csv \
  >> ~/server-complete.log 2>&1"
```

Live immediately after: `/mode` = 1, lag 0, `store_items` 204,714,034, cells
23,622,320,128 B, hint 553,819,200 B, RSS 26.46 GB. One known deployment
limitation was carried into the campaign rather than fixed first: the
snapshot audit's `checked=200 disagreed=2` at block 25,778,250 (rate 1.00%,
CI [0.27%, 3.57%]) — the 2026-08-19 BigQuery export's residual inaccuracy
(ADR-0040/0041), unrelated to anything this campaign measures.

**Smoke, and the first campaign-window launch attempt.** A 20-trial smoke
run against the live path passed 20/20, 20/20 byte-identical against
publicnode, every column populated. The campaign window launcher was started
at 23:02:56 UTC — and silently did nothing: `setsid`, which the launch
script depended on, does not exist on macOS, so the subshell printed
`command not found: setsid` and exited, and the process ID captured was the
dead subshell's. This was caught four minutes later, from the absence of any
CSV output, and the window was relaunched as a plain background task at
23:09 UTC with no effect on the (still-idle) server in between.

**An unplanned side effect of the abandoned `us-central1-a` attempt, and the
lesson.** Before the move to `us-east4-a` was decided (§5.11, D1), a first
migration attempt had targeted `us-central1-a` — a `gcloud compute instances
create` for an instance also named `risepir-c3d`, run by a retry script
(`retry-c3d-a.sh`) that was killed mid-flight once the `us-central1` stockout
was confirmed at ~17:30 UTC on 2026-09-02. Killing the script was assumed to
have killed the request. It had not: the `create` call had already been
accepted and completed asynchronously after the script died, and nobody
re-listed instances afterward to check. The result, found only at 23:10 UTC
— **over five hours later**: a second `risepir-c3d` instance was running in
`us-central1-a`, booted from a clone of the same snapshot, with **no**
`risepir-rpc` process on it, but with Caddy up (it starts at boot
independently of the application) and, because that instance's creation flow
had reattached the reserved address, **holding `risepir-ip` =
`136.115.93.177`** — detached from the retiring old VM at 17:20 UTC,
reattached here at 17:28. Since `demo.risepir.org`'s DNS record had not been
repointed to the new `us-east4` address (§5.11 recorded that flip as
pending), the public hostname resolved to this address throughout: **for
roughly 5 h 42 min (17:28–23:10 UTC), a real visitor to `demo.risepir.org`
would have reached a Caddy instance with no backend behind it**, rather than
either deployment. Nothing in this campaign's own measurements used that
hostname during the window (the probe pinned the IP directly, per D1), so no
reported figure is affected — but it is stated plainly because a silent
public-facing outage is exactly the kind of thing a runbook exists to
prevent. The instance was stopped immediately on discovery. **The lesson,
stated once so it need not be relearned: after killing a retry loop, list
the resources it could have created before assuming it created none** — a
killed script does not retroactively cancel a request its last iteration
already sent. This is also what turned out to make the eventual move back to
`us-central1-a` a same-region-address swap rather than a fresh regional
reservation (below).

The old host's own retirement (§5.11's deferred step) completed once the new
deployment was confirmed serving end to end: instance `risepir` and its 250
GB disk (`us-central1-a`, `e2-highmem-8`) were deleted at ~23:05 UTC;
snapshot `risepir-pre-migration-20260903` (32.2 GB) and the (at that moment
believed-detached) `risepir-ip` were kept.

**The residential vantage, and its abandonment (user-initiated,
evidence-backed).** The relaunched window (23:09 UTC) ran the client probe
from the same Apple M1 laptop used throughout this repo's history, on
residential fibre in Da Nang, Vietnam — batch 0 (100 trials, 23:08–23:13 UTC)
completed cleanly, 100/100 byte-identical. Partway into batch 1, the
operator reported the familiar ~10-minute connect/disconnect pattern on that
link; the probe log corroborated it — `follow step failed (Pir); continuing`
at 00:19:52 and 00:20:08 UTC, and batch 1's answer-wire times rising to a
2.1–3.7 s range against batch 0's 1.5–2.0 s. The probe was stopped at
00:39:35 UTC (2026-09-03) rather than let a degraded network path masquerade
as a server- or geometry-side regression. The Mac's 114 rows (batch 0's 100
plus the 14 of batch 1 written before the stop) are kept as a labelled,
non-campaign aside — `docs/deployment-numbers.md` §4.4 and
`docs/data/deployment-20260903/mac-vantage/` — precisely because they *are*
a real, useful data point about that network path, just not about this
deployment.

**The AWS r7a.xlarge client.** Its replacement was chosen to match the
paper's own evaluation hardware and remove the residential link as a
variable entirely: a rented `r7a.xlarge` in `us-east-1b` (AMD EPYC 9R14,
Zen 4 — the paper's own instance type; 4 vCPU, 16 MiB L3 share, 30 GiB),
instance `i-08a770e1d6e8a180b`, AMI `ami-0d7f022123f8ff19d` (Ubuntu 24.04,
kernel 7.0.0-1011-aws), built at the campaign commit `b37e4ee` with
`rustc 1.96.0`, probe binary sha256 `553aa8df…`, tagged
`Project=CANS2026-bench`, and given a 9-hour self-terminate failsafe against
a forgotten teardown. Its smoke run passed 5/5, 5/5 hex-identical. **The
final campaign window** opened from this vantage at
**2026-09-03T00:46:45Z**, pinned at block₀ = 25,893,197, three batches of
100 trials at the window's start/+1.5 h/+3 h, an 11,400 s follow. The server
was untouched throughout — same binary, same host, still at head — so the
campaign's lineage back to the 22:54:46 switch holds; only the client
vantage changed.

**C13, in parallel with the window.** `time-setup` ran on
`risepir-state.campaign-start.bin` (the copy saved at the switch) on the
same live host, starting 00:49:43 UTC in the gap between batch 0 (ended
00:49) and batch 1 (fired 02:16) so that neither the probe nor a concurrent
`time-setup` would contend for the same rayon pool. It finished at
01:42:29 UTC (wall 52 min 45 s): `setup_seconds` 29.178 s (the ordinary
16-thread setup), then a single-threaded 3,125.5 s exact-recomputation check
proving `persisted_hints_exact_match = true` — the incrementally patched
hints, never recomputed since the 2026-08-19 bootstrap, reproduce Aᵀ·D
bit-for-bit from the persisted seed. Peak RSS 25.8 GB. The 256 blocks that
applied while it ran are broken out as their own B8 subset in
`docs/deployment-numbers.md` §3.2 and show no measurable effect.

**The window, briefly.** It closed at 03:54:37 UTC (2026-09-03T00:46:45Z →
03:54:37Z, 3.13 h): 300/300 trials succeeded and were byte-identical against
the independent provider, across 959 applied server blocks and 125 client
delta fetches. The full breakdown — A1–A6, B7–B10, C11–C13, correctness and
limitations — is `docs/deployment-numbers.md` in its entirety; it is not
duplicated here. The AWS client was torn down at the window's close:
instance terminated, security group `sg-0c4fdbb9415a29d50`
(`risepir-probe-sg`) and key pair `risepir-probe-20260903` deleted, the
local `.pem` removed.

**The move back to `us-central1-a`.** R20's finding (above) meant a move
back needed only a same-region address swap, not a fresh reservation, so it
was started as soon as the window closed, 04:05 UTC. Step 1: the campaign
server was stopped the same anchored way as the switch —

```
state saved (shutdown): block 25894188, 24.18 GB in 123.5s     # 04:08:33 UTC
```

— and the move-back script then aborted on its own liveness check:
`pgrep -fa "target/release/risepir-rp[c]"` matched the *ssh wrapper's own
command line*, not a live server process — the exact §5.9 trap, reproduced
here in a different script. It was resumed at 04:10:55 UTC with a
wrapper-safe check (`ps -eo args | grep ^./target/release/risepir-rpc`)
instead. Steps 2–4 followed without incident: snapshot
`risepir-campaign-final-20260903` taken (38.2 GB stored, from the just-saved
24.18 GB state file), the old `us-central1-a` clone disk deleted, and a new
disk `risepir-c3d-central` restored from that snapshot and attached as boot
disk to the accidental instance from R20 (already holding `risepir-ip` =
`136.115.93.177`). Step 5 — starting the instance — **failed on a second
`us-central1-a` C3D stockout**. Rather than block the deployment on that
retrying, the campaign binary was restarted on the still-live `us-east4-a`
host (serving from `35.199.37.209` throughout) while the `us-central1-a`
start was retried every 2 minutes for up to 60; it **succeeded on the third
retry, at 04:23:19 UTC**, once capacity returned. The server started under
the original IP at 04:26 UTC; Caddy came up active; the swapped boot disk
changed the instance's SSH host key, as expected (`known_hosts` entry
replaced). Both hosts served briefly in parallel — `us-east4-a` (restarted
04:19) until the `us-central1-a` instance was confirmed serving via the
public DNS name, at which point `us-east4-a` was retired.

**Final placement, verified.** The deployment serves from `risepir-c3d` in
**`us-central1-a`** (`c3d-highmem-16`, boot disk `risepir-c3d-central`, 250
GB pd-balanced, restored from `risepir-campaign-final-20260903`), under the
**original** reserved address `risepir-ip` = **`136.115.93.177`** — so
`demo.risepir.org` resolves to it with **no DNS change**, the manual
Cloudflare step §5.11 flagged as pending never being needed after all.
Verified 2026-09-03 04:29–04:36 UTC:

```
GET https://demo.risepir.org/mode → 200, from 136.115.93.177          (04:29:50 UTC)
head 25,894,316, lag 0
reconcile_last_success_block=25894320, reconcile_consecutive_dark=0
```

The `us-east4-a` measurement host was stopped gracefully, snapshotted (this
is `risepir-campaign-final-20260903` above — one snapshot served both the
backup and the migration vehicle), and deleted with its disk at ~04:33 UTC;
the `risepir-ip-east4` address (`35.199.37.209`) was released. **Inventory
after cleanup:** one instance (`risepir-c3d`, `us-central1-a`, running), one
disk (`risepir-c3d-central`), two snapshots (`risepir-pre-migration-20260903`
32.2 GB, `risepir-campaign-final-20260903` 38.2 GB), one address
(`risepir-ip`, in use). Compute cost is unchanged from §5.11's figure
(`c3d-highmem-16` = $0.9798/h ≈ $23.5/day — the catalog price is the same in
both regions); the 250 GB disk is slightly cheaper at the `us-central1` rate
($25.0/month against $27.5/month in Virginia), and the reserved address
reverts to ~$0.010/h.

**Timeline (UTC), the events specific to this record:**

| time | event |
|---|---|
| 2026-09-02 17:20–17:28 | old `risepir` retiring: `risepir-ip` detached at 17:20, unknowingly reattached at 17:28 by the R20 instance |
| 22:51:58 | catch-up reaches finalized head, block 25,892,623; reconcile green |
| 22:52–22:54:46 | anchored stop, state copied aside, campaign binary started with the two ADR-0048 flags |
| 23:02:56 | first campaign-window launch — silently failed (`setsid` missing on macOS) |
| ~23:05 | old host (`risepir`, `e2-highmem-8`) and its disk deleted |
| 23:08–23:13 | residential-vantage batch 0 (100/100 clean) |
| 23:09 | campaign window relaunched, this time running |
| 23:10 | R20 instance found idle in `us-central1-a`, holding `risepir-ip`; stopped |
| 2026-09-03 00:19–00:20 | residential link degrades (`follow step failed`) |
| 00:39:35 | residential probe stopped |
| 00:46:45 | **final campaign window opens**, AWS `r7a.xlarge` vantage, pinned block₀ 25,893,197 |
| 00:49:43–01:42:29 | C13 `time-setup`, in the gap between probe batches |
| 03:54:37 | campaign window closes |
| 04:05 | move back to `us-central1-a` started |
| 04:08:33 | campaign server stopped, final state saved (block 25,894,188) |
| 04:10:55 | move-back resumed after the §5.9-pattern liveness-check trap, with a wrapper-safe check |
| 04:19 | `us-east4-a` host restarted as a bridge while the `us-central1-a` start was retried |
| 04:23:19 | `us-central1-a` instance started, third retry, after a second C3D stockout |
| 04:26 | server serving under `risepir-ip` = `136.115.93.177` again |
| ~04:33 | `us-east4-a` instance and disk deleted; `risepir-ip-east4` released |
| 04:29–04:36 | final placement verified end to end |

The measured numbers from this window — A1–A6, B7–B10, C11–C13, correctness,
and the full decision log (D1–D11, R1–R35) — are `docs/deployment-numbers.md`
in full.

### 5.13 Moved to an e2-highmem-8 (2026-09-24)

**Why.** `c3d-highmem-16`/`-8` stocked out again in `us-central1-a` — every
start refused 04:19–04:37 UTC — so rather than wait on a resource that keeps
recurring, the VM was switched to a machine type GCP had capacity for. This
is a capacity workaround, not a benchmark choice: unlike §5.11's move, there
is no campaign hardware requirement in play here.

**New machine: `risepir-c3d`, `e2-highmem-8`** (name unchanged) — 8 vCPU, 62
GiB usable, the same 250 GB pd-balanced disk, `us-central1-a`, the same
reserved address `risepir-ip` = `136.115.93.177`. The swap used `gcloud
compute instances set-machine-type` on the *stopped* instance — no snapshot,
no new disk, no new IP. GCP flipped the boot disk's interface from NVMe to
SCSI as part of the swap; boot came up clean. The instance's SSH host key
changed as a result of this swap — run once:

```bash
ssh-keygen -R compute.<instance-id> -f ~/.ssh/google_compute_known_hosts
```

**Cost.** `$0.3616/h ≈ $8.68/day` while running (close to the ~$8.60/day
this repo recorded for an `e2-highmem-8` in July, §2.3/§3.6), plus
~$25/month for the 250 GB pd-balanced disk when stopped — both from the
Cloud Billing catalog, checked 2026-09-24. Down from the `c3d-highmem-16`'s
~$0.9798/h ≈ $23.5/day (§5.11).

**Build rule: `target-cpu=x86-64-v3`, not `target-cpu=native`, from here
on.** A C3D instance is a fixed microarchitecture for its lifetime; an E2
instance is not — GCP can land it on Haswell, Broadwell, Skylake, Rome or
Milan at each start, so a `native` build tuned for whichever generation the
box happened to boot on can `SIGILL` the moment a restart lands on a
different one. Use the **target-scoped** override, not plain `RUSTFLAGS`,
for both builds this host needs — it is the one form that is safe either
way:

```bash
# server (no wasm involved — plain RUSTFLAGS also works here, see below):
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v3" \
  cargo build --locked --release -p risepir-rpc
# web/client.wasm + the host-side xtask binary — plain RUSTFLAGS breaks this one:
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v3" \
  cargo run --locked -p xtask --release -- web
```

**Why not plain `RUSTFLAGS`.** Env `RUSTFLAGS` overrides *every* rustflags
source, not just `.cargo/config.toml`'s `[build] rustflags` — including
`[target.wasm32-unknown-unknown] rustflags`, which carries the mandatory
`--cfg getrandom_backend="custom"`. Verified on the VM: plain
`RUSTFLAGS="-C target-cpu=x86-64-v3" cargo run --locked -p xtask --release -- web`
fails — rustc warns `'x86-64-v3' is not a recognized processor for this
target` and the run ends with `xtask web: the wasm build failed`. The
target-scoped `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS` beats
`[build] rustflags` for the `x86_64-unknown-linux-gnu` host target only,
leaving `wasm32-unknown-unknown`'s own rustflags untouched, so it is safe
for both commands above — also verified: it exits 0, rebuilds
`web/client.wasm` byte-identical to the one already deployed (sha256
prefix `03104271bbbb`), and the host-side `xtask` binary it also builds has
0 `zmm` instructions.

The **server build** doesn't touch wasm, so plain `RUSTFLAGS` works for it
too — verified against the resulting binary: 0 `zmm` (AVX-512)
instructions and 36,023 `ymm` (AVX2) ones. `~/vm-build-e2.sh` uses exactly
that form (`cargo clean`, then `RUSTFLAGS="-C target-cpu=x86-64-v3" cargo
build --release -p risepir-rpc`, from `~/build-4`), which is fine for a
server-only build; the target-scoped form above is the one to reach for
whenever wasm might also be in play, including `xtask web`.
`~/bootstrap-complete-20260924.sh` does not build anything — it only runs
the already-built binary. A binary built `native` on the `c3d-highmem-16`
must never run on this host, and a cached `native` `xtask` (built by a
plain-`RUSTFLAGS` or flag-free `xtask web` run) risks the same `SIGILL` as
the server if a later invocation lands on a different CPU generation — the
2026-09-24/25 `xtask web` runs on this host used neither override.

**Re-bootstrap, same day (ADR-0050).** The BigQuery `crypto_ethereum` tables
became head-tracking VIEWs on 2026-09-01 (no longer the daily snapshot table
§2.1's gate query assumed), so the export height was pinned explicitly
rather than left to float, and the rewind that used to re-apply the last
`--snapshot-rewind` blocks' relative credits was disabled — reapplying them
against an already-head-exact export would double-credit recipients with no
transaction in that window:

```bash
risepir-rpc mainnet --snapshot-block 26044934 --snapshot-rewind 0 ...
```

exact at block **26,044,934**: **207,747,454** nonzero accounts, load
0.774, the same `(arity 2, bucket_size 4)` / 2^28-slot geometry as every
round since §5.4. Timings: ingest **756 s**, PIR setup **843.6 s**, save
**115.8 s**. Snapshot audit: **0/210** disagreed. The in-loop reconciler
went green at block 26,045,070. **11/11** private lookups were byte-exact
against an independent provider (Tenderly, `rpc.flashbots.net` having
returned 504s that session). The prior state file is kept as
`~/risepir-state.bin.pre-20260924` (block 25,895,111); snapshot shards sit
in `~/snapshot-20260924/`; the GCS bucket and BigQuery dataset used for the
export were deleted afterward.

**Trap: `risepir-rpc` with no subcommand.** It is not silent — it prints
`risepir-rpc: note: no subcommand given; assuming \`mock\` (see --help)` to
stderr (`crates/risepir-rpc/src/main.rs:60`/`:69`) — but the trap is real:
it *proceeds* to start the mock server on the real ports instead of exiting
non-zero with usage, so a fresh operator running it "to see the banner"
gets a live process bound to the production ports, not a warning that stops
them. Use `--help`, never a bare invocation, to read the flags.

The server runs as `risepir-rpc mainnet --prefetch 4 --state
~/risepir-state.bin --web web` in tmux session `risepir`, as before — the
machine type changed, nothing about how it is driven did.

## 6. Who does what, explicitly

| step | who | needs |
|---|---|---|
| build (`cargo build --locked --release`; a *deployed* build is a merged, signature-checked commit of `main`, §3.8) | either of us | nothing — `bao-ninh-orochi/IKPIR` is public now |
| §1 partial demo, end to end | either of us (already done, §5) | nothing |
| §2.1 gate query + export | ~~**you**~~ — **done 2026-07-26**, driven from this environment after `gcloud services enable bigquery.googleapis.com` (the project already had billing, so no separate Google-account step was needed after all) | BigQuery + a GCS bucket on the same project |
| §2.2 complete-mainnet run | **done 2026-07-26** — live on the 64 GB box (§5.3) | the shards + the two gate numbers |
| wallet demo | either of us | §1 or §2 running |
