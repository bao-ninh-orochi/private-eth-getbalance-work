# ADR log

One paragraph per decision: what was chosen, what was rejected, why. Per the
brief's §11 — *"That log is the thing that makes this handoff-able and is worth as
much as the code."*

The brief's §10 decisions are **strong priors, not orders**: *"If you find a better
path, take it — but say so explicitly and say why. Silent deviation is the failure
mode; reasoned deviation is what you are for."* Deviations are marked **[DEVIATES]**
and each carries its evidence.

---

### ADR-0001 — Build on the public primitives; reimplement the two wrappers **[DEVIATES from §8]**

**Chosen:** drive `segmented-cuckoo` and the `IndexPirBackend` /
`IncrementalPirBackend` trait methods directly, and reimplement the thin
`IkpirServer` / `IkpirClient` orchestration layers in our crates.
**Rejected:** consuming `IkpirServer`/`IkpirClient` and landing two upstream PRs, as
§8 prescribed.
**Why:** §8 says two changes "genuinely need upstream changes" — a multi-epoch
`apply_delta` and an in-crate `client_decode` for the rewind. Both are avoidable:
the trait family and all wire fields are `pub`, and I ran the **entire** rewind path
(including the untested step 2–3) from outside the crate, plus a 500-block coalesced
`client_patch_state`, with zero upstream changes. Meanwhile the wrappers' *policy*
actively fights this application: one epoch per mutation, strict `q.epoch ==
server.epoch`, `apply_delta` only at `epoch+1`, and `decode` returns a value where
we need raw bucket cells. Cost ≈150 lines; benefit: no external coordination
dependency at all, and correct semantics.
**Consequence:** the *real* upstream gap is a **batch-mutation API** (ADR-0004),
which we offer as the small PR §8 asked for — motivated by a measured problem
rather than an anticipated one.

### ADR-0002 — RisePIR-S (SimplePIR) **[DEVIATES from §4/§10]**

**Chosen:** SimplePIR. **Rejected:** FrodoPIR.
**Why:** §10 rates "SimplePIR at mainnet" High but "low for Sepolia — measure both",
and §4 says *"at Sepolia scale Frodo may well win — a 1.2 MB constant hint is
extremely attractive for a wallet."* It cannot win: the Frodo **client** needs `A =
n_rows × lwe_dim × 4` **in full for every query** (`b = A·s + e + Δ·u_row` touches
every row, so it cannot be sampled lazily) — **19.7 GB at 9.4M accounts, 315 GB at
Sepolia's real 150M**. The 1.2 MB hint is irrelevant; the client is dead on `A`
before the hint matters. Frodo's rebuild is also ~5× slower at equal N (measured:
756 ms vs 138 ms at `seg_rows = 65536`). SimplePIR at Sepolia scale: hint 501 MB, `A`
501 MB, query/response 393 KB.
**Kept:** Frodo stays in the numbers table as the measured justification, so the
claim is evidenced rather than asserted.

### ADR-0003 — The rewind is the mechanism; hint patching is garbage collection

**Chosen:** clients pin `(A, H₀, block₀)` and correct responses by `qᵀ·ΔD`.
**Rejected:** keeping clients synchronised to the server's head via `apply_delta`.
**Why:** §6, adopted. The value is **schedulability**, not the FLOP saving: the
client never has to be at the server's epoch, which deletes the
`StaleEpoch`/`FutureDelta`/resync state machine from the hot path and makes an
offline client a non-event. Verified: a hint 10,500 epochs stale still answers
correctly, including for accounts created after the pin.
**Related-work check (§6 asked for it):** **not found** in ~12 full texts. Closest is
**iSimplePIR** (ePrint 2026/030, Jan 2026 — *not* Hao et al.), which uses the *same*
linearity identity and *already ships the client the plaintext delta*, but applies it
to the **hint**, and explicitly requires the hint to be current (with versioned hint
management). The whole difference is *where γ lands*: hint (`O(lwe_dim)`/delta +
version sync) vs response (`O(1)`/delta/query, stateless). **Frame the contribution
as stateless/epoch-free**, not as "nobody noticed the answer is linear."

### ADR-0004 — Epoch = block; batch all of a block's mutations into one patch

**Chosen:** our epoch **is** the block number; one drain, one fold, one hint patch,
one delta bundle per block. **Rejected:** the crate's one-epoch-per-mutation model.
**Why:** §5 wants one epoch per block; the crate gives ~300. Measured 2.1–2.3×
faster batched, but the real reason is semantic: a block is the natural atomic unit
and produces exactly one cacheable delta object. A `batched_equals_per_mutation`
test pins that batching changes **cost, not semantics** (bit-identical hints).

### ADR-0005 — Compact wire codec; the `|Δ| < p` bound doubles as an integrity check

**Chosen:** `varint(offset_gap)` + `zigzag_varint(Δ)` ≈ 3 B/cell.
**Rejected:** the upstream 10 B/cell (`u16` + `i64`); also rejected the brief's
suggested `i32`, as still too wide.
**Why:** §5 is right that this matters (every client, every block) but understates
it. **A coalesced delta telescopes to `c_final − c_initial`, and both endpoints are
real cell states in `[0, p)` — so `|Δ| < p ≤ 2^14` no matter how many blocks are
coalesced.** Coalescing is free in delta magnitude and the `i64` is ~4× wider than
mathematically possible. The bound is also a **free integrity check**: assert
`0 ≤ cell + Δ < p` on apply and a whole class of pipeline bugs fails loudly instead
of returning a plausible wrong balance. It never fired across 13,220 cells / 500
blocks.
**Trap:** measured compaction was only 1.66–1.93× because synthetic small-integer
balances change few cells; realistic wei-scale balances change ~11–15 cells/update.
**The delta benchmark must use realistic balance data.**

### ADR-0006 — Raw HTTP + binary codec; deltas as immutable per-block objects

**Chosen:** `POST /answer` (binary), `GET /delta/{block}` (immutable, cacheable
forever), `GET /sync?from=&to=` (coalesced), `GET /setup`, `GET /head`.
**Rejected:** JSON-RPC between client and PIR server (base64 inflates ~400 KB
payloads ~1.37×); gRPC (protobuf codegen for what is a length-prefixed `Vec<u32>`).
**Why:** §5's cacheability argument is the whole point — the delta from E to E′ is
identical for every client, so per-block objects are CDN/gossip-friendly and
`sync` is a convenience. §8 notes upstream has no serde *by design*
(`wire.rs:13-18`: a deployment should layer its own); this is that layer.

### ADR-0007 — Follow `finalized`; `"latest"` means our head

**Chosen:** follow `finalized`; `eth_blockNumber` reports our head; `"latest"` = that
head. **Rejected:** following `latest` (reorg bug class), `safe` (middle option).
**Why:** §7. Costs ~13 min staleness, deletes an entire bug class, and is
spec-compliant. **Consequence to document loudly:** our `"latest"` ≠ a public RPC's
`"latest"`, so conformance must compare at an explicit block number (archive query),
and MetaMask will connect but show a lagging balance. Reorg-by-negated-delta is
elegant (deltas are additive) but deferred — §7 says implement only if time allows.

### ADR-0008 — Key = `keccak256(address)`

**Chosen:** per §7. **Why:** free (the SCF hashes the key anyway), the client
computes it itself, and it balances any future sharding.
**Unplanned payoff:** reth 2.x **dropped `PlainAccountState` for hashed state**,
which kills the classic "walk plain state" enumeration recipe — *except for us*,
because `HashedAccountState` is already in our key space. A decision the brief made
for other reasons turns out to solve a problem it didn't know existed.

### ADR-0009 — Value = `key_tag ‖ balance ‖ checksum`; 64-bit-effective fingerprint; hard-fail on overflow **[REVISED — folds in the 64-bit-fingerprint decision; u64 rejection RE-EXAMINED and UPHELD under the corrected Lemma 2, ADR-0042]** **[AMENDED IN PART by ADR-0064 — the "Residual" paragraph below: noise or tampering that corrupts a fingerprint cell is now an error unless the shift is a multiple of Δ; the checksum and `key_tag` decisions are unchanged]**

**Chosen:** the SCF keeps its 32-bit positioning fingerprint; the **value** carries
`key_tag(32b) ‖ balance(96b) ‖ checksum(16b)` (widths tunable). `key_tag = H₂(address)`
extends the effective key fingerprint to **64 bits**; `checksum = H(balance)` guards
the balance. Ingest **hard-fails** if `balance ≥ 2^balance_bits` (never truncates).
**Rejected:**
- bare 12-byte balances (silent-corruption and 2⁻²⁸ false-positive risk);
- changing `segmented-cuckoo`'s fingerprint type from `u32` to `u64` to get a literal
  64-bit fingerprint — an upstream change to the primitive, and **unnecessary**: the
  fingerprint's only job is disambiguation, and a 32-bit SCF fingerprint plus a 32-bit
  `key_tag` in the value requires 64-bit agreement to accept a slot, giving **identical
  ~2⁻⁶⁰ false-positive resistance at identical size** (total slot bits, hence
  `cells_per_slot`, are the same either way). Positioning with 32 bits is ample.
**Why:** three silent-wrong-answer paths, all closed in our own layer (`value_bits` is
ours to choose, zero upstream change):
1. **False positives.** A query for a nonexistent/zero account can hit a slot whose
   fingerprint collides. At 32-bit that is ~2⁻²⁸ — a wrong answer (garbage instead of
   `0x0`). The 64-bit-effective tag drops it to ~2⁻⁶⁰. *(This is the user's decision:
   "use a 64-bit fingerprint to mitigate the false-positive rate.")*
2. **Balance corruption.** If LWE noise corrupts a value cell while the key still
   matches, the RPC would return a corrupted balance. The checksum turns that into
   `DecodeFailed` (error), never a number.
3. **Overflow.** Silent truncation of a balance ≥ `2^balance_bits` is exactly what the
   invariant forbids; hard-fail instead.
**Scan order (client):** SCF-fp → `key_tag` (mismatch ⇒ not our key ⇒ keep scanning ⇒
`NotFound` ⇒ `0x0`) → `checksum` (mismatch ⇒ `DecodeFailed`). Keeping `key_tag` and
`checksum` separate is what preserves the `NotFound`-vs-`DecodeFailed` distinction — a
single combined tag `H(address‖balance)` would make a corrupted real account look like
"not found" and answer `0x0` (a wrong answer).
**Cost:** value grows to 144 bits ⇒ `row_width` ~88 at `bucket_size 4`/`pb 8` (~1.4×
the untagged DB). Tunable: narrower tags trade FP/corruption resistance for size.
**Residual:** if noise corrupts an SCF-*fingerprint* cell the scan misses and we answer
`0x0` — inherent to the filter layer, documented, not fixable here.
*(Amended by ADR-0064: the noise-margin self-check now turns corruption of that kind
into an error. What stays `0x0` is a shift by an exact multiple of Δ, which adds no
noise and cannot be told from an absent key.)*
**Re-examined under RisePIR's corrected Lemma 2 (2026-07-31, ADR-0042 — read that for
the derivation).** Upstream widened `fingerprint_bits` to u64 for its own paper-parity
reasons, which forced the question of whether the rejection above still holds against
the corrected bound `δ, ξ ≤ d·δ_idx + |H|·2⁻ᶠ/s` rather than the one it was written
against. It does, and the rejection stands — but three things in the paragraphs above
are now stated more precisely, and one of them is a genuine correction of emphasis:
- The `key_tag` composes with the corrected lemma exactly, because it is independent of
  everything that lemma models: `|H|·2⁻⁽ᶠ⁺³²⁾/s = 2⁻⁶¹·⁴²` at the deployed geometry.
  **That independence — a second xxh3 hash of the same address under a distinct nonzero
  seed, against the store's seed-0 digest — is a load-bearing correctness assumption**,
  not the implementation detail this ADR originally treated it as.
- The quoted rates are close but were reasoned without an occupancy term: "~2⁻⁶⁰" is
  **2⁻⁶¹·⁴²** and the bare-fingerprint "~2⁻²⁸" is **2⁻²⁹·⁴²** at this repo's actual
  `|H|/s`.
- **The emphasis was wrong.** This ADR presented `key_tag` as defence-in-depth over an
  already-adequate 32-bit fingerprint. Under the corrected lemma the bare fingerprint
  gives κ ≈ 29.4 — *below* the κ = 40 the lemma targets — so `key_tag` is not
  hardening, it is the entire margin between this deployment and a correctness budget
  it would otherwise miss. Widening `value_bits` at the cost of the tag would be a
  security regression, not a size trade.

### ADR-0010 — Strict lockstep behind a `Mutex` **[DEVIATES from §8]**

**Chosen:** one shared `Mutex<Client>`, queries strictly serialised.
**Rejected:** one client instance per in-flight request, which §8 prescribes.
**Why:** §8 says the types "carry no `Send`/`Sync` bounds" and concludes per-request
instances are needed. True at the *trait* level, but the **concrete types are
auto-`Send + Sync`** — verified by compiling `assert_send`/`assert_sync` for both
backends, both servers, and all four bundles. The real constraint is only `&mut
self` + FIFO consumption, which a mutex satisfies. Per-request instances would each
carry ~500 MB of `A`+hint at Sepolia scale — untenable. Justified by §6's
consequence (a): the steady-state query rate is ≈0, because a client queries an
account **once** and then tracks it from the public delta stream forever.

### ADR-0011 — Persist the KV-SCF (matrix D) + hints; snapshot source is the recovery authority **[REVISED — no separate account map]**

**Chosen:** the KV-SCF cell array (matrix `D`) and the per-segment hints **are** the
persisted database; serialize and reload them on restart. Do **not** keep a separate
authoritative `address → balance` map. On `TableFull` or detected corruption,
re-bootstrap from the external snapshot source (BigQuery / snap, ADR-0014), which is
re-fetchable.
**Rejected:** holding a local `HashMap<address_hash, balance>` alongside the store
(the earlier plan). Superseded by ADR-0016 — the user's decision to work directly in
`D`.
**Why:** the store *is* the database (ADR-0016); persisting it is the natural, minimal
choice and avoids a second copy that could drift from `D`. `CuckooKVStore` discards
addresses after hashing, so it cannot rebuild itself at a *larger* `num_buckets` — but
that is only needed on `TableFull`, and the snapshot source already gives an
authoritative, re-fetchable rebuild input, so no local map is required. At ~75% load
`TableFull` is years away regardless.
**Reading a current balance by address** (e.g. to apply a withdrawal to its prior
value, `sync.md`) goes through the store's key lookup — reliable at the 64-bit-effective
fingerprint of ADR-0009 — or falls back to `eth_getBalance` for the ~32k withdrawal
addresses. Restart cost when reloading persisted `D`+hints is I/O, not a full setup.

### ADR-0012 — Non-`eth_getBalance` methods: deny by default, opt-in proxy **[DEVIATES from §10]**

**Chosen:** answer `eth_getBalance` privately; answer `eth_chainId`, `net_version`,
`eth_blockNumber` locally (no leak); **deny everything else** unless
`--proxy-upstream <url>` is passed, which prints a loud startup warning.
**Rejected:** proxying by default, which §10 calls "pragmatic and probably right".
**Why:** the default should be private-by-default; proxying leaks exactly the calls
PIR exists to hide, and a privacy tool whose default configuration leaks is
mis-designed. Opt-in keeps the wallet path available while making the trade explicit
at the moment it is taken. `cast balance` needs only `eth_getBalance`(+`eth_chainId`)
and works with the default.
**Deferred:** adding **nonce** to the value would make `eth_getTransactionCount`
nearly free and double the private surface, at ~+50% `row_width` — measure first.

### ADR-0013 — Staged universe: mock → complete mainnet snapshot **[REVISED — supersedes the bounded-Sepolia plan]**

**Chosen (revised):** Stage 0 synthetic (complete universe, full machine); Stage 1
**complete mainnet** nonzero-balance set from a downloadable snapshot (ADR-0014),
kept current from the block stream; Stage 2 (self-hosted node) demoted to optional.
**Superseded:** the earlier "bounded Sepolia universe" plan, which existed only to
work around not having full state.
**Why the change:** two findings dissolved the constraint that forced bounding.
(1) ADR-0015 — storing only *nonzero* balances plus (2) ADR-0014 — a downloadable
mainnet balance snapshot together make a **complete** account set acquirable in
single-digit GB, with no node. Once the set is complete, "not in filter ⟺
zero-or-nonexistent ⟺ answer `0x0`" is **exact**, so the honesty gap that the bounded
universe created — where not-found had to error because it might be a real account we
lacked — simply disappears. Stage 1 returns `0x0` for not-found, matching real RPC
semantics, and the §0 "never existed → `0x0`" category is genuinely satisfied rather
than approximated.
**Mainnet over Sepolia** (also the user's stated preference): Sepolia turned out to be
~150M accounts / 735 GB / announced sunset (Corrections 7–8), so it buys none of the
smallness it was chosen for, and its 1M–4M cross-validation rationale was already void.
Mainnet is now the *easier* target, not the harder one.
**Residual honesty note:** completeness is only as good as the snapshot. A snapshot
missing accounts (stale dataset, incomplete snap walk) reintroduces the wrong-answer
risk — so ingest validates the snapshot's account count against an independent estimate
and the conformance run diffs against a live archive RPC across the sample. Never trust
the snapshot blindly.

### ADR-0014 — Acquire the snapshot from BigQuery balances; snap download as fallback **[NEW]**

**Chosen:** obtain the initial `address → balance` snapshot from the public **BigQuery
`crypto_ethereum.balances`** table (or the Google-managed `goog_blockchain_ethereum_mainnet_us`
if the former is stale) — a regularly-refreshed native-ETH balance snapshot, queried
free within BigQuery's 1 TB/month tier and exported to GCS. Fall back to an
**account-only `snap` download** (Nethereum `SnapSyncClient`, verified to exist) if the
dataset is unusable — trustless via Merkle range proofs, ~20–30 GB, storage skipped.
**Rejected:** running a 1.2 TB node (the whole point is to avoid it); Xatu diff-replay
for the snapshot (measured 204–383 GB download, may not reach head — kept only as the
conformance oracle for bounded windows).
**Why:** native balance is a tiny, hash-keyed slice of state; a node drags in storage
and history we never read. BigQuery is the "download the answer" path; snap is the
"trustless self-host" path. Full analysis and the verified probes in
[`docs/data-acquisition.md`](../data-acquisition.md).
**Decision gate before building ingest:** one `bq` query confirms freshness *and*
returns `count(*) WHERE eth_balance > 0`, which fixes the geometry. Needs a GCP free-tier
account; cannot be run from this environment.
**Staying current:** RPC block stream (`prestateTracer ⊕ block.withdrawals[]`), or SQD
state diffs, or BigQuery's own refresh — all trivial at ~300 rows/block.

### ADR-0015 — Store only nonzero balances; `0x0` by absence **[NEW]**

**Chosen:** the database holds only accounts with **nonzero** balance. A lookup that
misses the filter returns `0x0`.
**Rejected:** storing all ~300M ever-seen accounts (most now zero).
**Why:** `eth_getBalance` cannot distinguish a nonexistent account from an existing
zero-balance one — both are `0x0`. So zero-balance accounts carry no information and
need not be stored; their absence *is* the correct answer. This is exact, and it
(a) shrinks the set from ~300M to ~100M, halving the server to ~9 GB, and (b) removes
the bounded-universe honesty gap (ADR-0013), because with a complete nonzero set,
absence unambiguously means "balance is zero".
**Interaction with the false-positive caveat:** a cuckoo false positive can still make
an absent account return garbage instead of `0x0`. ADR-0009's 64-bit-effective
fingerprint drops that to ~2⁻⁶⁰; the conformance run includes nonexistent addresses to
bound it. Nonzero-only storage removes the *systematic* gap; ADR-0009 handles the
*probabilistic* one.

### ADR-0017 — Revisit of ADR-0015 (user request): keep nonzero-only; close the delete hazard with *verified* store ops **[NEW]** **[AMENDED IN PART by ADR-0055 — a `Shadowed` key is no longer a loud write error; it is written slot-addressed — and by ADR-0056 — `DuplicateTag` quarantines the key instead of rejecting the block. `Corrupt` still rejects it]**

**Context:** the user flagged ADR-0015 ("store only nonzero balances") as possibly
wrong, proposing to store **all** account-balance pairs instead. The unease is
justified — but the diagnosis points elsewhere.
**The real hazard:** `CuckooKVStore::{get, update, delete}` match a slot on the
**32-bit fingerprint alone, first match in probe order wins**. The live feed
routinely emits `(addr, 0)` for accounts *not* in the store (touched by a block
while staying at zero), and delete-on-zero would hand exactly those to `delete` —
which, at ~`arity · bucket_size · 2⁻³²` per absent-key delete, eventually destroys
a fingerprint-colliding **foreign** account's entry (~once a year at mainnet change
rates). That account then silently reads `0x0`: the precise failure the invariant
forbids. Crucially, **store-all does not fix this class** — `update` carries the
identical fp-only first-match hazard, and a zero-balance universe still needs
inserts for never-seen accounts — it only removes deletes while tripling the set
(~300M ever-seen vs ~100M nonzero ⇒ ~36 GB vs ~12 GB server RAM) and buying nothing
semantically (`eth_getBalance` answers `0x0` for absent and zero alike; ADR-0015's
exactness argument is untouched).
**Chosen:** keep nonzero-only, and route **every** key-addressed store op through a
verified candidate-bucket scan (`risepir-server`'s `verified` module) — the
server-side twin of the client's joint fp ∧ `key_tag` mask (ADR-0009):
- key's own entry is the first fp-match (`Own`) → `update`/`delete` provably act on it;
- `Absent` → delete is a **no-op** (even with foreign fp-matches present — the case
  upstream would mis-delete), update falls through to `insert` (writes only empty
  slots; cannot corrupt anyone);
- `Shadowed` (foreign fp-match earlier in probe order) / `DuplicateTag` → loud
  `FingerprintAmbiguity`, block rejected; checksum-corrupt slot → loud
  `CorruptStoredValue`. Erroring is fine; silence is not.
**Rejected:** storing all pairs (above); changing upstream (`delete`/`update` by
fp+tag) — closable in our own layer with public API only, per the ADR-0001 posture.
**Evidence:** deterministic birthday-search tests engineer a real
`(fp, first-bucket)` collision and pin both directions: upstream `get(A)` returns
B's bytes and upstream `delete(A)` destroys B's entry (the hazard is real), while
the verified path leaves B intact, disambiguates both reads, rejects the shadowed
write loudly, and recovers once the shadow clears.
**Cost:** one extra `O(arity · bucket_size)` scan per mutation — noise next to the
per-block hint patch. **Residual:** a `Shadowed`/`DuplicateTag` event rejects its
block and needs a re-bootstrap to clear — years apart in expectation, and loud.

### ADR-0018 — Withdrawal credits are relative amounts, resolved inside `apply_block` **[NEW]**

**Chosen:** `BlockUpdate` gains `credits: Vec<(address_hash, amount_wei)>`
(EIP-4895 beacon withdrawals). `apply_block` applies them **after** all of the
block's absolute `changes`, each as `verified-stored-prior (or 0 if absent) +
amount` through the same verified write path; duplicates accumulate;
`checked_add`/encode overflow rejects the block, never wraps.
**Rejected:** (a) feed-side resolution via archive `eth_getBalance` per recipient —
~16 RPC calls/block on the correctness path for a value the store already holds
authoritatively (ADR-0016); (b) feed-side reads of the server's store — would give
the feed mutable-state access across the one seam (`BlockUpdate`) and race the
applier.
**Why:** withdrawals appear in the block body as *amounts*, not post-balances, so
someone must resolve prior+amount; the server is the only place that is atomic
with the block's own changes (a recipient that is also tx-touched in the same
block must credit on top of the *post-change* value), costs zero RPC, and reads
through the verified scan (ADR-0017), so a colliding foreign entry can neither be
misread as the prior nor overwritten.

### ADR-0016 — Build the KV-SCF / matrix D directly; no intermediate KV map **[NEW — user decision]**

**Chosen:** stream each snapshot pair `(address, balance)` straight into the Segmented
Cuckoo KV store as `fp(address) ‖ value`. That store's flat cell array **is** the
RisePIR database matrix `D`. There is no separate `keccak256(address) → balance` map
and no "build a KV, then convert to `D`" step.
**Rejected:** materialising an intermediate `HashMap` (or on-disk KV) and converting it
to `D`.
**Why:** the two are the same object — `CuckooKVStore` already *is* a keyed store whose
`as_cells()` is `D`, and `RisePirServer` already reads `D` straight from it. An
intermediate map would be a redundant second copy that can drift, and it is exactly the
thing ADR-0011 now drops. Snapshot ingest becomes `for (addr, bal) in snapshot:
store.insert(keccak(addr), encode(addr, bal))`, and a balance change is one
`store.update` / `insert` / `delete` (ADR-0015). The store's key lookup also serves the
feed's own reads (withdrawal prior-value), reliable at the 64-bit-effective fingerprint.
**Consequence:** the store discards addresses after hashing, so recovery at a larger
size comes from the external snapshot (ADR-0011/0014), not from local state. Accepted —
the snapshot is authoritative and re-fetchable, and `TableFull` is years away at ~75%.

### ADR-0019 — The web front end builds its PIR query **in the browser**, in wasm **[NEW — user-scoped]**

**Chosen:** compile the existing `risepir-client` rewind client to
`wasm32-unknown-unknown` as a new workspace member (`crates/risepir-wasm`) and run
query construction, response rewind, and the bucket scan **in the page**. JavaScript
(`web/pir.js`) performs every fetch; the wasm module performs every cryptographic
operation and **never touches the network**. The server (`--web <dir>`) serves the
page from the *same origin* as the PIR transport.

**Rejected — the naive web architecture:** browser POSTs an address to a backend, the
backend runs the PIR query and returns the balance. This is the default shape of every
web app and it destroys the entire point: the backend learns the address. It would be a
fast balance API wearing this project's name. Not built, not offered as a mode, not
reachable by a flag.

**Rejected — browser as a thin UI over a user-run local helper.** `risepir-rpc client
--pir-url …` already puts the rewind client on the user's machine, and a page talking
to `localhost:8545` would inherit that. It remains the *strongest* option and the docs
point at it — but it does not answer the question asked ("serve users on the web"),
requires installing a Rust binary, and does not actually remove the trust discussed
below: the page would still choose what to send to the helper.

**Rejected — `wasm-bindgen`.** The data crossing the boundary is byte buffers and one
`u128`. A plain `cdylib` with C-ABI exports needs no code generator, no version-matched
CLI, and no `npm`: `cargo build --target wasm32-unknown-unknown` *is* the build, so the
artifact anyone audits is the artifact that ships. The whole host ABI is ~20 functions
over two Rust-owned buffers.

**Rejected — a separate repo.** The client must stay pinned to the server's IKPIR rev,
`Geometry`, wire codec, and `ValueCodec` seeds. In-workspace makes that a build error;
cross-repo makes it a *wrong answer*. Sharing `risepir-http::wire` (behind
`--no-default-features`, so no axum/reqwest) rather than hand-writing a JavaScript
decoder is the same argument one level down.

**Why the browser is viable at all — measured, not assumed.** Both risks flagged when
this was only a hypothesis were checked before any of it was built:

| | measured |
|---|---|
| Does the stack even compile to wasm? | Yes, with `parallel` (rayon) off — it has no threads to fan out to and does not degrade gracefully. 157 KB `cdylib`. |
| Client compute, per lookup (3 segments), single-threaded, no SIMD, no `target-cpu=native` | **4 ms** @100 k · **10 ms** @1 M · **27 ms** @9.4 M accounts |
| `client_setup` (expanding `A` from its seed) | 0.2–0.5 s |
| First-load hint download (`Geometry`, computed) | 16.5 MB @100 k · 49 MB @1 M · 99 MB @4 M · 140 MB @9.4 M |

So latency — the risk that would have killed this — is a non-issue; SimplePIR client
work is a rounding error next to the network. The binding constraint is the one-time
hint download, and it is a **product** limit, not a cryptographic one.

**Consequence — the scale ceiling, stated plainly.** At the complete mainnet nonzero
set (~100 M accounts) the hint is **588 MB** and the client needs ~1.2 GB of RAM. That
is not a web page. The browser client is honest at demo/partial scale (the deployment
this ships with runs `--partial-capacity 1000000` ⇒ 49 MB); at full mainnet scale the
answer is `risepir-rpc client` on a machine that can hold it, paying the download once
and keeping it. The web front end does not pretend otherwise.

**The residual trust, which is real and is stated on the page itself.** PIR guarantees
the server learns nothing about *which* account was queried — but the code that builds
the query is delivered by that same server. Whoever serves the page chooses what the
client does; over plain HTTP, so does anyone on the network path. This is the classic
browser-delivered-crypto problem and it is not solved here, it is *disclosed*: the page
says so, in the "What this does not protect" section, above the fold of the limits, and
points at the local client for anyone who needs more. Three things narrow it:

- **Same-origin + `connect-src 'self'` CSP.** The page is structurally unable to POST
  anywhere but the server it already talks to. That constrains a *tampered page*; it
  cannot constrain a *dishonest origin*, and the ADR does not claim it does.
  (`'wasm-unsafe-eval'` is also required — Chromium classes wasm compilation as script
  evaluation — which permits wasm only, leaving `eval`/`new Function` blocked.)
- **The wasm module's only import is `env.risepir_fill_random`.** No fetch, no clock,
  no storage. It is structurally incapable of exfiltrating anything itself, and
  `web/test/e2e.mjs` asserts that import list so it stays that way.
- **The same Rust, both places.** The wasm client is `risepir-client`, the crate the
  CLI client uses, so "audit the client" is one audit.

**Not covered, also stated on the page:** network metadata. PIR hides *which account*,
not *who is asking, when, how often, from where*. The client works fine over Tor and
the page says so.

**Entropy is a build error, not a runtime hope.** The LWE secret comes from
`rand::rng()` → `getrandom`, which has no ambient source on `wasm32-unknown-unknown`
and **refuses to compile** unless a backend is named. That refusal is load-bearing: a
client that silently fell back to a fixed seed would return perfectly correct balances
while letting the server subtract `A·s` and read the queried bucket straight out of the
query — correct-looking, silent, total failure. So `.cargo/config.toml` pins
`getrandom_backend="custom"` for that target and `crates/risepir-wasm/src/entropy.rs`
routes it to the host's `crypto.getRandomValues`; the import is mandatory, so a host
that forgot to wire it gets an instantiation crash, not a downgrade. Tests assert
repeated queries for one address ship *different* ciphertext of *constant* length.

**Consequence — `parallel` became a feature everywhere.** `ikpir-common` is now
inherited with `default-features = false` at the workspace root (a member cannot
subtract a default the workspace switched on), and every crate re-enables it through
its own **default-on** `parallel` feature. Every existing build is unchanged; only the
wasm client opts out. A new crate that depends on `ikpir-common` must add the same
forwarding feature or it silently builds the scalar kernels the headline numbers were
not measured against — noted in the manifest.

**Deferred deliberately — caching the hint across visits.** A cached hint stays valid
only while the server retains the deltas from its pinned block (`DeltaRing`, and
`range` is strict: any missing block ⇒ `409` ⇒ the client must re-download rather than
guess). That mechanism *is* sound enough to cache against — a re-bootstrapped server
starts an empty ring, so a stale-lineage hint gets a `409` rather than a wrong answer —
but it is one more correctness argument standing between a user and a balance, for a
UX win that a local deployment does not need. Not built; the requirement for building
it safely is recorded here. (ADR-0028 later built the *server*-side half of this idea —
one shared, cached `/setup` encode reused across requests, on this same
DeltaRing-bridgeability argument; **[REVISED by ADR-0038]** the client-side persistent
cache across browser visits described here as deferred is now built — ADR-0033 supplied
the sharper revalidation this paragraph's own DeltaRing argument was missing, and
ADR-0038 is the persistent IndexedDB cache built on top of it.)

**`GET /recent` (new endpoint).** A partial deployment only knows accounts touched
since bootstrap, so a visitor typing an arbitrary address gets an honest error and
learns nothing about the system. `/recent` serves up to 128 recently-touched addresses
— public chain data, identical for every caller, and address-free as a request. It does
not weaken PIR: the server still cannot tell which entry, if any, was then queried, and
the page says exactly that rather than leaving it to be inferred.

### ADR-0020 — Threat model: documented trust assumption + operator-side detection, not verifiable PIR **[NEW]**

**Chosen:** write the adversary definitions down ([`docs/threat-model.md`](../threat-model.md))
and adopt, explicitly, the *documented honest-but-curious operator* posture: the
system's integrity mechanisms (ADR-0005/0009/0017) defend against **accident**;
against a **malicious operator** the defense is disclosure plus operator-side
detection (the sampled reconcile), with signed store digests → public anchoring →
full verifiable PIR (VeriSimplePIR-style) recorded as future rungs, none of which
stop *targeted* lying to one user.
**Rejected:** (a) implementing verifiability now — for SimplePIR-based schemes this
is a research effort (plausibly a second paper), and a Merkle-proof-per-answer
"fix" defeats the system outright because the proof path names the account;
(b) leaving the assumption implicit, which is how PoCs quietly overclaim.
**Why:** the roadmap's A1 open question — "full verifiability, or a documented,
honestly-stated trust assumption plus detection?" — needed an explicit answer
before any other hardening is prioritizable; both are defensible for a PoC and
the second is the one that keeps the artifact honest *today*. The threat model
also pins two operational rules that were previously folklore: the reconcile
check is operator-side only (client-side per-query use reveals the address), and
plaintext HTTP widens "the operator" to "anyone on-path", making TLS a
prerequisite for naming a trusted party at all.

### ADR-0021 — CI: GitHub Actions with a read-only deploy key for the private primitive **[NEW]** **[SUPERSEDED IN PART by ADR-0045 — the IKPIR dependency is no longer private, so the `IKPIR_TOKEN` PAT and its `insteadOf` wiring are gone; every other gate it chose still stands]** **[AMENDED by ADR-0051 — the nightly's `schedule` fires on the maintainer's fork only; what the nightly runs is unchanged]**

**Chosen:** GitHub Actions (`.github/workflows/`): clippy `-D warnings` + full
workspace tests on every push/PR; the network-free `xtask conformance` gate on
PRs; the live feed gate + short coverage-guided fuzz runs nightly (network-
dependent and flaky-by-nature jobs never gate merges); `cargo-deny` for
advisories/licenses/sources. The private `bao-ninh-orochi/IKPIR` dependency is
fetched with a **fine-grained PAT** scoped to that one repo, Contents
read-only, stored as an Actions secret (`IKPIR_TOKEN`) here and wired through
an `insteadOf` rewrite + `git-fetch-with-cli`. A missing secret fails with an
explicit `::error` naming this ADR, not a cryptic fetch error.
**Rejected:** a read-only deploy key — the *preferred* least-privilege shape,
but **deploy keys are disabled on the IKPIR repo** (verified: `gh repo
deploy-key add` → HTTP 422 "Deploy keys are disabled for this repository",
2026-07-21 — the same constraint deploy.md §3.5 hit for the VM build);
vendoring IKPIR (drifts from the pinned rev and bloats the repo);
`cargo fmt --check` in CI *now* — the tree predates
`rustfmt.toml` (296 files of drift) and a mechanical reformat while the web
branch is in flight would manufacture conflicts, so the gate turns on in a
formatting-only commit after in-flight branches land.
**Why:** 183 tests, a conformance harness, and a live gate existed and ran only
when a human remembered — the highest impact-per-hour item in the roadmap. The
deploy-key choice is the standard least-privilege answer to "CI must read a
private sibling repo".

### ADR-0022 — cargo-deny runs on the host, not in the Docker action, so it sees the IKPIR credential **[NEW]** **[RATIONALE SUPERSEDED by ADR-0045 — there is no credential to see any more; the host-side placement stays, for the one-toolchain-path reason, not the credential one]**

**Chosen:** run `cargo deny check` directly on the runner, with cargo-deny
installed via `taiki-e/install-action` (SHA-pinned). It then inherits the exact
host git config the clippy/test job uses — the `insteadOf` rewrite written by
the "Authenticate the private IKPIR dependency" step plus
`.cargo/config.toml`'s `git-fetch-with-cli` — so its `cargo metadata` fetch of
the private IKPIR dep authenticates like every other job.
**Rejected:** `EmbarkStudios/cargo-deny-action` — ADR-0021's original choice. It
runs cargo-deny **inside a Docker container** with its own `$HOME` (`/github/home`),
so the credential the auth step wrote to the *host* git config is invisible; the
container's git-fetch-with-cli then fails with `fatal: could not read Username
for 'https://github.com'` and cargo-deny reports `failed to fetch crates`.
Also rejected: injecting credentials into the container via the action's inputs
— a second auth path to keep in sync with the two host jobs, for no benefit.
**Why:** the first CI run after `IKPIR_TOKEN` was finally provisioned (2026-07-22)
exposed it — clippy+tests went green and conformance skipped correctly, and the
*only* red job was the Dockerized deny, failing on git auth rather than on any
advisory/license/source finding. Moving it host-side puts every cargo-touching
job on one identical auth mechanism, which is the invariant ADR-0021's wiring
assumed but the container silently broke. [DEVIATES from ADR-0021]

### ADR-0023 — The complete set needs a 64 GB box: measure the account count before sizing anything **[DEVIATES from deploy.md §2.3]** **[SUPERSEDED IN PART by deploy.md §5.11 — the deployed host moved to a 128 GB `c3d-highmem-16` on 2026-09-02 (a cross-region capacity move, not a resizing decision); the measure-the-count-before-sizing rule this ADR encodes is unchanged]**

**Chosen:** run the complete mainnet set on a **64 GB** machine (GCP
`e2-highmem-8`, 8 vCPU, 250 GB disk), and treat the §2.1 gate query's
`nonzero_accounts` as the *only* input to sizing.
**Rejected:** the "16 GB floor, 24 GB comfortable" the runbook had carried since
Stage 1 planning, and with it the Oracle Cloud Always Free 24 GB box that §2.3
named as the $0 way to run this.

**Why:** the gate query had never actually been run — §2.3's numbers came from an
estimated "~100–130 M nonzero accounts". Run for real on 2026-07-26 it returned
**200,503,969**. That is not a rounding difference: `Geometry::for_accounts`
rounds the segment count up to a power of two, so 200.5 M needs 3 × 2^25 =
100,663,296 buckets, 22 cells per slot at `plaintext_bits=8`, and a server DB of
**35.43 GB** — about 3× the estimate, and above every free tier that existed.
Provisioning from the old table would have meant paying for a 5.6 GB export and
a 12-minute ingest before dying at allocation.

Two consequences worth stating separately, because each is a trap on its own:

- **The state save had to be fixed first.** `state::save` obtained the cells via
  `snapshot_cells()`, which *copies* the array. At 35.43 GB that takes peak RSS
  from ~38 GB to ~73 GB — so the save, not the serving, would have set the
  machine size, and on a 64 GB box the process would have OOMed at the moment it
  tried to persist a bootstrap that had already cost 25 minutes. Fixed in PR #6
  by adding a borrowing `RisePirServer::cells()` and streaming from it; the
  file format is byte-identical.
- **Headroom is a step function, so budget for the step.** Load is only 0.498
  because of the power-of-two rounding, which means account growth to
  **301,989,888** is free — same geometry, same 35.43 GB, load arriving at
  exactly the 0.75 target — and the very next account doubles the DB to 70.9 GB.
  A 48 GB box would serve today's mainnet and fall over at that boundary with no
  warning; 64 GB buys the years in between, not a safety margin.

The general rule this encodes: **derive geometry from a measured count, never a
remembered one.** The server prints its geometry line before it allocates, and
that line — not any table in this repo — is the commitment.

### ADR-0024 — The feed is an ordered endpoint list, not one URL; and the client sends a User-Agent **[NEW]**

**Chosen:** `RpcFeed` takes an **ordered list** of JSON-RPC endpoints and walks
it per call, with `https://eth.drpc.org` primary and `https://eth.merkle.io`
behind it; `--feed-url` is repeatable. `RpcClient` identifies itself as
`risepir-rpc/<version>`.
**Rejected:** a single feed URL (what shipped through 2026-07-25); and making
every endpoint's reachability fatal at startup.

**Why:** a single endpoint is a single point of *permanent* failure, not a slow
one. Keyless providers refuse **individual** heavy blocks on plan limits,
deterministically — dRPC serves `debug_traceBlockByNumber` in ~1 s for most
blocks and answers `HTTP 408 "Request timeout on the free plan"` for some, every
time it is asked. The follow loop may never skip a block (a skipped block is a
wrong balance), so it retries forever, and the deployment stops advancing for
good. Observed 2026-07-26: the complete-set deployment wedged at block
**25,613,828** through 55 identical retries, having served the previous 594
blocks fine — about one refusal per 600 blocks, i.e. a dozen a day at mainnet's
rate.

Of 17 keyless endpoints surveyed on the exact block dRPC refuses, **one** served
it: `eth.merkle.io` (200, 7.2 MB, 1.04 s). It rate-limits under sustained load,
which is precisely why it belongs *behind* dRPC — at one block in 600 it is
never under load. The others were rate-limited, unauthorized, or did not
whitelist the method.

Two failure modes this turned up, both worth keeping in mind beyond this repo:

- **`reqwest` sends no `User-Agent`, and Cloudflare-fronted endpoints 403 that.**
  Every check that qualified merkle.io was run with `curl`, which always sends
  one — so the endpoint benchmarked perfectly by hand and was unusable from the
  binary, which is the worst possible combination for diagnosis. **Validate an
  endpoint with the client that will actually call it.**
- **Strict startup verification made the fallback worse than none.** The first
  cut verified `eth_chainId` on every endpoint and treated any failure as fatal,
  so a transient 403 from the *backup* aborted startup on a server holding a
  36 GB state file that had cost 33 minutes to build. Strictness is now by
  position: a chain-id **mismatch** is fatal anywhere (another chain's blocks
  would corrupt the database), an unreachable **primary** is fatal, and an
  unreachable **fallback** is a warning — it stays in the chain marked
  unverified and is chain-checked before any of its data is believed, so
  "temporarily down" never becomes "silently trusted".

**Trust note:** the default feed set is now two operators rather than one. Both
see only *which blocks* this server fetches — never which account a user
queried, which is the PIR property and is unaffected. Reconciliation still runs
against publicnode, a third independent operator, so the never-wrong-answer
backstop does not share an operator with either feed.

### ADR-0025 — Periodic state autosave, executed by the follow loop itself **[NEW]**

**Chosen:** rewrite the `--state` file periodically **from the follow-loop task,
between block applications**, under the existing read lock: new `--save-interval
<secs>` (default **1800**, `0` disables), interval measured from the previous
save's *completion*, skipped when no block was applied since the last save
(`StateSaver`, `crates/risepir-rpc/src/autosave.rs`). The shutdown save now goes
through the same `StateSaver`, whose mutex serializes it against an in-flight
autosave; `state::save` additionally fsyncs before the rename and reports
size/duration (the bootstrap "saving state …" line finally has a completion
line). File format unchanged — still `RPST2`, existing files load as before.
**Rejected:** a periodic save on its own timer task; snapshotting the cells for
a consistent copy; an incremental delta-journal sidecar; `fork()`-based
copy-on-write snapshots; documenting an external periodic restart instead.

**The problem, measured** (live deployment, 2026-07-26): the state file was
written exactly twice — bootstrap and Ctrl-C — so it drifted from the running
server without bound: file at block 25,613,849 (12:37 UTC) vs 25,617,496 in
memory (14:28 UTC) = **3,647 blocks stale in under two hours**, growing ~300
blocks/hour. At the replay rate of ~50 blocks/min, a kill -9 at that moment
cost ~73 minutes of catch-up, +~6 min per further hour of uptime. Nothing
wrong ever gets served — the gap is purely recovery time — but it is what
stood between the deployment and being safely unattended.

**Why the save must run in the applier's own task** — the fact that shaped
everything: `tokio::sync::RwLock` is **fair (write-preferring)**, so the moment
`apply_block` queues its write behind a long-held read guard, every *later*
`/answer` reader parks behind the writer too. A full save streams 36.26 GB
under the read lock — minutes at the complete set — so a save from a separate
task turns "the follow loop waits" into "**serving stalls for the whole
save**", every interval. Pinned executable
(`tests/autosave.rs::queued_writer_parks_new_readers`): with one reader held
and one writer queued, `try_read` fails. The dual fact: `NodeState`'s write
lock is taken in exactly one place (`node.rs` `apply_block`), and its only
caller is the follow loop — so a save executed *by that task, between blocks*
can never have a writer queued behind it, and readers flow for the entire
save. The trigger sits at the top of both loop bodies, so it fires while
caught-up, mid-catch-up, and during a refused-block retry (ADR-0024), and
always after the previous iteration's reconcile — a state that just failed
reconciliation is never persisted (the loop exits first).

**Consistency is carried by the read guard, not by the placement:** writers
are excluded for the whole streamed save, so `D` and `H` land at one height no
matter which task saves. Placement is purely a liveness choice. Test
(`concurrent_saves_reload_consistently`): an applier task and a saver task
run concurrently — the *adversarial* arrangement production avoids — and all
40 interleaved saves reloaded byte-exact: verified reads equal to an
independent plain-arithmetic simulation at each file's own height, and replay
to the final height byte-identical (cells *and* encoded hints) to the live
server. The per-block withdrawal credit makes partial-block captures
non-idempotent, so a mid-block tear cannot cancel out.

**Cost accepted:** the follow loop pauses for the save's duration (it then
catches up — the same self-healing lag as after any restart; measuring the
interval from save *completion* guarantees forward progress even if an
operator sets the interval below the save duration), and the disk absorbs a
full file rewrite per interval (~1.7 TB/day at the default on the complete
set — persistent disks bill capacity, not writes). Worst-case on-disk
staleness ≈ interval + one save duration; at the default that is minutes of
replay after a kill -9, versus unbounded before. Peak RSS is untouched: the
autosave calls the same streaming `state::save` (borrowed cells — the PR #6
constraint) as the Ctrl-C path, so an autosave's peak equals a shutdown
save's peak.

**Why the rejections:**
- *Separate timer task:* the fairness stall above — a minutes-long serving
  outage per save at complete-set scale.
- *Cell snapshot for consistency:* re-creates the +35.43 GB copy PR #6
  removed; OOMs the 64 GB box (ADR-0023).
- *Delta-journal sidecar (incremental checkpoints):* tiny writes and ~zero
  staleness, but it adds a second persistence format and a second
  reconstruction path, both of which can silently produce exactly the
  inconsistent-server outcome this repo treats as total failure (a journal
  entry applied to the wrong base, a torn tail mis-handled, hint-vs-cell
  drift in replay). The full-file save reuses one battle-tested
  format+loader whose checksum already rejects everything else. Bounding
  recovery to minutes is enough; buying ~zero at that risk is a bad trade
  here. Revisit only if the save duration itself becomes the problem.
- *`fork()` copy-on-write (the Redis BGSAVE trick):* the textbook zero-copy
  consistent snapshot, but forking a multithreaded tokio process leaves the
  child restricted to async-signal-safe operations — a Rust `File`/allocator
  call in the child after fork is UB-adjacent if another thread held a lock —
  and it is unavailable on non-unix. Too sharp a tool for a PoC.
- *External periodic clean restart:* bounds staleness only to the restart
  cadence, costs 135.8 s of downtime per restart plus operator machinery,
  and the in-process save turned out to cost nothing it was competing with.

**Residuals, stated:** (1) reconcile samples every `--reconcile-every` blocks,
so a feed drift can be persisted up to that many blocks before detection — the
same window in which it is *served*; the posture (CRITICAL + re-bootstrap) is
unchanged, and the autosave stopping with the follow loop means the file
freezes at the last pre-condemnation save. (2) A shutdown save after a
CRITICAL apply-failure can persist a state whose hints lag a partially-applied
block's cells — **pre-existing** Ctrl-C behavior, now recorded: the load-time
checksum cannot see it (the file faithfully records the inconsistent memory);
the operator instruction after any CRITICAL remains "re-bootstrap, do not
trust the state file". (3) `ops/systemd/risepir.service` `TimeoutStopSec` rose
300→900: a SIGINT can now land mid-autosave and must wait for it before the
final save; two complete-set saves must fit the stop window.

### ADR-0026 — Sidecar delta journal beside the state file, restore opt-in behind a soak period **[NEW — revisits ADR-0025's rejection]**

**Chosen:** an append-only `<state>.journal` (format `RPJL1`) recording one
`BlockDelta` + `num_items_after` per applied block, header-bound to a specific
base file by its `RPST2` trailing xxh3 digest (`state::SaveReport::digest`).
Writing is **always on** once a first full save exists (`StateSaver` owns the
current `JournalWriter`, rotating it — a fresh `create` bound to the new
digest/height — strictly after each successful save's rename). Restoring from
it is **opt-in**, `--journal-restore` (default off): off, the journal is only
*scanned* read-only at startup and reported (`journal intact: N records to
block X (--journal-restore to use)`) — the soak signal an operator watches
before trusting it; on, every valid record is replayed onto the raw
cells/hints *before* the store is constructed, so the server resumes at the
journal's height instead of the base file's.

**Rejected (this repo, again):** everything ADR-0025 rejected remains
rejected for the same reasons (a separate timer task's fairness stall, a
cell-snapshot copy, `fork()` COW, external periodic restart) — see that ADR.
Also rejected here specifically: **content-defined-chunking dedup of the full
image** (would still cost a diff pass over tens of GB per interval to find
what changed — the semantic delta is already known for free, from the same
fold step that patches the hint); **a mutable in-place state image**
(overwriting slots as blocks apply removes the atomic-rename safety net
entirely — a crash mid-write corrupts the *only* copy — so it would need a
write-ahead log of its own to be crash-safe, which is this journal by another
name, minus the existing battle-tested full-file format as a recovery
floor); **filesystem/persistent-disk snapshots** (a snapshot is a point the
*infrastructure* chooses, not one `apply_block` chose — it can land mid-write
to the state file's `.tmp`, and even a clean snapshot only ever recovers to
some past full-save-equivalent, buying nothing over the full save alone);
**fork/COW** (unchanged from ADR-0025 — still unavailable on non-unix, still
UB-adjacent for a multithreaded tokio process).

**Why the previous rejection is now reversed:** ADR-0025 rejected exactly this
shape — *"it adds a second persistence format and a second reconstruction
path, both of which can silently produce exactly the inconsistent-server
outcome this repo treats as total failure (a journal entry applied to the
wrong base, a torn tail mis-handled, hint-vs-cell drift in replay)"* — and
that risk was real, not hypothetical caution. This design does not dissolve
it; it **contains** it, with the containment itself being the ADR:

1. **A journal entry can never apply to the wrong base.** The header commits
   to the exact base digest at creation time; a loader that does not see a
   matching digest never touches a byte of the payload (`base_mismatch_*`
   tests, `journal.rs` / `tests/journal.rs`) — "wrong base" degrades to
   "journal ignored", never to "journal misapplied".
2. **A torn tail cannot mis-handle itself into corruption.** The reader is a
   streaming validator with two failure classes, never three: *pre-apply*
   (bad checksum, decode error, height gap, truncated/oversized record) always
   **stops at the last good record** and reports where — the scan never
   errors the whole read, and it never skips a bad record and continues past
   it (`ScanStop::Invalid`, pinned by five dedicated tests: torn tail,
   mid-file bit flip, height gap, oversized length, a length exceeding the
   remaining file size). *Apply-time* (the `0 <= cell + Δ < p` bound —
   ADR-0005's own integrity check, now checked during replay instead of only
   during live application) is the one failure this repo treats as
   unrecoverable **from inside the replay**, and it is handled by refusing to
   serve at all (`RestoreError::ApplyFailure` → `die()`) rather than guessing
   which prefix is still trustworthy — happening before serving starts, per
   this repo's standing rule, dying is the honest move.
3. **Hint-vs-cell drift cannot happen** because both are patched from the
   *same* decoded record in the same loop iteration, via the same
   `server_patch_hint` call the live `apply_block` path uses — replay is not
   a second implementation of "how a block changes the database", it is the
   same fold-and-patch step already measured against a real `IkpirServer`
   oracle (ADR-0004's `batched_equals_per_mutation`), now driven by a decoded
   `BlockDelta` instead of a fresh mutation-log drain.
4. **A restore is never trusted silently.** `--journal-restore` is off by
   default; off, the journal only ever gets *scanned*, and the loud report
   line is the mechanism for building confidence in a specific deployment's
   journal before flipping the flag — the soak period ADR-0025's authors did
   not have when they wrote "revisit only if the save duration itself becomes
   the problem." (It has: at the complete mainnet set a full save is minutes
   long and costs ~1.7 TB/day of writes at the default interval — the
   motivating problem this ADR exists to relieve, once the operator trusts
   the soak evidence enough to raise `--save-interval` to hours.)

**The `H`-churn argument (why a journal buys anything at all):** `server_patch_hint`'s
documented contract makes `H` a *deterministic function of the delta stream* —
replaying the same `BlockDelta`s reproduces the identical hint bytes a live
server would have, bit for bit (this is exactly what
`journal_replay_matches_live_apply` pins). So nothing is lost by persisting
the ~15–30 KB/block *semantic* delta instead of the ~25–40 MB/block of literal
`H` + cell-array byte churn a periodic full save re-writes wholesale — the
journal is not a compression trick over the full save, it is the observation
that most of what a full save re-writes did not need writing again at all.

**`num_items_after` rides on the wire because replay cannot derive it.** A
delete and an insert both look like "some cells changed" to the fold step —
nothing in a `BlockDelta` distinguishes "this row went from occupied to
empty" from "this row's fingerprint changed" without re-deriving the whole
cuckoo placement logic during replay. Carrying the true post-block count
avoids that duplication entirely and sidesteps whatever validation
`Segmented3aryCuckooKVStore::from_cells` might someday grow: **verified in
the local RisePIR checkout that today it performs none** — `num_items` is
"not validated against `cells`; trust-on-restore" (`store.rs`'s own doc
comment) — so the true count is not required for `from_cells` to succeed, but
it is required for `num_items()` to *report the truth* afterward, which this
repo's balance-correctness posture demands regardless of what any one
version of the store happens to check.

**Rotation ordering is load-bearing, and is a known, accepted residual, not a
hidden gap:** the base save's rename is the commit point; journal rotation
(`JournalWriter::create` against the *new* digest) runs strictly after. A
crash in the narrow window between them leaves `(new base, old journal)` —
digests that do not match — which a restart's loader detects
(`header.base_digest != loaded.digest`) and ignores loudly, falling back to
the base alone. The window is real but its failure mode is exactly
"journaling degrades to the previous save's cadence for one cycle," never a
wrong answer.

**Adoption rules (when an existing on-disk journal is trusted to keep
appending, versus left untouched):** an appender is only ever adopted in two
shapes — restart-time (either restore mode) once a journal's header is
confirmed to match the loaded base — and freshly `create`d right after a
snapshot bootstrap's own first save. With `--journal-restore` off and the
journal *ahead* of the loaded base (the base file records block B, the
journal's last valid record is beyond B — the ordinary state after any
kill -9 between autosaves), the journal is deliberately left **untouched**:
adopting it would set the writer's continuity state past B, and the very
next live append (B+1) would then look like a gap to a writer that thinks it
is already past B+1 — so this run journals nothing until the next save's
rotation starts a fresh file at whatever height that save lands on. The file
itself is never deleted or overwritten in this state — it is someone's
recovery data until `--journal-restore` says otherwise.

**Evidence.** Unit-level (`crates/risepir-rpc/src/journal.rs`, 14 tests):
header corruption/checksum mismatch, base mismatch, torn tail, mid-file bit
flip, height gap, oversized length (both the absolute `MAX_RECORD_BYTES` cap
and the independent remaining-file-size bound), an empty (header-only)
journal, `append`'s own gap refusal, `adopt`'s tail-truncation-and-resume.
Integration-level (`crates/risepir-rpc/tests/journal.rs`, 7 tests):
`journal_replay_matches_live_apply` — the load-bearing one — replays a real
journal (written by a real `JournalWriter` fed real `NodeState::apply_block`
deltas, including a genuine delete and a withdrawal credit) through the real
`state::load_with_journal_restore` path and asserts byte-exact cells, encoded
setup (hints + params + block), `num_items()`, and individual balances
(the deleted account reading back `None`, the credited one matching); the
other six pin torn-tail recovery via `adopt`, corruption stopping replay
exactly there, base mismatch falling back to a plain load, a hand-enforced
gap, tail-deltas seeding `NodeState::seed_history` in the right order and
count, and `u32::MAX`-length hostility never allocating. Fuzz:
`fuzz/fuzz_targets/journal_scan.rs` mirrors `state_load.rs` against arbitrary
bytes. Smoke, on this Mac against real mainnet (`--partial`,
2026-07-27): one autosave + several more blocks applied and journaled, then
`kill -9`; a restart with `--journal-restore` logged
`journal replayed: 11 block(s) in 0.3s — resuming at block 25620745 (base was
25620734)` — 11 blocks recovered that a plain restart would have replayed
from the network instead; a second restart without the flag logged
`journal intact: 13 records to block 25620747 (--journal-restore to use)`
against the same (now further-advanced) journal, correctly identified it as
ahead of the reloaded base, and left it untouched; a final `Ctrl-C` produced
the ordinary graceful shutdown save and rotated the journal to the new
height, ending at a clean, empty (header-only) file — exactly the documented
behavior in every branch, not just the happy path.

**Staged posture, restated plainly:** the payoff configuration is a long
`--save-interval` (hours) plus `--journal-restore` — ~150 MB/day of journal
writes recovering to within seconds of the last applied block, instead of
~1.7 TB/day buying minutes. Nothing here forces that combination; the
default (`--journal-restore` off, `--save-interval` unchanged) is
byte-for-byte today's behavior plus a sidecar file and a report line, which
is the point — the feature must be free to ignore before it is trusted to
lean on.
### ADR-0027 — Make the reconcile check's own health observable; escalate on prolonged darkness, never halt on it **[NEW]** **[AMENDED IN PART by ADR-0053 — the prolonged-dark escalation logs `DEGRADED` (or one `INFO` line for a pure catch-up), not `CRITICAL`, and a reconcile halt turns `/healthz` into a `503`; everything else stands]** **[AMENDED IN PART by ADR-0059 — the "Cost" paragraph below describes the old fixed cadence (every 30th block, first 8 accounts); sampling is now a per-block trial over a uniform draw, ~2,700 comparisons a day, and the dark threshold of 20 checkpoints is ~32 min on average, not ~2 h]**

**Chosen:** track the cross-provider reconciliation check's own health —
`ReconcileHealth` on `risepir-http`'s `NodeState`, guarded by its own
`std::sync::Mutex` on the `recent` field's pattern (never inside the PIR
server's lock). `reconcile` classifies every checkpoint before logging or
recording it: `Empty` (no candidate accounts — the block touched nothing
worth sampling, not a failure of anything), `Success{checked}`, or
`Dark{attempted}` (≥1 comparison attempted, all failed) — and logs all three,
where a dark checkpoint always warns with the attempt/fail count and time
since the last success. `consecutive_dark` increments only on `Dark`, resets
only on `Success`, and is left **unchanged** by `Empty` — an empty block is
not evidence of anything failing and must not be conflated with "checked and
every attempt failed", which is the distinction this whole ADR exists to
make. After `DARK_ESCALATION_THRESHOLD` (20) consecutive dark checkpoints —
~2 h at the default cadence — the crate's `critical(...)` line fires, then
re-fires every further 20 rather than once. `GET /healthz` grows `key=value`
lines for all of the above, with the **first line kept byte-identical to
today's `ok <head>`** so an existing prefix/line probe never breaks, and an
unconfigured deployment (mock/demo, or `--reconcile-every 0`) reports
`reconcile_configured=0` explicitly rather than omitting the fields. A value
mismatch still halts following exactly as before — nothing here touches that
path.

**Rejected:** (a) halting the follow loop after prolonged darkness — the
naive reading of "detection is now blind, so stop." Reconciliation checks an
*independent third party*; halting because that party is unreachable
converts publicnode's outage into this deployment's outage while preventing
exactly zero wrong answers (the feed, and therefore every served balance, is
untouched by whether the reconcile provider happens to answer). (b) a
separate `GET /reconcile` endpoint — a second thing to discover, poll, and
keep in sync with `/healthz`'s own liveness semantics, for data that costs
nothing to fold into the one probe that already exists. (c) JSON on
`/healthz` — every other endpoint in this crate is a deliberately binary
wire format (`docs/plan.md` ADR-0006); `/healthz` is already the one
plain-text exception, and a handful of counters does not justify a second
text format on top of it.

**Why:** the 2026-07-26 complete-set catch-up ran this exact check dark for
~2 hours straight — publicnode's keyless tier refuses archive-depth
`eth_getBalance`, so all 685 checkpoints during the snapshot→head replay
logged a per-sample fetch failure and nothing else (`docs/deploy.md` §5.3,
"silently unavailable"). The old code's summary line was gated on
`if checked > 0`, so a checkpoint with zero completed comparisons — whether
because the block touched nothing (routine) or because every fetch failed
(the actual incident) — produced no log line, and `reconcile` returned `true`
either way. Nothing downstream (`/healthz`, `/mode`, the startup banner, the
page) could tell "checked and exact" apart from "not checked at all". Closing
that blind spot is the entire point; making the follow loop *halt* on it was
never on the table, because that would hand a stranger's uptime the power to
stop this deployment.

**Cost — say the sampling rate honestly:** at the defaults (`reconcile_every
30`, `reconcile_samples 8`) reconciliation runs ~1,920 account comparisons a
day against a complete set of 200.5 M accounts. That is not coverage, and
this ADR does not claim it is — it is a well-targeted smoke test, sampling
exactly the accounts the block just changed, which is where a feed error
would actually show up. `docs/threat-model.md` §6 now states this rate
plainly instead of leaving "sampled" to imply more than it does.

**Follow-up, deliberately deferred:** surfacing any of this on the browser
front end (`web/`) is left to the front-end redesign already in flight on
another branch — out of scope here.
### ADR-0028 — Cache one shared `/setup` encode; the per-route concurrency cap never earned its keep **[NEW]** **[AMENDED IN PART by ADR-0068 — the "O(1) in the number of concurrent downloads" claim holds within one generation only; across generations live buffers are O(live generations), bounded by `MAX_LIVE_SETUP_GENERATIONS = 3`. Rejecting a permit held across the transfer stands]**

**Chosen:** `NodeState` caches one already-encoded `GET /setup` response
(`bytes::Bytes`, refcounted) behind its own `tokio::sync::Mutex`, regenerated
only once the server's head has advanced more than **half** the `DeltaRing`'s
capacity past the block the cache is pinned at. Every `/setup` caller now gets
a clone of that one shared buffer — a refcount bump, not a copy — so
live-buffer memory for this route is **O(1)** in the number of concurrent
downloads *of one generation* instead of **O(N)** (across generations it is
O(live generations): a reader that stalls across a regeneration pins its
generation's buffer, which ADR-0068 bounds). The route's `ConcurrencyLimitLayer` (2 permits)
is removed outright and `SETUP_MAX_CONCURRENT` deleted with it, not renamed or
retuned. `GET /setup` also now sets `ETag`/`Cache-Control` and answers a
matching `If-None-Match` with `304`, and `wire::encode_setup` pre-sizes its
output buffer from the bundle's own geometry instead of growing it.

**Rejected:** holding the permit across the body transfer instead of just the
handler (reintroduces the exact throughput ceiling this change removes — see
the second measurement below); streaming `/setup` from a borrowed hint instead
of caching an encoded copy (does not remove per-connection response
buffering at the layer below this crate, and complicates the wire format for
a saving the cache already gets for free); a long `Cache-Control: max-age`
instead of `no-cache` (a browser could then keep reusing a bundle whose block
has since aged out of the ring and loop on a `409` from `/sync` forever — the
same "silently stranded" failure mode the half-window rule below exists to
rule out).

**Why:** measured against the real binary — **partial mode, a 16 GB laptop,
never at the complete mainnet set's 200 M-account scale**, flagged explicitly
so these numbers are never mistaken for a production measurement:

- **The concurrency cap never bounded what its own doc comment claimed.**
  `tower`'s `ConcurrencyLimit` holds its permit in the *response future*
  (`tower-0.5.3/src/limit/concurrency/future.rs`), and this handler always
  returned a fully-materialized body, so the permit was released the instant
  the handler returned — before a single byte reached a slow client, not
  after the last one did. With 2 curl readers throttled to 20 kB/s
  mid-transfer of a 1.77 MB mock `/setup`, a 3rd and 4th request each
  completed in ~1.5 ms carrying the *full* body; repeated in partial mode
  (a 48,960,201-byte `/setup`) with 20 throttled readers already in flight, a
  21st request still returned the complete body, with a 22 ms
  time-to-first-byte. The task brief that prompted this work claimed a slow
  reader "can occupy a slot indefinitely" and that two slots cap the
  deployment at "~15 new clients/hour" — **both claims are false**, which is
  worth saying plainly rather than silently fixing alongside everything else.
- **The real hazard was the mirror image, and was bounded by nothing.**
  Because the permit released before transfer while each request's own
  encoded body stayed alive for that response's whole lifetime, the number of
  live ~831 MB buffers had no bound at all. RSS climbed monotonically with
  concurrent throttled readers in partial mode (baseline ~100–110 MB),
  reaching **631 MB with 40 readers in flight**. Allocator retention makes
  any single per-reader figure noisy, so only the observed totals are
  recorded here, never a derived per-reader constant.
- **Half the ring, not all of it.** A client that bootstraps from a bundle
  pinned at block `B` must reach `GET /sync?from=B&to=head` before `B` ages
  out of the `DeltaRing`'s retention window, or it is stranded on a `409`
  with no recourse but a full `/setup` re-download (`DeltaRing::range` is
  strict by design — ADR-0006/0015's "never silently omit part of the
  requested range" applied to the retention window). Reusing the cache for
  the ring's *entire* window would let it serve a bundle that is already too
  stale to finish syncing the moment the download completes: an 831 MB
  transfer took ~8 minutes measured end to end, and the ring's capacity is
  sized in blocks, not in wall-clock slack for a slow client. Capping reuse
  at half the window — at the deployed 600-block ring, ~1 hour of chain time
  — reserves the rest for exactly that download-plus-catch-up, while still
  amortizing the encode over roughly half the ring instead of every block.
  [`DeltaRing`] gained a `pub const fn capacity(&self)` accessor so this
  arithmetic never has to duplicate the constructor's argument.
  **[REVISED]** Half priced the client's budget at steady state (~5
  blocks/min), but the case that decides the constant is a catch-up replay
  (~50 blocks/min — ADR-0029's own motivating scenario): there, a
  half-window-stale bundle leaves ~6 minutes of window against the 8-minute
  download, so the freshly bootstrapped client stalls *again*, at 831 MB per
  attempt. The window is now an **eighth** of the ring (75 blocks deployed:
  at most ~90 s of staleness even at replay speed, ~10.5 minutes of client
  budget there, ~1 h 45 min at steady state), at the cost of re-encoding at
  most every ~15 min of steady-state chain time (~10 s CPU each at the
  complete set). `NodeState::setup_bytes`'s doc carries the arithmetic;
  ADR-0029's cooldown amendment is the client-side half of the same fix.
- **`ETag` / `304`, honestly caveated.** `GET /setup` sets an `ETag` and
  `Cache-Control: no-cache` (always revalidate, never "don't store"); a
  matching `If-None-Match` gets `304 Not Modified` with no body. Checked
  against the same freshness decision that already gates the `200` path
  rather than a second, separately-maintained check, a `304` is therefore
  only ever returned for a bundle the ring can still bridge forward —
  correct by construction, not by a second proof. **[REVISED by ADR-0033]**
  As shipped here the validator was `"setup-<block>"`, and the by-construction
  argument only holds within one process lifetime: block numbers repeat
  across re-bootstraps, so a block-only validator could `304`-revalidate
  *another lineage's* bundle whenever the heights coincided. ADR-0033 folds
  the lineage epoch into the validator (`"setup-<epoch>-<block>"`), which
  closes that across restarts too. Browsers cap how large a single
  disk-cache entry they will store, so an 831 MB response may simply never
  be cached client-side at the complete-mainnet scale, and the `304` path
  may only pay off for smaller deployments. It costs nothing either way, so
  it stays.
- **`wire::encode_setup` now pre-sizes its buffer.** At ~277 MB per segment,
  the doubling-growth reallocations `Vec::new()` + repeated
  `extend_from_slice` used to pay would copy hundreds of MB and transiently
  hold two buffers alive at once. The exact final length is now computed up
  front by walking the bundle itself (never a hardcoded constant), with a
  `debug_assert_eq!` against the length actually written. The per-segment
  hint contribution is **measured from `hint.data.len()`, deliberately not
  derived from `lwe_dim × reshape_row_width`**: deriving it would quietly
  make the *encoder* a validity check on its input, and it is not one —
  this crate's own decoder tests legitimately encode hand-built bundles
  whose hints do not match their geometry, precisely so the *decoder* can
  be seen to reject them (`setup_encoded_len`'s doc comment records this).
  An earlier revision of this entry claimed the opposite ("from
  `backend_params` alone, never `bundle.hints`"), describing an
  intermediate design that did not survive review — corrected here rather
  than left to contradict the code. This is paid at most once per cache
  regeneration now, rather than once per request.

Bandwidth exhaustion from many legitimate-*looking* `/setup` fetches is still
a real concern for a public deployment; that defense belongs entirely to the
reverse proxy already in front of this server (Caddy, `docs/deploy.md` §3.7)
or a CDN (roadmap C3/C5) — layers that can meter bytes actually on the wire,
which is the one thing an in-process concurrency limiter on a
fully-materialized-body handler could never do.
### ADR-0029 — A stalled rewind client re-bootstraps itself, exactly once **[NEW]**

**Chosen:** when `GET /sync` reports the client's `pending_head` has aged out of
the server's delta ring, `PrivateEth::get_balance` re-fetches `GET /mode` **and**
`GET /setup`, replaces the whole session, and retries the lookup **once**. A
second `Stalled` is returned to the caller, with a message that says restarting
is what helps.
**Rejected:** leaving the wedge in place and only fixing the wording; and
retrying in a loop.

**Why:** `sync_to` mapped an aged-out range to `Stalled` without touching
`pending_head`, so every subsequent call re-requested the same dead range — the
process was wedged permanently, and the JSON-RPC message said `try again`, which
was the one thing that could never work. The contract held (it failed loudly
rather than answering against a mismatched epoch), but this is a liveness gap
with actively misleading guidance. It is not an idle-client curiosity either: a
server replaying a catch-up backlog advances ~50 blocks/min against ~5 in steady
state and simply outruns the ring, so a freshly started client hits it too — as
the co-located `:8545` front end did on 2026-07-26 (`docs/deploy.md` §5.3).

A re-bootstrap introduces no new trust or correctness surface: it is byte-for-byte
what a freshly started process does. What makes it *safe* is that it is
all-or-nothing. Everything derived from the deployment now lives in one
`Session` behind the existing mutex — the `RisePirClient`, `pending_head`, the
geometry (`arity`, `plaintext_bits`, `reshape_row_width_per_seg`) and
`strict_not_found` — and `rebootstrap` replaces the struct in a single
assignment. A partially-updated session is unrepresentable, so an old hint can
never be paired with new deltas.

**`GET /mode` is re-fetched, not carried over, and that is a binding-rule
matter.** If a deployment were restarted from complete to partial, a client that
kept `strict_not_found = false` would answer `0x0` for an account that is merely
untracked — a silently wrong balance, which this project calls total failure
(ADR-0015/0017). Re-reading `/mode` costs one small request on a path that is
already downloading the hint. **[REVISED by ADR-0033]** As two separate
requests, the re-fetched pair could itself straddle a server restart
(mode from one deployment, bundle from the other — a milliseconds-wide
edge, but the same mixed state in miniature); the mode now rides the
`/setup` response itself (`x-risepir-mode`), so both come from one
response, and the separate `GET /mode` request survives only as a
fallback against servers predating the header.

**One retry, never a loop.** Against a server replaying faster than a client can
bootstrap, a loop would spin forever while re-downloading the hint each time —
830.73 MB on the live deployment. Bounded retry turns a permanent wedge into a
self-healing common case and an honest error in the pathological one.
**[REVISED — a cooldown across calls.]** "One retry per call" still let a
*polling caller* become the loop: every stalled `get_balance` ran its own full
re-bootstrap, 831 MB each. `PrivateEth` now meters re-bootstraps with a
5-minute cooldown (`REBOOTSTRAP_COOLDOWN`): within it, further stalled calls
report `Stalled` without touching `/setup`. The slot is consumed *before* the
attempt (a failed attempt still paid the download), five minutes sits between
the ~8-minute worst-case download (faster retries cannot even finish) and the
~10-minute window a freshly regenerated bundle now guarantees at replay speed
(ADR-0028's eighth-window revision — the server-side half of this same fix).
Pinned by `a_rebootstrap_within_the_cooldown_is_not_paid_again`.

**Cost:** the re-bootstrap pays a full `/setup` download, so the first query
after a stall is as slow as a cold start. `pending_head` is never carried across
a re-bootstrap; it is exactly the new bundle's block, never a guess.

**Not covered:** the browser front end, which already told the truth ("Reload the
page to fetch a fresh hint") and re-bootstraps by reload. Doing the same
automatically in the page would mean re-downloading the hint inside a tab, and is
left for whoever revisits `web/`.

### ADR-0030 — Geometry quantization: arity is not the lever, `bucket_size` is — capped at 4 today **[SUPERSEDED IN PART by ADR-0034 — its `(3,3)` recommendation is dropped; its arity-vs-database-size correction stands, qualified]**

**Chosen:** keep the deployed `arity 3, bucket_size 4` unchanged, and add `xtask
geometry` (`cargo run -p xtask --release -- geometry [--fill-check]`) — an
`arity x bucket_size` sweep over `risepir_proto::geometry::Geometry`, plus an
opt-in fill-check that builds the real `segmented_cuckoo` store — so this
question has a command to answer it, not a one-off spreadsheet.
**Rejected:** switching the deployed geometry to `arity 4, bucket_size 4`, which
a task brief proposed to shrink the 35.43 GB database to 23.62 GB (~12 GB
saved). The arithmetic behind that number is correct — `xtask geometry`'s own
`4/4` row reproduces it exactly, 23,622,320,128 B DB and 784,502,400 B hint —
but the conclusion, that arity is the reason, is not.

**Why — two corrections:**
1. **The database size is a function of load factor, not arity.**
   `Sizes::server_db = num_buckets * bucket_size * cells_per_slot * 4` — `arity`
   is not a term in it. `Geometry::for_accounts`'s own `num_buckets` rule for
   arity 2 and arity 4 is bit-identical (`buckets_needed.max(arity).next_power_of_two()`;
   the `.max(arity)` floor only bites at toy scales), so at 200,503,969 accounts
   every swept `bucket_size` (1–16) gives arity-2 and arity-4 configurations with
   the same `num_buckets`, the same load factor, and the same server DB —
   confirmed twice: arithmetically (`xtask geometry`'s table, any `bs` column)
   and with a real store (`--fill-check`'s `(2,4)` and `(4,4)` rows both land on
   `load 0.5625` at 9,437,184 accounts, zero `TableFull`). `bucket_size` alone
   reaches every load factor a higher arity would have bought: `(3,3)` and
   `(3,6)` both land at 26.58 GB / load 0.6639 with no arity change at all.
2. **Arity moves the hint the wrong way.** `hint_total = arity * lwe_dim * C *
   4`, `C ~ sqrt(db_cells/arity)`, so `hint_total ~ 4 * lwe_dim *
   sqrt(arity * db_cells)` — proportional to `sqrt(arity)`. At the identical
   301,989,888-slot database (both 26.58 GB), `(3,6)` and `(4,9)` give hints of
   721.00 MB and 832.08 MB — arity 4's hint is *larger*
   (`xtask::geometry::tests::sqrt_arity_hint_law` pins the ratio to `sqrt(4/3)`
   within 1%), working directly against the separate effort to shrink the
   browser client's 831 MB first download.

**`bucket_size` is the real lever — a one-line change (`const BUCKET_SIZE` in
`mainnet.rs`) against arity's own `Segmented3aryScheme`/`Segmented3aryCuckooKVStore`
types, threaded through 18 files — but only within `1..=4` today.**
`segmented_cuckoo::SUPPORTED_BUCKET_SIZES` is `1..=4`, hard-enforced by every
arity's store constructor (`validate_common_params`), so the sweep's own
`bucket_size` 5–16 rows are arithmetic-only. `--fill-check` demonstrates the
boundary directly, at 9,437,184 accounts (fits 16 GB), rather than asserting it:

| candidate | requested | inserted | failed | load | elapsed |
|---|---:|---:|---:|---:|---:|
| (3,4) — deployed | 9,437,184 | 9,437,184 | 0 | 0.7500 | 10.2 s |
| (3,6) | 9,437,184 | — | — | — | **construction failed**: `invalid parameters: bucket_size must be in 1..=4, got 6` |
| (3,3) | 9,437,184 | 9,437,184 | 0 | 0.5000 | 10.6 s |
| (2,4) | 9,437,184 | 9,437,184 | 0 | 0.5625 | 15.7 s |
| (4,4) | 9,437,184 | 9,437,184 | 0 | 0.5625 | 17.7 s |

`(3,6)` fails at *construction*, not `TableFull` — it was never an option with
the pinned IKPIR rev, upstream change or not. Every candidate that *did*
construct filled with **zero insert failures**, `(3,4)` landing on exactly
`load 0.7500` — the arithmetic sizing is not just plausible, it is what real
cuckoo eviction achieves.

**The cliff.** Any 23.62 GB configuration (`(2,4)`, `(4,4)`, …) sits at load
0.7469: 201,326,592 accounts fit; the live set is 200,503,969, i.e.
**822,623 accounts of headroom (0.41%)**. One more account forces the next
doubling, to **47.24 GB** — 33% *worse* than today's 35.43 GB. Mainnet's
nonzero-balance set grows continuously; 0.41% is weeks, not years.

**Recommendation — an operator trade, not a change this PR performs:** today's
`(3,4)` buys 50.6% growth headroom at 35.43 GB. `(3,3)` — real and buildable
today, unlike the brief's own `(3,6)` suggestion — buys 13.0% headroom at
26.58 GB / 719.99 MB hint (marginally cheaper than `(3,6)`'s arithmetic-only
721.00 MB, for no upstream dependency). **This PR deliberately does not change
`BUCKET_SIZE`**: the deployed geometry only changes via a full re-bootstrap
(~33 min at the complete set, `docs/deploy.md`), so the trade is the
operator's call — the tool exists to make it an informed one, not to make it
for them.

**The sweep flags what cannot be built, in two different senses.** A row can
fail for two unrelated reasons and the table distinguishes them. `†` is a
`bucket_size` outside `SUPPORTED_BUCKET_SIZES` — arithmetic-only, no store
constructor accepts it. `‡` is a sizing that lands *above* what a real cuckoo
table at that `(arity, bucket_size)` holds: the geometry is well-formed and the
store would construct, but the fill ends in `TableFull` partway through. Each
row now carries its own `maxload` ceiling
(`segmented_cuckoo::MAX_LOAD_FACTOR`) next to the load it was sized to, so the
margin is visible rather than implied.

At the live account count exactly one configuration earned `‡` when this
column was added — `arity 2, bucket_size 1`, sized to 0.7469 against a 0.48
ceiling. That was not a quirk of the tool but a defect in
`Geometry::for_accounts`, which sized every configuration against one flat
0.75 target regardless of arity or bucket size; measured against a real store
it died after 70.1% of its inserts. Surfacing it here is what this column was
for, and **ADR-0031 then fixed the sizing itself**, so no configuration earns
`‡` at the live account count today — `(2,1)` is now sized to `0.85 × 0.48 =
0.408` and fills. The column stays: it is what would make the *next* such
sizing defect visible on the way in, rather than at a `TableFull` mid-block.

**Filling at the load factor that actually matters.** The 9,437,184-account
run above proves each candidate *constructs and fills*, but rounds each one to
its own load — `(3,3)` lands at 0.5000 there, not the 0.6639 the
recommendation turns on. Choosing the account count so the quantization lands
where it does at 200 M fixes that: at **6,265,000 accounts** every candidate
reproduces its complete-set load factor to four decimal places, in miniature,
on this laptop:

| candidate | load here | load at 200,503,969 | inserted | failed | elapsed |
|---|---:|---:|---:|---:|---:|
| (3,4) — deployed | 0.4979 | 0.4980 | 6,265,000 | **0** | 5.5 s |
| (3,3) — recommended | **0.6639** | **0.6639** | 6,265,000 | **0** | 5.4 s |
| (2,4) — cliff edge | 0.7468 | 0.7469 | 6,265,000 | **0** | 5.5 s |
| (4,4) — cliff edge | 0.7468 | 0.7469 | 6,265,000 | **0** | 5.7 s |
| (3,6) | — | 0.6639 | — | — | **construction failed** (`bucket_size must be in 1..=4, got 6`) |

So the operating point `(3,3)` is proposed at is not an extrapolation: real
cuckoo eviction fills that exact load with zero insertion failures. Upstream's
own measured tolerance agrees with a wide margin — `segmented_cuckoo`'s
`MAX_LOAD_FACTOR` table gives **0.94** for `arity 3, bucket_size 3` (and 0.94
for `(3,4)`), against the 0.6639 proposed here and the 0.75 target this repo
sizes to. Load factor is not what constrains this geometry; the factor-of-two
quantization of `num_buckets` is.

**Measured vs. computed.** The sweep table is exact, closed-form arithmetic
from the repo's own `Geometry` — `cargo test -p xtask` pins five of its
rows/invariants against the figures above. The fill-check is real (a real
`segmented_cuckoo::CuckooKVStore`, real inserts) but at 9,437,184 and
6,265,000 accounts; the live 200,503,969-account scale needs the 64 GB
production box and was not attempted here. What transfers from those runs to
200 M is the *load factor*, which is reproduced exactly, not the wall-clock,
which is not. Nothing above is stated as measured unless it was.

**Follow-up:** expose `--bucket-size` as a flag on the mainnet bootstrap path
(today changing it means a recompile); upstream in IKPIR, non-power-of-two
`segmented-cuckoo` segment sizes — the masking-based hash in that crate is
both why `num_buckets` quantizes by factors of 2 and why
`SUPPORTED_BUCKET_SIZES` hard-caps `bucket_size` at 4. `docs/HANDOFF.md`'s
upstream-candidates bullet now points here.
### ADR-0031 — `for_accounts`'s target load is `min(0.75, 0.85 × segmented_cuckoo::MAX_LOAD_FACTOR)`, not a flat 0.75 **[RETUNED by ADR-0034 — the constants are now `min(0.90, 0.95 × MAX_LOAD_FACTOR)`; the rule's shape, its exact-integer arithmetic, and its motivating regression are unchanged]**

**Chosen:** `Geometry::for_accounts` now sizes each `(arity, bucket_size)`
against `target = min(GLOBAL_TARGET, SAFETY_MARGIN × MAX_LOAD_FACTOR[arity-2]
[bucket_size-1])`, with `GLOBAL_TARGET = 0.75` (unchanged) and `SAFETY_MARGIN =
0.85`, reading the ceiling from the real `segmented_cuckoo::MAX_LOAD_FACTOR`
(now a normal dependency of `risepir-proto`) rather than a copy of it, so the
rule cannot drift from the primitive it sizes. The search stays exact `u128`
arithmetic end to end — the published `f64` ceilings are converted to exact
integer hundredths once, and both candidate targets are compared by
cross-multiplication, never as floats.

**Rejected:** upstream's own `target_load_factor` un-margined (`0.91`–`0.95`,
what `CuckooKVStore::from_num_items` sizes to directly) — it is calibrated for
a fill-once benchmark, and this store mutates continuously: inserts land
inside a ~12 s block budget while holding the write lock `/answer` also
needs, cuckoo eviction chains lengthen sharply as load approaches the
ceiling, and the store cannot grow in place once built
(`RisePirServer::full_rebuild` only ever re-derives hints for the *existing*
geometry — see that method's docs). A `TableFull` mid-block is therefore a
full re-bootstrap outage — ~33 min of CPU at the deployed scale, plus the
catch-up replay — not a slowdown, so the flat 0.75 headroom stays as an
outer bound regardless of what any one configuration could theoretically
reach. Also rejected: rejecting `bucket_size` outside `1..=4` outright (no
`MAX_LOAD_FACTOR` entry exists there) — a sweep tool on another branch
deliberately sizes `bucket_size` 5..16 for arithmetic-only exploration, so
`for_accounts` falls back to the flat 0.75 for those instead of refusing
them.

**Why:** every configuration was being sized against one flat 0.75 with no
regard for arity or bucket_size, and `segmented_cuckoo`'s own achievable load
is not flat — `MAX_LOAD_FACTOR[arity-2][bucket_size-1]` ranges from `0.48`
(`arity=2, bucket_size=1`) to `0.95` (`arity=4, bucket_size=3` or `4`). At the
low end, `0.75` sits *above* the achievable ceiling, not below it: measured
directly, `Geometry::for_accounts(1_500_000, 2, 1, …)` sized to 2,097,152
buckets (load 0.7153), and a real `Segmented2aryCuckooKVStore` built at that
geometry hit `table is full` after only 1,051,458 of 1,500,000 inserts
(70.1%) — `for_accounts` had returned a geometry the store could not actually
be filled to, with no error and no warning. Upstream already publishes
exactly the table this needed (`segmented_cuckoo::MAX_LOAD_FACTOR`) and a
`from_num_items` constructor that sizes from it; this repo used neither, and
had been sizing a strictly worse, uniform stand-in for the same idea.

At margin 0.85, the per-configuration term binds on exactly three
configurations — `(2,1)` → `0.408`, `(2,2)` → `0.7055`, `(3,1)` → `0.7225` —
and every other `(arity, bucket_size)` in `2..=4 × 1..=4` still resolves to
*exactly* `0.75`, asserted in tests rather than trusted. None of the three is
used anywhere in this repo — every deployed and benched configuration is
`(arity=3, bucket_size=4)` — so this is a no-behavior-change everywhere this
repo actually runs, and a correctness fix everywhere else.

Deflating but honest: at the deployed complete set (200,503,969 accounts,
`arity=3, bucket_size=4`) this changes **nothing** — `num_buckets` stays
100,663,296, load 0.4980, bit-identical to before. `num_buckets` is so
coarsely quantized (a power of two per segment) at this scale that raising
the target all the way from 0.75 to `(3,4)`'s own ceiling of 0.94 still lands
on the same 100,663,296 — the deployed load would need to very nearly double
before the quantization step even notices a higher target. So this is a
correctness fix for the edges of the `(arity, bucket_size)` space and for
account counts that quantize differently, not a space win for the set
actually running today.

### ADR-0032 — Browser pre-flight: measure the real cost per deployment, advise rather than block **[NEW]**

**Chosen:** before `boot()` calls `connect()`, `app.js` issues a `HEAD
/setup` and reads `Content-Length` — this deployment's exact hint size,
paid for with headers only, never guessed — and estimates the peak
resident cost at 2x that figure (hint plus the publicly-seeded matrix `A`,
which the client expands locally to very nearly the hint's own size;
docs/numbers.md §4c measures that ratio at ~2.00–2.03x across every
deployment scale in its table, e.g. the live complete mainnet set: 830.73
MB hint, 1.66 GB resident). It compares the estimate against half of
whatever `navigator.deviceMemory` reports (`USABLE_MEMORY_FRACTION =
0.5`, `web/pir.js`) and, only when the estimate clearly exceeds that
budget, swaps the "01 One-time setup" panel for an explanation — the
download size, the estimated resident cost, what the device reported, and
a pointer at the CLI client (`risepir-rpc client --pir-url …`, which puts
the identical rewind client outside the browser without changing the
"address never leaves the machine" guarantee) — plus an explicit "Download
anyway" that proceeds regardless. Where `deviceMemory` is unavailable
(Safari, Firefox — it is a Chromium/Edge-only API), the pre-flight never
refuses; at most it shows the same panel, softened, when a coarse-pointer
or small-viewport signal suggests a phone or tablet *and* the estimate is
large, and even then nothing is blocked, only flagged.

**Rejected:** (a) hard-blocking on a `navigator.userAgent` sniff — a string
match is trivially wrong in both directions (a spoofed UA, a legitimate
desktop with an unusual UA, a phone with generous RAM) and gives the
person being turned away no real numbers, where `deviceMemory` and a
measured hint size are actual quantities the page can show; (b)
hardcoding the 831 MB figure — the hint size is a property of *this*
deployment (`mock` ships ~1.77 MB, `--partial-capacity 1000000` ships ~49
MB, the complete mainnet set ships 830.73 MB), and a constant threshold
would either fire on every demo or silently stop protecting anyone once
the account count grows past whatever got typed in; (c) doing nothing —
the status quo is not "unavailable at the complete set", it is `boot()`
calling `connect()` unconditionally, downloading hundreds of megabytes on
a device that cannot expand them, and dying mid-expansion with no
explanation at all, which is exactly the silently-wrong-outcome shape
this project's binding rules exist to close off (CLAUDE.md: "when in
doubt, fail loudly" — here, failing loudly means saying so *before*
spending the download, not after).

**Why advise instead of refuse:** a false refusal on a device that could
have handled the download is worse than the status quo it replaces — the
CLI client already runs this deployment comfortably, so a wrongly-turned-away
browser visitor is worse off than one simply allowed to try and, rarely,
fail. `deviceMemory` itself is Chromium/Edge-only, so treating its absence
as grounds to refuse would mean refusing by browser identity, not by any
measured property of the device — the same UA-sniffing failure mode
rejected above, reached from the other direction. `USABLE_MEMORY_FRACTION`
is chosen with this in mind: Chrome/Edge cap `deviceMemory` at 8 regardless
of real installed RAM, and 8 * 0.5 = 4 GB still clears the complete set's
1.66 GB estimate with room to spare, so the fraction itself is never the
reason a capable desktop is turned away. The pre-flight therefore only
ever refuses against a real number that clearly does not fit, and even
then "refuse" is one click from proceeding.

**Scope: pre-flight only.** `web/pir.js`'s `connect`/`PirSession` methods,
the four-step lookup, and every never-a-wrong-answer path (`UNTRACKED`,
`DECODE_FAILED`, the strict-partial rule) are untouched — this decision
runs *before* any protocol call, never inside one. A `warn`/`refuse`
verdict changes what the page shows; it never changes what it answers.

**Where the decision lives.** `assessCapacity` is a pure function — no
DOM, no `navigator`, no `fetch` — precisely so `web/test/e2e.mjs` can call
it directly under plain Node. It would ordinarily be its own file
(`web/capacity.js`, mirroring the existing app.js/pir.js split), and a
small pure decision like this is exactly what that separation is for —
but every file the browser can fetch has to be named in
`crates/risepir-http/src/web.rs`'s fixed asset `MANIFEST`, a deliberately
closed list with no directory-serving fallback to ride a new file in on
(ADR-0019: "no request-path-to-filesystem-path translation, ever"). This
work's brief rules out touching any Rust crate to add one more route, so
`assessCapacity` is hosted in `web/pir.js` instead: already served,
already free of DOM/navigator/fetch, already imported by both `app.js`
and the test file. The decision itself did not change; only which
already-served file it lives in did.

**A no-op on `mock` by construction, not by a special case.** The gate
compares an estimated *byte count* against a budget; it has no notion of
"mock". `mock`'s ~1.77 MB hint estimates to ~3.5 MB resident, which clears
essentially any device's budget (even a 2 GB phone's 1 GB, at
`USABLE_MEMORY_FRACTION`) — so `web/test/browser.mjs`, which only ever
runs against `mock`, exercises the same `boot()` path it always has, with
one cheap `HEAD` round trip ahead of it.

**[REVISED — the multiple is the *init peak*, 3x, not steady state's 2x; and
Save-Data now counts.]** The 2x above was calibrated against §4c's
steady-state `A`+hint figure — but the number that kills a tab is the
*init peak*, and in wasm (whose linear memory never shrinks) the peak is
also the tab's floor forever after. The real sequence peaked near **4x**
the hint: encoded bundle in the input buffer, decoded bundle beside it,
then the client's own hint copy plus the expanded `A` — all
simultaneously live. Concretely: a phone reporting `deviceMemory` 4
(which real 4–8 GB phones do — the API caps at 8 and rounds down) has a
2.0 GB budget, cleared the 1.66 GB estimate, downloaded 830.73 MB on
mobile data, and then had its renderer killed at the real ~3.3 GB peak —
the exact pre-flight failure this ADR exists to prevent, on the most
common phone profile. Two init-sequence fixes cut the true peak first
(`risepir_init` now frees the encoded input buffer between decode and
build; `RisePirClient::from_setup` consumes decoded hints per segment),
landing it near 2.4x, and `ESTIMATED_PEAK_MULTIPLE` is now **3** — that
worst phase rounded up for allocator fragmentation — with its derivation
written next to the constant and pinned by `web/test/e2e.mjs` (estimate
strictly above steady-state resident, at or below the pre-fix 4x, and
`deviceMemory=4` at the complete set now REFUSEs). Separately,
`navigator.connection.saveData === true` — the user's own stated
preference to spend less data — now downgrades an otherwise-`ok` verdict
to the softened panel on any deployment over the coarse-signal threshold
(never to a refusal, and never on demo-scale deployments): memory can be
plentiful and 830 MB still unwanted. And the REFUSE path finally has a
real-browser gate: `web/test/browser.mjs` rigs `deviceMemory` and the
`HEAD /setup` probe inside the page (CDP-injected), then asserts the
gate renders, **no `GET /setup` fires before consent**, and "Download
anyway" boots end-to-end with exactly one `GET /setup` after — closing
the "designed no-op on mock, so nothing ever executed it" blind spot.

### ADR-0033 — Every delta and answer is gated on a hint-lineage epoch; mode rides the setup response **[NEW]**

**Chosen:** derive a 16-hex **lineage epoch** from the setup bundle's
per-segment LWE seeds and reshape dimensions
(`risepir_http::wire::lineage_epoch`, first 8 bytes of keccak256 — computed
identically by the server at `NodeState::new` and by every client from the
bundle it decoded). `GET /sync` and `POST /answer` require the client to echo
it (`?epoch=`) and answer **409** on a missing or mismatched value;
`GET /delta/{block}` requires it in the URL and answers **404** otherwise
(that endpoint is `Cache-Control: immutable`, so its identity has to live in
the URL — `(epoch, block)` never collides across lineages the way bare
`block` does). `GET /setup`'s validator becomes `"setup-<epoch>-<block>"`,
and the response carries `x-risepir-epoch` plus `x-risepir-mode`, so a
client takes the completeness flag and the bundle from **one** response;
`GET /head` carries `x-risepir-epoch` as a cheap change signal. The CLI
(`PrivateEth`) treats an `/answer` 409 exactly like a stalled sync — one
re-bootstrap, then an honest error (ADR-0029); the browser maps any 409 to
`StaleSetupError` ("reload the page").

**Rejected:** a per-process random nonce persisted in the state file (a new
`RPST` field for something the persisted seeds already encode); an epoch
inside the wire bundle body (a format break for every existing client, where
headers and query params are purely additive); trusting the delta-ring
window alone (below); and grandfathering in epoch-less requests (a
"compatibility" hole that would never close — the deployed clients all ship
from this repo, and an old browser tab heals itself with one reload).

**Why the ring window is not enough.** ADR-0019 deferred client-side hint
caching on the argument that "a re-bootstrapped server starts an empty ring,
so a stale-lineage hint gets a 409 rather than a wrong answer". That is true
at the moment of restart and false shortly after: the new process replays
from its snapshot/state toward the head, and once its ring has grown back
over the old client's pinned block `P` (`floor ≤ P ≤ head`, a window that
lasts for the entire time the replay head is within 600 blocks of `P` —
tens of minutes at complete-set replay speed), `GET /sync?from=P&to=head`
is served normally. The layouts of two bootstraps genuinely differ —
`segmented_cuckoo` picks start positions, slots, and eviction victims via
`rand::rng()` (nondeterministic per process), and `server_setup` samples
fresh LWE seeds — so those deltas are meaningless against the old client's
hint: cells shift, the fingerprint scan misses, `Lookup::NotFound` comes
back, and a **complete**-mode client maps that to `0x0`. A silently wrong
balance, reachable by an open browser tab across an operator
re-bootstrap. The same coincidence-of-heights hole existed in ADR-0028's
block-only `ETag` (a `304` blessing another lineage's cached bundle) and in
`POST /answer` (a response decoded against the wrong hint when
`pending_head` happens to equal the answering head). One token closes all
three.

**Why the LWE seeds are the right token.** They are already: random per
bootstrap (`server_setup` samples fresh seeds; there is no injection path —
`docs/verification.md`), persisted in the state file (so a restart from
state — the *same* lineage, whose deltas genuinely are compatible — keeps
its epoch), stable across `full_rebuild` (which re-derives hints for the
same lineage), and present in the wire bundle (clients re-expand `A` from
them). Nothing new is minted, persisted, or trusted: the epoch is a pure
function both sides compute from bytes they already hold, and the reshape
dimensions are folded in so any future geometry re-derivation without
re-seeding still changes it.

**Compatibility.** Purely additive on the wire (headers + query params), no
state-file or bundle-format change; the deployed VM's state file loads
unchanged. On the first redeploy, clients from before this ADR (open browser
tabs; older CLI builds) get one 409 — the browser shows the existing
"reload the page" guidance, the CLI re-bootstraps once and then reports
honestly. That one-time interruption is the entire migration cost, and it
is honest-by-construction: those clients *cannot prove* their lineage, so
refusing them is the correct posture, not a courtesy outage.

**What this unblocks.** Client-side persistent hint caching (ADR-0019's
deferral; `docs/HANDOFF.md`'s top open item) is now sound unconditionally:
a cached bundle revalidates against a lineage-qualified validator, and even
a stale cache that skipped revalidation is caught at its first `/sync` or
`/answer`. Pinned by `crates/risepir-http/tests/epoch.rs` (notably:
a ring-covered range requested with the other lineage's epoch is refused;
a block-only validator never revalidates) and
`crates/risepir-rpc/tests/rebootstrap.rs` (the 409 → re-bootstrap → correct
answer path). **[REVISED by ADR-0038]** That client-side cache is now
built — keyed on exactly the epoch this ADR derives, per the argument
above.

### ADR-0034 — Deploy `(arity 2, bucket_size 4)` at target `min(0.90, 0.95 × MAX_LOAD_FACTOR)`: the top fillable rung, and the cheapest hint on it **[NEW — supersedes ADR-0030's `(3,3)` recommendation; retunes ADR-0031's constants]**

**Chosen:** move the mainnet and demo geometry from `(arity 3, bucket_size 4)` to
**`(arity 2, bucket_size 4)`**, and retune `Geometry::for_accounts`'s target from
`min(0.75, 0.85 × MAX_LOAD_FACTOR)` to **`min(0.90, 0.95 × MAX_LOAD_FACTOR)`**. At
the live complete set (200,503,969 accounts) this lands **load 0.7469**, a
**23.62 GB** server DB, a **553.82 MB** total hint and **1.11 GB** client resident
memory — against today's 0.4980 / 35.43 GB / 830.73 MB / 1.66 GB. Every headline
number improves by a third at once. Also add an **explicit arity check on the
state-file load path**, because this change makes the running deployment's state
file un-loadable by design and that must fail by name, not by luck.

**Rejected:**
- **Staying at `(3,4)`.** It runs at load 0.4980 — 53% of what the structure holds —
  and pays 35.43 GB and an 830.73 MB browser first load for headroom this deployment
  does not need (§3).
- **ADR-0030's `(3,3)`** (26.58 GB, load 0.6639, a one-line change). Strictly
  dominated once the arity change is on the table: `(2,4)` is 2.96 GB smaller,
  166 MB cheaper on the hint, and runs hotter. `(3,3)` remains the right answer for
  anyone unwilling to touch arity.
- **`(4,4)`** — same rung, same 23.62 GB, same 0.7469, `MAX_LOAD_FACTOR` 0.95 rather
  than 0.91, but a **784.50 MB** hint. It buys cuckoo robustness this workload's
  insert rate says it does not need, and charges 231 MB of browser download for it.
- **Any configuration with `MAX_LOAD_FACTOR < 0.90`** — `(2,1)` 0.48, `(2,2)` 0.83,
  `(2,3)` 0.89, `(3,1)` 0.85. A deployment whose point is that the structure runs hot
  has no business on a rung that cannot.

**1. The rung menu is the whole problem — the target load is not a size dial.**

`num_buckets` is `2^t` (arity 2/4) or `3·2^t` (arity 3), so
`slots = num_buckets × bucket_size` can only take the values **`{2^t, 3·2^t, 9·2^t}`**.
At 200,503,969 accounts that menu is:

| slots | load | server DB | reachable by |
|---:|---:|---:|---|
| `3·2²⁶` = 201,326,592 | 0.9959 | 17.72 GB | **unfillable** — above every published ceiling (max 0.95) |
| `2²⁸` = 268,435,456 | **0.7469** | **23.62 GB** | `(2,4)`, `(4,1)`, `(4,2)`, `(4,4)` |
| `9·2²⁵` = 301,989,888 | 0.6639 | 26.58 GB | `(3,3)` only |
| `3·2²⁷` = 402,653,184 | 0.4980 | 35.43 GB | `(3,4)` ← today, `(2,3)`, `(3,1)`, `(3,2)`, `(4,3)` |

There is nothing between 0.7469 and 0.9959, so **0.7469 is the highest load any
buildable configuration reaches at this account count** — a consequence of
`segmented-cuckoo`'s masking-based hash, not of any load-factor analysis. Raising the
sizing target alone therefore changes almost nothing: swept across all twelve
buildable `(arity, bucket_size)` at the live count, moving the target from
`min(0.75, 0.85×MLF)` to `min(0.90, 0.95×MLF)` changes the chosen geometry of
**exactly one** — `(2,2)`, from 268,435,456 to 134,217,728 buckets — and of no
candidate considered here.

Note also that **no arity-3 configuration reaches the top rung**: arity 3's rungs are
`{3·2^t, 9·2^t}`, whose best fillable load is `(3,3)`'s 0.6639. Wanting maximum load
*forces* the arity change. That is the one respect in which ADR-0030's "arity is not
the lever" needs qualifying: arity is not a lever on **database size at a fixed
load**, which is what that ADR measured and which still holds exactly. It *is* a
lever on **which loads are reachable at all**, because it selects the quantization
lattice. Both statements are true; ADR-0030 only needed the first.

**2. On that rung, arity 2 wins — `hint ∝ √arity` (ADR-0030's own law).**

All four members of the 268,435,456-slot rung have identical `server_db`. They do not
have identical hints:

| configuration | MLF | hint total | client resident | query / response |
|---|---:|---:|---:|---:|
| **`(2,4)`** | 0.91 | **553.82 MB** | **1.11 GB** | 435.07 / 434.37 KB |
| `(4,1)` | 0.91 | 784.05 MB | 1.57 GB | 614.62 / 614.94 KB |
| `(4,2)` | 0.94 | 783.60 MB | 1.57 GB | 614.98 / 614.59 KB |
| `(4,4)` | 0.95 | 784.50 MB | 1.57 GB | 614.27 / 615.30 KB |

`xtask::geometry::tests::sqrt_arity_hint_law` already pins the mechanism. Dropping to
two segments is what turns a 12 GB database saving into a **33% cut on the browser's
first download** as well — the constraint `CLAUDE.md` calls "the whole product
constraint" and ADR-0032 built a pre-flight around.

That cut changes a product verdict, not just a number. ADR-0032's pre-flight estimates
the browser's init peak at `3 × hint` and refuses when it exceeds half of
`navigator.deviceMemory`. The device class that pre-flight was written for — real
4–8 GB phones, which report `deviceMemory = 4`, budget 2.0 GB — was refused at
`(3,4)` (peak `3 × 830.73 MB` = 2.49 GB). At `(2,4)` the peak is `3 × 553.82 MB` =
**1.66 GB, inside the 2.0 GB budget**, so those devices are now admitted. The complete
set stops being desktop-only for them. `web/test/e2e.mjs` asserts both halves — the
refusal still fires at the historical `(3,4)` size, so ADR-0032's regression cannot be
retired by a geometry shrink, and the new admission is asserted rather than assumed.

**3. The load is safe here because this workload almost never inserts.**

Measured on the live deployment, bootstrap → first reload (`docs/deploy.md` §5.3):

| | block | accounts |
|---|---:|---:|
| snapshot ingested, setup done | 25,613,233 | 200,503,969 |
| state reloaded | 25,613,849 | 200,510,802 |
| **Δ over 616 blocks** | | **+6,833** |

**≈ 11.1 net new accounts/block**, ~79,850/day at 7,200 blocks/day. Mainnet's
balance-changing rate is ~300 accounts/block (the brief's figure; `docs/verification.md`
Correction 9 measures *Sepolia* at ~140/block and corroborates the shape, it does not
re-measure mainnet). Insertions are therefore **~3.7%** of the write load — ~7.4% even
if the true mainnet rate were Sepolia's ~140 — and the other ~93–96% are updates and
deletes, which `apply_change` routes to `store.update` / `store.delete`, neither of
which walks an eviction chain. Cuckoo insert cost — the thing a high load factor
actually makes expensive — is paid on roughly one mutation in twenty-seven.

This is one 616-block window (~2 h of chain time), not a long-run average, and it is
the only interval for which two exact account counts exist in the log. It is reported
as such. It settles the question it is used for — whether inserts or updates dominate
— by more than an order of magnitude either way.

**4. Why the target constants move too, and why that is not cosmetic.**

`(2,4)` is chosen correctly by the *old* 0.75 target as well. The constants must still
move, for a reason that only bites later: with a flat 0.75, capacity for this geometry
is `0.75 × 268,435,456 = 201,326,592` accounts — **822,623 above today's count, about
ten days of growth**. Past that, any future re-bootstrap silently sizes up to `2²⁹`
slots and **47.24 GB**, worse than the 35.43 GB it replaced. The 0.75 figure was never
a property of the structure; it was headroom policy, and this deployment has
explicitly traded headroom for density.

At `min(0.90, 0.95 × MLF)`, `(2,4)`'s target is `0.95 × 0.91 = 0.8645`, capacity is
232,062,451 accounts, and the runway becomes:

| threshold | accounts | runway at ~79,850/day |
|---|---:|---:|
| target 0.8645 (re-bootstrap due) | 232,062,451 | ~395 days |
| `MAX_LOAD_FACTOR` 0.91 (fill fails) | 244,276,265 | ~548 days |

The blast radius of the retune is the inverse of ADR-0031's: at `(0.90, 0.95)` **ten**
of twelve buildable configurations are bound by the per-configuration ceiling and only
`(4,3)` / `(4,4)` by the flat cap, where before it was three and nine. The
exact-integer arithmetic is unaffected — `95 × 91 = 8_645` and `95 × 95 = 9_025` land
on the existing `TARGET_DEN = 10_000` scale exactly, as `85 × …` did. ADR-0031's
motivating regression still holds: `(2,1)` sizes to `0.95 × 0.48 = 0.456` and fills.
The four pinned `(3,4)` bench/deploy `num_buckets` values (49,152 / 393,216 /
3,145,728 / 100,663,296) are **unchanged** by the retune — verified arithmetically
before the constants moved, so
`for_accounts_deployed_and_bench_num_buckets_unchanged` keeps its meaning rather than
being re-baselined to whatever the new code prints.

**5. What this costs: the demo quantizes worse, and the bench scales flatter it least.**

Arity 2 is not free everywhere. At the partial demo's account counts the `2^t` lattice
lands *badly* where `3·2^t` landed well: at `--partial-capacity 1000000` the geometry
goes 393,216 → 524,288 buckets, so the server DB grows **0.13 → 0.17 GB (+33%)** and
load drops 0.6358 → 0.4768, while the hint improves only slightly, 48.96 → 46.51 MB.
The same shape holds at 250 K / 500 K / 4 M. This is the identical quantization effect
that hands the complete set its win, running in the other direction; the demo is small
enough that paying it is the right trade, but it is a real cost and is recorded here
rather than discovered later.

The same effect dominates `docs/numbers.md` §1–§6, whose three bench scales
(100 K / 1 M / 9,437,184) are all counts where arity 2 quantizes poorly: at 9,437,184
accounts `(3,4)` takes 3,145,728 buckets (load 0.75, 251,658,240 cells) and `(2,4)`
takes 4,194,304 (load 0.5625, **1.33× more cells**). A same-machine control run
confirms the consequence — full rebuild 8.984 s at `(3,4)` against 12.797 s at
`(2,4)`, i.e. `(2,4)` measures 1.42× slower *because it is holding a third more data
at that particular account count*, not because of the arity. **At the complete set the
relationship inverts**: `(2,4)` holds 1.50× *fewer* cells. §7 of that file carries the
control table so the committed §1–§6 cannot be read as "the geometry change made
everything slower". The one genuine arity effect visible in the control runs the other
way: per-block patch time is *lower* at `(2,4)` (5.2321 ms vs 6.8111 ms at the top
scale), because there are two segments to patch instead of three.

**6. The state file does not survive this, and that must fail loudly.**

`state.rs`'s load path reconstructs the store with a **compile-time concrete type** and
performed no arity validation of its own: the format (`RPST2`) carries `CuckooParams`,
and nothing in this repo compared `params.arity()` against the scheme the binary was
built with. After this change the live 36 GB state file — written by a 3-ary binary,
`num_buckets` 100,663,296 — is loaded by a 2-ary one.

The mismatch was *already* caught, and caught by name: at the pinned IKPIR rev
(`0f3b99b`; the check was re-verified there when the pin moved off `3d60fa7`,
which is precisely the "repointing that rev could change it" risk reason 1
below names), `CuckooKVStore::<Segmented2aryScheme>::from_cells` checks
`params.scheme_kind` before anything else and returns
`InvalidParams("scheme_kind mismatch: expected Segmented2ary")`. This ADR adds an
explicit check anyway, for three reasons that the upstream one does not cover:

1. **It is not ours.** It lives in a pinned git dependency. Repointing that rev, or an
   upstream refactor of `from_cells`, would remove this repo's only defence against a
   geometry-lineage mismatch, and nothing here would notice.
2. **It reports the wrong class of failure.** It surfaces as
   `StateError::Corrupt("store reconstruction: …")`, and the operator instruction that
   goes with `Corrupt` is "restore from backup or re-bootstrap". The file is not
   corrupt. It is intact and of the previous lineage, and restoring an older backup of
   the same lineage makes things worse, not better.
3. **It fires too late.** It runs during store reconstruction — after `parse_raw` has
   already read and allocated the entire cells array, ~36 GB and minutes of I/O at the
   complete set.

The check therefore sits in `parse_raw`, immediately after the setup header decodes and
before the cells section is read at all, and its message names the cause (a previous
geometry lineage), the fix (move the `--state` file aside and re-bootstrap), and what
*not* to do (restore from backup). The repo's first binding rule — never return a wrong
answer — does not permit relying on a dependency's shape check to stand in for a
geometry-lineage check.

**Operationally this means the change is a re-bootstrap, not a restart.** The running
deployment keeps serving `(3,4)` until the operator moves `~/risepir-state.bin` aside
and re-runs `~/bootstrap-complete.sh` (~33 min at the complete set). Between merge and
that re-bootstrap the code and the live server disagree **by design**; `docs/deploy.md`
§5.3 records which is which, and a plain restart now fails the arity check by name
rather than starting up wrong.

**Measured vs. computed.** The account-growth figures are measured, from the live log,
over the single 616-block window named in §3. The ~300 mutations/block is the brief's
mainnet figure, not re-measured here (see §3). The rebuild/patch/latency figures in §5
are measured, today, on this laptop, both geometries back to back in one session —
absolute times on this machine are ~1.5× slower than the 2026-07-22 run
`docs/numbers.md` §1–§6 previously published, which is why the control was run at all.
Every geometry figure — loads, database sizes, hints, capacities, runways — is exact
closed-form arithmetic from `risepir_proto::geometry`, reproducible with
`cargo run -p xtask --release -- geometry`. `(2,4)` has been demonstrated to fill for
real by `--fill-check`, including at load 0.75 — the deployed operating point — at
reduced scale. No fill has been run at 200 M; that needs the production box.

**Follow-ups.** (a) Arity and `bucket_size` are still compile-time constants behind a
concrete store type; making them runtime flags needs dispatch over the scheme type and
is deliberately not attempted here. (b) The genuinely high-load demo this deployment
wants is `bucket_size = 7` — `(2,7)` at `2²⁵` buckets gives 234,881,024 slots, **load
0.8536** and a **20.67 GB** database — which needs
`segmented_cuckoo::SUPPORTED_BUCKET_SIZES` widened past 4 and a `MAX_LOAD_FACTOR` row
measured for it. That is now the highest-value upstream item in IKPIR for this project,
ahead of non-power-of-two segment counts. (c) `docs/numbers.md` §1–§6 should be
re-measured on a quiet machine, and §7's complete-set rebuild figure re-measured on the
box after the re-bootstrap; both are `(3,4)`-lineage or slow-machine numbers today and
are labelled as such.

### ADR-0035 — Every wait a client makes is bounded, and a stall costs the attempt, not the session **[NEW — completes ADR-0029's "not covered: the browser front end", for stalls]** **[AMENDED IN PART by ADR-0057 — the feed's `reqwest` client also gets a per-method total deadline and a response-size cap, reversing this ADR's rejection of a total deadline for the feed only; the browser watchdog, the 10 s connect and 60 s read-stall bounds, and the rest stand]**

**Chosen:** every request `web/pir.js` issues carries an `AbortSignal` from a
stall watchdog — 45 s of *no progress*, re-armed on every chunk received — and a
tripped watchdog surfaces as its own `TimeoutError` (a `PirError` subtype). The
page re-enables its query control in a `finally`, and a timeout renders a retry
that re-runs the *query*. The same two bounds go on the feed's `reqwest` client
(`crates/risepir-feed/src/rpc.rs`): 10 s connect, 60 s read-stall.
**Rejected:** a total per-request deadline (a complete-set `GET /setup` is
553.82 MB and legitimately runs for minutes — any deadline generous enough for
it is no bound at all for `/head`); leaning on the server's own 30 s
`REQUEST_TIMEOUT`, which bounds a *handler*, never a socket that died on the
client's side; and auto-re-bootstrapping the page on a stall the way ADR-0029
does for the CLI, which would charge 553.82 MB for a fault that costs nothing to
retry.

**Why — the browser half.** Reported 2026-07-28: a page left open ~30 minutes
showed `SERVER UNREACHABLE`, and the lookup then span forever without ever
returning or failing. Both halves of the obvious explanation were measured and
are false:

- *The server was fine.* Over 35 minutes against the live deployment: 414
  `GET /head` probes, 0 non-200, max 1.71 s; 344 `POST /answer` probes (valid
  epoch, garbage body — which still takes the state read lock at `node.rs`
  before it decodes, so it measures exactly what a real query waits for), 0
  non-400, max 1.35 s.
- *The 30 minutes was a coincidence, and a good one.* It matches the autosave
  interval exactly, and the reporter's client had last synced at a block the
  server began a 24.18 GB save at. So the save was the prime suspect — and it
  is exonerated: across the 04:10:46 → 04:12:55 UTC save (128.6 s), 25 `/head`
  and 25 `/answer` probes inside the window all answered in 0.7–0.9 s. That is
  ADR-0025's "readers keep flowing for the whole save" confirmed in production
  for the first time, on the real 24 GB write.
- *Staleness alone does not do it.* Driving the same `web/pir.js` and the
  deployed `client.wasm` against the live server: connect, query OK in 5.9 s,
  idle 34 min (160 `/head` polls, 0 failures), query OK in 7.4 s, query again
  OK in 3.7 s — at 237,996 pending delta cells.

What was actually broken was structural, and had nothing to do with elapsed
time. Every request was a bare `fetch()` with no signal, so a socket that
accepts and then goes silent — a laptop sleep, a Wi-Fi change, a network switch,
none of which produce an error — hung forever. `web/app.js` disabled the lookup
button *before* the await and re-enabled it only on paths that require the
promise to **settle**, so one such request disabled the query UI for the life of
the page. The spinner kept turning throughout, because CSS animation runs on the
compositor thread, not the one that is stuck: the page looked busy while being
permanently dead. The "30 minutes" in the report is how long the tab sat before
its first network event after a sleep, not a threshold anywhere in this system.

**Why — the server half, which is the same bug with a worse blast radius.**
`RpcClient` built its `reqwest` client with no timeouts at all, and its own doc
comment explains that it needs none because "the follow loop's own cadence is
the retry: re-asking for the same finalized block is idempotent". That is only
true of a call that *returns*. A half-open socket to the feed — ordinary
behaviour for a keyless public endpoint behind a load balancer — left
`finalized()` or `block_update()` awaiting forever and the follow loop with it.
No `Err`, so no retry; no `critical`, so no halt; no log line at all. The server
would go on answering `/setup` and `/answer` from a frozen head, and the only
outward sign would have been the front end's own "stalled at block N" fifteen
minutes later. The bound turns a silent freeze into an ordinary retry.

**Why these numbers.** Both bounds cap *silence*, never total duration, for the
same reason the Rust PIR client already did (`READ_STALL_TIMEOUT`,
`crates/risepir-http/src/client.rs` — which has had exactly this since it
shipped; the browser and the feed were the two outliers). 45 s in the browser
sits deliberately *above* the server's own 30 s handler bound, so a genuinely
slow answer is reported as the server's honest `408` rather than pre-empted by a
client-side guess. 60 s on the feed, above both, because those are heavy archive
calls (`trace_block`) against a public endpoint — and a false timeout there is
free, since the loop re-asks for the same finalized block.

That leaves one asymmetry, noted rather than quietly fixed: the Rust PIR client
sits at exactly the server's 30 s, so a handler that runs right up to its bound
is a race between the client's stall abort and the server's own `408`. Both
outcomes are loud errors and neither can produce a wrong answer, so this is not
worth a behaviour change to a client that has been in service unmodified — but
it is the reason the two numbers differ, and if that client is ever retuned, 45 s
is the value that makes the server's `408` always win.

**A retry leaks nothing.** Retrying issues a second LWE query for the same
address under a fresh secret. Semantic security makes it indistinguishable from
a query for any other address — which the e2e gate already pins directly
(repeated queries for one address send different ciphertext, at constant size).
The alternative the page used to offer for every failure, "reload and
re-download the hint", is strictly worse on every axis including this one.

**What is pinned, and what is not.** `web/test/e2e.mjs` §8 drives a stalled
socket (a `fetch` stub that settles only via its own `AbortSignal`, which is
what a real dead connection looks like) and asserts the lookup rejects as a
`TimeoutError` within the budget, that the session still answers afterwards, and
that recovering never re-fetched the hint. It is falsifiable and was falsified:
removing the signal makes those checks fail with "still pending after 10x the
budget" rather than passing vacuously. Neither Rust client's timeouts are
unit-tested — a hanging-socket test costs as long as the bound it verifies —
which matches the precedent `client.rs` set. The button's `finally` is
structural rather than tested.

**Still deliberate, and unchanged.** A client more than 600 blocks (~2 h) behind
has genuinely aged out of the delta ring: `/sync` answers `409`, and the page
still says to reload, because there a fresh hint really is the only sound
recovery. ADR-0029's "not covered: the browser front end" is now covered for
stalls; the aged-out case remains a reload by design.

### ADR-0036 — Bound reconcile's request storm during catch-up; defer by lag, backfill from a reservoir **[NEW — extends ADR-0027]** **[AMENDED IN PART by ADR-0059 — §1: the budget is now twice the number of *picked* samples (`samples`, plus one withdrawal recipient on a complete set), and `sample_reference` walks a uniformly drawn list instead of the first addresses in sorted order; the budget mechanism, deferral, reservoir and drain are unchanged]**

**Chosen:** five changes to `reconcile` (`crates/risepir-rpc/src/mainnet.rs`):

1. **A per-checkpoint attempt budget**, `samples.saturating_mul(2)` (16 at
   the default `samples = 8`): the sampling loop (`sample_reference`) now
   stops at `checked >= samples` **or** `attempts >= budget`, whichever
   comes first. A checkpoint where every fetch fails now costs at most 16
   requests, not a walk of the whole ~300-address candidate list.
2. **A distinguishable depth-refusal error.** `risepir-feed`'s `FeedError`
   gets a new variant, `DepthRefused` (`Rpc`'s existing fields untouched —
   see **Rejected**). `RpcClient::call` classifies into it from an HTTP
   `403`, or a JSON-RPC error code `-32602`/`-32000` whose message
   contains (case-insensitively) `archive`, `missing trie node`, `state is
   not available`, `state unavailable`, or `pruned`.
   `FeedError::is_depth_refusal()` exposes the answer. Documented as a
   heuristic over third-party error text — see **Why** for the safety
   argument that makes that acceptable.
3. **Defer instead of attempting.** The follow loop already computes
   `finalized` and the block it is applying, so `lag = finalized -
   applied` is free — no new trust dependency. `RECENT_DEPTH_BLOCKS = 64`:
   when `lag` exceeds it, `reconcile` attempts **no fetch at all**.
   `classify_checkpoint` (now taking `lag` as a third argument, checked
   first) returns a new `CheckpointOutcome::Deferred { lag }`, with its
   own log line naming the lag.
4. **A bounded backfill reservoir** (`DeferredReservoir`). Every blind
   (dark or deferred) checkpoint's candidates are queued into a capped
   (`DEFERRED_RESERVOIR_CAP = 256`), deduplicating FIFO. Every checkpoint
   that is *not itself deferred* additionally drains up to
   `RESERVOIR_DRAIN_PER_CHECKPOINT = 2` of the oldest entries, verified at
   *that* checkpoint's own block — a store-vs-provider comparison is valid
   at whatever height it actually runs, independent of which block first
   made the address a candidate. A mismatch found this way halts through
   the same shared path (`compare_one`) as a normal candidate's, naming
   that it came from the reservoir. A drain fetch failure requeues the
   address at the back rather than dropping it.
5. **Truncated per-sample logging** (`FailureLogger`): the first
   `VERBATIM_CAP = 2` fetch failures per checkpoint print verbatim, then
   one trailing `... and {m} more fetch failure(s) this checkpoint` line.
   The dark/deferred/escalation summary lines are untouched.

`GET /healthz` gains three fields on `NodeState`/`ReconcileHealth`:
`reconcile_deferred_total`, `reconcile_reservoir_checks_total`,
`reconcile_reservoir_len` — appended strictly after `reconcile_halted`.

Net effect on the incident that motivated this: ~300 requests and up to
~300 log lines per checkpoint during a catch-up become ≤16 requests and
≤3 log lines, **plus** a reservoir that gives the addresses a pure
"stop trying" policy would have let slip through unverified forever a
second chance once the provider is reachable again.

**Preserved from ADR-0027 — explicitly, since this ADR extends it rather
than replaces it:**

- Only a value mismatch halts the follow loop. A deferred or dark
  checkpoint, however long the streak, never does — `ReconcileOutcome`
  still has exactly the same two cases (`Continued`/`Halted`) and the same
  meaning; `Halted` now also covers a mismatch found while draining the
  reservoir, through the identical code path.
- `CheckpointOutcome::Empty` still leaves `consecutive_dark` untouched:
  `classify_checkpoint`'s new lag check runs *before* the empty check, so
  an empty, non-deferred, non-dark block is exactly as inert as it always
  was.
- `DARK_ESCALATION_THRESHOLD` (20) and its "re-fire every further 20, not
  once" cadence (`should_escalate`) are untouched — `Deferred` simply
  feeds the same `consecutive_dark` counter `Dark` always did, recorded
  through the same `record_reconcile_checkpoint`, logged through the same
  `maybe_escalate` (a straight extraction of ADR-0027's own escalation
  check, now shared instead of duplicated).
- `GET /healthz`'s first line is still byte-for-byte `ok <head-block>`;
  every ADR-0027 field keeps its name, order, and meaning. The three new
  fields are appended strictly after `reconcile_halted` — nothing existing
  was reordered, renamed, or removed.

**Rejected:**

- **Reshaping `FeedError::Rpc` to carry a classification field**, instead
  of adding `DepthRefused`. Checked with `grep` first: every
  `FeedError::Rpc` construction site (the `call` error closure, the
  null-block case in `block_update_on`, `all_failed`'s multi-endpoint
  combiner) lives inside `risepir-feed::rpc` itself, and nothing outside
  that crate ever pattern-matches a `FeedError` variant — every consumer
  (`risepir-rpc` included) only ever calls `Display` on it. A new variant
  touches exactly one of those three sites: the one that actually has an
  HTTP status and a JSON-RPC error object to classify from. The other two
  are synthetic (a shape mismatch, a combined multi-endpoint summary) and
  cannot honestly carry the flag anyway. Additive won on measured churn,
  not just on principle.
- **Halting after a prolonged deferred streak.** The exact mistake
  ADR-0027 already rejected, reachable again through a new door: a large
  `lag` is a fact about the chain and this deployment's own catch-up
  progress, not about the independent provider's honesty. Halting on it
  would still convert a routine catch-up into a self-inflicted outage.
- **Dropping, rather than requeuing, a reservoir address whose drain fetch
  fails.** Would silently shrink the safety net back toward "skip it"
  every time the confirm provider has a bad moment — exactly what this
  ADR's title promises not to do.
- **A single global request budget instead of per-checkpoint.** Unneeded
  complexity: bounding each checkpoint independently already caps the
  worst case (budget × checkpoints/hour) at a small, fixed, easily-stated
  number, with no cross-checkpoint state to reason about.

**Why:** measured on the live box, 2026-07-28: during a catch-up replay,
`reconcile` walked its full candidate list every checkpoint because
`checked` only increments on success and every fetch failed — the
independent provider's keyless tier refuses archive-depth
`eth_getBalance` with `HTTP 403
{"code":-32602,"message":"Archive requests require a personal
token..."}` — producing 154,010 log lines and ~130,000 useless HTTP
requests over 432 checkpoints, none of it evidence of anything wrong with
this deployment (once caught up, every checkpoint succeeded again).
ADR-0027 already made that period *visible* (dark, escalating at 20); this
ADR makes it *cheap*, and gives the addresses it could not check during
that window a second chance instead of leaving them permanently
unverified.

**The safety argument for the Part 2 heuristic:** `looks_like_depth_refusal`
is a status check plus a substring match over another operator's free-text
error message, and it can misclassify. That is acceptable only because
nothing downstream treats its answer as anything but a scheduling/logging
hint: every consumer of `DepthRefused` still handles it as "this sample's
fetch failed", a checkpoint where every attempt fails is dark regardless of
*why* each attempt failed, and an actual value mismatch is only ever found
by comparing balances that *did* fetch successfully — `DepthRefused` never
appears on that path. Worth noting plainly: today `reconcile` does not
actually branch on `is_depth_refusal()` at all — deferral (§3) is keyed
purely on `lag`, decided *before* any fetch is attempted, so there is no
error yet to classify at that decision point. The classifier's practical
effect today is that a per-sample failure log line's own `Display` text
names the reason when it applies; `is_depth_refusal()` is exposed as a
building block for a future caller (e.g. a smarter feed/confirm fallback
choice) rather than wired into a behavior change in this change.

**What this does NOT fix:** the reservoir is a bounded
(`DEFERRED_RESERVOIR_CAP`-address) best-effort backfill, not a second
complete audit log — a catch-up that touches far more than 256 distinct
accounts before the next non-deferred checkpoint leaves the overflow
unverified by this mechanism specifically (an overflowed address touched
*again* later is still an ordinary candidate then). Deferral makes the
ingest path genuinely **unverified** during catch-up, in exactly the sense
ADR-0027 already documented for a dark streak — this ADR does not add
verification depth beyond the sampled-and-eventually-backfilled candidates
it already had; it only removes the wasted-request cost of failing to get
that same non-coverage honestly, and it is the reservoir that pays part of
that back. Full-coverage per-block reconciliation (`docs/roadmap.md`'s A3)
remains the actual next rung, unaddressed here.

### ADR-0037 — `--journal-restore` becomes the default; `--save-interval` widens with it **[NEW — flips ADR-0026's opt-in-behind-a-soak default now that the soak has held]**

**Chosen:** `--journal-restore` now defaults **on**. The flag itself stays
accepted — a no-op, since it is now the default — for scripts that already
pass it and for operators who want to say so explicitly; a new
`--no-journal-restore` is the off switch, restoring ADR-0026's original
report-only behavior (`journal intact: N records to block X`). Both are bare
flags, consuming no value, exactly like their predecessor. `--save-interval`'s
own default is now *coupled* to that setting: **21600 s (6 h)** when restore is
on, **1800 s (30 min, ADR-0025's original value)** when it is off — an explicit
`--save-interval` always wins over either default, in whichever order the two
flags are given. The startup summary and `--help` both print the resolved
value and say whether it was defaulted or explicit, so which of the two
defaults fired is never left to be inferred. A clean startup that finds a
usable journal now also prints its size against the base file's, once, e.g.:

```
risepir-rpc mainnet: journal: 11 record(s), 3942 bytes since the base save (base state file is 24176139523 bytes) — restoring costs the replay, not the rewrite
```

— and the "journal replayed" line now times *only* the replay loop
(`RestoredState::replay_elapsed`), not the base file's own read, so the number
it reports is not inflated by a cost this change does nothing to shrink. Both
`RestoreError` variants `load_with_journal_restore` can fail with now name
`--no-journal-restore` in their own `Display`, so the operator is told the
remedy by the error itself, not left to find it in a doc.

**Rejected:** *leaving the default off and just widening `--save-interval`
manually per deployment* — the whole point is that an operator has to
remember to do that correctly, twice, on every fresh box, and the live
complete-set deployment already proved that "remember to flip a flag later"
does not happen (`--journal-restore` had never once been switched on since
ADR-0026 shipped it). *Decoupling `--save-interval`'s default from
`--journal-restore` entirely* (e.g. defaulting it to 21600 unconditionally) —
would silently reintroduce the unbounded-replay exposure ADR-0025 exists to
bound, for anyone who explicitly opts back out with `--no-journal-restore`;
the two defaults must move together or the flag stops meaning what it says.
*Auto-falling-back to the base save on `RestoreError::ApplyFailure`* instead of
aborting — serving from a base the operator never chose, silently, the moment
replay looks suspect, is a worse failure mode than a loud abort: this repo's
whole posture is that erroring is fine and a silent surprise is not, and an
automatic fallback is still a silent surprise, just a smaller one.

**The problem, measured** (live deployment, 2026-07-28): the complete-set state
file is 24,176,139,523 B (24.18 GB); at the unconditional pre-ADR-0037 default
of 1800 s, the follow loop rewrites all of it roughly every 32 minutes, each
save costing 121–128.6 s at 188–200 MB/s (the exact range §5.4/§5.5 already
measured live: 123.4 s at 196 MB/s, 128.6 s at 188 MB/s). That is ~45 saves/day
≈ **1.1 TB written per day**, entirely to buy a bound on replay that the
journal has been capable of buying — at roughly 1/1000th the bytes — since
ADR-0026 shipped.

**What the soak evidence actually was, and why it now suffices.** ADR-0026
framed `--journal-restore` as deliberately opt-in: *"an operator opts in only
once the report-only scan has shown a healthy journal for a while"* — it did
not have the soak period yet when it was written. That period has now run, and
what it consists of is stated plainly rather than rounded up:

1. **The write path has been unconditionally live since ADR-0026 landed**, and
   the report-only scan it left running — `journal intact: N records to block
   X (--journal-restore to use)` — has come back clean on every restart of the
   live complete-set deployment since its 2026-07-27 re-bootstrap onto
   `(arity 2, bucket_size 4)`; it has never once reported corruption in
   production. That calendar window is short in absolute days, which is
   exactly why the next two points, not elapsed wall-clock time alone, are
   what actually carries this decision.
2. **The failure surface is now exhaustively pinned, not merely exercised.**
   14 unit tests (`journal.rs`) and, after this change, 11 integration tests
   (`tests/journal.rs`, up from 7 at ADR-0026's own writing) cover header
   corruption, base mismatch, torn tails, mid-file bit flips, height gaps,
   oversized lengths (both the absolute cap and the independent
   remaining-file-size bound), the digest-matches-but-block-doesn't
   cross-check, a row-straddling offset, and the apply-time bound violation —
   plus `fuzz/fuzz_targets/journal_scan.rs` against arbitrary bytes, run
   nightly. The specific new one this change adds,
   `recovery_drill_after_a_save_and_a_crash_restores_to_the_last_applied_block`,
   is the in-process rehearsal of exactly the live drill this PR's author runs
   next: save mid-run (not at empty genesis), apply more blocks into the
   journal alone, "crash" (drop down to nothing but the two files on disk),
   reload with restore on, and require the restored head to be the last
   *applied* block, byte-exact against a reference that never restarted at
   all.
3. **The failure mode this soak is standing in for is bounded by design, not
   by trust.** Every way a journal can be wrong degrades to one of exactly two
   shapes, both already true before this change and untouched by it: a
   pre-apply defect (bad checksum, decode error, height gap, torn tail)
   *stops at the last good record* and is never silently skipped past
   (`ScanStop::Invalid`); an apply-time defect (a record that passes every
   pre-apply check but would drive a cell out of bounds) refuses to serve at
   all (`RestoreError::ApplyFailure`) rather than guess which prefix is still
   good. Flipping the *default* changes how often this code path runs in
   production; it changes nothing about what happens when it is wrong. The
   worst case was, and remains, a loud abort — never a wrong balance served.

**Why this is safe even so — the real backstop is elsewhere and untouched.**
The independent-provider reconciliation loop (ADR-0027) is what actually
guards against a *wrong* answer reaching a caller, and it runs on its own
cadence (`--reconcile-every`, default every 30 blocks ≈ 6 minutes of chain
time) — entirely independent of `--save-interval` or `--journal-restore`. A
hypothetical replay divergence subtle enough to pass every structural and
apply-time check in this journal would still have to survive the very next
reconcile checkpoint to go undetected, and a mismatch there halts the follow
loop immediately (serving frozen at the last good block, CRITICAL logged).
Widening `--save-interval` to 6 h therefore does not widen the window in which
a wrong balance could be *served* — it only widens how much journal a restart
might have to replay, which the evidence above puts at seconds, not minutes,
per thousands of blocks.

**Not fixed by this change, stated plainly:** the graceful-shutdown save still
streams and checksums the entire cells array — still ~121–128.6 s at the
complete mainnet set's 24.18 GB, unchanged by anything here — and the base
state file itself still has to be read in full on *every* start, restore on or
off; the journal shortens what has to be *replayed* after an ungraceful kill,
it does not touch what has to be *read*. Both remain exactly the costs
ADR-0025's autosave and this ADR's `--save-interval` widening are bounding
around, not eliminating.

**Evidence.** All pre-existing coverage (ADR-0025's, ADR-0026's) is unchanged
and still passes. New for this change: parser tests for `--journal-restore`'s
new bare-flag default-on behavior, `--no-journal-restore` as its mirror, and
all four `(--journal-restore on/off) × (--save-interval explicit/defaulted)`
combinations, including that flag order does not affect the resolved value
(`crates/risepir-rpc/src/main.rs`); and the integration-level recovery drill
described above (`crates/risepir-rpc/tests/journal.rs`). `cargo clippy
--workspace --all-targets -- -D warnings`, `cargo test --workspace`, and
`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` all pass — see
this change's commit for the literal output.

### ADR-0038 — Persist the hint in IndexedDB, keyed by epoch, with server-side `Range`/`If-Range` resume **[NEW — builds ADR-0019's deferred hint caching, unblocked by ADR-0033]** **[AMENDED IN PART by ADR-0065 — the record format is now `schema: 2` with a SHA-256 per chunk, verified before every use; a damaged, old-format or rejected entry is evicted and re-downloaded; a `206` must continue the bytes held; a lookup that fails the noise-margin self-check evicts a cached or resumed hint. The key, the single retained epoch, the server's authority and the `Range`/`If-Range` design are unchanged]**

**Chosen:** the browser client persists the raw `GET /setup` bytes in
IndexedDB, in ~16 MiB chunks, keyed by the hint-lineage epoch
(`wire::lineage_epoch`, ADR-0033) — never the block a bundle happens to be
pinned at. `GET /head` now also carries `x-risepir-mode` (it already carried
`x-risepir-epoch`), so a fresh page load learns the live `(epoch, mode)` pair
for the price of one 8-byte body, cheap enough to pay before deciding whether
a cached entry even applies — far cheaper than a `/setup` request, which can
pay `NodeState::setup_bytes`'s cache-regeneration cost (~10 s CPU at the
complete set). `GET /setup` gained `Accept-Ranges: bytes` and single-range
`Range` support, gated on a matching `If-Range` (below), so a client can
resume an interrupted download — across a page reload *or* mid-session,
after a stall — by asking only for the bytes it does not already have.
`PirSession.load()` now tries, in order: a complete cache hit (no network at
all), a resumed partial download (`Range` from the last committed chunk
boundary), then a plain fresh download — falling back one step further at
the first sign of trouble in each. Every download, of any kind, writes
completed chunks to IndexedDB as it goes, and every `/sync`/`/answer` `409`
(`StaleSetupError`) evicts that epoch's cached entry immediately.

**Rejected:**
- **The Cache API** (`caches.put(request, response)`), the obvious first
  reach for "cache an HTTP response" in a browser. Caching a response whose
  body can run to 553.82 MB needs the platform to buffer the *whole* body
  somewhere before the entry commits — either `response.clone()`/
  `body.tee()` (an unbounded second in-flight copy racing the first) or
  reading the body fully into a `Blob` first. Either shape adds a second
  ~554 MB buffer at exactly the moment ADR-0032's capacity pre-flight is
  budgeting the wasm init peak (`ESTIMATED_PEAK_MULTIPLE`) against the
  device's memory — the number this project already fought hard to keep
  honest (ADR-0032's own regression: a 4 GB-phone estimate that quietly
  missed the true peak). A chunked IndexedDB store writes one ~16 MiB chunk
  at a time — bounded transient memory, no second whole-body buffer — and
  gets resume-across-*sessions* for free, as a side effect of being keyed by
  byte offset at all. Cache Storage also has no notion of resuming a
  half-written entry; IndexedDB's per-chunk records are naturally resumable.
- **Caching keyed by block**, matching `/setup`'s own pre-ADR-0033 `ETag`
  shape. Wrong for the same reason ADR-0033 folded the epoch into that
  `ETag`: `NodeState::setup_bytes` regenerates the cached bundle as the head
  advances (ADR-0028), so two regenerations under the *same* epoch are two
  *different* byte strings at two different block numbers, while a
  re-bootstrap can trivially collide on a block number some earlier lineage
  already used. A block-keyed cache would either evict correct entries
  constantly (treating every regeneration as a new bundle) or, worse, serve
  a stale block's bytes as if they were current. The epoch is stable across
  every regeneration of the *same* bootstrap and changes on every
  re-bootstrap — exactly the granularity a persistent cache needs.
- **A per-download total-duration deadline**, the same rejection ADR-0035
  made for the stall watchdog and for the same reason: a legitimate
  complete-set transfer runs for minutes, so any deadline generous enough
  for it is no bound on a truly dead connection. Resume reuses ADR-0035's
  existing silence-based watchdog rather than inventing a second timeout
  policy.
- **Grandfathering a cache entry across a mode disagreement.** Even though
  mode cannot change within one deployment's process lifetime (`complete` is
  fixed at `NodeState::new`), the live `x-risepir-mode` header is trusted
  over the cached record on principle, not merely by construction — matching
  ADR-0015/0017's "never guessed, never assumed" treatment of the
  completeness flag everywhere else in this codebase. A disagreement evicts
  and re-downloads; it is never resolved by trusting whichever side is
  more convenient.

**Why the epoch is the cache key, and why the server stays the authority.**
Every design question here reduces to the same one ADR-0033 already
answered for the *protocol*: a cached hint is only as trustworthy as the
check that revalidates it, and that check must live on the server, which is
the only party that knows whether a lineage is still bridgeable. This ADR
adds no new trust of its own — it reuses ADR-0033's epoch gate and ADR-0028's
`ETag` machinery for a second purpose (a client-held cache) rather than
inventing a parallel validity story:

- A **complete** cache hit still requires the *live* `x-risepir-mode` (read
  fresh off `GET /head`, never off the cached record) to agree with what was
  cached, and the bundle's own `risepir_epoch()` — derived from the decoded
  hint's LWE seeds, the same way it always has been — is asserted equal to
  the epoch the cache was keyed on as a **hard error, not a warning**, once
  `risepir_init` has run. A cache entry that decodes to a different epoch
  than its own key is corrupt, and ADR-0015/0017's discipline is that a
  corrupt or ambiguous state fails loudly rather than being silently
  patched over — so this evicts the entry and refuses to proceed on it,
  exactly like `risepir-server`'s `FingerprintAmbiguity` refuses a colliding
  store scan rather than guessing which candidate is right.
- A **partial** download's resume is gated on `If-Range` matching the
  server's *current* `ETag` for the reason below.
- Every `/sync`/`/answer` `409` evicts the current epoch's cache entry
  immediately (`PirSession#evictCacheOnStale`) — the same signal that already
  told a pre-cache client "your hint is stale, reload" now also clears the
  thing that would otherwise keep offering that same stale hint back on the
  next boot.

None of this is new trust surface: the operator the page already trusts
(ADR-0019's disclosed code-delivery trust) is the same operator whose
`/head`, `/setup`, and `409` responses this cache defers to. A dishonest
server could already serve a wrong hint before this ADR; it gains no new
way to do so by this cache existing, because the cache never overrides what
the live server says.

**Why `If-Range` is mandatory, not merely honoured.** This is stricter than
RFC 7233 permits — a bare `Range` with no `If-Range` is normally serviced
unconditionally — and that narrowing is deliberate. `NodeState::setup_bytes`
regenerates the cached bundle as the head advances (ADR-0028's eighth-window
rule), and two regenerations under the *same* epoch are two *different* byte
strings: the hint reflects every block patched in up to whichever block it
is pinned at, so byte offset 100 in yesterday's regeneration is not byte
offset 100 in today's. A `Range` request served against the wrong
regeneration would splice two unrelated bundles into a single corrupt hint
— bytes that decode to garbage, which a complete-mode client can surface as
a wrong `0x0`, precisely the failure class ADR-0033's epoch gate exists to
prevent one layer up (and the same hazard ADR-0028's own `ETag` had to fold
the epoch into, for `304`, before this). Requiring `If-Range` to name the
*exact* `ETag` — which already encodes both the epoch and the pinned block —
makes a stale-regeneration range request fail closed onto the ordinary full
`200` instead of a spliced `206`. Proven directly:
`crates/risepir-http/tests/setup_range.rs`'s
`a_stale_if_range_from_before_a_regeneration_never_unlocks_a_206` forces a
regeneration between two requests and asserts the second, stale `If-Range`
gets the full current body, never a `206`.

**What happens on quota refusal or any other cache failure.** Every
IndexedDB call in `web/pir.js` is wrapped so a rejection can never escape
into the boot path — `idbOpen`/`idbGetMeta`/`idbPutMeta`/`idbGetChunk`/
`idbPutChunk`/`idbClearAll`/`idbEvictEpoch` each catch internally and
degrade to `null`/`false`/a no-op, never a thrown exception. A
`QuotaExceededError` mid-write is treated exactly like a browser choosing to
evict a disposable cache under storage pressure: the chunk write simply
fails, downloading continues into the wasm buffer regardless (the hint
still boots this session; only the *next* boot loses the benefit), and no
further chunks are attempted once one write has failed. A missing or
short chunk, a chunk count that disagrees with the recorded total, or a byte
count that does not match `Content-Length` are all treated as "this cache
entry cannot be trusted" and fall through to an ordinary network path —
never a guess at the missing bytes. `indexedDB` being entirely undefined
(plain Node — `web/test/e2e.mjs` runs this file under exactly that — and
some locked-down browser contexts) is the same code path as every other
failure: every `idb*` helper's very first line is `if (!db) return
null/false`, so the whole cache collapses to a no-op with no special-casing
needed at any call site. At most one epoch's data is ever retained — writing
a new epoch's first chunk clears the whole store first — so a tab can never
accumulate an unbounded history of past bootstraps regardless of how many
re-bootstraps it lives through.

**What this does not fix.** The client's resident memory once the hint is
decoded and `A` is expanded is unchanged — **1.11 GB** at the deployed
complete-mainnet geometry (ADR-0034, `docs/numbers.md` §4c) — because that
cost comes from holding the *decoded* bundle plus the expanded matrix in
wasm linear memory, not from re-fetching bytes; a cache hit still pays the
full `risepir_init` decode-and-build sequence and its transient peak, which
is exactly why ADR-0032's capacity pre-flight still runs unconditionally
before every boot, cache hit or not (unchanged by this ADR — see `web/app.js`
and its own comment on the point). The **first-ever visit** to a given
epoch is unchanged too: nothing here shrinks the initial 553.82 MB transfer
itself, only what a *second* visit, a reload, or a resumed interruption
costs. And wasm linear memory never shrinks, so a cache hit does not lower
a tab's floor below what a fresh decode would have set it to — it only
removes the network wait beforehand.

**Measured (`mock`, this repo's own tiny demo deployment, 2026-07-28):** a
second page load — same browser profile, same origin, a `Page.navigate`
reload — booted from the IndexedDB cache in **1022 ms** wall clock
(navigation start to the query box becoming visible; `web/test/browser.mjs`)
with **zero** body-bearing `GET /setup` requests on the wire, against
**1.18 MB** of hint at mock's scale. The in-page boot timer (which starts
*after* the wasm module is already instantiated, so it excludes that fetch)
reported "Ready in 0.0 s". Both numbers are demo-scale, not complete-set
evidence — no state large enough to make a network transfer itself
observable was exercised here — but the wire count is the property that
actually matters and it is exact regardless of scale: a cache hit issues
`GET /head` and nothing else.

**Amended by ADR-0065 (#81): the cache record and its eviction rules.** The
record format is bumped to `schema: 2`: the `meta` record gains `schema`,
`chunkSize` and `chunkSha256` (one lowercase-hex SHA-256 per ~16 MiB chunk,
computed when the chunk is flushed), next to the existing `epoch`, `mode`,
`pinnedBlock`, `etag`, `totalBytes`, `bytesWritten`, `complete`, `updatedAt`.
The IndexedDB database version and the two stores are unchanged. The eviction
rules above ("a missing or short chunk ... cannot be trusted") are extended:
an entry is evicted, and the boot falls through to the network, when
- it has no `schema: 2`, or its digest list, chunk size or lengths do not fit
  its `totalBytes` (an entry from before the bump costs one re-download);
- any chunk, on a complete replay *or* in the replayed prefix of a resumed
  partial entry, is missing, the wrong length, or does not hash to its recorded
  digest (checked before a byte is copied into the wasm buffer);
- `risepir_init` rejects the bytes (so a cached bundle the client's setup policy,
  ADR-0062, no longer accepts cannot wedge boot);
- the decoded epoch differs from the one `/head` named, which is now also checked
  after a *network* load, where the bytes would otherwise be stored under the
  wrong key;
- a `206` does not continue the bytes held;
- a lookup fails the noise-margin self-check (ADR-0064) while the hint came from
  the cache or a resumed download.
If `crypto.subtle` is unavailable (a non-secure context) nothing is cached.

**Pinned by:** `crates/risepir-http/tests/setup_range.rs` (`Range`/`If-Range`
handler behaviour, including the regeneration-splice hazard above and a
`HEAD` request behaving identically to `GET` minus the body) and
`crates/risepir-http/src/node.rs`'s own `parse_range` unit tests
(exhaustive: open-ended, explicit bounds, over-long clamping, suffix and
multi-range unsupported, malformed and overflowing integers, `first == 0`
against an empty resource); `web/test/e2e.mjs` (no-`indexedDB` parity under
plain Node, and a stub-fetch test that truncates a `/setup` body then
asserts the retry's `Range`/`If-Range` and a byte-exact functional result
through the resumed session); `web/test/browser.mjs` (a real second
navigation against a real IndexedDB, asserting zero further `GET /setup`
traffic and a correct answer afterward — plus the pre-existing capacity-gate
sub-test, updated to clear IndexedDB before its own "Download anyway" step,
since that sub-test's own question — does consent actually trigger the
network fetch it gates — is now a different question from whether caching
works, and conflating the two would have made a passing cache hit look like
a broken gate).

### ADR-0039 — `GET /metrics` (hand-rolled Prometheus text) and `GET /status`; the answer-latency histogram is timing-side-channel-safe by construction **[NEW — closes roadmap C4]** **[AMENDED IN PART by ADR-0066 — "Public exposure is a decision" below no longer holds: the Caddy edge answers `404` for `/metrics` and `/status`, so they are operator-only (SSH); the routes, metrics and the timing-side-channel argument are unchanged]**

**Chosen:** a `GET /metrics` route on the existing PIR router
(`crates/risepir-http/src/node.rs`), rendering Prometheus text exposition
format from a small, dependency-free helper module
(`crates/risepir-http/src/metrics.rs`: `# HELP`/`# TYPE`/`name{labels}
value`, a hand-rolled label-value escaper, and a cumulative histogram type
— all unit-tested directly against hand-built fixtures). Every field is an
aggregate — a counter, a gauge, or a histogram bucket over *all* requests
this process has served, never one query's own data:

- `risepir_head_block`, `risepir_finalized_block`, `risepir_block_lag` —
  the number this ADR exists for (see "Why", below). The follow loop
  already computed `finalized` every iteration and threw it away
  (`crates/risepir-rpc/src/mainnet.rs`'s `follow_loop`); it now calls the
  new `NodeState::set_finalized`, the same "only the follow loop knows
  this, so it publishes it" shape `set_reconcile_configured` already used.
- `risepir_answer_duration_seconds` — a histogram timed around
  `RisePirServer::answer(&queries)` **only**, inside the `/answer`
  handler — not the lock acquisition, not the wire decode/encode. See the
  timing-side-channel analysis below for why this specific boundary is
  load-bearing, not cosmetic.
- `risepir_requests_total{route,outcome}` /
  `risepir_request_errors_total{route,class}` — counters, applied via one
  global `tower::Layer` (`track_metrics`, added once in
  `NodeState::router_with_web`) rather than threaded through every
  handler body. `route` comes from a fixed, hand-maintained literal match
  on the request path (`route_label`) — deliberately **not**
  `axum::extract::MatchedPath` (see the type's own doc comment for why:
  its availability depends on framework-internal layer-ordering details
  this module should not have to get right for "which of ten known
  routes was this", and a hand-maintained match is one line to extend and
  is checked directly by this crate's own tests). Any path outside the
  known set — including every 404 an attacker's probe generates — folds
  to `"unmatched"`, never the raw path, so the label's cardinality is
  fixed at compile time regardless of what a caller sends. `class` is
  always an error **variant name** — `ServerError::metric_class`
  (`crates/risepir-server/src/error.rs`), `WireError::metric_class`
  (`crates/risepir-http/src/wire.rs`), or a small set of fixed
  `&'static str` reasons for this crate's own non-taxonomy refusals
  (`EpochMismatch`, `EpochMissing`, `BadQuery`, `OutOfWindow`,
  `NotRetained`) — carried from decode site to the router's one
  middleware via a server-internal `Response` extension (`ErrorClass`,
  never serialized to the wire) — **never** a formatted `Display`
  message, which can embed attacker-supplied lengths/offsets/segment
  indices. `ClientError::metric_class` (`crates/risepir-http/src/client.rs`)
  is added for taxonomy completeness (the brief for this change named all
  three error types together) but is **not wired to anything today**: a
  `ClientError` is what `PirHttpClient` returns to a caller acting as a
  *client* (the JSON-RPC front end calling this deployment's own PIR
  transport over loopback), and `/metrics` lives on the PIR server's own
  router, which never produces one. Instrumenting the JSON-RPC surface
  (`:8545`) is a separate, out-of-scope change; the method is there so
  that change does not have to invent the mapping.
- `risepir_store_items`/`risepir_store_capacity`(+ derived
  `risepir_store_load_factor`), `risepir_setup_bytes`/
  `risepir_setup_regenerations_total` (the latter is the existing
  `NodeState::setup_generation` `AtomicUsize`, ADR-0028, now read by a
  second caller), and every `reconcile_*` field `GET /healthz` already
  reports (ADR-0027), rendered as proper gauges/counters instead of
  `key=value` text lines.
- `risepir_state_save_*` / `risepir_journal_*` — the follow loop
  translates its own `SaveOutcome`/journal state into plain values and
  pushes them into `NodeState` (`record_save_outcome`/
  `record_save_failure`/`record_journal_status`, mirroring
  `set_reconcile_configured`'s pattern) because `risepir-http` cannot
  depend on `risepir-rpc` (the reverse of this workspace's actual
  dependency direction) to name `StateSaver`/`JournalWriter` directly.
  `risepir_journal_records_since_save` is deliberately scoped to *this
  process's own* count since its journal was last created/adopted, not
  the on-disk file's full depth at a resumed restart — the one-time
  startup log line (`report_journal_savings`) already reports that
  number once; duplicating it as a live gauge would need `JournalWriter`
  to carry a `base` field it does not have today, for a number this
  gauge does not need to be exact about.
- `risepir_build_info{version,epoch,mode}` (value `1`) and
  `risepir_process_uptime_seconds`.

`GET /metrics` never triggers a `/setup` cache regeneration as a side
effect of being scraped (`NodeState::cached_setup_bytes` peeks the cache's
current size without calling `setup_bytes`, which would pay the ~831 MB
re-encode at the deployed complete-mainnet geometry) and takes `inner`'s
read lock only long enough to read three plain values (`block()`,
`num_items()`, `params()`) — the same discipline `GET /healthz`/`GET
/head` already use. None of the new counters/histogram/finalized/save-state
fields live inside `inner`'s `RwLock` — each is its own separately-locked
field on `NodeState` (a `std::sync::Mutex` for the counters and save state,
following `ReconcileHealth`'s own precedent of never being held across an
`.await`; an `AtomicU64` for `finalized`), so a `/metrics` scrape can never
queue behind `/answer` traffic and vice versa.

`GET /healthz`'s first line stays byte-identical (`ok <head>`); every
existing field and test is unchanged. `GET /metrics` is additive.

A second small page, `GET /status` (`web/status.html` + `web/status.js` +
`web/status.css`), reuses the existing static-asset mechanism
(`crates/risepir-http/src/web.rs`'s `MANIFEST` — three new entries, no new
mechanism) rather than inventing one: it polls `/metrics` every 5 seconds
with a hand-rolled parser mirroring the Rust writer (no dependency either
side) and renders head/finalized block and lag (an obvious visual state as
the lag grows — amber past 5 blocks, red past 60, both against a plain
number so the state is never color-only), uptime, mode/epoch, store
occupancy, answer-latency quantiles (the standard linear-interpolation-
within-bucket estimate over the histogram), per-route request/error
counts, reconcile health, and the last state-save/journal outcome. It is
its own CSS file rather than sharing `web/style.css`, for two reasons: that
stylesheet is deliberately single-light-theme by its own header comment,
while this page is asked to work in both light and dark; and inline
`<style>` is blocked by this origin's existing CSP (`style-src 'self'`,
no `'unsafe-inline'`) exactly as inline `<script>` is (`script-src
'self'`) — the brief's "you need a separate `.js` file" reasoning applies
identically to styling, so a third file, not two, is the correct minimum.
`/status` is served only when `--web <dir>` is passed, same as the main
page — `/metrics` carries no such gate, since it is core to `NodeState`'s
router rather than part of the browser front end.

**Rejected:**

- **Growing `GET /healthz` instead of adding `GET /metrics`.** `/healthz`
  is already this crate's one deliberate exception to the
  binary-everywhere-else wire discipline (ADR-0006), justified there as
  "a handful of counters does not earn a second format" (ADR-0027). A
  histogram, per-route counters, and a save/journal snapshot are no
  longer a handful — `key=value` text has no native way to express
  labeled series or cumulative buckets without reinventing Prometheus's
  own format by hand, badly. `/healthz` stays exactly what it is: a
  liveness probe a monitor's health check can `curl` and grep one line
  from; `/metrics` is a superset for anything that wants to actually
  *look*.
- **Pulling in the `prometheus` or `metrics` crate.** The format this
  change needs is a dozen lines of string building; `deny.toml` already
  denies unknown registries and git sources, and every dependency in this
  workspace is either already present or a pinned git rev to the one
  private upstream — a new crate (plus its own transitive graph) for
  something this mechanical is a worse trade than fifteen minutes of
  `write!` calls, and it is the same "hand-roll it, no dependency"
  argument the rest of this crate's wire codec already makes (ADR-0006).
- **Keeping this operator-only behind the existing SSH tunnel.** The
  stated requirement (below) was explicitly to *stop needing* SSH plus a
  hand-rolled `curl` loop to answer "is the follow loop behind" — an
  operator-only metrics endpoint reachable only via a tunnel would have
  changed nothing about the 2026-07-28 incident this ADR responds to.
  Public exposure is instead a stated, audited trade (see below), not an
  oversight.

**Why.** Diagnosing a user report on 2026-07-28 required SSH-ing to the
VM, tailing `~/server-complete.log`, and hand-rolling two `curl` probe
loops for 35 minutes just to establish the server was fine (this is the
same incident ADR-0035 investigated from the browser-client side;
this ADR is the operator-visibility half). `GET /healthz` reported the
head block and reconcile health and nothing else — no block lag (the
actual number that mattered), no answer latency, no error counts.
`docs/roadmap.md` C4 ("Observability") scoped exactly this gap. The
single number that would have shortened that diagnosis to one glance is
`risepir_block_lag` (`risepir_finalized_block` against
`risepir_head_block`) — which is why the follow loop's own already-
computed `finalized` value, previously discarded every poll, is the
first thing this change publishes.

**Timing-side-channel analysis (why a latency histogram cannot leak the
queried bucket).** `RisePirServer::answer` (`crates/risepir-server/src/server.rs`)
loops over every segment and, for each, calls `B::server_answer` with the
**entire** segment slice — `cells[start..start + seg_cells]` — regardless
of query content:

```rust
for (j, query) in queries.iter().enumerate() {
    let start = j * seg_cells;
    let r = B::server_answer(&self.backend_params[j], &cells[start..start + seg_cells], segment_size, row_width, query);
    responses.push(r);
}
```

This is the whole point of PIR — the server must fold over its entire
account set to answer at all, so which bucket the query's ciphertext
happens to select is invisible to anything measuring wall-clock time:
the matvec kernel underneath runs the identical amount of arithmetic over
the identical amount of memory for every possible query, at a given
deployment's fixed geometry. The one early-exit path in this function,
`ServerError::MalformedQuery` (wrong segment *count*, not content —
checked "before any segment is touched" per that method's own doc
comment), is unreachable from `POST /answer`'s HTTP path in practice:
`wire::decode_query_bundle` already validates the wire-declared segment
count against `params.arity()` before `RisePirServer::answer` is ever
called, so by construction every query that reaches the timed call
already has the exact expected arity. The histogram in `crate::node`'s
`answer` handler times the call unconditionally (both the `Ok` and the
practically-unreachable `Err` branch), so there is no conditional
recording that could itself become a side channel. **What would falsify
this:** any future change to `RisePirServer::answer` (or the backend's
`server_answer`) that adds a data-dependent early exit or a
content-conditional loop bound — e.g. an optimization that skips
segments a query's own selector does not touch. Nothing in this codebase
does that today, and if it ever does, this histogram's safety argument
must be re-derived, not assumed to still hold; that is exactly the kind
of change `docs/threat-model.md`'s own header asks to update the model in
the same commit.

**Public exposure is a decision, not an accident.** Caddy currently
proxies *everything* on the PIR port to the internet
(`ops/caddy/Caddyfile`, deploy.md §3.7), so `/metrics` and `/status` are
public on the live deployment the moment this ships. `docs/threat-model.md`
§5 already declares traffic analysis / timing correlation **undefended**
for this deployment — a network observer already sees query rate, timing,
and source IP for free. This change does not worsen that status; what it
changes is that the same order-of-magnitude metadata (request rate by
route, error rate, block lag, store size) no longer requires a network
position to obtain — anyone can just ask. Threat model §5 and §8 are
updated in this same commit to say so plainly, and `ops/caddy/Caddyfile`
gets a commented-out one-line stanza (`respond /metrics* 404`) showing how
to take it back without touching the binary, for a deployment that wants
the endpoints operator-only again.

**Privacy audit — what was checked.** Every new field added to
`NodeState` and every line `crate::metrics::render` emits was reviewed
against one rule: an aggregate over all requests, never one query's own
data.

- No address, key hash, or bucket/segment index is read, stored, or
  rendered anywhere in `metrics.rs` or the new `NodeState` fields —
  grep confirms the only `[u8; 20]`/`AddressHash`-typed values this
  change touches are the pre-existing `note_recent`/`balance_of`
  call sites, untouched by this diff.
- `risepir_requests_total`/`risepir_request_errors_total`'s labels are
  `&'static str` literals from a closed, compile-time-fixed set (route
  names, `"ok"`/`"error"`, error variant names) — never a `String` built
  from request bytes, which would let a client inflate the map's key
  count or smuggle request content into a label.
- The answer-latency histogram takes only a `Duration` — see the timing
  analysis above for why that duration itself cannot vary with query
  content.
- `crates/risepir-http/src/metrics.rs`'s own unit tests include a blunt
  tripwire (`nothing_rendered_looks_address_or_hex_blob_shaped`):
  no 40+-hex-digit run (a 20-byte address, hex-encoded) may appear
  anywhere in rendered output. `crates/risepir-http/tests/metrics.rs`
  repeats the same check one layer up, over the real router-served body
  after real `/answer` traffic against a real seeded account — not just
  a hand-built fixture.

**What this does NOT fix.** Rate limiting and per-IP quotas for `/metrics`/
`/status` themselves are not added here — they inherit whatever the
reverse proxy in front of this deployment already does (or does not) for
every other route, which `docs/threat-model.md` §3/§8 already documents as
partial. Federation/long-term storage of these metrics (a real Prometheus
server scraping this endpoint) is out of scope — this change is the
*exposition*, not a monitoring stack. The quantiles `/status` computes
from histogram buckets are the standard linear-interpolation estimate, not
exact percentiles — stated on the page itself, not just here.

**Evidence.** `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, and `RUSTDOCFLAGS="-D warnings" cargo doc
--workspace --no-deps` all pass. New tests: 13 unit tests in
`crates/risepir-http/src/metrics.rs` (escaping, histogram cumulativity,
well-formedness, the division-by-zero guard on load factor, the
address-shape tripwire) and 4 integration tests in
`crates/risepir-http/tests/metrics.rs` driving the real router (well-formed
exposition text over real traffic, monotonic buckets with `_count` matching
the exact number of `/answer` calls made, request/error counters reflecting
a real `BadMagic` decode failure, and the same address-shape tripwire over
the router-served body). `node web/test/e2e.mjs`/`browser.mjs` against a
live mock deployment both still pass unmodified (0 failing checks each) —
`/metrics`/`/status` are additive and do not touch the query path those
gates exercise. A real `curl /metrics` against a running `mock --web web`
deployment is pasted in this change's PR description/commit message.

### ADR-0040 — The snapshot export is not exact, at any distance from its boundary; three mechanisms, none of which close the population-wide gap alone **[NEW — supersedes deploy.md §2.1's "refreshes on UTC-day boundaries ⇒ canonical exact-at point" claim]** **[AMENDED IN PART by ADR-0050 — the source became a head-tracking view on 2026-09-01; against that source, pin the export height and use `--snapshot-rewind 0` instead of the default 2000. The table-source analysis, the three mechanisms, and the code defaults below are otherwise unchanged]**

**The measurement, in full — this is what changed the picture.** §5.4's
narrower finding ("6 of 27 accounts active immediately before the boundary
were wrong") was re-run at scale, on the same 321-shard export the live
deployment ingested, at its declared exact block **B = 25,613,233**
(`2026-07-25T23:59:59Z`), 200,503,969 nonzero rows.

*Method:* for every block in `(B−2000, B]`, `debug_traceBlockByNumber` with the
prestate tracer in diffMode was folded, per account, to the **absolute**
post-state balance at its last touch `<= B` — the same tracer this repo's own
feed already trusts for the identical reason (`crates/risepir-feed/src/rpc.rs`).
That value is the account's true balance at B; diffing it against the exported
CSV row is diffing the export against the chain, not against this codebase.
The fold was independently confirmed: `gateway.tenderly.co/public/mainnet`'s
`eth_getBalance(a, B)` matched the folded value on 5/5 probed accounts.

*Window result* — 149,987 accounts trace-touched in `(B−2000, B]`: 8,065 rows
wrong, 2,273 accounts funded at B with **no row at all** in the export, 968
further beacon-withdrawal recipients in the window with no trace touch ⇒
**10,338 known-wrong accounts, 6.9% of the window-touched population**.

*Error rate by depth of last touch before B* (disjoint bands — **the finding
that matters**: it decays with distance from the boundary, but does not
vanish):

| depth of last touch | checked | wrong | absent & funded | wrong % |
|---|---|---|---|---|
| ≤1 | 343 | 86 | 10 | 27.99 |
| (1,2] | 107 | 18 | 2 | 18.69 |
| (2,5] | 411 | 81 | 12 | 22.63 |
| (5,10] | 608 | 79 | 20 | 16.28 |
| (10,25] | 1,481 | 179 | 31 | 14.18 |
| (25,50] | 2,248 | 281 | 64 | 15.35 |
| (50,100] | 3,776 | 406 | 72 | 12.66 |
| (100,250] | 10,027 | 826 | 182 | 10.05 |
| (250,500] | 18,448 | 1,149 | 296 | 7.83 |
| (500,1000] | 33,726 | 1,700 | 531 | 6.62 |
| (1000,2000] | 78,812 | 3,260 | 1,053 | 5.47 |

*Population rate* — independent of any bounded window: 600 exported rows drawn
at random, each verified at block B against **both**
`gateway.tenderly.co/public/mainnet` and `eth-mainnet.public.blastapi.io`
(agreement between both required or the sample was dropped; 0 dropped): **2
wrong ⇒ 0.33%, Wilson 95% CI [0.09%, 1.21%]** ⇒ an implied **668,346** wrong
accounts across the 200,503,969 (CI [183,376, 2,420,405]).

Largest single error found: the beacon deposit contract
`0x00000000219ab540356cbb839cbe05303d7705fa`, export says 88,453,361.5383 ETH,
chain says 88,593,844.4457 ETH (**+140,482.91 ETH**). Largest absent-but-funded:
`0xa9ac43f5b5e38155a288d1a01d2cbc4478e14573` holding **53,173.2441 ETH** with no
row at all.

**This is not a narrow boundary artifact.** §2.1's "refreshes on UTC-day
boundaries, so the last block of the previous UTC day is the canonical
'exact at' point" is measurably false. The 5.47%-at-depth-2000 tail proves the
error is not confined to a thin boundary layer, and the 0.33% population rate
— measured on accounts with **no** recency constraint at all — proves it is
not confined to *any* bounded recency window. A window rewind, however wide,
cannot close a population-wide error; disclosure of a measured residual is
the honest replacement for a false claim of exactness.

**What the source actually is — verified with `bq show`, not inferred.**
`bq show bigquery-public-data:crypto_ethereum.balances` returns a materialized
**table**, not a view: description *"This table contains Ether balances of
all addresses, updated daily. Data is exported using
https://github.com/medvedev1088/ethereum-etl"*, 453,102,032 rows,
27,186,121,920 bytes, created 2020-01-22, `lastModifiedTime`
2026-07-27T10:47:05Z. It has **one effective height per daily rebuild** —
every row in one rebuild shares the same underlying instant; there is no
per-row versioning and **no block-number column to check any of it against**.
§2.1's gate query does not read that instant — it cannot, the table does not
expose it — it *assumes* the instant equals the last block of the previous
UTC day by the *blocks* table's own clock. That assumption is the actual root
cause this whole measurement traces back to, and it **can fail in either
direction**: the daily rebuild may have run before or after that assumed
block, and nothing in the table itself says which, or by how much. This is
also why the post-bootstrap audit (below) exists as a *check* rather than a
formality — it is the only thing in this pipeline that can detect which way,
and by how much, the assumption failed for a *given* bootstrap, rather than
relying on this one measurement staying representative of every future export.

**What the CSV gets wrong is not the same number as what the deployment ends
up serving — both were measured, separately, and conflating them would
mislead in either direction.** Everything above is a **CSV-vs-chain** diff:
it says nothing about what a bootstrapped, replayed, currently-running
deployment actually answers, because the ordinary forward replay heals a
great many of these rows for free the moment it re-touches them
(`docs/deploy.md` §5.4's own "the replay is what fixes it" finding). Re-running
the population check directly against the **live server** — 200 addresses
drawn at random, the deployment's own answer at its applied head (block
25,630,125) against the identical tenderly+blastapi quorum, both required to
agree — found **0 wrong of 200 (Wilson 95% CI [0.00%, 1.88%])**, against 2
wrong of 600 for the CSV at block B. The deployment is measurably, and
substantially, more correct than the export it was bootstrapped from; stating
only the CSV's 0.33% and letting a reader assume it describes the deployment
would overstate the live risk by roughly an order of magnitude.

**But it would just as badly understate the risk to stop there — a hard
residual is real, and a uniform sample this small cannot see it.** 0/200
drawn uniformly from 200.5M accounts is not evidence the residual is zero; it
is evidence that whatever residual exists is too small a fraction of the
*whole* population for a 200-sample uniform draw to hit reliably — which is
exactly what the causal model below predicts, since the residual is
concentrated in the (tiny, relative to 200.5M) set of accounts that were
active right at the boundary. Re-checking *those specific rows* — the ones
the CSV-level pass already flagged as wrong — against the live server at head
25,630,349 finds the residual directly:

- window-wrong rows: **28 of 150 still wrong** — 18.7%, Wilson 95% CI
  [13.2%, 25.7%];
- funded-but-absent accounts: **22 of 100 still served as `0x0` while
  funded** — 22.0%, Wilson 95% CI [15.0%, 31.1%];
- of the 2 population-wrong rows the original 600-sample CSV pass found,
  **1 is still wrong**.

Put together: roughly 80% of what the CSV-level pass flagged has healed by
the time of this re-check (days of ordinary replay); the ~19–22% that has not
is not a random subset of the flagged rows — it is exactly the population the
model below identifies, and it is exactly what `--hard-refresh` is for.

**The model that explains all of it, and the real justification for
`--snapshot-rewind`.** Every CSV-vs-chain disagreement is one of exactly two
shapes, depending only on which side of the declared block B the export's row
actually reflects:

- **Export ahead of B** — the row already reflects some state *after* B (the
  daily rebuild ran later than §2.1's assumption, or the account's pre-B state
  coincidentally matched a later one). The account is touched again somewhere
  in `(B, head]`, and the *ordinary* forward replay — which always runs from
  wherever bootstrap starts through the current head, with or without any
  rewind — re-applies that account's absolute post-state the instant it sees
  the touch. This heals unconditionally; `--snapshot-rewind` neither helps nor
  needs to help it. This is the ~80% the residual re-check above found already
  fixed.
- **Export behind B** — the row still reflects some state *before* B (the
  rebuild ran earlier than assumed, or simply missed a late change). The
  account's true last touch before B falls in some window the export's row
  does not reflect, and the ordinary forward replay — which only ever runs
  *forward* from its starting point — **never revisits that window**. The row
  stays wrong permanently, for as long as the account is never touched again.
  This is precisely, and only, the population `--snapshot-rewind <N>`
  targets: moving the effective genesis back to `B−N` makes the *same*
  forward-replay mechanism additionally cover `(B−N, B]`, so any behind-B
  error whose true last touch falls inside that rewound window heals the same
  way an ahead-of-B error always did. An error whose true last touch is
  earlier than `B−N` stays out of reach — which is exactly why this is a
  mitigation with a shrinking, further-out tail (the depth table above), not a
  fix, and exactly why raising `N` only ever buys a smaller further increment.

Two examples from the residual sample make both halves of "behind B" concrete:
`0x67e11115a4173beda9ce1818de6dd2bbc57f7f80` — the deployment serves
0.017472 ETH, the chain says 0. This account was emptied *before* B, in a
window the replay from B onward never revisited (a rewind reaching back far
enough would have caught it; the default 2000-block window in this
particular case did not, since its true last touch is further back).
`0xcd7f7cc5e7d037ef9fc9940e64fd083800518c94` — the deployment serves `0x0`,
the chain says 0.000742 ETH: the export missed a pre-B credit outright, with
the identical consequence — absent-but-funded, which ADR-0015/0017 already
identify as the worst-shaped wrong answer this system can give.

**One more honest caveat, about the audit's own blind spot.** The
post-bootstrap audit (below) reservoir-samples *uniformly* from the ingested
rows, the same shape as the 0.33%/0/200 population checks above — which means
it inherits their exact blind spot. It will faithfully track the
population-wide CSV-vs-chain baseline over time (catching, for instance, a
future export whose daily rebuild drifted further from the declared block
than this one did), but a default 512-sample uniform draw is no more likely to
land on the boundary-concentrated residual than the 0/200 live check was.
Finding that residual, as above, needed a *targeted* resample of rows already
known suspect — exactly the operator judgment call `--hard-refresh` is built
for and does not automate the discovery of (see "What this design does NOT
close" below). The audit is real evidence about the export's general
integrity; it is not, and is not meant to be, a detector for this specific
concentrated residual.

**Chosen: three complementary mechanisms, layered, none sufficient alone.**

1. **`--snapshot-rewind <N>` (`crates/risepir-rpc/src/snapshot_rewind.rs`,
   default **2000**, `0` disables) — bootstrap mitigation, targeted at exactly
   one of the two populations above.** Passes `snapshot_block - N` as the
   genesis block to `RisePirServer::new` instead of `snapshot_block` itself,
   so the *existing* catch-up replay — unmodified — additionally re-derives
   every account touched in `(B−N, B]` from the tracer's own absolute
   post-state before the replay ever reaches the declared block. This is
   arithmetically identical to passing a lower `--snapshot-block`, which §2.1
   already gestured at ("getting `snapshot_block` slightly too low is safe");
   what is new is that it is **on by default**, at a value chosen from the
   table above (2000 blocks covers the (100,2000] bands, where depth-and-density
   trade off — much denser than the population baseline, still cheap: ~2000
   extra seconds of replay at ~1 s/block). Per the causal model above, this
   is not "removing the densest part of a decaying error" in the abstract —
   it is **precisely and only** reaching further back into the "export behind
   B" population; it does nothing for, and needs to do nothing for, the
   "export ahead of B" population, which the ordinary forward replay already
   heals unconditionally regardless of `N`. By construction it cannot reach a
   behind-B error whose true last touch predates `B−N` (the residual
   measurement's `0x67e11115a4173beda9ce1818de6dd2bbc57f7f80` example is
   exactly such a case at the deployed default), which is why this is a
   mitigation with a shrinking, further-out tail, not a fix.
   **Does not fix:** EIP-4895 withdrawal credits are relative
   (`risepir_proto::BlockUpdate::credits`), resolved against the store's prior
   at apply time. Inside the rewind window, that prior may itself be wrong
   (the snapshot's own error), and a relative credit applied on top of a wrong
   base stays wrong — unlike an absolute `changes` entry, which simply
   replaces whatever was there, nothing about replaying more blocks self-heals
   a relative credit's base. This is the residual `--hard-refresh` exists for.

2. **Post-bootstrap snapshot audit (`crates/risepir-rpc/src/snapshot_audit.rs`,
   `--snapshot-audit-samples`, default **512**, `0` disables) — measurement,
   not mitigation.** A streaming reservoir sample (Algorithm R, one pass, a
   dependency-free seeded `SplitMix64` so a run is reproducible from its
   logged seed — never a second read of a ~200M-row export) of `(address,
   ingested-balance)` pairs taken *during* ingest, verified after PIR setup
   against the same quorum `--hard-refresh` uses, **at the snapshot's own
   declared block** (deliberately not the rewound genesis — this measures
   whether the export's own claim held up, independent of whatever extra
   replay window the server additionally runs). Reports
   `checked/disagreed/rate/Wilson-95%-CI` on the console, in a `<state>.audit`
   sidecar (plain `checked=/disagreed=/block=/seed=` text — rate and CI are
   recomputed from the counts on every read, never themselves persisted, so a
   stored number can never drift from what the formula would say fresh), and
   as one `snapshot_audit=…` line on `GET /healthz` (this crate does not
   compute or interpret the number — `risepir_http::NodeState` only stores and
   displays whatever line `risepir-rpc` hands it, keeping the Wilson-interval
   arithmetic entirely on this feature's side of that seam). A rate whose 95%
   lower bound clears a **1%** threshold (deliberately not "any rate above
   zero" — the Wilson lower bound is provably >0 for **any** nonzero
   `disagreed` count however large `checked` is, which would flag nearly every
   real run including ones that merely reproduce this very ADR's own
   disclosed 0.33% baseline; 1% is ~3x that baseline, loose enough to stay
   quiet on the known number, tight enough to catch a real regression) escalates
   to a startup `WARNING`, never a refusal to serve — the same posture ADR-0027
   already took for the reconcile check: a third-party dataset's imperfection
   must not become this deployment's outage, and disclosure with a number is
   the honest alternative to either silent trust or self-inflicted downtime.
   **This is what stops the boundary-error finding from silently reappearing,
   undetected, in a *future* export** — every complete-set bootstrap now
   measures its own residual instead of assuming the dataset is exact. It
   tracks the population-wide baseline (the 0.33%-shaped number); per the
   caveat above, its uniform sampling is not built to, and should not be
   read as, a detector for the boundary-concentrated residual — that needs
   the targeted resample `--hard-refresh` acts on.

3. **`--hard-refresh <file>` (`crates/risepir-rpc/src/hard_refresh.rs`) — the
   general-purpose correction mechanism.** A newline-delimited address list
   (`#`-comments and blank lines skipped; every other line validated as a
   lowercase `0x` + 40-hex-digit address, hard-failing with `file:line` on
   anything else) is, at startup, checked against `--refresh-url`'s quorum
   (repeatable; default two independent operators — `gateway.tenderly.co` and
   `eth-mainnet.public.blastapi.io`, both distinct from the feed (dRPC/merkle)
   and the reconcile check (publicnode); at least 2 distinct required or the
   process exits 2) at **one explicit height** — the applied head at the
   moment the check starts, via `RpcClient::balance_at`, which already reads
   at an explicit block rather than `"latest"`. **Every** configured provider
   must agree for a value to be trusted (`quorum`, generalized past exactly
   two — an operator naming three or four providers gets unanimity across all
   of them, not just the first two); any disagreement or any single fetch
   error is *skip and count*, never a guess. An agreed value that differs from
   the store's own current verified read (`NodeState::balance_of`) becomes a
   [`Correction`], pushed **immediately** (not batched until the whole file
   finishes) to a shared `CorrectionQueue`. The follow loop drains up to
   `MAX_CORRECTIONS_PER_BLOCK = 2,000` corrections per applied block,
   prepending them to that block's `changes` — **first**, so the feed's own
   changes for the same block, appended after, always win for a shared key
   (`BlockUpdate::changes`'s own documented last-entry-wins contract) — never
   injecting more into one block regardless of how large the correction set
   is (`RisePirServer::apply_block` is explicitly not transactional; an
   oversized injected batch is exactly the failure mode the cap exists for).
   Idempotent by construction: a write only ever happens where the store
   currently disagrees, so re-running with the same file after corrections
   have landed is a no-op re-verification.
   **A real race, found while implementing the chunking cap, and closed rather
   than left as a residual:** a correction set bigger than
   `MAX_CORRECTIONS_PER_BLOCK` can sit queued across several subsequent
   blocks before its turn to drain. If the feed legitimately touches that
   same account in the meantime (an ordinary transaction, nothing to do with
   this feature), that on-chain change is strictly fresher than a correction
   decided against an earlier snapshot of the store — applying the queued
   correction anyway would silently overwrite correct, current data with
   stale data, which is precisely the wrong-answer class this mechanism
   exists to prevent, not cause. Each `Correction` therefore also carries the
   store's own balance *at the moment the correction was decided*
   (`baseline`); `filter_stale_corrections` re-reads the store immediately
   before a correction is actually injected and drops (never applies) any
   whose live value no longer matches that baseline. Comparing against the
   *baseline*, not against the correction's own new value, is what actually
   closes the race — comparing against the new value alone would still let a
   third, unrelated live value get overwritten. Pinned by a test that
   reproduces the race with a real `NodeState`/`apply_block` (not a mock):
   one account left untouched keeps its correction, a second one the feed
   moves on to a fresh value in an intervening block has its correction
   dropped, and the fresh value survives.
   **Concurrency, measured:** a real address list this mechanism has been
   asked to carry holds 11,306 addresses. Two providers, checked fully
   serially, would cost roughly 1.9–4.7 hours at a plausible 0.3–0.8 s per
   round trip against a free keyless endpoint — long enough that "does this
   block the server" stops being a rounding-error question. It does not: the
   whole check runs as a background `tokio::spawn` task that never touches the
   PIR server's write lock (only brief reads via `balance_of`), so serving and
   following continue unaffected regardless of how long checking takes.
   Fetches additionally run with bounded concurrency (8 in flight,
   `CONCURRENT_ADDRESS_CHECKS`) purely to shorten *how long an operator waits
   to see corrections land* — bringing the same 11,306-address list to roughly
   15–35 minutes instead of hours, a modest load on a free endpoint rather
   than a firehose. The post-bootstrap audit (above) reuses the identical
   quorum machinery at the same bounded concurrency for its own (smaller,
   default 512-address) checks.

**Rejected:**
- **Re-reading every window-touched account from an archive RPC as a fix in
  itself.** The prestate tracer the feed already calls gives the absolute
  answer *for free* during ordinary replay (that is precisely what
  `--snapshot-rewind` leverages) — a second, dedicated re-read pass would
  duplicate work the replay already does, for accounts the replay already
  heals.
- **A statistical sweep alone, with no correction mechanism.** Sampling (the
  audit) proves a rate exists; it can never prove an *individual* account is
  right (absence of that account from a 512-sample draw is not evidence about
  it specifically), and it certainly cannot fix one. Measurement and
  correction are different jobs, hence three mechanisms, not one.
- **Halting bootstrap, or downgrading a complete-set deployment to partial,
  on discovering this.** Neither makes any caller safer — the exact same
  accounts stay wrong (or become entirely unservable) either way — and both
  destroy the demo this repo exists to provide. The honest alternative to "we
  found an imperfect input" is disclosure with a number
  (`snapshot audit: … disagreed … rate … Wilson 95% CI …`), not
  self-inflicted downtime; this is the same reasoning ADR-0027 already
  applied to a dark reconcile check, generalized to a dark/wrong *input
  dataset* rather than a dark *reference provider*.

**What this design does NOT close, stated plainly — and what is measured
versus assumed, in both directions:** a complete-set deployment built from
this snapshot family is only as correct as a **measured, disclosed
residual** — not a claimed-exact set, and, symmetrically, not a claimed-broken
one either. Overclaiming is possible in either direction here and both are
wrong:

- Reading the CSV's 0.33% as the deployment's own error rate **overstates**
  the live risk by roughly an order of magnitude — the live 0/200 figure
  measures the thing that is actually served, and it is real evidence the
  deployment is substantially more correct than its source data.
- Reading that same 0/200 (Wilson 95% CI up to 1.88%) as evidence the
  deployment *is* correct **understates** the risk just as badly — it is a
  uniform sample over 200.5M accounts, the residual is concentrated in a
  population far smaller than that, and the targeted re-check (28/150,
  22/100) is a direct measurement that the deployment is **not** fully
  correct, days after bootstrap, for exactly the accounts the causal model
  predicts. Both numbers are real; they describe different populations
  (uniform-random vs. known-flagged-and-resampled), and citing only one would
  mislead.

`--snapshot-rewind` closes the "export behind B" half of the gap for accounts
whose true last touch falls inside the rewound window, and does nothing for
(because it needs to do nothing for) the "export ahead of B" half, which
heals unconditionally either way. The audit measures and discloses the
population-wide baseline on every bootstrap, continuously, but — per its own
uniform sampling — is not built to catch the concentrated residual itself.
`--hard-refresh` is a general tool for correcting a *known* suspect list (this
repo does not build automatic collection of one — deciding which addresses
are suspect enough to warrant a hard-refresh run is an operator judgment
call, informed by the audit, by a targeted re-check like the one that
produced the residual numbers above, and by whatever address lists a given
incident turns up). None of the three, alone or together, is a proof that the
served set is exact; the honest claim this repo can make, and the one
`docs/deploy.md` and `docs/HANDOFF.md` are updated to make, is disclosure of
what was actually measured — for both the export and the deployment,
separately — not a claim of exactness in either direction.

**Deliberate deviations from a strict reading of the brief, recorded rather
than silent:**
- **Quorum generalizes past exactly two providers.** The brief's prose
  consistently says "two independent providers"; the flag design
  (`--refresh-url`, repeatable, "at least 2 distinct required") reads as
  tolerating more, so `quorum` requires **unanimous** agreement across
  however many are configured, not just the first two. An operator who wants
  the stricter two-provider shape gets it by simply not passing a third.
- **The `GET /healthz` line packs several sub-fields into one value string**
  (`checked=… disagreed=… block=… rate=… ci=[…,…]`) rather than one
  `key=value` line per number, the convention every *other* `/healthz` field
  uses. The brief's "keep it to one line" is the reason: this crate's
  reconcile fields already establish "one `key=value` pair per line", and
  adding five more lines for one feature would have been a bigger footprint
  in a file explicitly owned mostly by another change in flight. Noted as a
  minor style inconsistency, not reopened without a reason to.
- **The alarm threshold is 1%, not "any measured disagreement."** Building
  the Wilson-interval math surfaced a real property worth recording: the
  interval's lower bound is `0.0` *only* when zero disagreements are found,
  and is **strictly positive** for any nonzero count, however large the
  sample — so "lower bound above zero" is not a meaningful threshold at all,
  it is nearly "found at least one disagreement", which this very ADR's own
  disclosed 0.33% baseline would trip on every single bootstrap forever. 1%
  (~3x that baseline) is what actually distinguishes "reproduces the known
  number" from "something got worse."

---

### ADR-0041 — A hard-refresh fetch is retried with jittered backoff; the binding constraint on ADR-0040's re-verification was rate limiting, not disagreement **[NEW — makes ADR-0040's `--hard-refresh` mechanism effective; changes none of its invariants]**

**The measurement.** The first real `--hard-refresh` pass on the live
deployment (`~/server-complete.log`, done line at block **25,630,606**,
2026-07-28) reported:

```
57646 checked, 6833 agreed, 50813 skipped (disagreement or fetch error),
4200 already correct, 2633 corrected, 3105078215573031991516 wei total
absolute correction
```

**88.1% of the window was skipped.** The log says exactly why, and the answer
is not ambiguous:

| signal | count |
|---|---|
| `hard-refresh: fetch for … failed` lines | 67,791 |
| …of those, HTTP 429 / "rate limit" | **67,791 (100%)** |
| `hard-refresh: WARNING: providers disagree` lines | **0** |
| from `eth-mainnet.public.blastapi.io` | 50,596 |
| from `gateway.tenderly.co/public/mainnet` | 17,195 |

So every one of the 50,813 skips was `Quorum::Errored` — a fetch that never
landed — and **not one** was a genuine cross-provider disagreement. The
mechanism was not finding the export wrong and declining to guess; it was
mostly not getting to look.

**Why this was invisible.** ADR-0040's three invariants held perfectly
throughout, which is precisely the problem: a rate-limited pass and a clean
pass report the *same* thing at the correctness layer — no correction,
never a guess. Only the skip count distinguishes "verified, agreed" from
"never asked". Nothing was ever wrong; the re-verification was simply
seeing 12% of its own window while reporting success.

The proximate cause is one line of policy: `spawn_check` made exactly one
attempt per provider per address, fired `CONCURRENT_ADDRESS_CHECKS`-wide
(8 addresses × 2 providers = 16 in flight) with no pacing, at two *free
keyless* endpoints. `RpcClient`'s own docs say "no retries — the follow
loop's own cadence is the retry", which is true for the follow loop, whose
cadence really does re-ask for the same finalized block. A hard-refresh
pass has no such cadence: it asks once, and a refused address is not
revisited until an operator runs the whole file again.

**Decision.** Retry each provider fetch up to `MAX_FETCH_ATTEMPTS` (4:
one try plus three retries) with exponential backoff — `RETRY_BASE_DELAY`
(500 ms) doubling per attempt, so ~0.5 s / 1 s / 2 s, worst case ~3.5 s of
waiting before an address is abandoned. A depth refusal
(`FeedError::is_depth_refusal`, ADR-0036) is **not** retried: the endpoint
is saying it does not hold state at that height, which waiting does not
change, and spending attempts on it starves the rate-limited fetches this
exists for.

**The jitter is the load-bearing part, and it is per-address.** Concurrent
checks are rate-limited *together* — a burst arrives, the endpoint refuses
all of it at once. Backing off by an identical interval would re-synchronize
that whole burst onto one instant and reproduce the 429 that caused it,
indefinitely; the retries would be decoration. `backoff_delay` therefore
adds up to one whole base delay of jitter derived from the **address**
(SplitMix64's finalizer over the first 8 bytes, mixed with the attempt
number), not from a clock or an RNG. Deriving it from the address keeps the
function pure and its behaviour reproducible in a test, which `OsRng` or a
`SystemTime` read would not; mixing in the attempt number is what stops one
address from drawing the same offset on each of its own retries. Both
properties are pinned by tests, including one asserting that 64 distinct
addresses yield more than 32 distinct delays.

**What this explicitly does not change.** Every ADR-0040 invariant is
untouched, and none of them is weakened to buy coverage:

1. A correction still comes only from unanimous agreement. A retry can turn
   "no usable answer" into "a usable answer"; it can never turn a
   disagreement into an agreement, because `quorum` is evaluated once, over
   the final per-provider results, and still requires unanimity.
2. `MAX_CORRECTIONS_PER_BLOCK` is untouched.
3. `filter_stale_corrections` is untouched — and matters *more* now, since a
   pass that skips less produces more corrections to drain.

Skipping also remains free: an address given up on after 4 attempts is
simply re-verified on the next run, exactly as before.

**Consequences.**

- **`CONCURRENT_ADDRESS_CHECKS` stays at 8**, deliberately not lowered.
  Lowering fan-out trades throughput for a *guess* at whatever rate the
  endpoint tolerates today; backoff lets each address discover that rate
  itself, and the per-address jitter is what keeps a refused burst from
  retrying as a burst. Fan-out is the wrong knob for a limit we do not know.
- **One log line per abandoned address, not one per attempt.** The old code
  logged every failure and produced **67,791 lines in a single pass** — the
  dominant contributor to a 70 MB server log — which buried the run's actual
  outcome. Retrying without this change would have quadrupled that. The line
  now names the attempt count and whether the cause was unretryable, which
  says strictly more in ~4% of the volume.
- **The residual risk is an honest one:** if a provider is hard-down rather
  than throttling, a pass now takes ~3.5 s per address longer to conclude
  that. Bounded, logged, and far cheaper than the failure it replaces.
- **Not addressed here:** two free keyless providers remain a weak
  foundation for a quorum that requires unanimity from *all* of them —
  either one throttling is enough to skip an address. A keyed endpoint, or
  a third provider with a majority rule instead of unanimity, is a real
  design question this ADR does not open. The unanimity rule is the
  conservative choice and stays.

### ADR-0042 — RisePIR's corrected Lemma 2 moves nothing here: keep `f = 32` + `key_tag`, κ ≈ 61 **[NEW — re-derives ADR-0009's operating point under the corrected lemma; rejects the u64-fingerprint upgrade for this deployment]**

**Context.** RisePIR corrected its correctness lemma. The bound is now

```
δ, ξ  ≤  d·δ_idx  +  |H|·2^−f/s  ≤  d·δ_idx + (1 + τ_ins/m)·d·b·2^−f
```

(`f` fingerprint bits, `d` arity, `b` bucket_size, `s = n_b/d` buckets per
segment, `|H|` the key history, `δ_idx` the per-read index-PIR error).
Upstream re-derived its parameters against it for **κ = 40**, widened
`fingerprint_bits` to `1..=64` (default **64** for the *paper's* configs), and
replaced the `plaintext_bits` selectors with **δ_cell-targeted** ones
(`δ_cell ≤ 2^−(κ+1)/(d·row_width)`). That is a change to the primitive this
repo pins, so the question is what it means *here* — and this repo's setting is
nothing like the paper's: ℓ = 144 (not 2048/8192), `row_width` = 88 (not
940–4128), `segment_rows` = 2²⁵ (≈100× the paper's), and, decisively, **this
repo does not rely on the SCF fingerprint alone** (ADR-0009).

**Chosen: nothing moves.** Keep `fingerprint_bits = 32`, keep the 32-bit
`key_tag` in the value, keep `plaintext_bits = 8` (still derived, never
hardcoded). Adopt the new selector when the pin bump lands, because at this
repo's geometry it **selects the same `plaintext_bits` the old one did, at
every scale this repo builds** — so the upgrade is a no-op for the deployed
operating point and needs no re-bootstrap.

**The derivation** (arity 2, bucket_size 4, `num_buckets` 2²⁶, `segment_rows`
2²⁵, SimplePIR σ = 6.4, ℓ = 144, 200,503,969 accounts; computed with the same
formula replica that machine-checks the upstream memo, cross-validated against
this repo's own `Geometry`):

| term | value | vs the paper's 2⁻⁴¹ budget |
|---|---|---|
| achieved δ_cell at pb = 8 | 2⁻³⁴⁶·⁷¹ (target 2⁻⁴⁸·⁴⁶) | — |
| **index term** `d·row_width·δ_cell` | **2⁻³³⁹·²⁵** | passes by **298 bits** |
| **filter term**, SCF fingerprint alone | 2⁻²⁹·⁴² | **fails** by 12 bits |
| **filter term**, fp ∧ `key_tag` (64-bit-effective) | **2⁻⁶¹·⁴²** exact, 2⁻⁶¹·⁰⁰ generic | passes by **20 bits** |
| **total (δ, ξ)** | **2⁻⁶¹·⁰⁰** | **κ ≈ 61** |

Two things follow. First, **the filter term binds and the index term does not,
by 278 bits** — the opposite of the paper's configs, where the two are within a
few bits. Second, **`key_tag` is not a nicety here, it is the whole margin**:
without it this repo sits at κ ≈ 29.4, *below* the κ = 40 the corrected lemma
targets. ADR-0009's tag is what puts this deployment over the line, and the
corrected lemma is what makes that legible for the first time.

**Does ADR-0009's argument survive the corrected lemma? Yes — and more cleanly
than it was originally stated.** ADR-0009 rejected a u64 fingerprint on the
grounds that "a 32-bit SCF fingerprint plus a 32-bit `key_tag` requires 64-bit
agreement to accept a slot, giving identical resistance at identical size". The
corrected lemma's `|H|·2⁻ᶠ/s` form is not the one that argument was written
against, so it was re-run rather than assumed. It composes exactly: the lemma's
`2⁻ᶠ` is the probability that *one* history key is accepted at a probed slot,
and `|H|/s` is how many history keys reach that bucket. The `key_tag` test is
statistically independent of everything the lemma models — it is a second
xxh3 hash of the same address under a **distinct nonzero seed**
(`KEY_TAG_SEED`, `risepir-proto/src/value.rs`), while the store's fingerprint
comes from the seed-0 digest — so it multiplies the per-key acceptance
probability by 2⁻³² without touching the occupancy factor:

```
|H|·2^−(f + tag)/s  =  2^27.58 · 2^−64 / 2^25  =  2^−61.42
```

ADR-0009's own "~2⁻⁶⁰" was therefore right to within 1.4 bits, but for a reason
it could not state — it had no `|H|/s` term and implicitly used the occupancy
`d·b·load ≈ 6`. The corrected lemma supplies it. **The independence of those
two hashes is now a load-bearing correctness assumption and is documented as
one**, not merely as an implementation detail.

**Robust to history growth.** `|H|` is keys *ever inserted*, and mainnet churns.
The margin absorbs orders of magnitude: at `|H|` = 10⁹ the filter term is
2⁻⁵⁹·¹, at 10¹⁰ it is 2⁻⁵⁵·⁸, at 10¹¹ it is 2⁻⁵²·⁵ — still 12 bits past κ = 40
at five hundred times today's set.

**The failure-mode map — only two rows spend the κ budget.** Verified against
the code, not against ADR-0009's prose. This repo's binding rule is *never
return a wrong answer; erroring is fine*, so the paper's δ (any incorrect
decode) is strictly more conservative than what actually matters here:

| event | mechanism | outcome | wrong answer? |
|---|---|---|---|
| foreign slot collides on SCF fp only | client's fp ∧ `key_tag` mask is **joint per slot** (`risepir-client/src/client.rs`), so the colliding slot's mask is all-zero | real slot still found | no |
| foreign slot collides on fp **and** `key_tag` | both 32-bit tests pass | foreign balance returned | **yes** — 2⁻⁶¹·⁴² |
| noise corrupts a balance or checksum cell | `checksum` mismatch on a `key_tag`-matching slot | `DecodeFailed` | no |
| noise corrupts an fp or `key_tag` cell of the real slot | scan misses | `NotFound` → `0x0` for a *complete* set | **yes** — ADR-0009's residual |
| foreign fp-match shadows the key at *write* time | server's verified scan (ADR-0017); the located slot is written directly (ADR-0055) | write lands in the key's own slot, foreign entry untouched | no |
| stored slot fails its checksum at write time | verified scan | loud `CorruptStoredValue` | no |

Only rows 2 and 4 are wrong answers, and row 4 is *complete-set-only* — partial
mode never answers `0x0` for an untracked account (ADR-0015/0017), which is why
this is a hazard for the deployed mode specifically. Row 4's real weight is
narrower than the paper's δ_idx: of the 22 cells in a slot at pb = 8, only the
**8** carrying fp ‖ `key_tag` produce a wrong answer when corrupted; the other
14 (balance ‖ checksum) fail loudly. That makes this repo's wrong-answer index
term `8·δ_cell` = 2⁻³⁴³·⁷¹, 4.5 bits tighter than the paper's — immaterial at
these magnitudes, and recorded only so the next person does not have to
re-derive why the two numbers differ.

**Is there any κ at which `plaintext_bits` improves? No.** This was the
motivating question ("is 2⁻⁴⁰ necessary here, or can we suffer 2⁻³⁰?") and the
answer is that the trade does not exist at this operating point. At pb = 9 the
SimplePIR bound fails in the linear Δ-form by **47.0%** — it demands 12,331,534
against the Δ = 2²³ = 8,388,608 that pb = 9 actually leaves — which is 26.5 bits
short in log space, not a hair. (At the shipping pb = 8 the same bound demands
6,327,582 against Δ = 2²⁴ = 16,777,216: it passes with 2.65× headroom.)
Solving for the κ that would let pb = 9 pass gives **κ ≤ 13.50**: a correctness
error of 2⁻¹³·⁵, one wrong balance in ~11,600 queries. That is not a security
parameter. Even discarding `key_tag` entirely (κ = 29.4) leaves pb = 9
unreachable, so there is no version of "loosen the budget" that buys a
`plaintext_bits` bit here. **Loosening κ is rejected because it purchases
nothing, not because 2⁻⁴⁰ was argued for.**

**The options, and why each was rejected.**

1. **Keep `f = 32` + `key_tag`; adopt the new selector — CHOSEN.** κ ≈ 61,
   21 bits past the target, at zero cost. The new selector picks the same
   `plaintext_bits` as the old one at all four scales this repo builds
   (100,000 → 10; 1,000,000 → 9; 9,437,184 → 9; 200,503,969 → 8), so no
   geometry moves, `docs/numbers.md`'s §4a geometry rows are unchanged, and
   **no re-bootstrap is needed**. The pin bump remains worth taking for the
   primitive's maintained tip; it is a compile-time change here, not an
   operational one.
2. **Adopt `f = 64`, keep `key_tag` — rejected.** `f + ℓ` goes 176 → 208 bits,
   so cells/slot 22 → 26 (**+18.2%**) at unchanged pb = 8: server DB
   23.62 → **27.92 GB**, first-load hint 553.82 → **602.53 MB**, client
   resident 1.11 → **1.21 GB**. It moves κ from 61.4 to 93.4 — buying 32 bits
   nobody can spend, against a budget already cleared by 21 — and costs a
   mandatory re-bootstrap plus ~9% on the browser's first load, which
   `CLAUDE.md` names as the whole product constraint. Paying the product's
   binding constraint for unspendable margin is the wrong trade.
3. **Adopt `f = 64` and retire `key_tag` (ℓ 144 → 112) — rejected, and it is
   the interesting one.** ADR-0009 predicted this would be size-neutral and it
   is, exactly: `f + ℓ` = 176 either way, so pb = 8, cells/slot 22,
   `row_width` 88, server DB 23.62 GB — every size identical to today. Its
   filter term is **also identical**, 2⁻⁶¹·⁴², because 64 bits of agreement is
   64 bits of agreement. So it is a strictly dominated option: same security,
   same size, in exchange for a mandatory re-bootstrap, a rewrite of the scan
   order that keeps `NotFound` distinct from `DecodeFailed`, and a
   `docs/threat-model.md` edit. It also gives up a property worth keeping —
   today's 64 bits come from **two independently seeded hash families**, so a
   weakness in one seeding degrades to 32 bits rather than to nothing.
   (xxh3 is not a cryptographic hash; the key is `keccak256(address)` per
   ADR-0008, so its input is already a digest an adversary cannot steer — but
   two seeds are strictly better than one at zero cost.) Rejected on
   dominance, not on risk.
4. **Loosen κ below 40 to buy a `plaintext_bits` bit — rejected.** See above:
   it would take κ ≤ 13.5. No such trade exists.
5. **Decline the upgrade and stay pinned at `3d60fa7` — rejected**, though it
   is a real option and this ADR does not pretend otherwise. Declining keeps
   the pin drifting from the primitive's maintained tip, so security and
   performance fixes stop arriving, and the divergence only gets more
   expensive to cross. Since the upgrade costs this repo *nothing*
   operationally (option 1), there is no reason to accept that drift. The pin
   bump is deferred only because the upstream work has not landed, not
   because it was declined.

**Consequences and what this ADR changes in the code.**

- **`plaintext_bits` stays derived.** The new selector's signature gains
  `arity`; `risepir-proto/src/geometry.rs` and its call sites adapt to it, and
  nothing is hardcoded. If a future upstream retune *does* move pb here, the
  guard below is what makes that loud instead of silent.
- **A state file's `(fingerprint_bits, bucket_size, plaintext_bits)` is not
  checked against the binary that loads it.** `parse_raw`
  (`risepir-rpc/src/state.rs`) already refuses a mismatched **arity** by name
  (`STORE_ARITY`, ADR-0034) and a mismatched **`ValueCodec`** by field, both
  before the multi-GB cells section is read — but `fingerprint_bits`,
  `bucket_size` and `plaintext_bits` come from the file's own setup bundle and
  are only checked for *self*-consistency against `cells_len`. A file written
  at one `(f, pb)` therefore loads into a binary compiled for another. This is
  **not** a wrong-answer bug — the store, `/setup` and every client all take
  the geometry from the file, so the deployment stays internally consistent —
  but it is a *silent wrong operating point*, the same class as ADR-0034's
  arity trap and the partial-state-file trap, and precisely the mode by which
  this ADR's decision could be believed-deployed and not be. Closed the same
  way: by name, immediately after the header, with an error naming the cause
  and the fix. `plaintext_bits` is checked against what this binary's selector
  would derive **from the file's own `num_buckets`**, never against a hardcoded
  8 — `num_buckets` legitimately varies with `--partial-capacity`.
- **`lineage_epoch` has a blind spot at exactly option 3's shape.** The epoch
  (ADR-0033, `risepir-http/src/wire.rs`) folds in per-segment seeds plus
  `n_rows`/`row_width`/`reshape_*`, so that "any future change that re-derives
  geometry without re-seeding still changes the epoch". A size-neutral
  geometry change — option 3 is the canonical one — moves *none* of those
  fields. In practice the epoch still changes, because any geometry change
  forces a re-bootstrap and a re-bootstrap samples fresh seeds, so a cached
  553.82 MB browser hint (ADR-0038) can never be reused across one. But the
  geometry fold-in's stated defence-in-depth does not hold for that shape, and
  if option 3 were ever revisited, `fingerprint_bits` and `value_bits` must be
  folded into the epoch material first. Recorded, not changed — adding fields
  now would invalidate the live deployment's epoch for no benefit.
- **Nothing in `docs/threat-model.md` moves.** No security boundary changed:
  same effective agreement width, same trust assumptions, same adversary.
- **The live deployment does not need to be touched *for geometry reasons*.**
  The geometry is unchanged, so none of the ~16 min re-bootstrap plus hours of
  replay that options 2 and 3 would have required is owed to this decision.
  See the outcome note below for the separate reason a re-bootstrap turned out
  to be necessary anyway.

**Outcome when the pin was actually crossed (2026-07-31, `perf/optimized`
`0f3b99b`).** Recorded here rather than in a new ADR because it confirms this
one's analysis and corrects one of its consequences.

- **The prediction held, against the real selector.** `plaintext_bits` stayed
  8 at the deployed point and at all four scales this repo builds;
  `docs/numbers.md`'s §4a geometry rows regenerated byte-identical. Every
  **SimplePIR** pinned value in the test suite held. Only **Frodo** moved
  (`plaintext_bits` 11 → 10 and 8 → 7), because the new selector replaced
  FrodoPIR's Eq. 8 rule — whose "w.h.p." tail is ~6.7·10⁻⁴ per cell, far too
  weak for these δ_cell budgets — with an explicit Bernstein tail. That is a
  real tightening, and it does not touch this repo, which runs
  `Backend::Simple` (ADR-0002).
- **One consequence above was wrong, and not in a way this ADR's own
  reasoning would have caught.** "The 24.18 GB state file remains loadable and
  a restart stays a restart" is **false**. The upgrade also moved the item
  hash from `xxh3_64` to `xxh3_128`, so every key now lands in a different
  bucket — while `arity`, the `ValueCodec`, `bucket_size`, `fingerprint_bits`,
  `plaintext_bits` and `num_buckets` all stay byte-identical. Neither
  `STORE_ARITY` nor the `check_geometry_lineage` guard this ADR added can see
  that, *by construction*: both compare geometry, and the geometry is
  correct. An old file would have loaded clean and then missed on every
  lookup, answering `0x0` for accounts that exist.
- **So the state format version now carries the hash lineage**: `RPST2` →
  **`RPST3`**, with `RPST1`/`RPST2` refused by name before a cell is read.
  The lesson generalises past this ADR's framing: a guard that compares
  *parameters* cannot catch a change in the *function* those parameters
  configure. The format version is the only thing that can.
- **The live deployment therefore does need a re-bootstrap** — not because
  anything this ADR decided moved, but because the artifact predates the hash
  switch. `docs/deploy.md` carries the migration and its measured cost.

**Outcome note (#78) — the loader now bounds and cross-checks what the lineage
guard did not.** `check_geometry_lineage` compares three `CuckooParams` fields
and nothing else, so a state file's remaining in-file values were trusted as
written. The loader now also, with no format change:

- requires the cells section to be exactly what is left of the file
  (`cells_len * 4 + 8` bytes, using checked arithmetic) *before* the cell
  array is allocated, bounds `setup_len` by the remaining bytes, and reserves
  with `try_reserve_exact` so a refused allocation is a `StateError`, not an
  abort;
- `check_store_params`: `params.value_bits` equals the codec's, `num_buckets` is
  a power of two `>= 2`, and `num_items <= num_buckets * bucket_size`;
- `check_backend_params`: per segment, `n_rows`, `row_width`, the segment
  `plaintext_bits` and the reshape `(k, R, C)` equal what the file's own
  geometry derives (the reshape via `risepir_proto::try_reshape_dims`, pinned
  against real `server_setup` output by a test), and `lwe_dim <= 2^16`.
  `lwe_dim` and `sigma` are deliberately not compared with the runtime
  `SimpleConfig`: `time-setup` loads with the default config, and the file's
  values are authoritative. This also closes a second unbounded allocation
  that sat behind the checksum: `Server::from_parts` sized the public matrix
  `A` (`R x lwe_dim`) from the file's own numbers;
- on the journal side, refuses `base_block == u64::MAX` and a record whose
  `num_items_after` exceeds the slot count, and the `.audit` sidecar read is
  capped;
- on replay (`apply_delta_in_place`), bounds every delta row against the
  segment size explicitly *before* its edits are read, so a row with no cell
  edits is checked too (the old bound was implicit in the per-cell slice
  access and never reached an edit-free row; found by the `journal_replay`
  fuzz target, where such a row panicked the pinned IKPIR hint patch and, in
  release, would have seeded `GET /delta` with an out-of-range row).

None of this authenticates the file: the whole-file checksum is unkeyed.

**Outcome note (#78, fuzz reachability) — the fuzzers now get behind the
checksums.** The unkeyed checksums are also unguessable by a fuzzer, so
`state_load` and `journal_scan` never got past them and nothing behind them
(`assemble`, `from_parts`, the record decoder, replay) had ever been fuzzed.
The harnesses now build checksum-correct inputs themselves (a "sealed" mode
for the state file; the real journal encoders for the journal), a new
`journal_replay` target drives replay on a tiny real state, and
`fuzz/seeds/` carries a committed seed corpus (`docs/verification.md`,
"Fuzzing"). The one production change is visibility: `journal::encode_header`
/ `encode_record` are the writer's own encoders made `pub`, and
`state::{RawState, Replayed, load_raw_bytes, replay_journal_onto}` are
`#[doc(hidden)] pub` (the crate is `publish = false`; `load_bytes` was
already `pub` for the state fuzz target). No verification is skipped or
bypassed in any production path.

### ADR-0043 — An always-on static apex page at `risepir.org`, served by a party other than the PIR origin **[NEW — closes `docs/roadmap.md`'s C2 remaining item; is not ADR-0019's stronger "different party" code-delivery mitigation, and must not be read as such]**

**The problem.** The VM costs **$8.60/day** running (deploy.md §2.3) and is
stopped between rounds precisely because that is the affordable way to run
a demo box rather than a production fleet. `demo.risepir.org` therefore
fails closed **hard** when it is off: nothing is listening on `:443`, so a
reader clicking a cited link gets a TLS/connection error, not a "the demo
is asleep, here is what it showed" page. A URL printed in a published paper
cannot behave that way — the citation has to resolve to *something* long
after the paper ships, regardless of whether anyone has paid to keep the
demo VM up that week. deploy.md §3.7 already flags this in passing, and
`docs/roadmap.md`'s C2 entry names it directly as "the top of this rung's
remaining work" the moment the registered-domain mitigation landed: "an
always-on apex page at `risepir.org` that is not this VM, so a cited URL
survives the VM being stopped and its certificate lapsing."

**The decision.** Serve a static page from the bare domain (`risepir.org`
and `www`) on **Cloudflare Pages** — free, always on regardless of what the
VM is doing, and Cloudflare is *already* the registrar and DNS operator for
the zone (deploy.md §3.7), so this adds **no new party** to the set that
can already redirect this name: whoever could already repoint
`risepir.org`'s DNS could already have sent a reader anywhere they liked.
The page carries no cryptographic client and makes no PIR queries of its
own — it is prose, a link to `https://demo.risepir.org`, and screenshots of
a real lookup, so a reader gets the result the demo would show even while
the machine behind that link is stopped.

**Why this does not weaken ADR-0019.** ADR-0019's disclosed trust is
*code-delivery*: whoever serves the page that builds the PIR query chooses
what that client does. The apex page delivers **no client** — it is static
HTML with a link and some images, nothing that calls
`crypto.getRandomValues`, nothing that makes a request on the reader's
behalf. The demo's own page and its PIR transport are untouched by this
decision: still one hostname, still `connect-src 'self'`. `docs/threat-model.md`
§4.2 is explicit about what *would* reduce the code-delivery trust further:
"serving the page from a different party than the PIR server." It is worth
being precise here, because conflating the two is exactly the kind of
silent drift this ADR log exists to prevent: **this ADR is not that
mitigation.** It stands up a *different* page that answers a *different*
question — where is the demo, and what does it show — not the demo's own
page moved to a second host.

**The new trust this introduces, named rather than glossed.** The apex page
becomes the party a reader reaches *first*, and the one whose link sends
them on to the demo. Cloudflare Pages could serve a page whose link points
somewhere else, or whose screenshots lie — that is a real capability handed
to a real party, and this ADR does not pretend otherwise. It is weaker than
the code-delivery trust ADR-0019 already discloses: a wrong link is visible
to anyone who reads the address bar or the anchor text before clicking,
where a subtly modified wasm client is invisible to everyone who does not
audit the bytes. It is also not much of a *marginal* addition, because a
Cloudflare account compromise already reaches the whole zone — DNS included
— so the same compromise could already repoint the `demo.` record itself
(`docs/threat-model.md` §4.2). What this decision adds is a cheaper, more
visible way to cause a class of harm the threat model already treats the
Cloudflare account as capable of.

**The alternative considered and rejected: serve the apex from the VM's own
Caddy.** Folding `risepir.org` into the Caddyfile that already serves
`demo.risepir.org` would tie the apex page's uptime to the VM's uptime —
exactly the failure this ADR exists to remove. A mitigation for "the demo
goes to sleep" that itself goes to sleep with the demo is not a mitigation.

**What this explicitly does not change.** The `demo.` record stays DNS-only
/ unproxied at Cloudflare, exactly as deploy.md §3.7 and `docs/threat-model.md`
§4.2 require — this decision adds a Pages deployment at the zone apex, it
does not touch the `demo.` `A` record or put Cloudflare's proxy in front of
it. No CDN fronts the demo page or the PIR transport. The PIR routes still
emit no CORS headers, and nothing here needs them to.

The landing page restates ADR-0019's residual-trust disclosure in its own
section rather than assuming a reader who lands on the apex will eventually
find it on the demo page — so the disclosure travels with the canonical URL
a paper would cite, not only with the page that happens to serve the
working demo.

**Status:** decided **and deployed** 2026-08-17. `risepir.org` and
`www.risepir.org` are live on Cloudflare Pages, verified serving over a valid
certificate **while the VM was in `TERMINATED` state** — the one condition that
actually tests the claim, since a page that only works while the demo is up
would not have solved anything. Evidence, including the certificate and the
simultaneous `demo.` timeout, is in deploy.md §3.7; roadmap C2 is closed by it.

### ADR-0044 — Apache-2.0 only; drop the MIT arm **[NEW — supersedes the README's "dual-licensed, matching the upstream IKPIR primitive"]**

**Chosen:** license this workspace under Apache-2.0 alone. `LICENSE-MIT` is
deleted, `workspace.package.license` becomes `"Apache-2.0"`, and the inbound
contribution term in `CONTRIBUTING.md` matches.
**Rejected:** keeping `MIT OR Apache-2.0`, the Rust-ecosystem default this repo
started with.

**Why.** The two arms are not equivalent for *this* subject matter. MIT grants
copyright permission and says nothing about patents; Apache-2.0 §3 adds an
express patent grant from every contributor over anything their contribution
necessarily practises, plus termination of that grant for anyone who files
patent litigation alleging the Work infringes. Offering both arms means a
recipient may take the MIT one and thereby take *none* of that patent
protection — the weaker arm sets the effective floor, so the dual license
silently makes §3 optional. Lattice cryptography is not a hypothetical patent
neighbourhood: RSA, Diffie–Hellman, ECC and NTRU were each encumbered for most
of their commercial lives, NTRU — a lattice scheme — until 2017. A PIR
implementation should not hand out an arm that waives its own patent peace.

**What this costs, explicitly.** GPLv2-only projects can no longer incorporate
this code; the MIT arm was the bridge, because Apache-2.0's retaliation clause
is an "additional restriction" GPLv2 forbids (GPLv3 is unaffected). We accept
that: no known consumer is GPLv2, and this is a research PoC, not a library
courting broad downstream adoption.

**What this does not change.** `deny.toml`'s `licenses.allow` list keeps `MIT`
— that list governs what the workspace may *link*, and much of the dependency
tree is MIT. Consuming an `MIT OR Apache-2.0` dependency (including the pinned
IKPIR primitive) while licensing our own work Apache-2.0-only is ordinary and
requires nothing from either side: each license governs its own code. The
divergence from IKPIR's dual license is deliberate, not drift — the README used
to cite matching IKPIR as the reason for the MIT arm, and that reason is what
this ADR overrides.

**Status:** decided 2026-08-17. Clean to do because the repo is private and
single-author: a license grant is irrevocable, so relicensing only ever binds
future recipients, and here there are no past ones to grandfather.

### ADR-0045 — The IKPIR dependency resolves from a **public personal fork** at tag `v0.1.0-perf`; `orochi-network/IKPIR` is deliberately untouched **[NEW — supersedes ADR-0021's private-primitive credential wiring and ADR-0022's rationale; records the provenance tradeoff this leaves behind]** **[RETUNED by ADR-0046 — the pin advances from `v0.1.0-perf` to `v0.2.0-perf`; the pinning mechanism, tag-immutability rule, and provenance tradeoff recorded here are unchanged]**

**Chosen:** pin `ikpir-common` / `segmented-cuckoo` / `ikpir-server` at
`{ git = "https://github.com/bao-ninh-orochi/IKPIR", tag = "v0.1.0-perf" }` — an
annotated, SSH-signed tag on the `perf/optimized` tip of a **public** personal
fork — and publish this PoC as a **standalone** repository,
`orochi-network/private-eth-getbalance`.
**Rejected:** four alternatives, each for a concrete reason, below.
**Why:** the pin had to move — the old `rev = "0f3b99b"` lived only on a private,
detached archive, so the workspace as imported did not build for anyone but its
author — and every path that would have kept the dependency inside the org turns
out to be closed. What follows is which ones, and how they close.

**Rejected: point at `orochi-network/IKPIR` main.** This is the one everybody
will ask about first, and it is not a preference — the workspace would not
build. Upstream main's `ikpir-common` declares **no `[features]` section at
all**, so there is no `parallel` feature for a dependent to enable or subtract;
and neither `backend/gemm.rs` nor `backend/prg.rs` exists there. ADR-0019's
arrangement depends on that feature existing in both directions at once: every
crate here re-enables `ikpir-common/parallel`, and `risepir-wasm` alone
subtracts it, because rayon has no threads to fan out to on
`wasm32-unknown-unknown` and panics rather than degrading. Against upstream
main there is nothing to subtract and nothing to re-enable. This is structural,
not a performance preference.

**Rejected: push `perf/optimized` to `orochi-network/IKPIR` and pin that.** The
right answer in principle, and unavailable in practice: on that repository this
author has `{"admin":false,"maintain":false,"push":false,"pull":true,
"triage":true}` and is a plain org member. No branch creation, no tag creation,
no direct push. A pull request cannot substitute, because **a PR's base branch
must already exist** — the very thing the permission denies. Asking an org owner
to create it was ruled out for this change. So the org repository's `main` is
left exactly as it was (`2a9ef82`), with no new branch, no new tag, and no PR
against it; that was a deliberate constraint on this work, not an oversight.

**Rejected: ship this PoC as an example crate inside IKPIR,** which would have
made the dependency internal and the whole question moot. Three blockers. MSRV:
IKPIR pins 1.85.0 for its paper numbers, this workspace pins 1.96.0, and one
repository cannot honour both. `.cargo/config.toml`: both repositories carry
one and cargo reads only the *build's* workspace root, so the two would collide
rather than compose. CI: the library's gates would acquire a dependency on live
Ethereum RPC and on headless Chromium, which is the wrong thing to make a
reference implementation's `main` depend on.

**Rejected: vendor IKPIR into this tree.** ADR-0021 already rejected it for
drift and bloat; nothing about going public changes that, and vendoring would
also erase the provenance the tag makes legible.

**A tag, not a rev.** `v0.1.0-perf` is annotated and signed, and immutable by
convention: a future perf revision gets a **new** tag, never a moved one. So it
pins exactly as hard as a rev while naming *why* that commit. Two properties
were verified before it was cut, because the deployment depends on both: its
tree under `crates/` is **bit-identical** to `0f3b99b` (tree
`0a1267c182eb526ed807b27a53b47980b8a7d886`), so no kernel, no hash lineage
(`xxh3_128` / `RPST3`) and no PIR geometry moved — every number in
`docs/numbers.md` carries over unmeasured, and the 24 GB state file on the
deployment VM still loads; and the branch is `0f3b99b` merged with upstream
`main`, so it is a strict **superset** of the org's reference implementation
rather than a divergence from it.

**What going public buys, concretely.** ADR-0021 fetched the then-private
primitive with a fine-grained PAT stored as the `IKPIR_TOKEN` Actions secret,
wired through a `git config url.<...>.insteadOf` rewrite in five places in
`ci.yml` and two in `nightly.yml`; ADR-0022 then moved `cargo deny` host-side
specifically so it could *see* that credential. All of it is deleted here. CI
now fetches the dependency anonymously — verified by an unauthenticated
`git clone --branch v0.1.0-perf`. `cargo deny` stays host-side, for the reason
that survives: one identical toolchain and config path for every cargo-touching
job. `.cargo/config.toml` keeps `git-fetch-with-cli = true` for the same
one-transport reason, no longer a credential one. `deny.toml`'s `allow-git`
already named this exact URL and needed no change.

**The tradeoff, stated plainly.** This leaves an Orochi artifact whose build
resolves a dependency from an individual's personal account. That is a real
provenance and continuity cost: the fork is a single point of control, and if
it were deleted, renamed, or made private, **every build of this repository —
including its CI — would break.** It is accepted here because the alternatives
are "does not build" and "cannot be done with the permissions available", not
because it is good. The honest exit is upstreaming `perf/optimized` (or an
equivalent `parallel` feature) into `orochi-network/IKPIR` and repointing the
pin at an org-owned tag; that is a decision for someone with push rights there,
and it is a one-line change in the root `Cargo.toml` when it happens. Until
then `bao-ninh-orochi/IKPIR` must not be deleted, renamed, or made private.

**Status:** decided 2026-08-19, with the import of this project into
`orochi-network/private-eth-getbalance`. `v0.1.0-perf` = commit `adecd9c`.

### ADR-0046 — Take the `v0.2.0-perf` pin bump (true discrete-Gaussian LWE error); nothing here moves **[NEW — re-affirms ADR-0045's pinning mechanism; the tag value advances from `v0.1.0-perf` to `v0.2.0-perf`]**

**Context.** IKPIR's SimplePIR / Row-KOPIR backend changed its LWE error
sampler on the fork's `perf/optimized` line (`orochi-network/IKPIR#33`): a
rounded continuous Gaussian (`z ~ N(0, σ²)` drawn by Box–Muller, then rounded
to the nearest integer) becomes a true discrete Gaussian `D_σ` with
`P(X = x) ∝ exp(−x²/(2σ²))` — the distribution the lattice-estimator call
this repo's security posture rests on actually names (`Xe =
ND.DiscreteGaussian(6.4)`), and the one both SimplePIR reference
implementations sample (ahenzinger/simplepir `pir/gauss.go`; mpc4j
`IntVector.createGaussian`). Exactly two commits sit on top of `v0.1.0-perf`
(`adecd9c`): the sampler change and a version bump to workspace version
0.2.0, tagged `v0.2.0-perf` (commit
`d91c75fb807d25807104c29b1931f846f007379a`). σ is unchanged at 6.4; the
public API (`IkpirServer`/`IkpirClient` and every trait method this repo
calls) is unchanged.

**Chosen:** take the bump — move `ikpir-common` / `segmented-cuckoo` /
`ikpir-server` (root `Cargo.toml`) and the fuzz workspace's matching pins
(`fuzz/Cargo.toml`) from `tag = "v0.1.0-perf"` to `tag = "v0.2.0-perf"`,
re-resolve both lockfiles to the same commit, and change nothing else. This
is ADR-0045's own tag-immutability rule doing exactly what it was built for:
"a future perf revision gets a new tag, never a moved one."

**Rejected:** staying on `v0.1.0-perf`. Its rounded-continuous-Gaussian
sampler is a common practical shortcut, but it is not the distribution the
security estimate assumes — there is no reason to keep drawing from the
wrong one once the right one is a no-cost pin bump away.

**Why nothing else moves.** The diff is contained to error sampling: no
kernel, no hash lineage (`xxh3_128`/`RPST3`), no PIR geometry, no
`plaintext_bits`/`fingerprint_bits` selection touched. So ADR-0042's
derivation (κ ≈ 61) stands, every size in `docs/numbers.md` §4 stands, and a
state file written by a `v0.1.0-perf` build still loads — `STORE_ARITY` and
the `RPST3` format gate on hash lineage and geometry, neither of which
moved. What does *not* carry over automatically: `docs/numbers.md`'s
answer-latency figures were measured against `v0.1.0-perf` and are not
re-measured here (no kernel touched, so no material delta is expected, but
expected is not measured) — regenerating them is left for whoever next runs
`xtask bench --write` against this tag. That generator's own provenance
string (`crates/xtask/src/bench.rs`'s `BenchReport` output, the paragraph
`docs/numbers.md` opens with) is corrected in this same PR, so the next
`--write` names `v0.2.0-perf` and this ADR instead of silently repeating
the `v0.1.0-perf`/bit-identical claims being corrected here.

**Status:** decided 2026-09-02, closing
`orochi-network/private-eth-getbalance#2`. `v0.2.0-perf` = commit
`d91c75fb807d25807104c29b1931f846f007379a`.

### ADR-0047 — Bounded in-order block prefetch for the follow loop; `--prefetch` defaults to 1 **[NEW — a catch-up accelerator only; changes nothing about apply, reconcile, autosave or the journal]**

**Chosen:** a small, strictly in-order lookahead over the *fetch* half of
the follow loop (`crates/risepir-rpc/src/prefetch.rs`, `BlockPrefetch`).
New `--prefetch <k>` (default **1**, max `mainnet::MAX_PREFETCH` = 32):
while the loop applies block `n`, up to `k - 1` later blocks are already
being fetched. One `logln!` at startup names the depth in force. The
applier still asks for exactly `last + 1` every iteration and gets *that*
block or an error, so blocks are applied in strictly increasing order,
exactly once each.
**Rejected:** applying whichever prefetched block finished first (a
skipped or reordered block is a wrong balance — the first binding rule);
a default above 1 (it would silently change how every existing deployment
talks to its feed provider); an unbounded or self-tuning window (it is
someone else's free tier at the other end — ADR-0024); parallelising
`apply_block` or the reconcile/autosave/journal steps (ADR-0025's "the
applier's own task is the only writer" argument is exactly what keeps
`/answer` flowing during a save, and this must not touch it); and
prefetching past `finalized`.

**The problem, measured.** On 2026-09-02 the complete-set deployment
restarted from a state file saved 2026-08-26 and replayed at ~**1.1
blocks/s** against dRPC, while `apply_block` took ~**4 ms**. The loop was
idle on the network ~99.6% of the time: ~1–2 s per
`debug_traceBlockByNumber` plus the `HTTP 408` refusals ADR-0024 exists
for. 52,000 blocks ≈ **13 h** of catch-up during which the deployment
serves a labelled-stale head. Overlapping the fetches is the whole
difference; nothing else in the loop is on the critical path.

**Why this is safe here, and would not be on `latest`.** The lookahead is
clipped to the `finalized` block the loop last polled. `finalized` cannot
reorg (ADR-0007), so a block fetched before it is applied can never turn
out to have been the wrong block — the clip is not a politeness bound, it
is the correctness argument. On a `latest`-following deployment the same
code would be unsound.

**The invariants, and where each is enforced** (`prefetch.rs`):

1. **In order, nothing skipped.** `BlockPrefetch::fetch(n)` returns block
   `n` or an error, never a later block that finished first. On error the
   slot is cleared, so the loop's existing retry (same `n`, same
   `RETRY_INTERVAL`, same log line) re-issues the same
   `RpcFeed::block_update(n)` down the same endpoint chain. Later blocks
   stay in flight, untouched and unreachable, until `n` applies.
2. **At most `k` in flight.** The window is `n ..= min(n + k - 1, head)`,
   refilled only from `fetch`.
3. **Never past the head.** `set_head(finalized)` is called once per poll;
   the sweep there also aborts anything above a (theoretically) regressed
   head, so the invariant holds unconditionally.
4. **`k = 1` is the old loop's call sequence and retry semantics.** One
   fetch issued and awaited per applied block, in block order, retried the
   same way on failure — pinned by
   `depth_one_reproduces_the_pre_prefetch_call_sequence`, which runs a
   driver written the way the loop's body was before this ADR against the
   same mock and asserts the two call sequences are *equal*. It is not
   "byte for byte" in every observable, and the difference is worth
   naming: at any depth the fetch now runs in a spawned task, so a
   **panic inside `block_update` is contained** and becomes a
   `FetchFailure::Task` retried every `RETRY_INTERVAL` with a loud log
   line, where before it unwound out of `follow_loop` and stopped
   following silently. That is strictly the safer direction — a panicking
   fetch never applied a block, so no answer can be wrong, and the loud
   retry is visible where the silent stop was not — but it is a change,
   not an identity.

**A fetch task that panics is a failed fetch, not a skipped block**
(`FetchFailure::Task`): it retries like any other failure. Giving up on
the block is the one thing that is never allowed, and a panic in a fetch
is evidence about the fetch, not about the chain. This is also the one
place `--prefetch 1` is not literally the old loop — see invariant 4.

**The follow loop re-checks the block number it got** (`mainnet.rs`,
immediately after the `FetchedBlock` destructure): `update.block != n`
is a `CRITICAL` halt. It cannot fire against this implementation —
`fetch(n)` returns block `n`'s own task or an error — and it is there
anyway, because the prefetcher schedules without validating the payload
(`a_mislabelled_block_is_passed_through_for_the_caller_to_reject`) and
because applying one block's *absolute* post-state as another's is
exactly a silently wrong balance, which nothing downstream would catch.

**Evidence.** Eight unit tests in `prefetch.rs` drive a mock
`BlockSource` with scripted per-block latencies, failures and panics under
`#[tokio::test(start_paused = true)]`, so the latencies are logical time
the runtime auto-advances — the orderings are exact, not wall-clock races
(this is the one new dev-dependency feature: `tokio/test-util`, test-only,
same supplier and version). The four that carry the acceptance criteria
were each checked against a mutation that breaks the property: removing
the lookahead fails the ordering/concurrency and held-blocks tests;
removing the head clip fails the head-bound test; forcing `depth >= 2`
fails the `k = 1` equivalence test.

**Measured against real mainnet** (`docs/deploy.md` §5.10, 2026-09-02):
one saved `--partial` state file replayed four times over the same
85-block gap — **0.69 / 0.75 blocks/s at `--prefetch 1`** against
**1.29 / 1.39 at `--prefetch 8`**, ≈**1.86×**, with the order reversed
between the pairs so a warmed provider cache cannot explain it. Not 8×:
the endpoint's own concurrency limit and per-call latency are what the
window runs into. And the part that matters more — the three runs that
stopped at the same block produced **byte-identical** state files
(`sha256 0b550ff4…`, 116,526,275 B), one sequential and two 8-deep
concurrent. Same cells, same encoded hints; the lookahead moved when the
fetches were issued and nothing else.

**Cost accepted:** up to `k` blocks' raw JSON responses in memory at once,
and up to `k` concurrent connections to a keyless provider that may rate-
limit — which is why the flag is opt-in, capped, and documented as a
catch-up tool rather than a permanent setting. While caught up,
`finalized` is a block or two ahead at most, so the window naturally
degenerates to 0–1 and `--prefetch 8` behaves like `--prefetch 1`.

**Status:** decided 2026-09-03, closing
`orochi-network/private-eth-getbalance#5`. The live measurement above is a
laptop `--partial` replay of 85 blocks; the complete-set box has not run a
multi-thousand-block catch-up under this flag yet, so treat 1.86× as the
shape of the effect, not as the number to quote for a 52,000-block
replay.

### ADR-0048 — Measure the deployment from inside it: per-block CSV, flag-gated `/answer` timing headers, `time-setup`, and a client probe that never garbage-collects **[NEW]**

**1. Per-block server instrumentation: an opt-in CSV in the follow loop.**

**Context.** B7 (mutation counts), B8 (apply time) and B9 (delta bytes) are
per-block quantities, but nothing before this ADR recorded them per block:
`GET /metrics` (ADR-0039) exposes only cumulative counters and a
request-latency histogram, neither of which can be un-summed back to
"block 25,900,113 took 4.2 ms and inserted 37 keys," and the operational
log line names only the current head and periodic save/replay summaries,
not a stable per-field schema a script could parse without re-deriving
column meaning from prose that has already changed once (the RFC 3339
timestamp prefix).

**Chosen:** `--block-metrics-csv <path>` (mainnet, off by default;
`crates/risepir-rpc/src/block_metrics_csv.rs`). The follow loop already
calls `NodeState::apply_block_reporting` — not the older `apply_block` —
for every block, under the one write-lock acquisition it always needed
anyway; `--block-metrics-csv` gates only whether a row is appended, so
leaving it off costs nothing beyond the outcome the loop already computes.
One row per successfully applied block:
`block,applied_at_unix_ms,changes,credits,inserts,updates,deletes,noop_deletes,touched_cells,store_ms,fold_ms,patch_ms,apply_ms,lock_wait_ms,delta_bytes,answers_since_prev_block,answer_compute_ms_since_prev_block,feed_fetch_ms,finalized_block`.
B8 is timed exactly as `NodeState::apply_block` already timed it —
wall-clock around the inner `RisePirServer::apply_block_reporting` call only,
starting after the write lock is already held — so `apply_ms` excludes
lock wait by construction, and `lock_wait_ms` (time queued behind another
writer or a slow reader under tokio's write-preferring `RwLock`) is its
own column, never folded in. `delta_bytes` is `BlockDelta::encoded_len()`,
the exact byte count `encode_block_delta` would produce for this block —
the same bytes served at `GET /delta/{block}` — computed after the write
lock releases, so it is never itself timed. The interference columns are
`answers_since_prev_block` (this block's cumulative `/answer` count minus
the previous applied block's) and `lock_wait_ms`, so B8 can later be split
quiet-vs-probe-adjacent.

**Rejected:** deriving per-block numbers from `/metrics` scrapes — a
poller sampling a cumulative counter on some external cadence cannot
attribute a delta to one specific block once more than one block applies
between two scrapes, and the follow loop's own pace varies by orders of
magnitude (several blocks per second during a catch-up replay, roughly
one every ~12 s once caught up to head), so no fixed scrape interval
reliably lands exactly one sample per block; and parsing the operational
log — its format is prose for
a human, has already changed once with no stable per-field contract, and
a future wording change would silently break a scraper with no error,
exactly the "silently wrong" failure class the binding rules exist to
prevent, here applied to a measurement rather than a balance.

**Why one row per block, not one row per probe trial.** The two
client-side CSVs (`--queries-csv`, `--blocks-csv`) already capture what
one query costs; B7/B8/B9 are what one block application costs, an event
with its own cadence — once per mainnet block, independent of whether any
query ever asks about it — so folding them into the trial schema would
force every trial row to carry mostly-empty apply-time columns or every
block row to carry mostly-empty query columns. Keeping them separate,
joined only by `block`, is what lets `xtask report` treat "one private
query" (§A) and "one block" (§B) as the independent axes the report
actually measures.

**2. Flag-gated `/answer` timing headers for A3 and A4.**

**Context.** A3 (network time attributable to the wire, not the server)
can only be recovered by subtraction —
`answer_wire_us − server_handler_ns/1000` — if the server reports its own
handler time on the same response the client already receives; without it
A3 collapses into A5/finish, misattributed to the client. A4 (the
server's own answer-compute time) is the input to that subtraction and a
number worth reporting in its own right.

**Chosen:** `--answer-timing-header` (mock/mainnet, off by default). When
set, `POST /answer` carries `x-risepir-answer-compute-ns` and
`x-risepir-answer-handler-ns` response headers, timed once inside
`NodeState` and read by the client through the same
`risepir_http::NetSink` instant pair that already brackets the call — no
second timer, no second code path. Both are safe to expose: `/answer`'s
cost is a dense matvec over the whole database for every query regardless
of which account was asked, so nothing about answer-compute time depends
on the query's content (ADR-0039's non-side-channel argument applies
unchanged). What is not automatically safe is making any new per-request
server timing a standing public default; a flag defaulting off keeps the
public deployment's normal response shape unchanged and turns the headers
on only for a campaign's duration.

**Amended 2026-10-06.** The owner turned the flag on permanently for the
public demo, so the page can show the server's compute time next to the
browser's round trip. The argument above is unchanged: compute time is
content-independent, and the client already observes the whole round
trip. The flag still defaults off in the binary.

**Rejected:** a separate timing ping alongside each `/answer` call to ask
the server how long the real call took — it would travel its own path
(its own TCP round trip, or, even with keep-alive, its own framing with
no guarantee of the same connection reuse the timed call got), so any gap
between the ping's report and the real call's wire time would be an
unexplained residual with no way to attribute it to network jitter versus
the ping's own overhead — exactly the ambiguity headers on the real
response avoid by construction.

**Why headers, not a body field.** `/answer`'s response body is the
wire-format PIR answer, decoded on the hot path by both the CLI rewind
client and the wasm-in-browser client; a timing field in the body would
mean either a wire-format version every campaign has to reconcile or a
client-side branch to skip a field it does not use. Headers reach
`NetSink`'s instrumentation without touching the body decode at all, and
are absent by default exactly like the flag producing them.

**3. `time-setup`: the real setup cost, and a byte-for-byte proof for the
incrementally patched hints.**

**Context.** C13 is "how long does this deployment's setup cost," but
`SimplePirBackend::server_setup` samples a fresh random seed on every
call, so a live re-run can never be compared byte-for-byte against what a
years-old snapshot bootstrap actually persisted — and the number that
matters more for a deployment that has been patching incrementally ever
since is not "does a fresh setup look plausible" but "do the hints
actually being served still equal `Aⱼᵀ·Dⱼ` for the store as it stands
today," which nothing checked before this.

**Chosen:** `risepir-rpc time-setup --state <file> [--out <json-path>]`
loads a state file exactly as `mainnet --state` does, then times
`RisePirServer::full_rebuild()` — the same
`O(arity × n_rows × lwe_dim × row_width)` setup computation the original
snapshot bootstrap ran, now over the currently loaded, already-patched
store — for `setup_seconds`. Separately, and alone gating the tool's exit
code, `persisted_hints_exact_match` reproduces each segment's hint from
public data alone: `SimpleParams::seed` (persisted in every
`ServerParams`) is expanded via the deterministic
`IndexPirBackend::expand_hint_material`, and a zero-initialized hint is
patched with the entire store's cells expressed as deltas from zero,
chunked (`EXACT_CHECK_CHUNK_ROWS` cuckoo-bucket rows at a time,
`HintPatchMode::RowLevel`) so the transcript never materializes the whole
multi-GB store at once — verified at three shapes, including a ragged
tail, that chunking does not change the final hint. The result is a
literal `Vec<u32>` equality against what is actually on disk.

**Rejected:** comparing against a fresh `server_setup` byte-for-byte —
impossible by construction, since it samples a new seed every call, so
"differs" would be true even for a perfectly healthy deployment; and
reporting the sampled per-row decode check (a handful of representative
rows per segment, decode-verified against the store's raw cells) as the
headline correctness number, the original plan — it only proves some
independent path agrees the data looks right, not that the persisted
hints equal what patching should have produced, so it is kept as
`persisted_hints_decode_ok`/`rebuilt_hints_decode_ok`, reported for
diagnostics and never ANDed into the exit code.

**Why this is exact, not approximate.** `server_patch_hint`'s row-level
realization is linear and its updates are associative wrapping-`u32`
addition, so any chunking of the same total delta set reaches the
identical final hint — the chunking is a memory bound, not an
approximation — and `RowLevel` (rather than the per-block `EntryLevel`
`apply_block_reporting` uses day to day) is the cheaper realization once
nearly every row of the store is touched, which the whole-store-from-zero
transcript always is.

**4. The client probe: one pinned session, the product's own code path,
no garbage collection.**

**Context.** A1–A6 have to describe what a real client of this product
experiences, not a purpose-built benchmark harness's best case; the two
things a benchmark harness typically does differently from a real client
— a fresh, freshly warmed session per measurement, and periodic garbage
collection to keep memory flat — are exactly the two things neither the
CLI `client` nor the wasm-in-browser client does today.

**Chosen:** `risepir-rpc probe --pir-url <url> --queries-csv <p>
--blocks-csv <p>` drives `PrivateEth::get_balance` — the crate's own core
call, the same one every deployment mode's JSON-RPC surface reaches into
for `eth_getBalance` — now sharing `risepir_http::NetSink`'s
instrumentation instead of the probe re-implementing timing around a
separate copy of the client logic. One session is built at the run's
start, pinned at its `/setup` (block₀), and followed forward for the
whole run; `RisePirClient::collect_garbage` is never called. Every
network call is timed client-side; A3 is the client-measured
head+sync+answer wire time minus the server's
`x-risepir-answer-handler-ns` (decision 2), and `residual_us` is written
as an explicit column, defined as the
subtraction and never distributed over the other terms, so
`t_total_us = build_us + head_wire_us + sync_wire_us + answer_wire_us +
setup_wire_us + finish_us + residual_us` closes by construction. Every
row carries `stale_blocks` and `delta_cells`, so A5 is reported over a
stated, growing staleness range and binned by it, rather than pretending
the client stays freshly synced. Every successful trial's decoded balance
is compared against `--confirm-url`'s `eth_getBalance` at the same
explicit block height, in plaintext, after the trial's clock has already
stopped, so the check never enters A1; `found`, `provider_match`, and
`provider_hex_match` (numeric and exact-string agreement) are the only
address-or-balance-derived bits any row carries — no address, balance, or
formatted error body is ever written to a CSV, a log line, or an error
message.

**Rejected:** probing purely over JSON-RPC instead of the library call
directly — the JSON-RPC response never carries the block height the
answer was actually decoded against, only the balance, so there would be
no way to ask the confirm provider about the same height the PIR answer
used, only "latest," which ADR-0007 already establishes is roughly 13
minutes stale and therefore the wrong comparison; a fresh session per
trial — the complete-set client holds 553.82 MB of hint and roughly
1.11 GB resident once `A` is expanded, so a fresh `/setup` per trial
would multiply the run's own bandwidth and memory cost past what the
campaign window could afford, and would measure re-sync cost instead of
steady-state query cost; and a garbage-collecting client — neither
shipped client ever calls `collect_garbage`, so a GC'd probe would report
a staleness operating point no real user of this product experiences.

**Why the `--confirm-url` exception does not weaken the privacy claim.**
The PIR query itself never carries the address to any party able to also
learn which account was asked; the confirm call is a second, independent
request to a different operator, made in plaintext by design, because
there is no way to ask "was this answer right" without telling someone
what was asked — `--no-confirm` turns it off entirely, leaving a run
where the address reaches no network peer at all.

**5. Report data discipline (`xtask report`).**

**Context.** A campaign run produces four raw files (trials, client
blocks, server blocks, one setup measurement) that only become a citable
number once someone decides how to summarize them; every one of those
decisions — which percentile method, what a violated budget identity
means, whether a byte count was timed or computed from geometry — is
exactly the kind of silent-methodology gap that makes a number impossible
to audit later.

**Chosen:** `xtask report` fixes every one of those decisions as code
rather than as a per-run judgment call. Percentiles are nearest-rank —
the 1-based rank `ceil(q·n)`, an actual sample, never interpolated — for
every `p50`/`p95` in the document. `n` counts only `--trials` rows whose
`error` column is empty (the block CSVs carry no `error` column, so their
`n` is every parsed row, filtered further to single-block fetches for
B9/B10). Every rendered number is labelled `measured` (read off a raw
column), `computed` (a closed-form function of `Geometry::sizes`, never
timed), or `derived` (arithmetic on other reported rows). The budget
identity is asserted per row, with the worst violation and its trial id
surfaced rather than averaged away. B8 is reported both as a whole and
split quiet-vs-probe-adjacent using `answers_since_prev_block` (decision
1). Every raw CSV the report was built from is committed alongside it, so
any statistic in the write-up can be recomputed independently of this
tool.

**Rejected:** a report that prints summary statistics without a raw-file
trail — it would make every number in the paper a claim to be trusted
rather than a computation to be checked, exactly backwards from this
repo's own standard that the log is what makes a decision auditable,
applied here to data instead of decisions.

**Why nearest-rank specifically.** It always names a sample that was
actually observed, never a value interpolated between two real
measurements, so a reported `p95` traces to one real trial or block — the
same standard the budget-identity check and the
`measured`/`computed`/`derived` labelling hold every other number in the
report to.

**Status:** decided 2026-09-02 for orochi-network/private-eth-getbalance#4; instrumentation in this PR, the campaign data and report in a follow-up.

### ADR-0049 — Self-hosted webfonts on both origins; no font CDN **[NEW]**

**Context.** The `demo.risepir.org`/`risepir.org` redesign (#12; landing
#13, demo #14) adopts
Raleway (prose) and JetBrains Mono (addresses, hex, byte counts, block
numbers, balances) as its typefaces, in place of the system-font stacks
every page used until now. Both origins need the same two families; the
demo in particular has a real constraint the landing page does not: it is
served under the CSP in `crate::web::CSP` (`crates/risepir-http/src/web.rs`),
whose `font-src 'self'` already rules out fetching a font from anywhere but
this same origin.

**Decision.** Self-host subset `woff2` files on both origins rather than
point either one at a font CDN. On the demo: three files under `web/fonts/`
(`raleway.woff2`, `raleway-italic.woff2`, `jetbrains-mono.woff2`), served
through three new fixed `MANIFEST` routes (`/fonts/raleway.woff2`,
`/fonts/raleway-italic.woff2`, `/fonts/jetbrains-mono.woff2`), exactly like
every other file `crate::web::WebAssets` serves — read once at startup, no
path-to-filesystem translation, content type `font/woff2`. `site/fonts/` on
Cloudflare Pages (#13) carries the landing page's copies, outside this
crate's manifest entirely.

**Why not Google Fonts or any CDN.**

1. On the demo, `font-src 'self'` would have to be relaxed to `font-src
   'self' fonts.gstatic.com` (or similar) to let the browser fetch from a
   CDN at all. The CSP is load-bearing here — ADR-0019 states plainly that
   the delivered page is *structurally* unable to reach a third party, and
   `font-src` is one of the directives that makes that true. Loosening it
   for a stylistic choice, when self-hosting costs nothing but a few
   checked-in files, is not a trade worth making.
2. A font CDN request is a third-party request: it hands the visitor's IP
   address, request timing, and (depending on the CDN) a `Referer` header
   naming this page to an operator who is not RisePIR and was not asked.
   That is exactly the kind of request the landing page's own "no external
   requests" rule (`site/README.md`) and the demo's CSP both exist to rule
   out — a page whose entire point is caring who sees your requests should
   not itself be the reason a new party sees one.
3. Fonts served from another origin can change under a pinned page: a CDN
   entry can be repointed, versioned differently, or simply go away, and
   nothing here would notice. A checked-in, hashed, self-hosted file cannot
   change without a commit to this repository.

**Licensing.** SIL Open Font License 1.1. `web/fonts/OFL-Raleway.txt` and
`web/fonts/OFL-JetBrainsMono.txt` are committed next to the font files they
license — but are **not** served: they carry no `MANIFEST` route, so
`GET /fonts/OFL-Raleway.txt` is a plain `404` like anything else not on the
list. Nothing on the page ever needs to fetch a license text; it is
provenance for this repository, not an asset the client loads.

**Provenance.**

- **Raleway** — `Raleway[wght].ttf`, `Raleway-Italic[wght].ttf`, and
  `OFL.txt`, from `google/fonts` `ofl/raleway/` at commit
  `0502fee975d3237bc9fa43b4b221c4e01bfdb054` (Version 4.026). Source
  sha256: `8bbcc3eb8275c388f4bcd998832f8a4b943eadbaf6a595205312774b5951aefb`
  (upright), `96629caf2202183fab46c70237055a7d67e6a5400b85413d45a77ed6f2a0770c`
  (italic).
- **JetBrains Mono** — `fonts/variable/JetBrainsMono[wght].ttf` and
  `OFL.txt`, from the `JetBrains/JetBrainsMono` GitHub release **v2.304**
  (the latest stable tag at the time this ADR was written), asset
  `JetBrainsMono-2.304.zip`. Sha256:
  `6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf` (zip),
  `662a196d58f1183bf2d77428b6d5283fe3f45161ab021bea4036bc98e5cac016` (ttf).
- **Subsetting** — `pyftsubset` (fonttools 4.66.0 + brotli 1.2.0, both from
  PyPI) with `--unicodes=U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,
  U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2190-2199,
  U+2212,U+2215,U+2248,U+25B8,U+25CB,U+2713,U+FEFF,U+FFFD
  --layout-features='*' --flavor=woff2`, keeping the variable `wght` axis
  (a single file spans the weight range each `@font-face` in `web/style.css`
  declares, rather than one file per weight).
- **Outputs** (checked in at `web/fonts/`, sha256): `raleway.woff2`
  62,112 B, `73543c3be3a1e52c9c84e73394bc22633e0f9de929f6dea29bc089377bb2e44b`;
  `raleway-italic.woff2` 66,356 B,
  `f28a28fc074aee8afe474bfddca51167fd0244819dbdcfbc71dd37a487abd9d2`;
  `jetbrains-mono.woff2` 48,264 B,
  `00a7d17cd3bd763413e1ccaeb3fcf0a0dd52231583ab495e306e759dec53a4ef`.

**Cost.** ~177 KB total per origin (three files, once each) — negligible
next to the 553.82 MB hint the same page downloads once per session
(`CLAUDE.md`'s "The live GCP deployment"). Served with `Cache-Control:
no-store`, like every other asset `asset_response` returns: this is a
deliberate non-special-case, not an oversight — `crate::web`'s own docs
already explain why nothing under `web/` is cached (the wasm client's
integrity matters more than a few hundred KB of repeat-visit latency), and
a font file gets no exception carved out for it. A returning visitor's
browser re-fetches ~177 KB of font bytes on every load, which is the price
of that policy applied uniformly rather than a new cost this ADR
introduces.

**Metrics.** `route_label` (`crates/risepir-http/src/node.rs`) gains the
three font paths in its existing `"asset"` arm, so `risepir_requests_total`
counts them alongside every other static file rather than letting them
fall to `"unmatched"` — the same property `tests/web.rs`'s
`every_front_end_route_is_counted_in_the_request_metrics` already pins for
the other eight routes, extended to cover these three (asset count moves
from five to eight of the manifest's now-eleven routes).

**Consequence.** Adding any file to `web/` still needs a `MANIFEST` route
and a `route_label` entry — this ADR does not change that rule
(`crate::web`'s own module docs state it), it is simply the latest thing to
follow it. A future new asset under `web/` (another font weight, a new
icon file) budgets for the same two-line change plus a `tests/web.rs`
assertion, exactly as these three did.

**Status:** decided and shipped 2026-09-24 for
orochi-network/private-eth-getbalance#14.

---

### ADR-0050 — Bootstrap against a head-tracking view: pin the export height, disable `--snapshot-rewind` **[NEW — amends ADR-0040 for a head-tracking-view source; ADR-0040's daily-table analysis, mechanisms and defaults are otherwise unchanged]**

**Context.** ADR-0040 measured and disclosed the snapshot export's
inexactness against `bigquery-public-data.crypto_ethereum.balances` as it
existed through 2026-07-31: a materialized **table** (`bq show`), rebuilt
once daily, with no per-row versioning and no block-number column to check
any row against. Against that source, `--snapshot-rewind`'s default of
**2000** (on by default, `0` disables —
`crates/risepir-rpc/src/main.rs:696`) is a deliberate safety margin:
getting `snapshot_block` slightly too low is "not merely safe but the
*documented default behavior*" (deploy.md §2.1), because the ordinary
forward replay re-derives the rewound window from the chain's own absolute
post-state.

On **2026-09-01**, every table in `bigquery-public-data.crypto_ethereum` —
including `balances` — became a head-tracking **VIEW**: it reads up to the
live chain head, atomic at ~the head block *at query time*, rather than at
a fixed daily-rebuild instant. This changes which of ADR-0040's two error
shapes applies. ADR-0040 modeled every CSV-vs-chain disagreement as either
"export ahead of B" (heals unconditionally via forward replay) or "export
behind B" (what `--snapshot-rewind` targets, by re-deriving that window
from the chain). A view queried at a known, pinned height is neither — it
is already exact at that height by construction, not an approximation the
rewind window needs to correct. Re-applying `--snapshot-rewind`'s relative
withdrawal credits (EIP-4895, `risepir_proto::BlockUpdate::credits`,
resolved against the store's prior at apply time) against an already-exact
base double-credits any recipient with no transaction in the rewound
window: the credit is real, but it lands on top of a balance that already
includes it.

**Decision.** Against a head-tracking view source: materialize a frozen
copy at one pinned height, verify that height independently, and bootstrap
with `--snapshot-block <pinned> --snapshot-rewind 0` — disabling the
rewind rather than leaving it at its default. `--snapshot-rewind 0` is a
real, already-supported value (`crates/risepir-rpc/src/main.rs:696`); this
ADR changes the *operating procedure* for a view-sourced bootstrap, not
the code.

**Pinning, as done on 2026-09-24 (deploy.md §5.13).**

1. Materialize a frozen copy of the view (a table snapshot taken once, not
   a live query re-run against a moving target).
2. Pin its height by matching busy addresses against an independent
   archive source at one explicit block: seven busy addresses (3 builders,
   WETH, the deposit contract, and others) matched dRPC archive balances at
   exactly one block, **26,044,934**.
3. Confirm that block finalized, with the same hash, on two further
   independent sources: publicnode and dRPC.
4. Bootstrap with `--snapshot-block 26044934 --snapshot-rewind 0`. The
   frozen copy held **207,747,454** nonzero rows.

**Evidence the result is correct.** Post-bootstrap audit: **0/210
disagreed** (Wilson 95% CI [0%, 1.80%]; the remaining samples in that batch
were `blastapi` 429s, excluded rather than counted as agreements). **11/11**
private lookups were byte-exact against an independent provider (Tenderly).
End to end, pinning and bootstrapping this way took **~30 minutes** on the
`e2-highmem-8`, against an estimated **~10.5–11.5 hours** to instead replay
the 149,789 blocks a stale state file would otherwise have needed to catch
up from scratch.

**What this does not change.** `parse_mainnet`'s default for
`--snapshot-rewind` is still **2000** (`crates/risepir-rpc/src/main.rs`) —
this ADR does not touch the code, only the operating procedure for a
view-sourced bootstrap; an operator who does not pass `--snapshot-rewind 0`
explicitly still gets ADR-0040's table-era default, which is still correct
for an actual daily-table source. Making the tool itself detect a view
source (e.g. via `bq show`'s `type` field) and choose the right value
automatically would be a separate change, not made here.

**Rejected:**
- **Leaving `--snapshot-rewind` at its default 2000 against a pinned view
  export.** ADR-0040's own model shows why this is wrong here, not merely
  unnecessary: the view is already exact at the pinned height, so there is
  no "export behind B" population left for the rewind to correct, and the
  credits it re-applies are real double-credits, not a conservative safety
  margin.
- **Changing the code's default value.** The default is correct for the
  (still supported, still real) daily-table case ADR-0040 was written
  against; the fix belongs in the operating procedure and in detecting
  which case applies, not in silently changing behavior for every caller
  regardless of source type.

**Status:** the decision was executed live on 2026-09-24 (deploy.md
§5.13); this ADR records it, for orochi-network/private-eth-getbalance#22.

### ADR-0051 — The scheduled nightly runs on the maintainer's fork, not on `orochi-network` **[NEW — amends ADR-0021's placement of the nightly; the jobs themselves are unchanged]**

**Chosen:** each `nightly.yml` job carries
`if: github.event_name != 'schedule' || github.repository_owner != 'orochi-network'`.
On `orochi-network/private-eth-getbalance`, the 03:17 UTC schedule still
fires, but both jobs (live feed gate, fuzz smoke) are skipped. The fork
`bao-ninh-orochi/private-eth-getbalance-work` runs the same file from its own
`main` and runs both jobs. `workflow_dispatch` is not gated, so a deliberate
on-demand run still works on either repo.

**Why:** the owner decided that scheduled work stays off the org repo and
runs on the maintainer's fork. The record should be clear about what this is
*not*: it is not a billing fix. Upstream is public and every job runs on
`ubuntu-latest`, a standard GitHub-hosted runner. GitHub's Actions billing
docs say usage is free "for public repositories that use standard
GitHub-hosted runners", so the ~14 min/night (fuzz smoke ~14.0 min, live gate
~0.5 min; 43 upstream runs measured 2026-08-19 → 2026-09-30) counted against
no quota. Nobody should re-gate or re-home the nightly later on cost grounds
from either side.

**Consequences:**
- The nightly's signal now lands on the fork, and so do its failure
  notifications. That covers live-gate drift at a provider (dRPC truncation,
  publicnode's archive-token refusal) and fuzz crashes. Upstream's Actions tab
  shows nightly runs with both jobs skipped, which is the gate working, not a
  broken workflow.
- A `nightly.yml` change reaches the schedule only after the fork's `main`
  is synced from upstream, because a scheduled workflow runs from the
  repo's default branch.
- GitHub disables a public repo's scheduled workflows after 60 days without
  repo activity. A quiet fork loses its nightly without any error, and
  `gh workflow enable nightly -R bao-ninh-orochi/private-eth-getbalance-work`
  brings it back.

**Rejected:**
- **Deleting the `schedule:` trigger.** The fork runs this same file, so
  that would stop the nightly everywhere, the opposite of the decision.
- **Disabling the workflow in upstream's Actions settings.** That needs write
  access the author does not have (`triage` only). It would also leave an
  active-looking workflow file that silently never runs, with nothing in the
  tree to say why, and it would take `workflow_dispatch` down with it.
- **Gating on `github.repository_owner == 'bao-ninh-orochi'`.** That
  hard-codes a personal account into the org's CI. The negative gate names the
  one owner whose schedule is suppressed, and it leaves any other fork free to
  enable schedules and run it.
- **Gating `workflow_dispatch` too.** A manual run is always deliberate, and
  keeping it lets a maintainer re-run the live gate on upstream on demand.

**Status:** implemented for orochi-network/private-eth-getbalance#41.

### ADR-0052 — `apply_block` is all-or-nothing: an ordered undo log over the store's mutation log **[NEW — supersedes the "this is not a transaction" caveat in `RisePirServer::apply_block`'s docs]**

**Context:** issue #57. `apply_block` wrote each change into the store's cells as it went, and on the first failing change only drained the mutation log. The cells of the earlier changes stayed written while the hints and `block` were not advanced. From that moment `/answer` computed over cells that no served hint described, and the next autosave or shutdown save persisted them. In complete mode a mis-decoded row reads as a fingerprint miss, which is a silent `0x0`.

**Chosen:** `apply_block_reporting` keeps a block-local `Vec<SlotMutation>` and appends `store.drain_mutations()` after every change and credit, so the log is in exact commit order. On success that log is the input to the row-delta fold, unchanged. On failure `rollback` replays it in reverse, old and new swapped, through `CuckooKVStore::apply_mutation` and returns the original error. Reverse replay is exact because every slot write, kick chains and repeated writes to one slot included, was logged in the order it happened. Hints, `block` and the delta ring are only touched after the apply loop, and `NodeState` pushes to the ring only after `Ok` and holds the write lock across the call, so nothing else needs undoing and no reader sees the intermediate state. `apply_mutation` does not touch the store's private item counter, so `RisePirServer` carries `items_adjust: i64`, adjusted by the net insert/delete count of the undone log, and `num_items()` returns the sum. That count is persisted in the state file and in every journal record, so it must stay exact.

**Consequences:**
- No state-file, journal or wire format change. On the success path the mutations and their order are identical to before, so every delta is bit-identical.
- A failed block now leaves the last good state intact: the follow loop halts, serving continues from it, and a save writes it. `full_rebuild` is no longer a repair for a partial apply.
- A panic inside the store loop is not caught and is not rolled back. That is a separate fail-closed concern for the follow task, deliberately not solved with `catch_unwind` here.

**Rejected:**
- **A pre-validation pass.** It would only catch input-only errors (`Encode`, `BalanceOverflow`). `TableFull`, `Shadowed`, `Corrupt` and `DuplicateTag` depend on store state that earlier changes in the same block mutate, so an earlier insert can create the failure for a later change. A pass that does not replay the block is unsound.
- **Snapshotting the cells.** `snapshot_cells` clones ~24 GB at the deployed geometry.
- **Snapshotting the touched slots.** It needs the touched-slot set first, which is the undo log, so it is the same mechanism with more code.

**Status:** implemented for #57.

### ADR-0053 — A supervised follow loop and a tri-state /healthz **[NEW]** **[AMENDED IN PART by ADR-0072 — "the external probe and alerting are operator steps" no longer means the repo ships nothing: a probe script, a timer and an `OnFailure=` hook are in `ops/`, and the operator supplies only the alert command; the verdict itself is unchanged]** **[AMENDED IN PART by ADR-0054 — an integrity stop no longer leaves the service answering: the data routes return `503`, saves stop, and a persisted marker refuses a restart on the suspect state; the follow-loop funnel, `StopKind`, the heartbeat and the tri-state `/healthz` are unchanged]**

**Context:** issue #70. `GET /healthz` returned `200` whatever the follow loop was doing. The loop itself was a detached `tokio::spawn` whose `JoinHandle` was dropped, and five `return` sites ended it silently (a prefetch block-number mismatch, two verified reads, a failed `apply_block`, a reconcile halt). Only the last one set any flag. A panic ended following with nothing recorded at all. The live log also held 295 `CRITICAL` lines, nearly all the benign reconcile dark/deferred streak of a catch-up, so a real `CRITICAL` was easy to miss.

**Chosen:**
- Every way out of the loop goes through one `stop_following(node, kind, msg)`, which logs the `CRITICAL`, records the kind and reason on `NodeState`, and clears `follow_alive`. `StopKind::Integrity` means state already applied may be wrong (reconcile mismatch or verified-read error, `CorruptStoredValue`, prefetch block-number inconsistency, a panicked follow task). `StopKind::Dead` means the store is known consistent at its head: any other `apply_block` error, since ADR-0052 makes a rejected block change nothing. The messages say which; an integrity stop no longer claims that serving "stays at the last good block", which was false because the block that failed the check is the one already applied.
- The `JoinHandle` is kept and a small supervisor task awaits it. A normal return with no recorded reason is recorded as `Dead` ("follow loop returned unexpectedly"); a panic is `Integrity` (it can land mid-apply, so the store is unknown); a cancellation at shutdown records nothing. No `catch_unwind`.
- The loop publishes a heartbeat in `NodeState`: a tick at the top of every iteration, retries included, and the time of the last applied block and of the last successful `finalized` poll.
- `/healthz` is tri-state. **`200`**, first line `ok <head>` exactly as before, when healthy. **`200` with a `degraded=` line** for a reconcile dark streak at the existing escalation threshold, a broken journal, or reconcile switched off on a follow deployment. **`503`**, first line `unhealthy <reasons> <head>`, for a reconcile halt, a recorded stop of either kind, a follow loop that is not alive, no block applied for 900 s while behind `finalized`, or (caught up) no successful `finalized` poll for 900 s. A fresh process is measured from its own start until its first apply or poll. Deployments with no follow loop (`mock`, `demo`) skip every follow check. `/metrics` gains `risepir_follow_alive`, `risepir_follow_last_apply_unix`, `risepir_follow_last_poll_unix`, `risepir_follow_configured` and `risepir_healthy`.
- `CRITICAL` is reserved for what stops following, stops answering, or detects corruption. The reconcile dark/deferred escalation logs `DEGRADED`; a streak made only of catch-up deferrals logs a single `INFO` line and is not repeated.

**Why not lag-based:** a legitimate catch-up (a re-bootstrap, or a long outage) is hours behind `finalized` and applies roughly a block a second the whole time. Failing `/healthz` on lag would page on every restart. The apply-stall check measures progress, not distance, so a catch-up stays `200`. The `finalized` poll check is judged only once the head has caught up to the last `finalized` seen, because a replay applies blocks for hours without polling again. Lag stays a `/metrics` alert (`risepir_block_lag`).

**Why stay up rather than exit on a stop:** a stopped loop leaves `/healthz` and `/metrics` as the only way to see why. Exiting would also feed `Restart=on-failure` and the start limit with a failure a restart cannot fix, and every restart repeats a state load of about 77 minutes on the deployed host. The listener-crash path still exits, which is right there: a dead listener with a live process is a silent outage.

**Consequences:**
- A `503` now appears where `200` used to. A monitor that read only the first line of a healthy response is unaffected; one that checked the status code now sees the stop. `mock` stays `200`, which the browser gate relies on.
- `reconcile_halted` flips the status to `503`, so the existing `healthz_reports_halted_after_a_mismatch` test now expects it.
- The service still answers after an integrity stop. Refusing to answer, a persisted halt marker, and gating the saver on it are a separate change (issue #56).
- An external probe is still needed for "service down": nothing in the process can report its own absence.

**Rejected:**
- **Exiting the process on a stop.** See above.
- **A lag threshold on `/healthz`.** See above.
- **`catch_unwind` around the loop.** A panic mid-apply leaves the store in an unknown state, so recovering in place would be guessing. The supervisor records it as an integrity stop instead.
- **Polling the `JoinHandle` from `/healthz`.** It would not see a loop that is wedged rather than ended; the heartbeat does.

**Status:** implemented for #70 (the code part; the external probe and alerting are operator steps).

### ADR-0054 — Fail closed on an integrity halt: stop answering, persist a marker, refuse to restart on it **[NEW]**

**Context:** issue #56. When reconcile caught a mismatch, the block that failed the check was already applied, journaled and being served, and the follow loop merely stopped. The halt was an in-memory flag read only by `/healthz`. `/answer`, `/head`, `/sync` and the JSON-RPC front end kept answering from the store that had just been found wrong. The shutdown save (and any autosave tick before the loop exited) persisted that store and its hints and rotated the journal over the last good one. And a restart, which is routine on a spot instance, loaded the poisoned state and resumed following on top of it. The old log line said serving "stays at the last good block", which was false: it served the last *applied* block. ADR-0053 classified the stops and made them loud; it deliberately left the service answering.

**Chosen:** an *integrity halt* is raised whenever the follow loop stops with `StopKind::Integrity` (a reconcile mismatch or verified-read error, `CorruptStoredValue`, a prefetch block-number inconsistency, a verified-read error while filtering credits or corrections, a panicked follow task). `StopKind::Dead` does not raise it: after ADR-0052 the store is consistent at its head, merely stale, and it keeps answering with `/healthz` at `503`.
- **One source of truth.** `NodeState::halt(kind, reason)` records `{kind, reason, block, unix}` (first halt wins, idempotent) and sets an `AtomicBool`. `record_follow_stop(Integrity, ..)` and the reconcile mismatch path both end there. `risepir_reconcile_halted` stays, set only by a reconcile-kind halt; the new `risepir_integrity_halted` gauge covers every kind.
- **Stop answering.** `/answer`, `/sync`, `/delta/{block}`, `/setup`, `/head` and `/recent` return `503` with `Retry-After: 3600`, `Cache-Control: no-store` and the body `halted: <kind> at block <n>`, classed `Halted` in the request-error metrics. Each handler checks the atomic first. The body carries fixed tokens only; the cause lives in `/healthz` and the marker. `/healthz`, `/mode`, `/metrics` and the static assets stay up, so the operator and the status page can see why. The in-process JSON-RPC front end calls `/head` first and maps the `503` to a `-32000 "server halted: ..."` error; the native client already treats any non-`200` as `ClientError::Status` with the body; the browser client already throws it, and the status page now names it.
- **No state writes while halted.** `StateSaver::maybe_save`, `save_now` (the shutdown save included) and `append_delta` check `NodeState::is_halted()` and write nothing, logging once. The on-disk base and journal stay at whatever was last saved before the halt.
- **Persist the halt.** The follow-loop funnel writes `<state>.halted`, a one-line JSON `{version, kind, reason, block, unix}`, atomically (tmp, fsync, rename, directory fsync). A write failure is logged `CRITICAL` and the in-memory halt stands.
- **Refuse to restart on it.** `mainnet::spawn`, right after taking the state-path lock, checks the marker. Marker plus state file: print the marker and the recovery steps and exit with status 78. Marker without a state file (the operator deleted it to re-bootstrap): remove the stale marker and bootstrap. `ops/systemd/risepir.service` gets `RestartPreventExitStatus=78` so systemd does not spin on the refusal. Recovery is the already documented one, now enforced: delete the state file and re-bootstrap. Deleting only the marker is an explicit operator act for a halt that was investigated and found spurious. After a re-bootstrap the lineage epoch changes (ADR-0033), so any stale client gets a `409` and re-bootstraps itself; no new client logic.
- **Re-confirm a mismatch before halting** (R-A §3.3). A confirmed mismatch now costs hours of downtime, so one disagreeing observation is not enough. On a mismatch `compare_one` fetches the reference once more and re-reads the store. If they now agree it logs `DEGRADED` and counts the sample as matched; if they still differ, or the re-check fetch fails (a mismatch that cannot be cleared stays one), it halts. One re-check, not a retry loop.

**Why not roll back to a "last good block":** nothing defines one. Reconcile compares at most 8 accounts, drawn from the block's own changes, every 30 blocks, so a clean checkpoint certifies a handful of accounts, not the block 30 back; rolling back k blocks would serve unverified blocks while looking verified. A mismatch found while draining the deferred reservoir can implicate a block far older than the one being applied. And clients are the blocker: they have already ingested the deltas of the blocks being rolled back, the protocol has no negative delta, and `epoch = block` is monotone, so a retraction would need an inverse delta under a reused block number, which is a protocol change. Stopping, and re-bootstrapping into a new lineage, is the only recovery with defined semantics.

**The availability trade-off, stated plainly:** a confirmed reconcile mismatch now means `503` on every data route until an operator deletes the state file and re-bootstraps, which is hours at the complete-set scale. Before, it meant serving a store known to disagree with an independent provider, which breaks the product's one binding rule. The re-confirm filters the transient cases that would otherwise cost that downtime for nothing. What it cannot filter is a real mismatch caused by the reference provider being wrong while the feed was right; reconcile cannot tell the two apart, so the cost is paid. Reconcile's strength (how many accounts it samples, #55) is a separate change and does not alter this policy.

**Consequences:**
- ADR-0053's "the service still answers after an integrity stop" no longer holds; every other ADR-0053 behaviour (funnel, `StopKind`, heartbeat, tri-state `/healthz`) is unchanged. `/healthz` gains `integrity_halted`, `integrity_halt_kind`, `integrity_halt_block`, `integrity_halt_unix` and `integrity_halt_reason`, appended after `degraded`, and an `integrity_halted` unhealthy reason for a non-reconcile halt.
- `mock` and `demo` are never halted, so `/healthz` stays `200` for them.
- The marker is also the second line of defence for a race the saver gate cannot close: a shutdown save that started in the instant before the halt landed. The state it wrote is then refused at the next start because the marker sits beside it.
- Exit status 78 joins the exit codes an operator's supervisor must not blindly restart on.
- `docs/threat-model.md` §6 and `docs/deploy.md` §4 describe the new behaviour.

**Rejected:**
- **In-process rollback.** See above.
- **Staying up in a degraded "halted" mode after a restart,** serving only `/healthz`. It needs a second boot path that loads or fakes a `NodeState` for no gain over exit 78 plus the external probe. Revisit if the public page should say "halted" across a restart.
- **Exiting the process on a halt.** Staying up keeps `/healthz` and `/metrics` readable and avoids a restart loop, as in ADR-0053. Only the *start* is refused.
- **Halting on a single mismatch observation.** See the re-confirm above.

**Status:** implemented for #56.

### ADR-0055 — Slot-addressed writes for shadowed keys **[NEW — amends ADR-0017: a `Shadowed` key is written in place instead of rejecting the block]** **[AMENDED IN PART by ADR-0056 — `TableFull`, `DuplicateTag` and identity aliases no longer stop following; the key is quarantined and clients refuse it]**

**Context:** issue #54. `verified::locate` classified a key whose own entry (fingerprint and `key_tag` both match) sat behind a foreign slot with the same 32-bit fingerprint as `Shadowed`, and `apply_change` turned that into `FingerprintAmbiguity { shadowed: true }`: the block was rejected and the follow loop stopped. The reason was that writes were delegated to `CuckooKVStore::update`/`delete`, which match on the fingerprint alone, first match in probe order, so they would have written the foreign slot. `locate` knew the own entry's `(bucket, slot)` and threw it away.

That made the halt cheap. Account keys are attacker-chosen (a 1-wei transfer to any 20-byte string needs no private key), so an adversary grinds a pair of keys that share a candidate set and a fingerprint. The candidate set is fixed by `(idx0, fp)`: a 25-bit segment index and a 32-bit fingerprint at the deployed geometry, a 57-bit class, so a birthday search takes about 2^28.5 keccak256 + xxh3 evaluations. Then block n funds A, block n+1 funds B (an insert, which is fine; B lands behind A), block n+2 touches B again, and the apply fails. Three one-wei transfers stop following for good until an operator re-bootstraps. The issue's "~2^29" is this number; the earlier "~2^-60, years apart" framing is the figure for random keys only.

**Chosen:** `Located::Own { balance, bucket, slot, shadowed }` carries the slot (the `Shadowed` variant is folded into it). In `apply_change`, an unshadowed key takes exactly the old path (`update`/`delete`/`insert`, byte for byte unchanged). A shadowed key is written by hand: `verified::slot_mutation` reads the slot's current fingerprint and value cells, builds a `SlotMutation` (an update keeps the fingerprint and replaces the value cells; a delete sets fingerprint `0` and zeroes the value cells, as the store does, because the PIR matvec needs freed slots all-zero), `CuckooKVStore::apply_mutation` writes it, and the mutation is appended to the block's ordered undo log after whatever the store itself had buffered. A delete takes one off `items_adjust`, since `apply_mutation` does not touch the store's counter. The store's own `pack_value_bytes_to_cells` is private, so `verified::value_bytes_to_cells` reimplements the documented layout (value cell `i` = bits `[i·pb, i·pb + n)` of the little-endian value bytes, `n = min(pb, value_bits − i·pb)`); tests pin it against `pack_slot_cells`/`unpack_slot_cells`, against the cells a real `insert` logged, and against what the store's own `update`/`delete` log.

**Why widening the identity does not help:** the client's joint mask and `locate` use the same identity already (candidate set, 32-bit fingerprint, `key_tag`), so a shadowed key is unambiguous to both and reads were never wrong (`verified::get` ignores position). The defect was only the write path. A longer key tag would change the record layout and force a re-bootstrap for no effect on this failure.

**Consequences:**
- No wire, state-file, journal or cell-layout change. The mutation is an ordinary `SlotMutation` in the block's log, so the row-delta fold, the hint patch, the delta ring, the journal and ADR-0052's rollback treat it like any other write. Rollback's accounting (`new_fp != 0` minus `old_fp != 0` per undone mutation) reverses the `-1` of a slot-addressed delete exactly as it does an upstream delete; a test rolls back a block holding both.
- The Shadowed halt costs the adversary nothing more than it did, and now achieves nothing. `ServerError::FingerprintAmbiguity { shadowed: true }` is kept in the enum and is no longer produced.
- Residuals, restated for an adversary who grinds, with the work factors above: a **targeted** collision against a chosen victim account is 2^57 per victim, not practical. An **identity-collision (alias) pair** (same candidate set, fingerprint and `key_tag`; an 89-bit class) is about 2^44.5: the second key is indistinguishable from the first (`Own`), so it overwrites the first's slot, and a block touching both makes reconcile disagree. `DuplicateTag` is reachable from bootstrap, where `snapshot::ingest` inserts raw. **`TableFull`**: nine members of one `(idx0, fp)` class saturate the bucket pair and exhaust the kick budget, at least 2^49 work. All of these stay errors, and since ADR-0052 and ADR-0054 they fail closed: the block is rolled back (the store stays consistent at its head), following stops as a `Dead` stop, and `/healthz` returns 503. They cost the adversary far more than the 2^28.5 attack did. Quarantining the key that cannot be placed, with a client-visible signal, is a later change and needs its own ADR because it adds protocol surface.

**Rejected:**
- **Widening the identity** (a longer `key_tag`, or a key-bound checksum). See above; it changes record semantics and forces a re-bootstrap of the 24 GB store and a lockstep client. It would raise the alias cost (2^44.5 toward 2^52.5) and give the server an alias detector, so it stays a candidate for a future ADR.
- **Patching upstream's `update`/`delete` to match on fingerprint and tag.** Closable in this layer with public API only, per the ADR-0001 posture.

**Status:** implemented for #54 (Tier 1). Tier 2 (quarantine) is ADR-0056.

### ADR-0056 — Quarantine unplaceable keys; clients fail loudly for them **[NEW — amends ADR-0055 and ADR-0017: `TableFull` and `DuplicateTag` no longer reject the block]**

**Context:** issue #54, tier 2. After ADR-0055 a grinding adversary still stops following by two routes. **`TableFull`:** nine keys in one `(idx0, fp)` class saturate the bucket pair and exhaust the kick budget, at least 2^49 work; the insert returned `TableFull`, the block was rejected and the loop stopped. **Identity aliases:** two keys with the same candidate set, fingerprint and `key_tag` (an 89-bit class, about 2^44.5 by birthday) are the same key to the store and to every client. At apply time the second key is classified `Own` of the first's slot and silently overwrites it; `DuplicateTag` is reachable only from a bootstrap that inserted raw. Both are attacker-chosen keys at a cost an adversary can pay, and both are fail-closed but still an availability loss.

The hard constraint: PIR hides which key a client asks about, so the server cannot tell *this* client that *its* key is special. And a quarantined key's read is not just absent. Never placed, it decodes to `NotFound`, which complete mode turns into `0x0` (`private_eth.rs`, `risepir-wasm`'s `session.rs`). An alias decodes to `Found(the other key's balance)`, since the checksum covers only the balance. So the guard has to run after decoding and cover every outcome.

**Chosen:** keep following, publish what cannot be placed, and make every client refuse it.
- **The set.** `RisePirServer` holds a quarantine set of address hashes: an insertion-ordered `Vec` plus a `HashSet`, capped at `QUARANTINE_CAP = 1024`. A block that would exceed the cap is rejected (`ServerError::QuarantineFull`, rolled back); `classify_apply_error` makes it a `Dead` stop, since the store is consistent. The cap bounds what an adversary can park and what a client will hold.
- **What quarantines a key** (in `apply_change`, and the credit path): an insert that returns `TableFull`; `Located::DuplicateTag`; and a **within-block alias**. Every key a block touches is recorded under its identity `(fp, key_tag, candidate buckets)`; a second *different* key with the same identity in the same block quarantines both and skips the second write. The identity, not the `(bucket, slot)`, is the detector on purpose: it is the definition of an alias, and a slot map would be invalidated by cuckoo kicks. Every later change, credit or write for a quarantined key is skipped and counted (`BlockApplyReport::quarantined`); a credit's prior would be unknown anyway.
- **Undoable.** The set's additions are part of the block's effect (ADR-0052): rollback truncates back to the length the block started at.
- **Bootstrap.** The snapshot ingest used to call raw `store.insert` and `die` on any error, so a grind could block a re-bootstrap. `ingest_insert` runs each row through the verified `locate` scan: `TableFull`, a `DuplicateTag` or a row whose fp and `key_tag` already match a slot is quarantined, bounded by the cap. For an alias row only the later key is quarantined; the earlier key's slot still holds its own balance, so its reads stay correct.
- **Persistence.** `<state>.quarantine` (`"RPQ" ‖ version:u8 ‖ count:u32-le ‖ count × 32B`), written atomically (tmp, fsync, rename, directory fsync) **before** the journal record of any block that added entries, and before every base save, so it is never older than base plus journal; the journal carries cell deltas and cannot rebuild it. Loaded at startup (absent = empty). A malformed file **refuses to start** and is never silently dropped, because dropping entries re-opens the wrong-answer window. It is reserved as a `--state` suffix, cleared with the stale `.halted` marker when the state file is gone (the re-bootstrap recomputes it), and gated by the ADR-0054 halt like every other write. If the sidecar write fails the journal is disabled for the run, so no block that added entries is journaled without them.
- **Wire (additive).** `GET /quarantine` returns `application/octet-stream`, `count:u32-le ‖ count × 32B`, `Cache-Control: no-cache`, `503` while halted. `/answer`, `/head`, `/setup` and `/sync` carry `x-risepir-quarantine: <count>`; for `/answer` it is read under the same lock as the answer, so it is the count that answer was computed at. The count only grows within a process, so a client refetches when it differs and there is no race. The set is public chain data, identical for every client and fetched wholesale, so it carries no per-query information. The server sets no CORS headers (the web client is same-origin under `connect-src 'self'`), so nothing needs exposing.
- **Clients** check after decoding, for `Found`, `NotFound` and `DecodeFailed` alike. `PirHttpClient` caches the list and refreshes it before any call returns when the count differs; `PrivateEth` returns `RpcError::Quarantined` (JSON-RPC `-32000`, "balance unavailable: the server has quarantined this account"); the wasm session returns `STATUS_QUARANTINED = 4` and the page says so. The wasm module also takes the advertised count and `finish` refuses (recoverably) while the held list is behind it, so the check does not rest on the host remembering to refetch. A hostile server is bounded: count over the cap, a body whose length is not `4 + 32·count`, a header above the cap or malformed, and a server advertising more keys than it serves are all errors, checked before allocating.
- **Reconcile and hard-refresh** never sample a quarantined key (the store reads `0` for an unplaced key and another account's balance for an alias, which would halt a healthy deployment). `/healthz` reports `degraded=quarantine` (still `200`) and `quarantined_keys=<n>`; `/metrics` exports `risepir_quarantined_keys`; every insertion logs `CRITICAL`, an operator-visible attack or capacity signal.

**Why not a record-format change now:** a key-bound checksum (make the existing 16-bit checksum cover `balance ‖ key`, or trade 8 balance bits for `key_tag` bits; 88 balance bits still hold 3.0e26 wei against a 1.2e26 supply) would raise the alias cost toward 2^52.5 and give the server an alias detector at write time. It changes record semantics, so it forces a re-bootstrap of the 24 GB store and a lockstep client. It stays a candidate for a future ADR; this change needs neither.

**Residuals, stated plainly:**
- **A cross-block alias is not detected.** Detecting it needs a map of every key (about 6 GB at 207M accounts). If key A was placed in an earlier block and its alias B is written alone in a later one, B overwrites A's slot and neither is quarantined. The only keys involved are the two attacker-chosen colliding ones: a targeted collision against an honest victim is 2^89 for an alias and 2^57 per victim for the shadowing class, neither practical. The exposure is that A reads B's balance and B reads its own, which an adversary who controls both gains nothing from. A block that touches both is caught.
- **Old clients** ignore the header and the endpoint. They are safe for every ordinary key and unsafe only for a quarantined one, which is attacker-created, so there is no flag day. Ship the new wasm promptly.
- **A transient quarantine is permanent.** A `TableFull` key stays quarantined after load drops; only a re-bootstrap re-evaluates it. The cap bounds the cost.
- **A trusted-server assumption remains** for the list itself, as for every other answer (`docs/threat-model.md` §4.2): a malicious operator could withhold it, but could equally forge any balance.

**Consequences:**
- Additive wire: one endpoint and one header. No state-file, journal or cell-layout change, and no re-bootstrap.
- `TableFull` and `DuplicateTag` no longer stop following. `QuarantineFull` is the one new apply error, a `Dead` stop.
- `BlockApplyReport` gains `quarantined` and `quarantine_added`; `changes + credits` now equals `inserts + updates + deletes + noop_deletes + quarantined`. `NodeState::apply_block_reporting`'s outcome carries the keys added.
- `docs/threat-model.md` §7/§8, `docs/deploy.md` and `docs/plan.md` describe the behaviour.

**Rejected:**
- **A tombstone entry** that fails its checksum so the client sees `DecodeFailed`. It needs a free slot in the key's candidate buckets, which is exactly what `TableFull` lacks, and for an alias one slot would serve two keys.
- **A stale-but-labelled cell.** Impossible for `TableFull` (no slot) and wrong for an alias.
- **A slot map for cross-block alias detection.** About 6 GB for a problem that only concerns two attacker keys.
- **Refusing the block** (the previous behaviour): it is exactly the availability loss this ADR removes.

**Status:** implemented for #54 (Tier 2).


### ADR-0057 — Feed transport bounds: a total deadline and a size cap per request **[NEW]**

**Context:** issue #62. The feed's `reqwest` client (`crates/risepir-feed/src/rpc.rs`) had a 10 s connect timeout and a 60 s *idle* read timeout (ADR-0035) and nothing else. A provider, an on-path party or a compromised keyless endpoint that sends one byte every 59 s is never idle for 60 s and never finishes, so the call, and the follow loop awaiting it, hangs for good with no error, no retry and no log line. A provider that returns a huge body is buffered whole (`resp.bytes()`) and then expanded into a `serde_json::Value` tree several times that size, in a process already near 26 GB RSS on a 30 GB host. The unit's `StartLimitBurst=3` per hour turns an OOM-kill into an outage. `reqwest` is built without decompression features, so there is no compression amplification; the exposure is the raw body size times the JSON expansion. Reconcile (`mainnet.rs`) awaits the same client inline on the follow loop, so a slow reference provider stalled following and autosave too.

**Chosen:**
- **Per-method limits** in `limits_for(method)`, applied per request with `RequestBuilder::timeout(total)` (connect through the last body byte) plus a streamed body read with a hard cap:

  | Method | Body cap | Total deadline |
  |---|---|---|
  | `debug_traceBlockByNumber` | 128 MiB | 120 s |
  | `eth_getBlockByNumber` | 32 MiB | 60 s |
  | everything else (`eth_getBalance`, `eth_chainId`) | 256 KiB | 15 s |

  The connect and idle bounds stay. A declared `Content-Length` over the cap is refused before a byte is read; a body with no or a lying length is cut at the cap mid-stream. The cap is a distinct error, `response exceeded N bytes (ADR-0057 cap for <method>)`, so the operator can tell it from a transport failure, and like every other failure it falls through to the next endpoint in the chain.
- **A non-2xx body is read only up to 64 KiB** and never fails the call: the status is already known, and the head is all `looks_like_depth_refusal` and `extract_json_rpc_code_message` need, so a `403` with an endless body is still classified `DepthRefused`.
- **Reconcile is bounded inline, not moved off the loop.** Each checkpoint has a 60 s deadline (`RECONCILE_CHECKPOINT_DEADLINE`) checked **between** attempts in `sample_reference` and in the reservoir drain, which requeues what it did not reach. Worst case inline stall is 60 s plus one request (at most 15 s), once per `reconcile_every` blocks, down from unbounded. A checkpoint that stops at the deadline with no successful sample is an ordinary dark checkpoint (ADR-0027).
- **Evidence for tuning:** a trace body above 10 MB logs its size (`risepir-feed: debug_traceBlockByNumber body from <url> was N bytes (cap ...)`), because the heaviest recorded block is 7.2 MB and nobody has measured a worse one.

**Why these numbers:** the heaviest block on record is 7.2 MB (`eth.merkle.io`, 200, 1.04 s, ADR-0024); the 128 MiB trace cap is about 18x that, and 120 s is over 100x the observed latency. The costs are asymmetric. A cap or deadline that is too low wedges the follow loop permanently on that block, because it may never skip one (the 2026-07-26 incident class). One that is too high only loosens the OOM and stall bound. So the limits sit far above anything observed, and the bound that matters is "finite", not "tight".

**Memory note:** peak memory for one trace is roughly the raw bytes plus the `Value` tree, about 5-6x. At the 128 MiB cap that is about 0.7 GB worst case at the default `--prefetch 1`, and up to `prefetch` fetches can be in flight (ADR-0047), so about 5.6 GB at `--prefetch 8`. Live following has no lookahead. Measure RSS headroom before raising `--prefetch` against this cap, and lower the trace cap if the log line above never shows a body near 10 MB.

**Amends ADR-0035:** it rejected a total per-request deadline because a complete-set `GET /setup` legitimately runs for minutes. That reasoning stands for the PIR client and the browser, which this ADR does not touch. It does not hold for the feed: a trace is a bounded JSON-RPC result with a recorded worst case of about a second, so a deadline two orders of magnitude above it still preserves the intent ("never cut off a legitimately slow trace") while ending a trickle.

**Rejected:**
- **A tight deadline for the trace** (e.g. 30 s): the wedge risk above for no extra protection.
- **Wrapping `reconcile(..)` in `tokio::time::timeout`:** it holds `&mut DeferredReservoir` across awaits, so cancelling mid-drain would lose popped addresses and leave `reservoir_len` stale.
- **Moving reconcile off the follow loop:** it compares the store at its current head against the reference at height `n`, which is only valid while the loop is the sole writer and the store is exactly at `n`. A background task would report false mismatches (false halts) and needs a halt channel back. Not worth it now that the inline cost is bounded.
- **Env-var limits:** the limits are constants; tests inject them through a test-only constructor.

**Not covered:** the `--proxy-upstream` client in `private_eth.rs` has the same gap and is hardened separately (#73).

**Status:** implemented for #62.


### ADR-0058 — Bind feed responses to the block they describe **[NEW]**

**Context:** issue #61. For each block the feed made two calls to one endpoint, `eth_getBlockByNumber(n, false)` and `debug_traceBlockByNumber(n)`, and read almost nothing of the first: only `withdrawals`. The body's `number`, `hash`, `parentHash` and `transactions` were fetched and thrown away. Nothing tied the trace to the body or to height `n`. A provider that answered `[]` for a non-empty block, answered with another block's trace or body, or (through the endpoint fallback chain) served the body from one endpoint's view and the trace from another's, produced a well-formed wrong update that was applied. A missing `withdrawals` field was read as "no withdrawals", so a feed could drop every credit of a block by omitting one field. Consecutive blocks were never checked to chain. The only defence was the sampled reconcile (ADR-0027, 8 accounts per 30 blocks).

**Chosen:** all of it inside the feed except the linkage, with no new request (the data is already in the body).
- **`validate_block_binding(n, &body, &trace)`**, pure and unit-tested on canned JSON, run in `RpcFeed::block_update_on` before body or trace is used:
  1. the body's `number` equals `n`;
  2. the trace has exactly one entry per transaction in the body (`trace.len() == transactions.len()`, a hard error otherwise: this is the "no changes for a non-empty block" attack), and where an entry carries `txHash` it equals the body's hash at that index (case-insensitive). An absent `txHash` is tolerated because not every tracer emits it; the length check always applies;
  3. `withdrawals` must be present from `SHANGHAI_BLOCK = 17_034_870` (mainnet Shanghai/Capella activation, EIP-4895). Before it the old "absent means none" reading stays. `credits_from_block` now takes `n` for this. The feed supports mainnet only (`expected_chain_id` is 1), so one constant suffices;
  4. `hash` and `parentHash` are `0x` + exactly 64 hex digits (length checked before decoding), returned as `[u8; 32]` in the new `FetchedBlock::hash` / `parent_hash`.
  Any failure is an ordinary feed error, so the endpoint chain moves to the next provider and the loop retries; nothing is applied.
- **Parent-hash linkage in the follow loop** (`check_link` in `mainnet.rs`), not in the feed, because the prefetcher fetches ahead and cannot know block `n-1`'s hash. The loop keeps `last_hash`, set to the applied block's `hash` after each successful apply. Before applying block `n` with `Some(h)`, it requires `fetched.parent_hash == h`. A mismatch is logged, sleeps `RETRY_INTERVAL` and refetches `n` (the prefetch slot is cleared when `fetch(n)` returns, so the retry starts again from the top of the endpoint chain); the block is never applied. **Three consecutive mismatches for the same `n`** stop following as `StopKind::Integrity` (ADR-0054): either `n` or the already-applied `n-1` is not canonical, and the loop cannot tell which without an independent reference. The first block after a (re)start has no previous hash in memory and is **unchecked**; the reference cross-check (ADR-0060) authenticates it at the next checkpoint.

**What this buys, and what it does not.** It catches buggy, inconsistent and mixed-endpoint feeds, and empty or partial traces, deterministically on every block, at the cost of nothing extra on the wire. It does **not** stop a feed that lies consistently in the body and the trace: such a feed can invent `hash`, `parentHash`, transaction hashes and a trace of matching length, and its blocks chain to each other. Nothing in this ADR authenticates a hash against anyone independent. Only the reference cross-check (comparing the feed's `hash`, `parentHash`, transaction list and withdrawals with an independent operator's at checkpoints) and the sampled reconcile (ADR-0027) bound that, probabilistically per checkpoint. Checking that every transaction sender appears in the change set is likewise left to that later reference-side change (built in ADR-0060).

**Rejected:**
- **Recomputing the block hash from the JSON header** (RLP-encode, keccak): it needs fork-dependent field sets (London base fee, Shanghai `withdrawalsRoot`, Cancun blob fields and `parentBeaconBlockRoot`, Prague `requestsHash`, ...) that change every fork, and still does not bind the trace to the header. High upkeep for no more security than comparing with an independent operator.
- **Halting on the first linkage mismatch:** a single mixed-endpoint or stale answer is routine on a fallback chain and heals on the refetch; a halt costs a re-bootstrap (hours at complete-set scale).
- **Tolerating a missing `withdrawals` field after Shanghai:** the field is mandatory in every post-Shanghai block, so its absence is the feed being wrong, not the block being empty.

**Status:** implemented for #61 (feed side). The `--ignored` live gate (`cargo test -p risepir-feed --release -- --ignored`) now also asserts that the reported `hash` and `parent_hash` equal an independent provider's for the same block.

### ADR-0059 — Reconcile samples unpredictably: a per-block trial, uniform over the touched set, a withdrawal stratum **[NEW]** **[AMENDED IN PART by ADR-0060 — every checkpoint now also makes one `eth_getBlockByNumber(n, true)` request to the reference: ~0.375 requests per block (partial) and ~0.5 (complete) at the defaults, not 0.25 / 0.375, and the "Omission" and "Deferred" notes below are closed for senders; the sampling itself is unchanged]**

**Context:** issue #55. Reconcile is the only defence against a feed that lies about balances, and it was predictable in three ways. *Which blocks:* `n % reconcile_every == 0`, with `reconcile_every` public (30) in `docs/threat-model.md` §6, so anyone who knows it knows the 3.3% of blocks that are checked. *Which accounts:* the candidates came from `changes_from_trace`, a `BTreeMap`, so they arrived in ascending address order, and `sample_reference` took the first 8; an account whose address does not sort among the lowest 8 touched in a checked block was never compared. *Withdrawals:* recipients were appended after `changed`, so they were reached only when a block touched fewer than 8 other accounts, and never in partial mode. A fourth, smaller defect: `candidates.dedup()` removes only *adjacent* duplicates, and `credited` is appended unsorted, so an address in both lists was usually kept twice and spent two of the 8 samples on one account.

**Adversary model.** What must be unpredictable is *which (block, account) pairs are compared*, from the point of view of the **feed provider** and anyone on the feed's network path. The feed provider never sees reconcile requests (they go to the reference provider), so the seed has to be private to this process; it does not have to be secret from the reference provider, and a feed and a reference operated by the same party are already out of scope (threat-model §6, "assumes feed and reconcile providers do not collude"). A CSPRNG seeded from the OS is enough. The non-cryptographic generators already in the repo (`SplitMix64` in `snapshot_audit.rs`, the jitter in `hard_refresh.rs`) are fine for their bootstrap-time jobs and are deliberately not reused: a 64-bit state is recoverable from a few outputs.

**Chosen** (`crates/risepir-rpc/src/mainnet.rs`):
1. **A per-block Bernoulli trial.** After every applied block, `checkpoint_due` draws `random_range(0..reconcile_every) == 0`. `--reconcile-every N` now means "on average one checkpoint per N blocks"; `1` is every block, `0` still disables. The trial is not conditioned on lag: a hit during a catch-up is deferred by `reconcile` exactly as before (ADR-0036 §3), which is what keeps the deferred reservoir and the `reconcile_catchup` health reading working.
2. **A uniform draw from the touched set.** The candidates are the deduplicated (order-preserving, `HashSet`) union of `changed` and, in complete mode, `credited`, with quarantined keys removed (ADR-0056). `pick_samples` draws `min(samples, len)` distinct indices with `rand::seq::index::sample` and shuffles them, so no address ordering survives.
3. **A withdrawal stratum.** In complete mode one extra account is drawn uniformly from `credited` (recipients not already drawn), on top of the `samples` draws. A uniform draw over the union alone would reach a recipient about 5% of the time (~16 against ~300). It is never drawn in partial mode, where credits to untracked recipients are skipped and the recipient is not necessarily in the store.
4. **Budget and the rest are kept.** `pick_samples` returns the picked samples followed by further uniform draws as fallbacks, `2 x picked` entries in all; `sample_reference` walks that list and stops at `picked` successes, the budget, or the checkpoint deadline (ADR-0057), so a failed fetch is replaced by another uniform draw as before. The deferred reservoir and its drain (2 per checkpoint) and the re-confirmation of a mismatch before it halts (ADR-0054) are unchanged.
5. **The generator.** One `StdRng` (`rand` 0.9, ChaCha12) from `StdRng::from_os_rng()`, created once at the start of the follow loop and passed by `&mut`. It is `Send`, which a `ThreadRng` held across an `.await` in a spawned task would not be. The helpers are generic over `rand::Rng`, so the tests seed them. `rand = "0.9"` is a new dependency edge on `risepir-rpc` only: it is already locked (0.9.5, via `ikpir-common`), adding no package, and `cargo deny` is unchanged.

**Defaults:** `reconcile_every 8`, `reconcile_samples 2` (was 30 / 8). That is a checkpoint on 12.5% of blocks, ~900 a day, against ~240 predictable ones.

| | requests per checkpoint | per day (7,200 blocks) | per block |
|---|---|---|---|
| before (30 / 8) | 8 | ~1,920 | 0.27 |
| now, partial | 2 | ~1,800 | 0.25 |
| now, complete | 2 + 1 withdrawal = 3 | ~2,700 | 0.375 |
| either, reservoir non-empty | + up to 2 drained | at most ~4,500 | at most 0.625 |

**Amended by ADR-0060:** each checkpoint adds one block request, so the rows become partial 3 requests per checkpoint (~2,700 a day, 0.375 per block), complete 4 (~3,600 a day, 0.5 per block), and at most 0.625 / 0.75 per block while the reservoir drains. The extra request carries the full block body (~0.3-1 MB with transaction objects), not an account balance.

Before the change, the 8 fetches of a checkpoint were also followed by up to 2 reservoir drains (0.33 per block, ~2,400 a day). The reference is a free keyless endpoint that rate-limits bursts hard (ADR-0041: 67,791 HTTP 429s at 8 concurrent reads), so the budget stays in the same order as before and the fetches stay sequential. Each checkpoint adds about 3 round trips to a 12 s block interval, once per ~8 blocks.

**What the sampling buys, honestly.**
- *Systematic corruption* (a feed or tracer that gets a fraction `f` of touched accounts wrong). Changed-account comparisons arrive at ~0.25 per block, so the expected time to first detection is about `1 / (0.25 f)` blocks: `f = 1%` ~400 blocks (~80 min), `f = 0.1%` ~4,000 blocks (~13 h). The chance of going a whole day undetected is `(1 - f)^N` with `N` ~1,800 changed-account comparisons (partial) or ~2,700 (complete, the withdrawal draws included): `f = 1%` about 1e-8 or 1e-12, `f = 0.1%` about 17% or 7%. Before, any victim not among the lowest 8 addresses of a checked block had probability 0.
- *A targeted lie about one account in one block* is caught with probability about `(1/8) x (2/300)` = 0.1% per lie (a withdrawal recipient on a complete set: `(1/8) x ~1/16` = ~0.8%). Sampling cannot fix that, by construction, and this ADR does not claim to. What bounds targeted lies is deterministic structure that needs no sampling: the block binding already in place (ADR-0058: height, body-to-trace correspondence, parent-hash linkage), and the reference-side cross-check described below, once it lands; the N-provider quorum (threat-model §6, A3) is the end state.
- *Omission* (an account the feed leaves out of `changed` entirely) is invisible to this check: candidates are the feed's own list. The reference-block cross-check (ADR-0060) closes it for every transaction sender; a non-sender account (a recipient, a contract touched by an internal call) is still bounded by sampling alone.

**Consequence for the dark threshold.** `DARK_ESCALATION_THRESHOLD` (20) counts checkpoints. At the new default a checkpoint is one per ~96 s of chain time on average, so 20 consecutive dark ones is ~32 min on average (and varies run to run), not the ~2 h it was calibrated to at one per 6 min (ADR-0027). It stays a `DEGRADED` log line and a `degraded=` reading on `/healthz`, never a halt, so this is only earlier noise during a real reference outage. The constant lives in `risepir-http` and was left alone.

**Rejected:**
- **Keep `n % N == 0` and randomise only the accounts:** the checked blocks stay known to the adversary, who then only has to avoid those.
- **Hash-based cadence (`H(secret || n) % N == 0`):** equivalent unpredictability, but a stored secret to manage and nothing gained over a CSPRNG that is never persisted. A restart simply redraws.
- **A uniform sample over the whole 204.7 M store:** the store holds `keccak256(address)` and a 32-bit tag (ADR-0008), so addresses cannot be enumerated from it, and the reference needs the address. Not implementable without an address list.
- **Reusing `snapshot_audit::SplitMix64`:** see the adversary model.

**Deferred (decided, not built here):**
- *An audit pool:* a bounded reservoir of raw addresses observed in the **reference's** blocks (independent of the feed), one drawn per checkpoint and compared, to catch an account the feed stopped updating long ago. It would still not be a uniform sample of the whole set. Left out to keep this change to the sampling itself.
- *The reference-block cross-check:* comparing the feed's block hash, transaction list, withdrawals and sender set with the reference operator's at each checkpoint. Built in ADR-0060; a reference that is merely behind (null for a recent block) is treated as unavailable, not as disagreement.

**Same pattern elsewhere (ONR-009):** `hard_refresh.rs` and `snapshot_audit.rs` sample with non-cryptographic generators, but over snapshot data in a bootstrap phase, not a live adversarial feed. Untouched.

**Status:** implemented for #55 (sampling). `docs/threat-model.md` §6 and §8 and `docs/deploy.md` are updated with it. Tests: `uniform_sampling_is_not_address_ordered` (fails against first-`k` selection), `checkpoint_probability_matches_reconcile_every`, `withdrawal_stratum_is_always_sampled_in_complete_mode`, `withdrawal_stratum_is_never_sampled_in_partial_mode`, `duplicate_address_in_changed_and_credited_counts_once`, `quarantined_key_is_never_selected`.

### ADR-0060 — Cross-check each checkpoint against the reference block: hash, transactions, withdrawals, senders **[NEW]**

**Context:** issues #55 (omission) and #61 (no independent hash). After ADR-0058 and ADR-0059 two holes remained. (1) Reconcile's candidates are the feed's own `changed` list, so an account the feed leaves out can never be sampled; (2) nothing compared a block's `hash`, `parentHash`, transactions or withdrawals with anyone independent, so a feed that lies consistently in body and trace, and whose blocks chain to each other, was only bounded by the 0.1%-per-lie sampling.

**Chosen** (`risepir-feed/src/rpc.rs`, `risepir-http/src/node.rs`, `risepir-rpc/src/mainnet.rs`). At each checkpoint (after the ADR-0059 Bernoulli trial hits and the checkpoint is not deferred) the follow loop makes **one** extra request to the reference provider: `eth_getBlockByNumber(n, true)` (`ConfirmSource::block_full`, `RpcClient::block_full`). The feed keeps calling `(n, false)`; it does not fetch full transactions. The reference body is parsed by `parse_reference_block` with the repo's discipline: `number`, `hash`, `parentHash`, each `transactions[].hash` and `.from`, and `withdrawals` must all be present and well-formed (hash and address lengths checked before decoding), and anything else is an error, which is treated as "the reference did not answer". `FetchedBlock` gained `tx_hashes` (the body's transaction hashes in order, now shape-checked by `validate_block_binding`); the withdrawals list is the existing `credited` (address and wei, in order, duplicates kept, unfiltered by the partial-mode credit filter).

`cross_check_block` (pure, unit-tested) requires, in this order, and names the first that fails:
1. `number` equals `n`;
2. `hash` equals the feed's;
3. `parentHash` equals the feed's;
4. the ordered transaction-hash list equals the feed's (a drop, a reorder, an insertion);
5. the withdrawals list (address and amount, in order) equals the feed's `credited`;
6. **sender completeness:** every reference `transactions[].from` is in the feed's `changed` set. A sender pays gas in its own transaction (post-London the effective gas price is at least the base fee, which is positive), so its balance changes there and it appears in that transaction's post state with a balance. Presence is compared, never the value: a later transaction in the block may move the balance again.

**Reaction.**
- *Any mismatch* is re-fetched once (ADR-0054's discipline for values). If the re-fetched block agrees with the feed it is logged `DEGRADED` and counts as verified. If it still differs, or the re-fetch returns `null` or fails (a mismatch that cannot be cleared stays a mismatch), the checkpoint **halts through the same path a value mismatch uses**: `NodeState::halt(HaltKind::Reconcile, ..)`, then `stop_following(Integrity, ..)`, so the `<state>.halted` marker, the `503` on every data route and the refusal to restart all apply. The reason names the failed check and both values (e.g. `sender completeness: transaction 1 (0x..) is sent by 0x.., which is absent from the feed's 312 changed account(s)`).
- *The reference answers `null`, errors, answers malformed JSON, or does not answer within the checkpoint deadline* is **dark**, never a halt (ADR-0027: a third party's outage must not become this deployment's). The first fetch is bounded by the checkpoint's 60 s deadline (ADR-0057, started before the cross-check, so the block request counts against it and a slow one leaves sampling no time); the re-fetch, which happens only on a mismatch, is not cut by it, since halting on one unconfirmed observation is the alternative. Quarantined keys (ADR-0056) are irrelevant: senders are compared by presence in `changed`, not against the store.
- *Reference behind.* Consecutive checkpoints where the reference returns `null` for a block the feed calls finalized (always the case here: the loop applies only blocks at or below `finalized`) are counted. At `REFERENCE_BEHIND_THRESHOLD` (5) the loop logs a `DEGRADED` line (and again at each multiple) and `/healthz` reports `degraded=reference_behind`; a completed check resets it. It is either a lagging reference or a feed lying about `finalized`, and it never halts. A separate streak counts every checkpoint whose cross-check could not complete (null, error, malformed) and reports `degraded=crosscheck_dark` at `DARK_ESCALATION_THRESHOLD`, so a reference that serves balances but not blocks cannot leave the check silently off.

**What it authenticates.** The block `hash` at every checkpointed block, against an independent operator; via ADR-0058's parent-hash chain, transitively every block back to the previous checkpoint (and the first block after a restart, which ADR-0058 leaves unlinked, at the next checkpoint). On a checkpointed block, deterministic detection of a feed that omits any transaction sender, drops or reorders a transaction, or invents, drops or alters a withdrawal. Withdrawals are now checked with certainty on checkpointed blocks, not 1-in-300.

**What remains.** A feed that lies about the balance diff of a *non-sender* account (a plain recipient, a contract touched by an internal call), or about a sender's value, is bounded only by sampling (ADR-0059). A feed and a reference that collude, or one operator behind both, are out of scope (threat-model §6). Only checkpointed blocks are cross-checked (about one in eight); the block hashes in between are covered by the parent-hash chain, not their contents.

**Budget.** One more request per checkpoint (a full body, ~0.3-1 MB, against a ~15 KB hash-only one; the cap is the existing 32 MiB `eth_getBlockByNumber` bound). At the defaults (`reconcile_every 8`, `reconcile_samples 2`): partial 3 requests per checkpoint, ~0.375 per block, ~2,700 a day; complete 4, ~0.5 per block, ~3,600 a day; at most 0.625 / 0.75 per block while the deferred reservoir drains (ADR-0036 §4). Roughly 0.3-0.9 GB a day of extra download from the keyless reference.

**Rejected:**
- **Switching the feed to full transactions** (R-B §3.3 item 6, the feed-side sender check): it moves the check onto the party being checked, so a feed that fabricates `from` passes it, and it enlarges every block's body, not one in eight. Comparing against the reference's senders also defeats a feed that fakes both sides of its own body.
- **Hash-only reference body (`false`):** enough for the hash, transactions and withdrawals but not for senders; the request count is the budget that matters, so the full body is taken at every checkpoint.
- **Halting on a `null` reference or on a `finalized` disagreement:** a lagging reference is routine; a halt costs a re-bootstrap (ADR-0027, ADR-0054). Logged and surfaced on `/healthz` instead.
- **Recomputing the block hash from the header:** see ADR-0058.

**Status:** implemented for #55 (omission) and #61 (independent hash). The `--ignored` live gate `cargo test -p risepir-rpc -- --ignored live_crosscheck` runs the full cross-check on 20 consecutive finalized mainnet blocks (dRPC feed, publicnode reference) and requires every one to pass, as the check for false positives (a false positive is an outage until re-bootstrap).

### ADR-0061 — A zero inferred from absence needs independent confirmation **[NEW]**

**Context:** issue #77. The feed derives balances from `debug_traceBlockByNumber` prestate diffs, and one of its rules is "an account in `pre` but absent from `post` was destroyed, so its balance is `0`" (`changes_from_trace`, ADR-0008/0018). Every other value in a trace is stated; this one is **inferred from an omission**. A backend that omits an account it should have listed (the client SELFDESTRUCT/diffMode edge cases the issue cites, unverified here) would turn a live account into a silent wrong zero, and the dRPC endpoint load-balances across heterogeneous node implementations (ADR-0024). Sampling (ADR-0059) would catch one such lie with probability ~0.1%.

**Reachability today (EIP-6780, Cancun, block 19,426,587; the deployment follows from >25 M).** `SELFDESTRUCT` deletes an account only when the contract was created in the same transaction; otherwise it moves the balance and the account stays, in `post` with an explicit `"balance": "0x0"` (the stated-value rule, not this one). So the absence rule fires only for (a) a same-transaction create-and-destroy at an address that already held a balance (CREATE/CREATE2 to a pre-funded address; "temporary contract" and metamorphic patterns), where the true balance really is `0`, and (b) EIP-161 deletion of a touched empty account, where `0` is a no-op for the store. An account created and destroyed with no prior balance appears in neither `pre` nor `post`. R-B estimated a handful per day; the first live measurement (2026-11-22, dRPC traces, ~100 recent blocks) found **5 zeroed addresses, all of the pre-funded kind (pre balances 1 wei to 0.5 ETH)**, i.e. roughly 0.05 per block or a few hundred a day, two orders above the estimate. That is still tiny against ~7,200 blocks a day (about one reference request per 20 blocks), but it means the rule is routine, not exotic; the counter below keeps measuring it. A fork-aware rule table was rejected (speculative, and the next fork's semantics are unknowable); a confirmation rule is independent of the semantics.

**Chosen** (`risepir-feed/src/rpc.rs`, `risepir-http`, `risepir-rpc/src/mainnet.rs`).
1. `changes_from_trace` returns `TraceChanges { changes, zeroed_by_absence }`. The set is decided **after** the last-write-wins merge: an address whose final value came from the absence rule and was not overwritten by a later explicit post balance. An explicit `"0x0"` is a stated value and is **not** in the set. `FetchedBlock` gains `zeroed`.
2. **Pre-apply gate** (`confirm_zeroed`, before `apply_block`, because a wrong zero served even briefly is the forbidden outcome). For each zeroed address, up to `ZEROED_CONFIRM_CAP` (32; beyond it, 32 are chosen uniformly with the loop's own `StdRng` and the rest are queued), the follow loop asks the existing reference (`ConfirmSource::balance_at`, publicnode) for the balance at `n`: up to 3 attempts with the hard-refresh jittered backoff, a 30 s budget per block. The expected value is `0` **plus that address's withdrawals in this block** (the trace cannot see EIP-4895 credits and the reference's post-state includes them).
   - reference equals expected: confirmed, apply;
   - reference differs: **the feed's zero is contradicted**. The block is not applied; the loop logs, sleeps `RETRY_INTERVAL` and re-fetches `n` down the endpoint chain (a different backend may trace it correctly). The third contradiction at the same height stops following;
   - reference unavailable (error, still failing after 3 attempts, past the budget, or `lag` > `RECENT_DEPTH_BLOCKS` where the keyless reference refuses archive reads, ADR-0036): **apply, and queue the address** on a bounded priority queue (1,024; the oldest is dropped with a `DEGRADED` log). One failed address ends the attempts for the rest of the block (a dark reference is asked once per block, not 32 times). A depth refusal (HTTP 403 "Archive requests require a personal token") is not retried. Measured the same day: publicnode serves `eth_getBalance` for blocks up to ~96 behind its head and refuses ~112, while `RECENT_DEPTH_BLOCKS` is 64 behind `finalized` (itself ~64-70 behind head), so a loop 30-64 blocks behind `finalized` asks and is refused: that lands in the unconfirmed path, not in a failure. At the tip (`n` close to `finalized`) the reference confirms.
3. **The priority queue** lives in `DeferredReservoir` beside the deferred reservoir and is consumed by the next non-deferred checkpoint **before** its ordinary candidates, up to 32 per checkpoint, each compared with the store at that checkpoint's block. A non-zero reference there is a value mismatch and goes through exactly the path of a sampled one: re-check once (ADR-0054), then `HaltKind::Reconcile` and `stop_following(Integrity)`. A fetch failure requeues the address and ends the drain.
4. **Measurement.** One INFO log line per zeroed address (block, address, verdict) and `/metrics`: `risepir_feed_zeroed_by_absence_total` (addresses in applied blocks), `risepir_feed_zeroed_confirmed_total`, `risepir_feed_zeroed_contradicted_total` (per attempt), `risepir_feed_zeroed_unconfirmed_total`, and the gauge `risepir_feed_zeroed_priority_queue_len`. All aggregate; no address leaves the log.

**Availability doctrine.** A reference outage must not stall following (ADR-0027, ADR-0036), so "unavailable" applies the block and queues the address rather than retrying until it can be confirmed. That narrows the unconfirmed window to *a buggy tracer AND a dark reference at the same moment*, and then to the next checkpoint with a reachable reference (a checkpoint runs on average every `reconcile_every` blocks, so a deployment with `--reconcile-every 0` never drains the queue; the gate itself still runs). The strict alternative (hold the block while the reference is unreachable, lag <= 64) would turn the third party's outage into this deployment's; rejected for the same reason ADR-0027 rejected halting on a dark reference.

**Why three contradictions stop following as `Dead`, not `Integrity`.** Nothing wrong was ever applied: the block was held back, so the store is consistent at its head and keeps answering, increasingly stale. `Integrity` means "state already applied may be wrong" and costs a re-bootstrap (hours) plus a `503`; using it here would charge that for a state that is fine. `Dead` is honest: the feed chain cannot be followed past `n` until an operator reorders or replaces the endpoints (or the reference is wrong), then restarts the process. Three strikes mirrors `LINK_MAX_STRIKES` (ADR-0058): one disagreement may be a single bad backend in a load balancer's pool.

**Same pattern (ONR-009).** The mirror rule "a `post` account without a `balance` field is untouched" (leave the earlier value) trusts an omission too: a tracer that drops a zero post balance instead of listing `"0x0"` leaves a stale **non-zero**. It is caught for transaction senders by the sender-completeness check (ADR-0060) and for other accounts only by sampling (ADR-0059). It is not confirmed here: unlike the absence rule it has no cheap, bounded trigger (every nonce-only or storage-only account matches it), so gating it would mean confirming most of every block. Residual risk recorded, no code.

**What this does not do.** It does not stop a feed and a reference that agree on a wrong zero (out of scope, threat-model §6), nor a tracer bug that gives an account a wrong **non-zero** value. It confirms every zeroed address only up to the per-block cap on the pre-apply path; the rest are confirmed at checkpoints.

**Operator.** A contradicted block repeats in the log as `the feed zeroed 0x.. by omission ... the independent reference says N wei`; `risepir_feed_zeroed_contradicted_total` rising with the follow loop retrying is that state. After the third, `/healthz` reports the dead stop; fix the `--feed-url` order or list and restart, nothing needs re-bootstrapping.

**Rejected:** a fork-aware rule table (speculative, ONR-002); `Integrity` on three contradictions (above); retrying until confirmed while the reference is dark (above); using the feed's own second endpoint as the confirmer (it is a fallback of the party being checked); counting only a hold-back after the third contradiction (the per-attempt counter is the signal an operator needs); confirming zeros only at checkpoints (a wrong zero would be served until then).

**Status:** implemented for #77. Unit tests cover the set computation (explicit zero excluded; later explicit balance removes the address; the post-Cancun create-and-destroy shape) and the gate (confirmed, contradicted, withdrawal-adjusted expectation, error, catch-up, cap, queue bound, strikes, priority drain order and halt). `cargo test -p risepir-rpc --release --lib -- --ignored live_zeroed_by_absence_scan --nocapture` counts the rule's real frequency over recent finalized blocks and requires that the reference contradicts none (zeros older than the reference's ~100-block window are reported as unconfirmed).

### ADR-0062 — Clients validate server-supplied setup parameters: an LWE floor and derived geometry **[NEW]** **[AMENDED — "Delta and transport bounds (#59 part 2)" below adds the `/sync` and body-cap half; the setup decisions are unchanged]**

**Context:** issues #58 and #59 (setup half). `GET /setup` is the only place the client learns the two privacy parameters of the scheme, the LWE dimension `n` and the error width `sigma`, and every dimension it later sizes an allocation or an index from (`reshape_rows`, `reshape_row_width`, `k`, `n_rows`, `row_width`, the cuckoo `num_buckets` / `bucket_size` / `value_bits` / `plaintext_bits`). All of it is chosen by the server, and the client accepted it on a few non-zero checks. The consequences were two. **Privacy:** a bundle with a near-zero `sigma` or a small `n` lets the server solve for the client's secret and read which account was queried, while every balance still decodes correctly, so nothing looks wrong; this breaks the one property PIR exists to give, against exactly the party (a malicious operator, or an on-path attacker without TLS) that threat-model §4.2 treats as undefended. **Resources and panics:** a ~300-byte bundle with `reshape_rows = u32::MAX` and `reshape_row_width = 1` has a 5 KB hint and passed every check, then made `sample_a` allocate `R * n` words (terabytes: an abort natively, a trap in a wasm tab); `k = 0` divided by zero; `value_bits = 8` indexed past a one-byte buffer; `CuckooParams.plaintext_bits` was never validated at all.

**Chosen** (`risepir-http/src/wire.rs`, `risepir-proto/src/geometry.rs`, `risepir-wasm/src/session.rs`, `web/pir.js`).

1. **A `ClientPolicy` with a floor, not a pin.** `ClientPolicy::deployed()` is a set of literals in one place: `n` in `1275..=4096`, `sigma` in `6.4..=64.0`, `fingerprint_bits` in `32..=64`, `bucket_size <= 16`, `num_buckets <= 2^28`, `value_bits` equal to the client's own value codec (144), and a footprint ceiling (below). The floor equals the deployed parameter set (`n = 1275`, `sigma = 6.4`). It is deliberately **not** `SimpleParams::DEFAULT_*`: a pinned-dependency bump that lowers the default must not silently lower the floor. `policy_floor_does_not_exceed_ikpir_defaults` flags drift in the safe direction (the floor rising above what the stock server produces).
2. **Where it runs.** `wire::decode_setup_checked(bytes, &ClientPolicy)` runs `validate_setup` after the per-segment parameter loop and **before** any hint word is read or allocated, so a hostile bundle is refused from its first 137 bytes with no allocation sized from anything it declared. It is called at the two client choke points: native `PirHttpClient::setup_with_mode` (which covers the JSON-RPC front, the probe, mainnet, the demo and `private_eth::rebootstrap`) and the wasm `Session::decode` (which `risepir_init` calls). `decode_setup` stays the structural decoder for server-side tests, the state-file loader and fuzzing. A refusal is `WireError::PolicyViolation(PolicyViolation)`, a closed enum (`metric_class` = `PolicyViolation`), and its text names the bound.
3. **The checks.** (G1) cuckoo shape: `num_buckets` non-zero, a multiple of the arity, a power of two (`3 * 2^t` for arity 3), under the ceiling; `bucket_size` in range. (G2) field widths: the fingerprint floor, `value_bits == codec.value_bits()`, `plaintext_bits` in `1..=31`. (G3) **every** segment agrees with segment 0 on `lwe_dim`, `sigma` (bitwise) and `plaintext_bits`, and the segment copy of `plaintext_bits` equals the `CuckooParams` copy (the two were never compared). (G5) the LWE floor and ceilings. (G5b) `plaintext_bits` is no larger than the pinned noise analysis allows at **the bundle's own `sigma`** (`1 <= pb <= max`, not `==`: a conservative honest operator still passes, an optimistic hostile `pb` pushes decode failures past the budget and they surface as silent zeros). (G4) geometry is **derived**, never taken from the server: every segment's `n_rows`, `row_width` and `(k, R, C)` must equal what `Geometry::try_sizes` recomputes from the cuckoo parameters. (G6) the footprint ceiling. The hint length stays an exact `lwe_dim * C` check at the reader. The ceilings are also what keep the upstream plaintext-bits selector total: `simple_max_plaintext_bits` `expect`s that `pb = 1` satisfies its noise bound, which holds at `sigma <= 64` for every geometry the ceilings admit (`max_plaintext_bits_selector_is_total_at_policy_ceilings`), and it `assert!`s on zero inputs, so it is only reached after the ranges are validated.
4. **Non-panicking geometry.** `risepir-proto` gains `Geometry::try_sizes` (`Geometry::sizes` now delegates to it and keeps its panic for locally built geometry), `Geometry::try_simple_max_plaintext_bits` (the same selector at the caller's `sigma`, `Err` on a malformed shape) and a public checked `try_reshape_dims`, the single reshape implementation. Nothing calls the panicking forms on unvalidated input.
5. **The footprint ceiling and the setup body cap.** `MAX_FOOTPRINT_BYTES = 2^31` (2 GiB) bounds `sum over segments (hint + A) = n * (C + R) * 4`. Derivation: the deployed complete-mainnet bundle is two segments of `n = 1275`, `R = 54,384`, `C = 54,296` (arity 2, 2^26 buckets, `pb = 8`, `row_width = 88`, `k = 617`), i.e. 276.9 MB of hint and 277.4 MB of `A` per segment, 554.3 MB per segment and 1.11 GB in all. 2^31 is about 3.9x one deployed segment and 1.9x the deployed total; since the hint grows like `sqrt(N)` that admits about 3.7x the accounts. The binding constraint is the browser: wasm32 addresses 4 GiB and the page's init peak is about `ESTIMATED_PEAK_MULTIPLE = 3` x the hint (`web/pir.js`); at any geometry near the ceiling the reshape is near-square (`R` is about `C`), so the hint is about half the footprint and the peak about 3 GiB, leaving about 1 GiB for the rest of the page. The native client's `/setup` body cap (formerly a free-standing 8 GiB constant) is now derived from it (`max_setup_body_bytes() = footprint + 4 KiB`, since the hints are at most the footprint), and `web/pir.js` refuses a live `/setup` `Content-Length` above the same number **before** `#reserveInput`, and no longer accepts a 16 GiB cache record: `MAX_SANE_CACHE_BYTES` is now that ceiling (the old value exceeded wasm32's address space, so it bounded nothing).
6. **Defence in depth.** `rewind_response` (`risepir-client`) bounds-checks every delta coordinate and returns an error instead of indexing (also rejecting `offset >= row_width`, which used to rewind a neighbouring bucket's column silently: a wrong answer rather than a crash); `finish` maps it to `CellOutOfRange`. `build_query` `debug_assert`s `segment_size > 0` (the policy makes it unreachable). Delta ingestion now rejects such a cell up front ("Delta and transport bounds" below); the rewind check stays as defence in depth.
7. **No escape hatch.** There is no flag, cargo feature or environment variable that weakens the policy: a check with an off switch is what an attacker or a sloppy deploy flips. Tests that cross the client boundary use the deployed dimension (the mock server and every such suite moved from `lwe_dim` 256/512 to `SimpleParams::DEFAULT_LWE_DIM`, 1275; the geometry is a few thousand accounts, so the matrices stay small). The one exception is test-only: `PirHttpClient::with_policy` exists so the quarantine tests can use their deliberately weak geometry (8-bit fingerprints, no `key_tag`, so an alias is found in thousands of hashes rather than 2^44.5, ADR-0056). No binary calls it and nothing reaches it from outside the process.

**Why a floor and not an exact pin.** A pin is no stronger than a floor against a downgrade and is brittle against an honest hardening: any operator who raises `n` or `sigma` would brick every deployed browser tab and every cached bundle until a client release, and browser clients are long-lived. A floor lets an honest increase through, while a downgrade still requires a client code change plus an ADR: the review gate we want. The ceilings keep the floor from being an invitation to a cost attack (`n = 2^32` would be one).

**The modulus is not a runtime check.** `q = 2^32` is not a parameter: it is baked into the primitive's `u32` wrapping arithmetic (`round_q_to_p`, `wrapping_add(1 << (shift - 1))`), and the wire carries only `lwe_dim`, `plaintext_bits`, `sigma` and `seed`. `plaintext_bits` is the cell width (`p = 2^pb`), not a security knob. A floor on `q` is therefore a compile-time fact. If the primitive ever makes `q` variable, the wire must carry it and this policy must floor it.

**The seed is not a lever.** `A = ChaCha(seed)` is re-expanded by the client from a 16-byte seed the server supplies. A hostile seed cannot make `A` structured in any way that helps without a preimage search over the expander, so it is not constrained.

**`epoch` is deliberately not extended.** `lineage_epoch` identifies a hint lineage for `/sync` and `/answer`. Folding `sigma` and `n` into it would change every deployed epoch and ETag and invalidate every cached bundle, for no gain over the floor, which is enforced on every bundle however it arrived (network, cache, resume).

**What this does not do, and what was not done.**
- **The bit-security of the floor was not estimated in this change.** The floor *is* the deployed parameter set (`n = 1275`, `q = 2^32`, `sigma = 6.4`, uniform secret, `m = R = 54,384` samples at the deployed geometry); this ADR claims "no weaker than what we already run", not a number of bits. Running the `lattice-estimator` for that set and recording the figure here is an operator/author follow-up. If the estimate says the deployed set is itself short of the target, the fix is to raise the floor in `ClientPolicy` and the server default together, in a release that tells operators.
- It does not authenticate the server: an operator can still serve a wrong balance (threat-model §4.2). It stops the server learning *which* account is asked, and stops it crashing the client from `/setup`.
- The `/sync` delta half of #59 (row/offset/count bounds on ingest, all-or-nothing ingest, a delta-count cap, the browser's per-endpoint body caps) is the amendment below.
- The check is on the bundle the client receives. A client that already holds a cached bundle from before the policy is checked at load like any other: a weak one is refused at `risepir_init` and the cache entry is a candidate for eviction (cache eviction on init failure is the #81 follow-up, not here).

**Operator.** Any server run with `--lwe-dim` below 1275 is refused by every client (`docs/deploy.md` §2.2). Shipping this needs the web assets rebuilt (`cargo run -p xtask --release -- web`) and the server restarted (they are read once at startup); no store, state or wire format moves. The deployed bundle's parameter header was decoded off the live origin and passes (`n = 1275`, `sigma = 6.4`, `pb = 8`, 2^26 buckets, `R = 54,384`, `C = 54,296`).

**Rejected:** an exact pin (above); a `--allow-weak-params` flag or feature (above); the floor taken from `SimpleParams::DEFAULT_*` (above); folding the parameters into `epoch` (above); validating inside `decode_setup` itself (server-side tests, `tests/epoch.rs`, `tests/http.rs`, the state loader and the fuzz target all decode bundles from 256/512-dimension test servers, and the structural decoder must stay usable by them); validating in `RisePirClient::from_setup` (it is generic over the backend and is called by the benches and conformance with small servers, and it cannot know the SimplePIR field names).

**Status:** implemented for #58 and the setup half of #59. Tests: `decode_setup_checked_rejects_*` (tiny sigma, low `n`, sigma and `n` above the ceilings, `sigma = 1e300` without a panic, every segment, `reshape_rows = u32::MAX` with `reshape_row_width = 1`, `k = 0`, `num_buckets` zero / non-power-of-two / over the ceiling, `value_bits = 8`, `CuckooParams.plaintext_bits` 0 and 32, a segment `pb` that differs from the params, `pb` above the derived maximum, footprint over the ceiling), `..._accepts_deployed_params`, `..._accepts_stronger_params`, `validate_setup_accepts_deployed_mainnet_geometry`, `policy_floor_does_not_exceed_ikpir_defaults`, the geometry `try_*` tests, `setup_refuses_a_weak_bundle_before_reading_the_hint` (a stub serving only the parameter header), `weak_sigma_setup_is_rejected_by_init` and `hostile_geometry_setup_is_rejected_by_init` (wasm ABI), `finish_rejects_out_of_range_delta_coordinates`, the browser's `Content-Length` refusal in `web/test/e2e.mjs`, and the `wire_setup` fuzz target (the checked decoder never panics, accepts a subset of the structural decoder's inputs, and anything it accepts meets the floor).

#### Delta and transport bounds (#59 part 2)

**Context.** The setup half closed what `/setup` can do. Three things were still open on the delta and transport path. (1) `/sync` coordinates: nothing tied a delta's `(row, offset)` to the geometry, so an `offset` at or past `row_width` was stored and later rewound a *neighbouring bucket's* column (a wrong answer, not a crash; ADR-0062 item 6 turned the out-of-range ones into errors at `finish`, but only there, and an `off == row_width` cell sat in the accumulator until then). (2) Ingest was not atomic: it wrote cell by cell and could fail with `DeltaOverflow` midway, leaving a half-applied delta under an unmoved head. (3) Nothing bounded how much a server could make the client hold or buffer: distinct pending cells were limited only by `n_rows * row_width` (about 3 * 10^9 at the deployment), the Rust `/sync` cap was 1 GiB, and the browser read every body with `arrayBuffer()` and no cap at all (the threat-model row claimed otherwise for the browser). Also, `sync(from, to)` never checked that the delta it got was for `to`, so a delta carrying `block = u64::MAX` became the head and bricked the session (every later delta "non-contiguous").

**Chosen.** Five checks, named as in the design note. A violation is an error, never a clamp.

- **D1 `DeltaBlock`: the delta's block must equal the requested `to`.** Native: `PirHttpClient::sync(from, to, ..)` returns `ClientError::Wire` for any other block. Browser/wasm: a new export `risepir_ingest_to(len, to: u64)` makes the module compare (`SessionError::DeltaBlock`, pending head unchanged); `web/pir.js` calls it with the `to` it put in the URL. `risepir_ingest(len)` stays for a host that predates it. JS does **not** fall back to it: a module without `risepir_ingest_to` is a cached old build, and with the unchecked export a server would choose the head again, so `#syncTo` throws a `PirError` telling the user to reload (the web assets are served `no-store`, so this is a deploy racing a page load). "Greater than the pending head" was already enforced by `NonContiguousDelta`.
- **D2 `DeltaRow` and D3 `DeltaOffset`: `row < segment_size`, `offset < row_width`, in `RisePirClient::ingest_delta`.** It derives both from its own `CuckooParams` (`segment_size()`, and `bucket_size * cells_per_slot` with `checked_mul`, 0 on overflow so everything is refused), and passes them to `PendingDelta::ingest` as `DeltaBounds`. New `ClientError::{DeltaRow, DeltaOffset}`. The bounds come from the client's own validated geometry (ADR-0062 G4), never from the delta.
- **All-or-nothing.** `PendingDelta::ingest` now validates the whole delta (block, segment count, every row and offset, the entry count) before the first write, then applies it with an undo log (previous value per written key) and, on a failure while applying (`DeltaOverflow`, or the cell cap), replays the log in reverse. An `Err` therefore leaves the accumulator and the head exactly as they were (`ingest_delta_is_all_or_nothing`).
- **D4 `DeltaCells`: at most `MAX_PENDING_DELTA_CELLS = 9,830,400` distinct pending cells.** Derivation (`risepir-proto/src/codec.rs`): `600` (the delta ring's capacity: `DeltaRing::new(600)` in the demo and mainnet configurations) `x 16,384` (`2^14`, the per-block touched-cell ceiling). The measured per-block `touched_cells` over 959 mainnet blocks is mean 3,559, p95 7,147, max 14,039 (`docs/deployment-numbers.md` §3.1); `2^14` is the maximum rounded up, 1.17x of headroom. One `/sync` covers at most the ring and coalescing only merges cells, so an honest single fetch cannot reach the cap (the measured maximum is 14,039 * 600 = 8.4 M even if no cell repeated). A delta that lists more entries than the cap is refused whole, and applying one that would take the accumulator past it is refused and rolled back. The accumulator itself spans pinned block to head, not just one fetch: the measured 1,018,161 cells after 927 blocks is about 1,100 net cells a block, which would take at least about 8,900 blocks (about 30 hours) to reach the cap, and cells repeating across blocks makes it later. A session that long is told to re-bootstrap, which also bounds the A5 cost (linear in pending cells, 14.9 to 30.4 ms from 0 to 1 M). Memory: a `BTreeMap<(u32, u16), i64>` entry is about 32 bytes, so the cap is about 315 MB, and the undo log during one ingest can add about the same, so a hostile delta costs at most about 630 MB transiently, against 554 MB of hint at the deployment (about 1.9x that at the footprint ceiling; the page's wasm32 limit is 4 GiB). Exceeding it is `ClientError::DeltaCells`, and it is the same recovery as `Stalled`: native `PrivateEth::sync_to` maps it to `RpcError::Stalled`, which `get_balance` answers with its one automatic re-bootstrap; the browser's `#syncTo` evicts the cache entry and throws `StaleSetupError` ("reload").
- **D5 `BodyCaps`.** Every cap is derived, and Rust and browser carry the same ones:

| Endpoint | Cap | Derivation |
|---|---|---|
| `/head`, `/mode` | 64 B | 8 B and 1 B bodies |
| `/recent` | 64 KiB | `4 + 128 * 20` B, with slack |
| `/quarantine` | `4 + 32 * 1024` B | `QUARANTINE_CAP` keys, exact |
| `/sync` | 78,647,296 B (`MAX_SYNC_BODY_BYTES`) | `MAX_PENDING_DELTA_CELLS * 8 + 4096`: honest wire cost is about 3 B a cell (10,812 B per block over 3,559 touched cells, §3.4); 8 B also covers a sparse row (row gap, cell count, offset gap, delta). Replaces 1 GiB (13x smaller); the measured honest maximum is 287.5 KB per fetch |
| `/answer` | exact length of a valid bundle | `wire::response_bundle_len(reshape_row_width per segment)` = `13 + sum (varint(C) + 4C)`, the only length `decode_response_bundle` accepts (435 KB at the deployment). Replaces 64 MiB. In the browser it is `risepir_answer_len()` from the wasm module (single source of truth), with the old 64 MiB as the fallback for a module that lacks it |
| `/setup` | `2^31 + 4096` B | ADR-0062 item 5 (unchanged) |
| error bodies | 64 KiB | diagnostic text; over it, nothing is read |

In the browser `#get`/`#post` read through one `readBodyCapped`: a declared `Content-Length` over the cap is refused before a byte is read (and the body cancelled), and otherwise a running byte count over `resp.body.getReader()` cancels the stream the moment it passes the cap. A hit is a `PirError`, never an out-of-memory crash. `/setup` with no declared length, `/quarantine` errors and every `resp.text()` on an error status go through the same bounded reader. `#get`/`#post` refuse to run without a `maxBytes`, so a new call site cannot forget the cap. Tests can lower the `/sync` cap per session (`session.bodyLimits.sync`, like `stallTimeoutMs`).

**Not changed.** No wire, store or state format moves. `ClientPolicy` is unchanged (the delta constants live next to the codec in `risepir-proto`, because both the client and the transport need them and the transport does not depend on the client).

**What this does not do.** A server can still make a client re-bootstrap and can still stall or refuse to answer: that is availability, not safety. The cell cap is a client-side ceiling, not an authentication of the delta: a delta that is in bounds but wrong is detected only by the existing checks (the `CellOutOfRange` integrity check, the checksum, ADR-0060 at the server). The JS limits are hand-copied from the Rust constants (as `MAX_SETUP_BYTES` already is); a test asserts the `/sync` figure, and a change to the ring or to the per-block ceiling must update both.

**Operator.** Rebuild the web assets (`cargo run -p xtask --release -- web`) and restart the server (assets are read at startup); a page holding an older `client.wasm` is refused at its first `/sync` until reloaded. No store, state or wire format moves.

**Rejected:** clamping an out-of-range block, row or offset to the nearest valid one (a clamp is a guess about what the server meant, and a wrong guess is a wrong balance); falling back to the unchecked `risepir_ingest` when the new export is missing (above); a per-fetch rather than a per-accumulator cell cap (it would not bound a session that follows head for days); applying while validating and rolling back from a clone of the map (a clone of up to 315 MB per fetch; the undo log is bounded by the delta); setting the `/sync` cap from a measured maximum alone (it would break at the first busy block; the cap is derived from the ring and the per-block ceiling, which already carry that headroom).

**Status:** implemented for the delta half of #59. Tests: `ingest_delta_rejects_out_of_range_row`, `ingest_delta_rejects_out_of_range_offset` (including `off == row_width`), `ingest_delta_is_all_or_nothing` (a bad row, a bad offset and an overflow midway), `ingest_delta_caps_cells`, `finish_rejects_out_of_range_delta_coordinates` (defence in depth, the hostile cell injected past the new checks), `sync_rejects_delta_for_wrong_block` (stub server), `response_bundle_len_matches_the_encoding`, the wasm ABI's `ingest_to_rejects_a_delta_for_the_wrong_block`, `ingest_rejects_out_of_range_delta_cells` and `answer_len_is_the_exact_response_length`, section 11 of `web/test/e2e.mjs` (oversize `/sync` with and without a `Content-Length`, oversize `/answer`, wrong-block and out-of-range deltas, then a real lookup on the same session), and the `proto_block_delta` fuzz target (an in-bounds decoded delta ingests and folds into the hint without panicking, an out-of-range one is rejected and changes nothing).

### ADR-0063 — Post-lookup traffic is independent of the outcome; privacy is against an honest-but-curious server **[NEW]**

**Context:** issue #63. Privacy was neither claimed nor disclaimed against an active server. A server that corrupts a chosen region of the answer learns, from any reaction visible to it, whether the queried row lies in that region, and narrows the queried bucket over repeated lookups; LWE does not prevent this. In the browser, a lookup that returned any status (found, zero, untracked, quarantined, decode failure) ended with an immediate `GET /head` (a state refresh), and a lookup that threw ended with none. That timing is the reaction.

**Chosen.**
1. `web/app.js` splits the old `refreshState()` into `renderState()` (local only: the data-set flag, the pinned and pending block, delta cells, traffic, and the last `/head` result) and `pollHead()` (the `GET /head`, the liveness pill, then `renderState()`). Only boot and the 12 s timer call `pollHead()`. Every exit from `lookup()`, success of any status or any thrown error, calls only the local renderers. After `POST /answer` the page now sends nothing until the timer fires, for every outcome.
2. No automatic retry anywhere, and integrity-type error copy does not suggest retrying. The user-initiated "Retry the lookup" button stays and is shown only for a timeout, which the server can cause at will whatever row was queried.
3. The other requests after `/answer` are not decode-dependent and are left as they are: `/sync` to the block the server answered at (the server chose that block), the `/quarantine` refetch (triggered by the server's own `x-risepir-quarantine` header and a stale-list refusal), and the 409 `StaleSetupError` path (the server's choice). The halted-state display (ADR-0054) reads the `503` from the timer's `/head`, unchanged.
4. Regression test: `web/test/browser.mjs` section 3.3 logs every request the page makes through a fetch wrapper, runs a normal lookup, a lookup whose `/answer` is a stubbed 500 and one whose `/answer` body is truncated, and requires the requests after `/answer` to be identical (none) within a window shorter than the poll interval. It fails without the change: the successful lookup issues `GET /head`.
5. `docs/threat-model.md` §4.3 states the limit: privacy holds against an honest-but-curious operator only.

**Not done (native negative cache).** `risepir-rpc` issues no request that depends on the decode outcome, so nothing there needed fixing. A JSON-RPC consumer that retries `eth_getBalance` on an error but not on a result still leaks the outcome to the server, and the client cannot see it. A short in-memory negative cache keyed by address hash for integrity failures would absorb an immediate retry (about 30 lines in `PrivateEth`). It was left out: it is a mitigation of a consumer behaviour, not a fix, and it adds state keyed by queried address. Documented instead (threat-model §4.3).

**What this does not do.** It does not make the server's corruption harmless, it does not stop a person or a wallet from re-querying, and it does not authenticate answers. The real fix is authenticated PIR (threat-model §4.2).

**Operator.** Rebuild the web assets (`cargo run -p xtask --release -- web`) and restart the server (assets are read at startup); no wire, store or state format moves.

**Rejected:** calling `pollHead()` in a `finally` for every outcome (also constant, but it doubles `/head` load); suppressing the periodic poll after a lookup (a gap is itself a signal and the poll doubles as the liveness display); a native negative cache (above).

**Status:** implemented for #63.

### ADR-0064 — A noise-margin self-check turns detectable corruption into an error; the Δ-aligned shift is a documented residual **[NEW]**

**Context:** issue #60. In complete mode a corrupted read of the fingerprint or `key_tag` cells made the slot scan miss, which is `Lookup::NotFound`, which complete mode reports as `0x0` (ADR-0015). `DecodeFailed` fired only when fingerprint and `key_tag` both matched and the 16-bit checksum then failed. So an on-path attacker who garbled a response, or a client holding a wrong or poisoned hint (#81), got a silent zero for an account that may hold funds. The threat model said such tampering "is caught by the checksum with overwhelming probability"; in complete mode that was false.

**Two classes, and only one can be detected.** Decoding rounds `resp - sᵀH` to the nearest multiple of `Δ = 2^(32-pb)`, so every decoded cell is in range and rounding hides everything. What survives is the rounding residual `e = (resp - sᵀH) - Δ·m` per cell.
1. **Unstructured corruption** (bit flips, garbling, truncation, a wrong or corrupted hint, a wrong-lineage response): `e` is uniform over `(-Δ/2, Δ/2]` instead of the small LWE noise an honest response carries. **Detectable.**
2. **Structured shifts**: the response shifted by `Δ·x` on chosen columns. This adds no noise; it is exactly the honest response for a database whose cells differ by `x`. The layout is public, so an operator or on-path party can add `Δ` on the fingerprint cell of every slot of every row group with no knowledge of the queried row, forcing `NotFound` (so `0x0`) with probability 1. **Not distinguishable from a genuinely absent key** without authenticating the database (verifiable PIR, threat-model §4.2). This is stronger than the issue says: forcing a zero needs no guess; only forging a different non-zero balance has to pass the 16-bit checksum (about `2^-16` per attempt).

So the rule this ADR can honestly enforce is: never turn *detectable* corruption into a number or a zero; document the rest.

**Chosen.**
1. **The gate.** In `RisePirClient::finish_observed`, after the rewind and before the delta apply and the slot scan, per segment: decode the response as is, then with every word shifted by `+t` and by `-t` (`t = Δ/4 = 2^(30-pb)`, wrapping), and require identical cells. `round(y ± t) = round(y)` iff `-Δ/4 <= e < Δ/4`. Failure is the new `ClientError::NoiseMarginExceeded { segment }`. It uses only each backend's public `client_decode`, so there is no IKPIR change. The per-backend shifted copy lives next to the per-backend rewind in `rewind.rs` (`ResponseRewind::offset_response`, implemented for both Simple and Frodo; same arithmetic).
2. **Detection power.** Each corrupted cell survives with probability 1/2, so a wholly garbled queried row of `row_width` = 88 cells (deployment) survives with `2^-88`; a single corrupted cell with 1/2. A wrong or poisoned hint makes `sᵀH' != sᵀH` in every column, so every lookup against it now errors where it used to read `NotFound`: this is what makes #81's "a poisoned cache persists silently" non-silent without a server change. Single high-bit flips (a multiple of `Δ`) are class 2 and pass the gate; they are then caught only by the fingerprint, `key_tag` and checksum, or become `NotFound`.
3. **Surfaces.** `risepir-rpc`: `RpcError::IntegrityFailed`, JSON-RPC `-32000`, "response failed the integrity self-check (possible corruption or tampering); refusing to answer. If this persists, restart the client to fetch a fresh hint." It is distinct from `DecodeFailed` (a checksum mismatch) and from the generic `Client` error (`-32603 internal error`), and a measurement run (`probe`) treats it like `DecodeFailed`, as a defect to stop on. Wasm: `SessionError::Client(..)` becomes `STATUS_ERROR` with the message; no new ABI status. `web/app.js`: one sentence for this error (no suggestion to retry, ADR-0063), and the complete-mode zero copy no longer says absence "is exactly a zero balance": it reads "reported absent from the complete nonzero-balance set; this report is unauthenticated (see the threat model)", and the two other places that said "absence means exactly 0" now say "reported as 0".
4. **`NotFound` in complete mode stays `0x0`.** Making it an error would break every legitimate empty-account lookup, the common case on mainnet. The honest statement is the residual above.

**The window, and the false-reject evidence.** `Δ/4` rather than `Δ/3` or `Δ/2 - margin`. IKPIR picks the largest `pb` with `Δ/2 >= ~8.1 sigma_worst` or more (the range is `[8.1, 32)` because `pb` is an integer, where `sigma_worst = sigma * sqrt(R) * (p-1)` is the all-cells-at-`p` bound), so `Δ/4 >= 4.05 sigma_worst`. Real cells are close to uniform in `[0, p)`, which gives `sigma_typ = 0.58 sigma_worst`, so the window is at least `7 sigma_typ`. Measured (`noise_margin_probe`, an `#[ignore]`d test):
- Test geometry (`pb = 10`, 1,024 rows per segment, `n = 512`, the real backend): 400 lookups, 800 slices; the worst cell's `|e|/Δ` is 0.019 (the window is 0.25).
- Deployed parameters (`n = 1275`, `sigma = 6.4`, `pb = 8`, `R = 54,384`, an 88-cell slice), Monte Carlo of the actual noise term `Σ_R e_R·D[R, col]`, 35,200 cells: `sigma_eff` 222.6k (analytic 220.6k), max `|e|/Δ` 0.060, none outside `Δ/4`; `Δ/4 = 18.8 sigma_typ` (11.0 `sigma_worst`).
- The tightest point the parameter selection can pick (same `R`, `pb`, with `sigma` raised to 17.4 so `Δ/2 = 8.1 sigma_worst`): `sigma_eff` 574.7k, max `|e|/Δ` 0.132 over 35,200 cells, none outside; `Δ/4 = 7.3 sigma_typ`. A Gaussian tail at 7.3 sigma is `2.9e-13` per cell, so `~5e-11` per lookup (2 segments x 88 cells). Because the sample maximum of 35,200 cells (0.132) is below the 0.15 threshold and the per-lookup rate is that small, the window stays at `Δ/4`.
- `honest_decodes_never_trip_the_margin` (600 honest lookups, present and absent, five independently built databases, both Simple and Frodo) never trips.
A false reject is a loud error, never a wrong answer, and the operator, who chooses the database, can already refuse service. If the window ever has to widen, `t = Δ/3` is the next step.

**Cost: measured.** Three decodes would have tripled the decode matvec (`sᵀ·H`, 1275 x 54,296 per segment, 69 M multiply-adds). Avoided: `build_query` calls `client_precompute_decodes` on each segment's in-flight slot (the `PrecomputingPirBackend` path; `RisePirClient::build_query` now requires that bound, which both shipped backends meet), so `c = sᵀ·H` is computed once, before the request is sent, and every decode in `finish` is `O(C)`. `client_patch_state` keeps `c` exact across `collect_garbage`. Measured at the deployed per-segment geometry with `decode_cost_probe` (release, native, per segment; the database is not needed because decode timing does not depend on the data):

| | before | with the gate, plain 3 x decode | with the gate, precomputed (implemented) |
|---|---|---|---|
| `finish` decode, 8 threads | 8-11 ms | 24-34 ms | 0.05 ms |
| `finish` decode, 1 thread | 13-23 ms | 40-70 ms | 0.04 ms |
| `build_query` extra | 0 | 0 | 9-10 ms (8 threads), 16 ms (1 thread) |

So the lookup does the same single matvec as before and the gate costs about 40 microseconds per segment; the matvec has moved from `finish` to `build_query`, before the request goes out, and per lookup there are two segments. In the browser (no `rayon`) it is the single-thread figure, scaled by the wasm slowdown, and also moved rather than added. **Consequence:** a query that is built and never finished (cancelled, a failed request) has paid the matvec for nothing. A cancel is a rare event, and the cost is one matvec per segment (about 10 ms native, 8 threads).

**What this does not do.** It does not detect a `Δ`-aligned shift (class 2), and it does not widen or key the checksum. Widening the checksum from 16 to 32 bits changes `value_bits` 144 to 160 and `cells_per_slot` 22 to 24 (`row_width` 88 to 96: +9% hint, `A` and answer), needs an ADR-0042-style re-derivation, a new `RPST` state version (stored values carry the old checksum), a full re-bootstrap and a lockstep client and server release. The only attacker it helps is an on-path one forging a different non-zero balance (`2^-16` to `2^-32` per attempt), which TLS closes; the operator who stores the data can forge consistently whatever the width. Keying the checksum with the address buys nothing against that attacker (a shift needs no address) and the operator knows every address. If it is ever needed, widen to 32 bits with the next planned format change, not on its own. The cache-eviction hook for a margin failure in `web/pir.js` is a separate change (#81 part 2).

**Rejected:** making `NotFound` an error in complete mode (breaks every empty-account lookup); a bare 3 x decode without the precompute (triples the matvec); a new ABI status for the browser (the message already reaches the page and the page's copy is one sentence); widening or keying the checksum now (above).

**Operator.** Rebuild the web assets (`cargo run -p xtask --release -- web`) and restart the server; no wire, store or state format moves. Clients should be updated together: an old client has no gate and keeps reading a corrupted response as `0x0`.

**Status:** implemented for #60. ADR-0009's "Residual" paragraph is amended by it.


### ADR-0065 — Hint-cache integrity: per-chunk digests, self-healing eviction, Content-Range validation **[NEW]**

**Context:** issue #81, part 2. The browser keeps the 553.82 MB hint in IndexedDB (ADR-0038) and reuses it on every later visit. Nothing checked those bytes: the cache key is a server-sent header, `epoch` covers the seeds and dimensions but not the hint cells, and a cached bundle that failed `risepir_init` was not evicted. So a flipped bit on disk, a truncated or spliced download, or a planted hint all booted; a wrong hint gave wrong answers; and the cache made that persist across reloads, even after the server was honest again, until the user cleared site data. A `206` was also spliced at the offset already held without reading `Content-Range`, so a response that was not the continuation of those bytes was accepted. With ADR-0064 a wrong hint now fails every lookup loudly instead of reading as `0x0`, which makes self-healing possible.

**Chosen (Tier 1, all client-side, `web/pir.js`).**
1. **A SHA-256 per chunk.** When a ~16 MiB chunk is flushed, `crypto.subtle.digest` hashes it and the hex digest goes into the `meta` record with `schema: 2` and `chunkSize`. Per chunk, so no whole-body buffer and the memory budget (ADR-0032) is untouched; 553.82 MB is 34 hashes. Every chunk is hashed again and compared before a byte reaches the wasm buffer, on a complete replay and on the replayed prefix of a resumed partial entry. Any mismatch, a missing chunk, a wrong chunk length, or a malformed digest list evicts the epoch and falls through to the network. A record without `schema: 2` is a miss and is evicted, so the format bump costs one re-download. Without `crypto.subtle` (non-secure context; the public origin and `localhost` are secure) nothing is cached rather than cached unverified.
2. **Evict when `risepir_init` fails.** Evicted whatever the source of the bytes, since a bundle the module rejects is not worth keeping. A cached bundle the setup policy (ADR-0062) now refuses can no longer wedge boot.
3. **Evict and advise a reload when a lookup fails the noise-margin self-check (ADR-0064) and the hint came from the cache or a resumed download.** The page says the saved hint was removed and to reload (`web/app.js`; the error carries `hintEvicted`). A hint downloaded in one go from the live server is not evicted on that signal: a corrupted answer is the likelier cause there and a re-download costs the whole hint. (A poisoned one-shot download is cached, fails its first lookups, and is evicted by the first failing lookup of the *next* boot, which reads it back from the cache.)
4. **Compare the decoded epoch with `/head`'s after a network load too.** A mismatch evicts and throws; previously a mislabelled bundle was stored under the wrong key. (A re-bootstrap between `/head` and `/setup` also lands here: one clean error, reload.)
5. **Validate every `206`.** It must answer a `Range` that was sent; `Content-Range` must match `^bytes (\d+)-(\d+)/(\d+)$` with `first` equal to the offset held, `last = total - 1` and an instance length equal to the total; `Content-Length`, if present, must equal `last - first + 1`; `ETag`, if present, must equal the one the held bytes came from. Anything else evicts the epoch and throws `PirError("GET /setup: 206 does not continue the bytes already held")` (or "... received but no Range was sent"), so the next attempt starts at byte 0. This is the other half of ADR-0038's `If-Range` rule: the server declines to bridge a regeneration, and the client now refuses a continuation that is not one.
6. **The JS body caps and the `/setup` `Content-Length` ceiling (ADR-0062) are unchanged**, and a resumed entry's recorded `bytesWritten` must now be a whole number of chunks.

**Not chosen: the parameter fingerprint.** The cached bytes are the parameter set: every parameter is inside the encoded bundle, so the chunk digests cover it, and the setup policy checks (ADR-0062) run on every load. A second "params fingerprint" in `meta` would be one more thing to drift.

**Tier 2, deferred: a server-published digest.** The server would send `x-risepir-setup-digest = SHA-256(concat(SHA-256(chunk_i)))` over the same chunking, and `/head` the digests of the last few retained bundles, so a client could check streaming bytes and a cache pinned at an older block against the live server. It protects against corruption or truncation between the server's cached bytes and the client's disk that TLS and Tier 1 did not already catch, and against a persisted poisoned entry after the server turns honest (the poisoned bytes' digest is not in the honest server's list). It does **not** protect against a hostile server (it can serve a poisoned hint with a matching digest) or an on-path attacker without TLS (same). Tier 1 plus the margin gate already give self-healing for the honest-again case, and Tier 2 needs a protocol addition and a server-side `sha2` dependency (ONR-039 checks), so it is not built. Revisit if a deployment stops serving over TLS, or if a second operator can serve hints.

**What Tier 1 does and does not protect against.** It catches accidental corruption of a stored entry (bit rot, a partial or interrupted write, a truncated or spliced resume, an entry from an older build, a hand edit that left the digests behind) and turns a persisted bad entry into one failed lookup and one re-download. It does **not** authenticate the hint: the digests live in the same IndexedDB as the chunks, so whoever can rewrite both (a malicious browser extension, a DevTools edit that fixes the digest, the server at download time) is not stopped by the digest. For a hint that passes Tier 1 but is wrong, the only defence is the noise-margin self-check, which turns it into an error unless the shift is a multiple of Δ (ADR-0064's documented residual); a hostile server is outside this ADR (threat model §4.2).

**Pinned by:** `web/test/e2e.mjs` section 9b (a `206` with a wrong first byte, wrong or short range, wrong instance length, wrong `Content-Length`, missing or unparseable `Content-Range`, a different `ETag`, or with no `Range` sent is a `PirError`, never a boot; the honest `206` of section 9 still resumes). `web/test/browser.mjs` section 3.4b (real IndexedDB, mock only): the entry carries `schema: 2` and digests; a flipped byte in a chunk, a corrupted digest, an old-format entry and a missing chunk each boot from a fresh download with a correct lookup; the next boot is a cache hit again; a poisoned chunk with a fixed-up digest boots from the cache, its lookup fails the integrity self-check and tells the user to reload, the entry is evicted, and the next boot downloads.

**Operator.** None: web assets only; no wire, server or state format moves. Browsers that hold a `schema: 1` entry re-download once (~554 MB at the deployed geometry).

**Status:** implemented for #81 part 2 (part 1, the wedged session, is `risepir_cancel`).


### ADR-0066 — Edge hardening: HSTS, no Caddy admin API, DuckDNS retired, operator-only metrics, per-route proxy limits **[NEW]** **[AMENDS ADR-0039 in part]**

**Context:** issues #66, #69, #71, #75 and the edge half of #74. The Caddyfile was a bare `reverse_proxy` for two names. A first visit or an `http://` link could be kept on port 80 by an on-path attacker who serves a modified wasm client (#66); Caddy's admin API answered unauthenticated on `127.0.0.1:2019` to every local process (#69); the retired DuckDNS name was still served with a valid certificate and the same client, behind a single bearer token (#71); `/metrics` and `/status` let anyone count and time other users' queries (#75); and nothing bounded slow readers, body size or per-route concurrency (#74). All five are one file, `ops/caddy/Caddyfile`, plus `site/_headers`, docs, and two links in `web/index.html`; the binary does not change.

**Chosen.**
1. **HSTS.** `demo.risepir.org` sends `Strict-Transport-Security: max-age=63072000; includeSubDomains`. `includeSubDomains` on `demo.` covers only `*.demo.risepir.org`, which do not exist. The apex page (`site/_headers`, Cloudflare Pages) sends `max-age=31536000` with **no** `includeSubDomains` (the zone's other hostnames are not enumerated from the repo) and no `preload`, plus `nosniff` and `Referrer-Policy: no-referrer`. Whether Pages honours HSTS from `_headers` is unverified; the check is `curl -sI https://risepir.org | grep -i strict`, and the fallback is the Cloudflare dashboard (SSL/TLS, Edge Certificates, HSTS). Cost: the pin is two years, so a lapsed certificate (renewal needs the VM up) hard-fails in browsers with no click-through. That is acceptable, and arguably the point, for a code-delivery origin; deploy.md §3.7 says so.
2. **No admin API.** The global block sets `admin off`. Nothing needs the API; the one thing that did, `systemctl reload caddy` (the packaged unit runs `caddy reload`), was already wrong where it mattered (a reload does not re-issue across a CA change, deploy.md §5.9). Every config change is `caddy validate` then `systemctl restart caddy`; a restart takes seconds and certificates persist.
3. **DuckDNS retired.** The site block is `demo.risepir.org` only. Host-side cleanup (stored certificate key, DuckDNS record and token, `~/.duckdns-token`, scrubbing images that captured it) is operator work, listed in deploy.md §3.7. Threat model §4.2's "Out: DuckDNS" is now true of the deployment, not just the design.
4. **Operator-only `/metrics` and `/status`.** Caddy answers `404` for `/metrics`, `/metrics/*`, `/status`, `/status/*`, `/status.js`, `/status.css`; `/healthz` stays public (chain/process-driven, no per-request data). The two Status links are removed from the lookup page. The binary still serves them and still embeds the status assets, so the operator reaches them on the host or through an SSH tunnel. This amends ADR-0039's "public exposure is a decision": the per-route counters and the latency histogram give anyone who polls per-second counts of other users' requests, which makes the timing-correlation path of threat model §5 available without a network position. It rests on the Caddy rule, so deploy.md carries post-deploy checks (including a case and a percent-encoding variant).
5. **Per-route proxy limits.** `servers { timeouts { read_header 10s, read_body 60s, write 30m, idle 2m } }`; `request_body { max_size 2MB }` (the `/answer` body is ~435 KB; the server checks the exact length); `/answer`, `/setup` and the default route each get their own `handle`, hence their own upstream pool, with `dial_timeout 3s`, `response_header_timeout` 40 s / 90 s / 20 s and `max_conns_per_host` 8 / 16 / unset. `/setup` is deliberately not given a low cap: Go's transport queues surplus requests without bound, so a handful of slow readers on a cap of 2-4 would starve every new bootstrap until the `write` timeout, an availability attack for free. `write 30m` is a whole-response cap sized for a slow `/setup` download (~553 MB) and still bounds a stalled reader.
6. **Caddy version.** `request_body max_size` needs Caddy >= 2.10; the operator checks `caddy version` and upgrades (current stable 2.11.9). The one-line form `request_body max_size 2MB` is accepted by the adapter without setting any limit, so the file uses the block form.

**Validated.** The shipped file was checked with the official Caddy 2.11.9 darwin/arm64 release (SHA-512 verified against the release checksums): `caddy fmt --diff` clean, `caddy validate` reports a valid configuration, and `caddy adapt` shows `admin.disabled`, the four timeouts, `max_size: 2000000`, the 404 handler first in one mutually exclusive `handle` group, and the three transports. The same rules, run against a local upstream on a plain-HTTP loopback site, answered `404` for `/metrics`, `/METRICS`, `/%6detrics`, `/status`, `/status.js` and `/status.css`, `413` for a 3 MB body on `/answer`, and proxied `/healthz`, `/answer` and `/setup`. Not exercised: real ACME issuance and the response-header timeouts under load.

**Rejected.**
- **Admin API on a unix socket** (`admin unix//run/caddy/admin.sock|0660`). It keeps `caddy reload` usable and gates access by file permissions, but it needs a socket directory the `caddy` user owns, `--address` on every `caddy reload`, and a drop-in for the unit's `ExecReload`: more moving parts for a config that almost never changes.
- **`preload` on `demo.`.** The preload list is keyed on the registrable domain and removal takes months. It is an apex decision for the owner (it would need `includeSubDomains; preload` on `risepir.org` with every subdomain on HTTPS), so it is an optional operator step, not part of this change. Without it the first-visit gap stays open for browsers that have never seen the header.
- **A public, whitelisted status endpoint.** A separate public endpoint built from head, finalized, lag, store and block-apply gauges only (no request counters, histogram, setup regenerations or RSS) would keep a public status page without the leak. Deferred as an optional second phase; not needed to close #75, and a loopback-only metrics listener is the structurally cleaner variant if it is ever built.
- **A rate-limit plugin** (`caddy-ratelimit`). Standard Caddy has no rate-limit directive; the plugin needs a custom `xcaddy` binary on the host that holds the TLS keys. That is a supply-chain decision for the operator, not something to slip into a hardening change. Plugin-free options are documented (deploy.md §3.7): per-route caps and timeouts, per-source-IP connection limits with nftables (operator step, rule syntax untested here), an AWS Budgets alarm on egress.

**Operator.** Check `caddy version`; copy the file to `/etc/caddy/Caddyfile`; `caddy validate`; `systemctl restart caddy`; run the post-deploy checks; do the DuckDNS cleanup; deploy `site/` and run the apex HSTS check; restart the server (or rebuild the web assets and restart) so the lookup page drops the Status links, since assets load at startup.

**Status:** implemented for #66, #69, #71, #75 and the edge half of #74. The server-side half of #74 (admission control on `/answer`, `/sync`, `/setup`) is ADR-0068.

### ADR-0067 — The local JSON-RPC port refuses cross-site and rebinding callers; the proxy never echoes its URL **[NEW]**

**Context:** issue #73. The JSON-RPC front end (`rpc::router`, bound by `demo.rs`, `front.rs` and `mainnet.rs`) checked no `Host`, `Origin` or `Content-Type`. A web page the user visits can `fetch()` `127.0.0.1:8545`: a `text/plain` POST is a CORS "simple" request that needs no preflight, so it reached the handler and could drive PIR lookups (and see when one was running, through the session lock); and DNS rebinding keeps `Host: attacker.example` while resolving to loopback, so a page could read the replies. With `--proxy-upstream` it was also an open relay, and `reqwest` errors that the proxy formatted into its `502` bodies contain the upstream URL, including an API key in its path or query.

**Chosen.** One axum middleware, the outermost layer of `rpc::router`, run before the body is read (`crates/risepir-rpc/src/rpc_guard.rs`). Each refusal is a bare status with a fixed text; nothing the caller sent is reflected.
1. **Host** (anti-rebinding): from `Host`, or the URI authority for HTTP/2; missing is `400`. The port is ignored. Allowed: `localhost` (any case), **any IP literal** (`127.0.0.1`, `[::1]`, others), and names given with the repeatable `--allow-host <name>`. Else `403`. An IP literal is admitted because a name-based rebinding attack cannot produce one; this keeps `--bind 0.0.0.0` with `http://<server-ip>:8545` working.
2. **Origin**: absent passes (not a browser). Present is allowed if it equals a repeatable `--allow-origin <origin>` exactly, or its scheme is `chrome-extension`, `moz-extension` or `safari-web-extension`. Everything else, `null` included, is `403`.
3. **Content-Type**: the media type, parameters ignored, must be `application/json` (case-insensitive); missing or other is `415`.
4. **CORS only on request.** `tower_http::cors::CorsLayer` (the `cors` feature of the `tower-http` dependency the crate already had; `Cargo.lock` gains no package) answers preflight and adds `Access-Control-Allow-Origin` for exactly the `--allow-origin` list, methods `POST`, header `content-type`. It sits inside the guard, so a refused request never carries a CORS header. With no `--allow-origin`, no CORS header is ever emitted, so a page could not read a response even if a check were bypassed.
5. **`--proxy-upstream`.** (a) Errors to the caller are fixed strings (`proxy_upstream request failed`, `... response read failed`, `... response too large`, `... answered with a redirect (not followed)`); the detail goes to the operator log through `reqwest::Error::without_url`. (b) The startup warning prints scheme, host and port only: userinfo, path and query are dropped. (c) The client is built explicitly: no redirects (a 307/308 would re-POST the wallet's body to a host the operator never chose), 5 s connect timeout, 30 s total timeout, and the response body is capped at 8 MiB (a declared `Content-Length` over the cap is refused unread; a streamed body is cut by a running count). (d) Only `eth_*`, `net_*` and `web3_*` are forwarded, and the prefixes `eth_sendTransaction`, `eth_sign` (which covers `eth_signTransaction` and `eth_signTypedData*`), `eth_accounts` and `eth_coinbase` are answered `-32601` with the same text as an unknown method. It matters only when the upstream is a local node with unlocked accounts; the list is one const in `rpc.rs`. JSON-RPC batches were already refused (`invalid request`), so they cannot bypass it.
6. **Same pattern elsewhere (ONR-009).** The three listeners share `rpc::router`, so one guard covers all of them. The PIR port (`:8645`) is intentionally not guarded: it is public and the browser client is same-origin to it. `risepir-feed`'s transport error text (`io_detail`) printed the endpoint URL through `{e}`; it now strips it with `without_url`, so the operator log lines that include a provider transport failure no longer carry a `--feed-url` key. **Not done:** the feed's trace-size log line (`risepir-feed`, `rpc.rs`) and the `feed <urls>: ...` startup failure (`mainnet.rs`) print the configured feed URLs in full. Those values are operator-supplied and the repo's own are keyless; an operator who puts a key in one should treat the process log as sensitive until that is redacted (follow-up).

**Precedent.** go-ethereum: `--http.vhosts` defaults to `localhost`, `--http.corsdomain` to none, and it answers `403` (invalid host) and `415` (bad content type).

**MetaMask.** Its custom-network requests come from the extension's background context, so Chrome stamps `Origin: chrome-extension://<id>` and Firefox `moz-extension://<uuid>`; a blanket "reject any Origin not listed" would break the documented flow (deploy.md §3), hence the extension schemes are allowed by default. A web page cannot forge these schemes, and an installed extension can already do anything on localhost. **This is reasoned, not measured: it has not been tried with a real MetaMask.** The operator should add the network once against a build and confirm balances load; if the wallet is refused, the `Host`, `Origin` or `Content-Type` it sent (visible in the extension's network log) says which rule it hit, and that is the thing to report or allow with `--allow-host`/`--allow-origin`. The integration tests cover the header shape with a `chrome-extension://` and a `moz-extension://` origin.

**Rejected.**
- **Content-Type alone.** It closes the no-preflight path but not DNS rebinding; the `Host` check is the rebinding defence, `Origin` is the belt to those braces.
- **Allowing any `Host` and relying on `Origin`.** After rebinding the page is same-origin, and browsers omit `Origin` on same-origin `GET`, so `Origin` is not a reliable signal there; `Host` is.
- **Requiring `Host` to be loopback.** It would break `--bind 0.0.0.0` deployments reached by IP.
- **A shared secret or token header.** MetaMask and `cast` cannot be made to send one; the checks above need no client change.
- **Per-IP or per-session state.** None added.

**Consequences.** `curl -d '...' http://127.0.0.1:8545` without `-H 'content-type: application/json'` now gets `415`; deploy.md §3 says so. `router` takes an `RpcGuard`; `DemoConfig`, `FrontConfig` and `MainnetConfig` carry `rpc_guard`; `--allow-host` and `--allow-origin` exist on `mock`, `mainnet` and `client`. No wire, record, state-file or geometry change; the PIR port and the browser client are untouched.

### ADR-0068 — Admission control on the PIR port: bounded /answer slots off the runtime, /sync off the lock with a small cache, a bound on live /setup generations **[NEW]** **[AMENDS ADR-0028 in part]**

**Context:** issue #74, server half (the edge half is ADR-0066). Three requests cost the server far more than they cost the caller, and none was bounded in-process. (1) `POST /answer` ran its scan, a memory-bandwidth-bound pass over the whole store (23.6 GB at the deployed geometry, 0.4-0.6 s), inline on a tokio worker with no cap: any four well-formed junk queries (a valid-length body is trivially forged) occupied all four workers of the r8g.xlarge, so `/head`, `/healthz`, the follow loop and autosave stopped being polled until a scan finished; the request timeout cannot preempt a synchronous scan, and a request whose client had left still ran its scan to the end. The scan also held the store's read lock, and tokio's lock is write-preferring, so a pending `apply_block` made new readers queue behind it. (2) `GET /sync` cloned and coalesced up to 600 per-block deltas (~6.5 MB), then encoded the result, inline and under the read lock, per request, for a request whose parameters are public. (3) `GET /setup` keeps each ~553 MB encoded generation alive for as long as any connection still streams it, and nothing in-process times a stalled reader out, so ADR-0028's "O(1) in the number of callers" was true per generation and false across them: a new generation appears about every 15 minutes, and one stalled reader per generation pins 553 MB, so about seven fill the ~4 GiB of headroom (OOM, then `StartLimitBurst`). A `Range` request is the cheap variant: its `206` slice is a refcounted view of the whole allocation.

**Chosen.**
1. **`/answer`.** Two tokio semaphores in `NodeState`: `ANSWER_MAX_RUNNING = 2` running scans and `ANSWER_MAX_QUEUED = 16` waiting requests. Order inside the handler: the cheap refusals (halted, epoch gate) first; then the geometry read under a read lock held only for that read, and the decode of the query bundle, so a malformed body is a `400` before it can take a queue place; then `try_acquire_owned` on the queue, and none free is `503` with `Retry-After: 2` and `Cache-Control: no-store`, classed `Overloaded` in `risepir_request_errors_total` and counted in `risepir_overload_refusals_total{route="answer"}`; then `acquire_owned().await` on a running slot (still bounded by the 30 s request timeout); then the scan on `spawn_blocking`, which takes the store's read lock with `blocking_read()` only once the slot is held. The slot moves into the blocking closure, so it is released when the scan ends, not when the handler is dropped: the cap is on running scans, not live handlers. A drop guard sets a cancellation flag if the handler future is dropped (client gone, timeout), and the closure checks it before taking the lock and again after, so a request that never started its scan never runs it; one already scanning finishes, which cannot be undone. The quarantine count (ADR-0056) is read in the same closure, under the same read lock, as before, and the response bytes are exactly what the inline path produced (a test compares them with a direct `RisePirServer::answer`). The geometry cannot change while a request is queued: `inner.server` is never replaced (the write paths are `apply_block*` and `seed_history`), and `RisePirServer::answer` still checks the query count under the lock. A panic in the scan is a `500`, never a wrong answer.
2. **Numbers.** The scan is bandwidth-bound (about 40-55 GB/s effective), so a second concurrent scan adds almost no aggregate throughput and four starve the runtime; two leave the other workers and the rayon pool for the follow loop, `/sync`, `/head`. Sustainable throughput is an estimated 3-4 answers/s against the demo's real load of about one query per several seconds (300 queries in 3.1 h in the campaign). A full queue is 16 waiters at about 0.5 s of aggregate scan time each, a worst-case wait of about 8 s, under the 30 s timeout; past that, an immediate `503`. These are estimates from the measured per-scan time, not a load test.
3. **`/sync`.** `DeltaRing` stores `Arc<BlockDelta>`; `DeltaRing::select(from, to)` returns the range's shared handles (pointer copies) under the same completeness check `range` always had, and `BlockDelta::coalesce_refs` (in `risepir-proto`; `coalesce` delegates to it) folds borrowed deltas. Under the read lock the handler does only that selection and the existing `409` checks; it drops the lock; the coalesce and encode run on `spawn_blocking` under `SYNC_MAX_RUNNING = 2`, a budget separate from `/answer`'s so neither flood starves the other. The last `SYNC_CACHE_CAPACITY = 4` encoded responses are memoized by `(from, to)` (about 26 MB worst case at 600 blocks). A key is immutable, since the ring only appends and an entry exists only for a range the ring fully covered, so eviction is the only invalidation. The `409` checks (halted, epoch gate, retention) run before the cache is consulted, so a cached range whose `from` has left the ring is still `409`, and a job re-checks the cache after it wins its slot, so a bootstrap herd all asking `(setup block, head)` costs one coalesce. **No cap on `to - from`:** catch-up legitimately asks for up to the whole ring (a bundle can be a fraction of the ring stale at regeneration, plus the download time, and a replay moves faster than that), so a cap would strand a client the retention rule says it can serve. The per-request cost estimate (about 50-150 ms for a maximal range) was not measured.
4. **`/setup`.** The encoded buffer is wrapped as `Bytes::from_owner(SetupBuf { buf, live })` (`bytes` 1.12.1), whose `Drop` decrements a gauge, so the gauge counts buffers actually resident: the cache entry, a response still streaming, and a `Range` slice of either all keep one alive. When a regeneration is due, the stale cache entry (never servable again) is released first, and if `MAX_LIVE_SETUP_GENERATIONS = 3` buffers are still alive, that request gets `503` with `Retry-After: 300` and no 553 MB buffer is encoded. Resident memory is then structurally bounded at three buffers plus the one in flight (about 2.8 GB with the clone of the hint made for the encode), whatever the edge does, including a binary exposed directly with `--bind 0.0.0.0`. The `/setup` wrapper adds the quarantine header only to `200`, `206` and `304`, so the `503` carries none.
5. **Body limit.** `/answer`'s limit is the exact encoded query-bundle length plus 4 KiB (`wire::query_bundle_len`, derived from `reshape_rows` once at router construction), about 0.44 MiB instead of 8 MiB, applied on the route so it overrides the router-wide default. The decoder still checks the exact length; the limit only bounds what is buffered first.
6. **Metrics.** `risepir_answer_running`, `risepir_answer_queued`, `risepir_sync_running`, `risepir_setup_live_generations` (gauges) and `risepir_overload_refusals_total{route}` (counter, `answer` and `setup` always present). Aggregate only, operator-only behind the edge (ADR-0066): they carry no query content.

**Why not a permit across the `/setup` transfer.** ADR-0028 measured that this ceiling is exactly what the cap never delivered and what it would cost: tower's permit lives in the response future, so it was released the instant a materialized body was returned; a permit that really spans the transfer would let two slow readers (a 7 m 46 s download at full speed) starve every new bootstrap, an availability attack for free. The bound here is on *how many generations exist*, not on how many readers there are, so it costs a legitimate reader nothing until three generations are pinned.

**Rejected.**
- **A cap or queue on `/answer` per client IP.** Needs a trusted-proxy `X-Forwarded-For` and `ConnectInfo`, a source of fairness this change does not build (about 120 lines and a trust decision). Without it, one client can fill the shared queue.
- **`/answer` on a dedicated rayon pool or thread.** `spawn_blocking` plus a semaphore gives the same isolation with the existing pool, and the cap is the semaphore either way.
- **Bounding `/sync` by distance, or a streaming `/sync`.** See above; the response is at most the ring's coalesced size and is memoized.
- **A CDN in front of `/setup`.** Not without authenticating the bytes: a tampered hint can decode to garbage, which in complete mode can surface as a silent `0x0` (ADR-0033's warning), and the page would need an integrity hash fetched from the origin first. A design decision for the owner, not a hardening patch.
- **Encoding `/setup` from a borrowed hint** (to avoid the clone that doubles the regeneration peak). Orthogonal to the bound and rejected in ADR-0028 for streaming; not needed to reach the bound.

**Residuals.**
- **An attacker's own `/answer` latency observes load.** Queue wait is visible to whoever sends the request. It is no worse than the contention it replaces and says nothing about another user's query; it cannot be removed without a PIR-side change.
- **The shared queue can still be filled.** Two scans and sixteen waiters is a bound on the server's work, not a guarantee of service: a sender that keeps 18 requests in flight makes honest `/answer` requests `503`. This turns "stall the process" into "deny `/answer`", which is the right trade, and the web client shows any non-2xx as an error, but it is not fairness. Behind Caddy, `max_conns_per_host 8` on the `/answer` pool keeps at most 8 requests in flight at the server, so the server-side `503` is mostly a backstop for a directly exposed port; what the change buys behind Caddy is that the runtime keeps serving everything else and abandoned requests are not scanned.
- **Three stalled `/setup` readers deny new bootstraps.** Pinning three generations (three connections held across about 30 minutes, one per generation) makes a regeneration `503` until the edge `write 30m` timeout cuts them or they finish. Existing clients, `/answer`, `/sync` and `/head` are unaffected; the alternative was an OOM of the whole service. `Retry-After: 300` tells a client when to ask again.
- **Not closed:** volumetric traffic and per-client quotas, and egress cost (about $0.05 per `/setup` download on a credit-funded account). The operator owns an AWS Budget alarm and, if needed, per-source connection limits at the host firewall (deploy.md §3.7, threat model §3/§8).
- **`/sync` waits are bounded only by the request timeout.** A flood of distinct `(from, to)` keys queues behind two slots; each waiter holds a vector of pointers, and the 30 s timeout drops it. A cache hit does not take a slot.

**Test hooks.** The slow-scan and slow-coalesce delays and the started-counters are `#[doc(hidden)]` methods on `NodeState` (`test_set_scan_delay`, `test_set_coalesce_delay`, `test_scans_started`, `test_coalesces_started`); no CLI flag or environment variable reaches them.

**Operator.** None required to deploy. New metrics appear on `/metrics`; an alert on `risepir_overload_refusals_total` or on `risepir_setup_live_generations` reaching 3 is worth adding. Set the AWS Budget alarm (egress) if it is not set.

**Status:** implemented for the server half of #74.

### ADR-0069 — Optional keyed MAC for the state file, journal and quarantine sidecar **[NEW]**

**Context:** issue #78 (part C; parts A and B, the bounded loader and the fuzz harnesses, are separate changes). The 24 GB state file, its journal and the quarantine sidecar (ADR-0056) are checked on load by unkeyed xxh3 only. That catches a disk and a torn write, not a forger: whoever can write the file recomputes the checksum, so a substituted or edited file loads, and forged balances persist across restarts. The operator streams the file between hosts (scp/rsync, a shared bucket, a restored volume), so the set of people who can write it is not empty. The quarantine sidecar is the same exposure in a smaller file: removing an entry makes a `TableFull`-quarantined key read as a wrong `0x0` on clients.

**Chosen.** An optional 32-byte key (`--state-key-file <path>`, or `RISEPIR_STATE_KEY_FILE`, on `mainnet` and `time-setup`; never a key on argv). With it, three artifacts carry an HMAC-SHA256 (`ring::hmac`, 0.17.14, already in `Cargo.lock` via rustls: a new edge, no new package; its licence is already allowed in `deny.toml`) and a file without a valid tag is refused. Without a key nothing changes: the formats, the checks and the behaviour are exactly the unkeyed ones.
1. **State file: a detached sidecar `<state>.mac`; the `RPST3` bytes do not change.** `RPMAC1` text: a `key_id` (first 8 bytes of `HMAC(K, "risepir-key-id-v1")`, so an error can say "wrong key" instead of "tampered"), then `entry <xxh3> <length> <HMAC>` lines, newest first. `HMAC = HMAC-SHA256(K, "risepir-state-v1\0" ‖ every byte of the file, including its trailing xxh3)`. It is computed **in the same streaming pass** as the existing xxh3 (`HashingWriter` in `save`, `HashingReader` in `parse_raw`), so there is no second 24 GB read; the MAC is over raw bytes, not parsed structure, which is why `state-sign` and `state-verify` need no parser. The crash window between the two renames is handled by installing the sidecar **first**: `<state>.mac.tmp` (literal append, not `with_extension`) lists the new entry and the entry of the file currently on disk (found by that file's trailer and length, not by position, so it stays right after an earlier crashed save), fsync, rename, then the state rename. A crash after the first rename leaves the old file beside a sidecar that still lists it. The loader finds the entry whose digest and length equal the file's, then compares the HMAC in constant time (`ring` 0.17.14 deprecates the bare `constant_time::verify_slices_are_equal`, so the comparison goes through `hmac::verify`, comparing `HMAC(K, d ‖ a)` with `HMAC(K, d ‖ b)`). `mac` joins the reserved sibling extensions in `acquire_state_path` (the ONR-009 same-pattern hit: a `--state foo.mac` would be overwritten by its own sidecar).
2. **Why a sidecar and not a trailer.** A trailer changes the file format: an older binary fails the trailing-bytes probe on a MAC'd file (no rollback), and signing the live 24 GB file in place means appending to it. The sidecar leaves the live file loadable as it is, lets an older binary load a MAC'd file (it ignores the sidecar), and makes signing an existing file a read. The costs are one more file to copy and the two-file consistency window handled above.
3. **Journal: `RPJL2`.** Same framing, a 32-byte tag in place of each xxh3: `header_tag = HMAC(K, "risepir-journal-hdr-v1\0" ‖ magic ‖ base_digest ‖ base_block)`, `tag = HMAC(K, "risepir-journal-rec-v1\0" ‖ header_tag ‖ len ‖ num_items_after ‖ payload)`. Binding every record to the header tag ties it to this journal and, through `base_digest` and the MAC-verified base, to this base; a record spliced from another journal fails. Reorder and mid-file deletion are already refused by the continuity rule (the height is inside the authenticated payload); tail truncation is a valid shorter prefix. No chain, so `adopt` after a restart needs only the key (it re-reads and verifies the header tag). Each tag is verified before its record is decoded and handed to replay, so a forged record at *k* leaves exactly the prefix `0..k` applied (`ScanStop::Invalid`). **A MAC'd base with an unauthenticated journal is worthless**, because replay applies arbitrary deltas onto it, so the journal ships with the state MAC. Keyed: only `RPJL2` is replayed and an `RPJL1` journal is ignored with a warning; unkeyed: `RPJL1` as before and an `RPJL2` journal is ignored with a warning. The journal is only a replay-avoidance prefix (ADR-0026), so ignoring one costs at most one save interval of replay. The unkeyed encoders and bytes are unchanged, so the committed fuzz seeds stay current.
4. **Quarantine sidecar: version 2 with a trailing tag** (the lead's addition to the design). The v1 body plus `HMAC(K, "risepir-quarantine-v1\0" ‖ every preceding byte)`, the magic and version included, so a v2 file cannot be downgraded to v1. With a key, loading refuses a v1 file, a v2 file whose tag does not verify, and an **absent** file: a keyed deployment writes the sidecar on every base save even when the set is empty, because otherwise deleting it would be indistinguishable from "nothing quarantined". Without a key v1 is written and read as before. A format bump rather than a sibling `.quarantine.mac`, because the sidecar is rewritten atomically as one file and a second file would add another two-file window. The cost: an older binary refuses the v2 file.
5. **The key.** 64 hex characters, one optional trailing newline, any other length an error; on Unix the file must be owner-only (`mode & 0o077 == 0`, read from the resolved target so a symlink to a world-readable file is refused); only a `ring::hmac::Key` and the public key id are retained. Under systemd, `LoadCredential=`. A key file that cannot be used is a startup error (exit 2), never ignored, since ignoring it would silently run unauthenticated.
6. **Policy matrix.**

| key | sidecar | outcome |
|---|---|---|
| no | no | today's behaviour (xxh3 only) |
| no | yes | loads, with a warning that authenticity was not checked |
| yes | no | **hard error**; never silently accepted (deleting the sidecar must not downgrade the check) |
| yes | yes, matches | loads |
| yes | yes, other key / no entry for this file / bad HMAC | **hard error**, naming which (wrong key vs stale or foreign vs modified) |

7. **Tools.** `risepir-rpc state-sign --state F --state-key-file K` streams the file once, refuses one that fails its own checksum, writes `<F>.mac` and authenticates (or creates, empty) the quarantine sidecar, and claims the state path's lock so it cannot run beside a server. `state-verify [--journal]` is the destination host's check: one streaming pass, the quarantine tag, and with `--journal` every tag plus the binding of the journal to this state file. Neither parses the file.

**Protects against:** a state file, journal or quarantine sidecar that was modified, substituted or fabricated by someone without the key, at rest or in transit; without the key an attacker cannot produce a loadable set. **Does not protect against:** (a) any process that can read the key (the service user, root); (b) a malicious operator (threat model §4.2); (c) **rollback** to an older genuine file set (it costs replay time only; an older genuine quarantine sidecar is the same non-goal, since binding it to the base digest would conflict with its write-before-the-base ordering); (d) parse-before-verify: the MAC can only be checked after the whole stream is read, so a keyless attacker still reaches the parser (which the bounded loader of #78 part A makes safe), and nothing parsed is *used* (no server built, no journal replayed) until the MAC verifies. **The `<state>.halted` marker (ADR-0054) is not authenticated:** deleting it is an integrity-by-omission act (the next start resumes following a store that may be wrong) that a MAC cannot prevent, and it needs the same file access that could delete the state file anyway. Threat-model note only.

**Measured cost.** HMAC-SHA256 with `ring` 0.17.14, one thread, 1 GiB in 1 MiB chunks, release build, on the development machine (Apple arm64 laptop, 16 GB): **2.25 GB/s (2.10 GiB/s)**, so a 24 GB pass adds about **10.7 s** of CPU (`cargo test -p risepir-rpc --release --test state_mac -- --ignored --nocapture hmac_throughput`). Load was I/O-bound at about 210 MB/s (113 s for 24 GB, 2026-08-19), so verify-on-load hides under the read. Save streams under the read lock in the applier task (`autosave.rs`), so the added time lengthens the follow loop's pause once per save (every 6 h, plus the shutdown save), against the minutes a complete-set save already takes; `TimeoutStopSec=900` has headroom. **The live host (Graviton r8g) was not measured**; the figure is the arm64 laptop's, and the SHA-2 instructions on Graviton are expected to be of the same order, but that is not a measurement. If it proves too slow, the escalation in order is hashing on a second thread over the 256 KiB chunks, then `blake3` as a new supplier (needs the usual vet, ONR-039); not needed on this number.

**Key lifecycle.** Generate once (`umask 077; head -c32 /dev/urandom | xxd -p -c64 > key; chmod 400 key`), keep it off the repo and out of backups that leave the trust boundary, and hand it to the service as a credential. To rotate: stop, `state-sign` with the new key (it replaces the sidecar and re-tags the quarantine sidecar), restart with the new key; the old journal is ignored (its header tag does not verify under the new key) and the next save rotates a new one. Losing the key means re-signing a file you trust, or re-bootstrapping; it never means losing the state. Enabling on the live host needs no re-bootstrap and no wire change (deploy.md, "Authenticating the persisted state").

**Rejected.**
- **A trailer inside the state file.** See 2.
- **A signature (ed25519) instead of a MAC.** There is one party that writes and reads these files; a public-key scheme adds a dependency and a key distribution problem for a property (third-party verifiability) nobody here needs.
- **`blake3` keyed mode now.** An order of magnitude faster with SIMD, but a new supplier, and the measured cost does not call for it.
- **A chained journal MAC.** Would force `adopt` to carry the last tag through `RestoredState.adopt_at`; the continuity rule already gives ordering.
- **A `cfg(fuzzing)` bypass of the MACs.** The harnesses frame their own inputs with the real keyed encoders instead.
- **Authenticating `<state>.halted`.** See above: it cannot be made to prevent deletion.

**Operator.** None required to deploy (no key configured means no change). To turn it on: generate the key, `state-sign` once with the server stopped, add `--state-key-file` (or `LoadCredential=`), start. Take `.bin`, `.mac`, `.journal` and `.quarantine` together when copying, and run `state-verify` on the destination.

**Status:** implemented for #78 part C.

### ADR-0070 — Builds are --locked; only merged, signature-checked commits of main are deployed **[NEW]**

**Context:** issue #65. The first public deployment was built from an unmerged personal-fork branch, so nothing reviewed or CI-gated stood between a commit and the origin; no build used `--locked`, so a re-resolve could pull code the lockfile did not pin; and the cryptographic core (IKPIR) is a git dependency in one personal account, pinned by tag.

**Chosen.**
1. **`--locked` on every CI and deploy build.** Every `cargo build`, `run`, `test`, `clippy`, `doc` and `check` in `.github/workflows/` and in the build recipes of the docs carries `--locked`, so a stale or incomplete `Cargo.lock` is an error, not a silent re-resolve, and the dependency graph that was tested is the one that ships. `cargo fuzz run` has no such flag, so the nightly job first runs `cargo +nightly metadata --locked --manifest-path fuzz/Cargo.toml`, and PR CI already runs `cargo check --locked` on the fuzz workspace (#78). The developers' own gate commands in `CLAUDE.md` and `CONTRIBUTING.md` carry it too; a developer deliberately changing a dependency drops it for that one command. The inner `cargo build` that `xtask web` spawns is left alone: the outer `cargo run --locked -p xtask` has already checked the one workspace lock it shares.
2. **Deploy only merged commits of `main`, verified on the host.** `docs/deploy.md` §3.8 replaces `git pull` with a detached checkout of a chosen commit, `git merge-base --is-ancestor HEAD origin/main`, `git verify-commit HEAD`, then `--locked` builds, and records the deployed SHA and the `sha256` of `Cargo.lock`, the server binary and `web/client.wasm` in the deploy notes; the served `/client.wasm` is checkable against that hash. The rule is stated as: never deploy a feature or fork branch.
3. **IKPIR custody is an operator item, not a repo change.** A tag ruleset on `bao-ninh-orochi/IKPIR` (exact `gh api` command in §3.8, not run from here), with the single-account risk written down. `Cargo.lock` pins the commit and `deny.toml` `[sources]` already refuses any other git source.

**Rejected.**
- **`--locked` on xtask's inner wasm build.** No benefit; same lock, already checked by the outer invocation, and it would be a Rust change.
- **Vendoring IKPIR.** Stronger, but a large change to the supply chain for a risk `--locked`, the lock's pinned commit and the tag ruleset already cover.

**Operator.** Create the tag ruleset on IKPIR, set up signature verification on each build host, and from the next deploy on follow §3.8 and record the three hashes. No wire, store or state format moves.

**Status:** implemented for #65 (repo side); the IKPIR ruleset and the host setup are operator steps.

### ADR-0071 — The server runs as a dedicated non-login user with read-only code and a strict systemd sandbox **[NEW]**

**Context:** issue #67. The live server ran as `ubuntu`, a login user with passwordless sudo, which also owned the binary, the `web/` assets it serves, `~/.ssh/authorized_keys` and the shell start-up files, under a unit with only `NoNewPrivileges` and `PrivateTmp` (`systemd-analyze security`: 8.7 EXPOSED). Any bug that gave code execution or an arbitrary file write inside `risepir-rpc` therefore needed no second vulnerability to rewrite the client every visitor runs, persist across logins and reach root at the operator's next `sudo`. The repo unit was better (dedicated user, `ProtectSystem=strict`) but was not what ran, kept the binary and the checkout under the service's home, and still granted `ReadWritePaths=` on that whole home.

**Chosen.**
1. **A dedicated system user `risepir`**: no login shell (`/usr/sbin/nologin`), no home, no sudo, in no sudoers group, owning nothing but its state.
2. **Code and client are root-owned and read-only to the service**: the binary at `/opt/risepir/bin/risepir-rpc` (0755) and the served client at `/opt/risepir/web/` (0644), installed by the operator after the build (ADR-0070). `ProtectSystem=strict` and `ReadOnlyPaths=/opt/risepir` make that a kernel-enforced read-only mount for the service, and `ProtectHome=yes` hides `/home`, so the build directory and every login file are out of reach.
3. **Exactly one writable path, `StateDirectory=risepir`** (`/var/lib/risepir`, 0700, `UMask=0077`). The path inventory was re-derived from the code, not the unit: the server creates and renames siblings of `--state` (`.tmp`, `.journal`, `.journal.tmp`, `.lock`, `.audit`, `.audit.tmp`, `.halted`, `.halted.tmp`, `.quarantine`, `.quarantine.tmp`, `.mac`, `.mac.tmp`), so the directory, not the file, is the unit; `--web` is read once at startup into memory; the only other optional output is `--block-metrics-csv`, documented to live inside the state directory. No `ReadWritePaths=` is granted. The optional state key (ADR-0069) arrives by `LoadCredential=` as a private 0400 tmpfs file, so the service needs no read access to `/etc/risepir`.
4. **The sandbox directives**: `NoNewPrivileges`, an empty `CapabilityBoundingSet` and `AmbientCapabilities`, `RestrictSUIDSGID`, `LockPersonality`, `RemoveIPC`, `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible` with `ProcSubset=pid` (the only `/proc` read is `/proc/self/status`), `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `MemoryDenyWriteExecute=yes` (the process has no JIT and no `unsafe` memory tricks; the wasm client is served, never run, here), `SystemCallArchitectures=native` and `SystemCallFilter=@system-service` with `~@privileged @resources`, returning `EPERM` rather than a kill. `LimitNOFILE=65536`.
5. **Supervision is unchanged where it was already right**: `KillSignal=SIGINT`, `KillMode=mixed`, `TimeoutStopSec=900` (the graceful save path), `Restart=on-failure`, and `RestartPreventExitStatus=78` so an integrity-halted server (ADR-0054, exit 78) stays `failed` instead of being restarted, together with the live unit's start limit (`StartLimitBurst=3` per `StartLimitIntervalSec=3600`).
6. **A side-by-side smoke test and a one-file-copy rollback** in `docs/deploy.md` ("Hardened systemd install"): the hardened unit runs first against a throwaway state directory on other ports, next to the live server, before the state moves.

**Rejected.**
- **`DynamicUser=yes`.** It would remove the `useradd`, but state ownership would then change with the allocated uid, which complicates backups and the migration; a static `risepir` uid matches the repo unit's existing intent.
- **Keeping the binary and `web/` in the service's home or the checkout.** `ProtectHome=yes` is the point; the build user owns the checkout, the service only the installed copy.
- **`ReadWritePaths=` for the old home or for `/opt`.** The writable set is the state directory and nothing else.
- **`PrivateNetwork=` or `IPAddressDeny=`.** The server must reach its feed and reconcile providers and serve its listeners; a destination allowlist would be a separate, brittle operator item.
- **Making the in-memory assets tamper-proof.** A process that already executes attacker code can change what it serves until the next restart; the hardening removes the persistent and escalating consequences, not that one. That residual is recorded in the threat model, not claimed away.

**Consequences.** `systemd-analyze` is Linux-only and was not run in the repo's CI or on the development host: the unit was reviewed by hand against `systemd.exec(5)` and `systemd.service(5)`, and the first operator step is `systemd-analyze verify` followed by the smoke test and `systemd-analyze security` (target below 4.0; recorded in the deploy notes, not asserted here). `@privileged` and `@resources` are the riskiest filter lines; the smoke test exists to catch a surprise, and `AF_NETLINK` / `ProcSubset=pid` are the documented first things to relax. Wire format, state format and the Rust code are unchanged; no re-bootstrap. The service user cannot write `~/server-complete.log`: logs go to the journal and the `logrotate` stanza is obsolete under the unit.

**Operator.** Follow the migration runbook in `docs/deploy.md` on the live host: create the user, install the code root-owned, merge the live flags (`--prefetch`, `--answer-timing-header`, ...) into the unit, run the smoke test, cut over, verify, record the `systemd-analyze security` score. Remove the old build directory and start scripts after a soak week.

**Status:** implemented for #67 (repo side: unit and docs); the host migration and the measured score are operator steps.

### ADR-0072 — Out-of-process health probe and failure hook with operator-supplied alert command **[NEW]**

**Context:** issue #70, ops half. ADR-0053 made `/healthz` honest (`503` for a halted, dead or stalled follow loop) and left "poll it and alert" as an operator step, so nothing polled it. A halt, a start-limit crash loop (`StartLimitBurst=3` in an hour leaves the unit `failed` and silent) and a dead process were all visible only to someone who happened to look. A server that is down cannot report itself, so no in-process change can close the last two.

**Chosen.**
1. **A probe script, `ops/healthcheck/risepir-healthcheck.sh`** (POSIX `sh`, shellcheck-clean), run every minute by `risepir-healthcheck.timer` (`OnBootSec=120`, `OnUnitActiveSec=60`) as a sandboxed one-shot `DynamicUser` service. It reads `http://127.0.0.1:8645/healthz` (port overridable) and alerts on any non-`200 ok ...` (a `503`, an unexpected body, no answer) and, for a `200`, on an integrity-relevant `degraded=` reason (`quarantine`, `reference_behind`, `crosscheck_dark`, `journal_broken`). Catch-up reasons (`reconcile_catchup`, `reconcile_dark`) never alert. It exits nonzero on an unhealthy verdict.
2. **The alert is an operator-supplied shell command**, `ALERT_CMD`, from `EnvironmentFile=-/etc/risepir/alert.env` (root, 0600). The repo ships the mechanism and documented ntfy and Slack examples, never a webhook or token. The text is passed as `"$1"`, in `$ALERT_MESSAGE` and on stdin; only the first line and the `degraded=` line of the body are ever logged or sent (the halt reason names accounts and values).
3. **Rate limits by stamp files** in the check unit's `StateDirectory=`: a failing verdict repeats at most hourly and a degraded reason daily, but a reason the previous alert did not carry alerts at once, and a healthy answer clears the "down" stamp so the next outage is immediate. A long catch-up or a flapping signal cannot flood a channel.
4. **A failure hook, `risepir-alert@.service`**, wired as `OnFailure=risepir-alert@%n.service` in `risepir.service`. It runs the same script with `--notify`, so one alert command serves both. It fires when the unit enters `failed`: start limit hit, or exit 78 (halted marker, ADR-0054, `RestartPreventExitStatus=78`). A crash that is restarted does not reach it; the timer's probe covers that as "unreachable".
5. **Operator items stay operator items** (documented in `docs/deploy.md`, "Monitoring and alerting"): an external uptime monitor on `https://demo.risepir.org/healthz` (status code, not body; `/metrics` is not public), a CloudWatch EC2 status-check alarm, an AWS Budget alarm, and the `/metrics` alert rules (`risepir_healthy`, `risepir_block_lag`, `risepir_integrity_halted`, `risepir_journal_broken`, `risepir_quarantined_keys`, `risepir_overload_refusals_total`, `risepir_setup_live_generations`) if a Prometheus is ever attached.

**Rejected.**
- **An in-process notifier** (the server posting to a webhook). It dies with the process, and it would put a secret and an outbound destination into the one process the sandbox (ADR-0071) is trying to keep narrow.
- **Embedding a default webhook, or a secrets file in the repo.** A webhook URL is a bearer secret and would sit in git history for good.
- **`curl -f` in the probe.** It discards the body of a `503`, which carries the verdict; the script checks the status code itself.
- **`Persistent=true` on the timer.** It applies only to `OnCalendar=` timers; a missed minute needs no catch-up.
- **Alerting on every probe failure.** Every minute for a halted server buries the channel; the stamps trade a slower repeat for a readable one.
- **A Prometheus or Alertmanager install.** One small VM does not need a second service to monitor it; the rules are documented for when one is attached.

**Consequences.** No Rust, wire or state change. The probe and the hook are unverified under `systemd` in this repo (`systemd-analyze` is Linux-only, as for ADR-0071): the script was exercised against the mock server and canned `503`/`200` bodies, the units reviewed by hand against `systemd.exec(5)`, `systemd.timer(5)` and `systemd.unit(5)`, and the first operator step is `systemd-analyze verify` and a `--notify` test. The probe pages on a planned restart unless the timer is stopped first (documented). The probe and the external monitor are independent on purpose; neither replaces the other.

**Operator.** Install the script, units and `alert.env` as in `docs/deploy.md`; re-merge the `OnFailure=` line when copying the unit over the live one; create the uptime monitor, the CloudWatch alarm and the Budget alarm.

**Status:** implemented for #70 (repo side: script, units, docs); the host install and the external alarms are operator steps.

### ADR-0073 — Dependabot and a scheduled advisory check surface dependency risk between PRs **[NEW]**

**Context:** issue #79. `cargo deny` ran only on push and PR, so a new RustSec advisory against a locked dependency stayed invisible until the next PR touched CI, and nothing proposed dependency updates at all. `main` has no server-side protection (a private personal repository needs GitHub Pro for both branch protection and rulesets), `SECURITY.md` named a reporting channel that does not exist on a private repository, and it still called the deployment plaintext HTTP.

**Chosen.**
1. **`.github/dependabot.yml`**: weekly `cargo` updates for the root workspace (at most 3 open PRs) and for `fuzz/`, which has its own workspace and `Cargo.lock` (1), and weekly `github-actions` updates (2). Patch and minor bumps are grouped into one PR per ecosystem; majors stay separate. Commit prefixes `deps` and `ci` match the repo's conventional-commit style. No auto-merge: a bump is a PR that gets the same gates as any change. The SHA-pinned actions keep their pins; Dependabot rewrites the SHA and the `# vX.Y.Z` comment together.
2. **A scheduled `advisories` job in `nightly.yml`**: `cargo deny --locked check advisories`, the same SHA-pinned `taiki-e/install-action` as the CI deny job, judging the lockfile as committed (#65). It carries the nightly's existing `if:` so it runs where the schedule runs (ADR-0051).
3. **`SECURITY.md`** states HTTPS (HSTS, ADR-0066) instead of plaintext HTTP and names email as the one working private channel; private vulnerability reporting is described as available only once the repository is public and the feature is on. The wider overstated-claims pass is #80.
4. **`docs/deploy.md` §3.9** records the operator steps that cannot live in the repo: the exact branch-protection command with the four required check names, re-enabling Actions, Dependabot alerts and security updates, secret scanning, and private vulnerability reporting.

**Rejected.**
- **Auto-merging Dependabot PRs.** With Actions off there is no CI on them, and even with it a dependency bump deserves a read of its diff.
- **Letting Dependabot propose the IKPIR git dependency or the Rust toolchain.** The IKPIR tag is a deliberate pin (ADR-0045) and the toolchain pin is toolchain-sensitive; both stay manual changes.
- **A `pull_request`-only advisory check.** It is what already existed, and it is silent exactly when nobody is changing dependencies.
- **Inventing a security mailbox.** The maintainer address already in `SECURITY.md` is kept.

**Consequences.** No Rust, wire or state change. Nothing here is enforced until the operator steps run: branch protection needs GitHub Pro, and the nightly advisory job needs Actions enabled. Dependabot's runner uses its own Rust version, not the 1.96.0 pin, so a crate requiring a newer one shows up as a failed PR rather than a silent break. The Dependabot-minutes behaviour under a billing lock is unverified.

**Operator.** The steps in `docs/deploy.md` §3.9; confirm the first Dependabot run.

**Status:** implemented for #79 (repo side: config, workflow job, SECURITY.md, runbook); the GitHub-side settings are operator steps.
