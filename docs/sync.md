# Continuous sync — keeping the database current

After the initial snapshot ([`data-acquisition.md`](data-acquisition.md)), the server
tracks the chain block-by-block. This is the part that runs forever and must never
drift into a wrong answer.

## The one design decision that matters

> **Get the change *set* from a block trace (or ExEx); treat `eth_getBalance` as the
> authoritative *value* source.** Never derive a balance by summing transaction
> `value` fields — that silently misses gas, internal transfers, `SELFDESTRUCT`,
> coinbase, and **withdrawals** (verified: `prestateTracer` alone misses 100% of
> withdrawals — they are block-level, after all transactions, EIP-4895).

Everything downstream is the `BlockUpdate → apply_block` interface already built and
tested; the sync loop only produces one `BlockUpdate` per block.

## The loop

```
every few seconds:
    f = eth_getBlockByNumber("finalized").number
    for N in (last_applied + 1 ..= f):
        changes = feed.changes(N)                       # Vec<(keccak(addr), new_balance)>
        delta   = server.apply_block({block: N, changes})   # 1 epoch, 1 hint patch, 1 delta
        delta_ring.push(delta)                          # clients stream this; CDN-cacheable
    last_applied = f
```

**Cadence — follow `finalized` (ADR-0007).** `finalized` advances in ~32-block bursts
roughly every 6.4 min (an epoch finalizing), ~13 min behind head. So updates arrive in
bursts, not smoothly every 12 s, and clients see a burst of deltas together. This
deletes the entire reorg bug class (finalized is final) for ~13 min of labelled
staleness — the user confirmed near-real-time is enough. (The alternative, follow
`latest` for a true 12-s cadence at the head, is possible because our deltas are
additive — a reorg applies the *negated* delta of orphaned blocks — but it is more
failure surface and deferred.)

## Producing `changes(N)` — the feed

For block `N`, from a public RPC (dRPC is keyless and serves both `debug_trace…` and
archive `eth_getBalance`):

1. **Change set** — who moved:
   `keys(prestateTracer(N).pre)` (every account execution touched, incl. the fee
   recipient/coinbase) **∪** `block(N).withdrawals[].address` (withdrawals are *not* in
   any trace).
2. **New values**, computed without a per-account RPC on the hot path:
   - tx-touched account → the `post.balance` of the **last** transaction that changed
     it. `post` is **sparse**: an absent field means *unchanged, not zero*
     (`new = post[a].balance ?? pre[a].balance`); an account present in `pre` but
     absent from `post` entirely was destroyed → balance `0`.
   - withdrawal recipient → emit `(addr, Σ amount_gwei × 10⁹)` into
     **`BlockUpdate::credits`** — a *relative* amount. `apply_block` itself resolves
     `verified-stored-prior + amount` after the block's absolute changes (ADR-0018):
     the store *is* the authoritative prior (ADR-0016), read through the verified
     fp ∧ `key_tag` scan (ADR-0017). No RPC needed, atomic with the block's epoch.
3. `apply_block({block: N, changes, credits})`.

Map each change to a store op (ADR-0015): `0→nonzero` = **insert**, `nonzero→nonzero`
= **update**, `nonzero→0` = **delete** — each dispatched through the verified scan
(ADR-0017), so a `(addr, 0)` for an account that was never stored (touched while
staying at zero — routine in real blocks) is a provable no-op, never a chance to
delete a fingerprint-colliding foreign entry.

**If a node is ever self-hosted**, Reth **ExEx** replaces all of the above:
`ChainCommitted` hands you `BundleState` with `original_info.balance → info.balance`
per changed account, **withdrawals included natively**, in-process, zero RPC. Make
`risepir-feed` an interface with `mock`, `rpc`, and `exex` implementations; develop
against `rpc`, drop in `exex` if a node exists.

## Never returning a wrong answer

- **Continuous reconciliation (a probabilistic audit, not a proof).** On average every
  K blocks (a per-block random trial, so the feed cannot predict which blocks are
  checked, ADR-0059), sample R of that block's touched accounts, assert
  `store[addr] == eth_getBalance(addr, our_head)` against the reference RPC, and
  cross-check the block itself (hash, transactions, withdrawals, senders) against the
  reference (ADR-0060). Any mismatch (confirmed by one re-check) ⇒ the feed drifted ⇒
  stop serving (`503`, ADR-0054), re-bootstrap. A systematic error is likely to be
  found; one targeted lie on a single account usually is not (threat model §6). Hard-refresh the ~32k
  withdrawal addresses on a slow cadence (they are most exposed to accumulated error).
- **Stall handling.** RPC hiccup or chain stall ⇒ keep serving the last applied block,
  **labelled with its number**, report stalled, never guess a newer state. (This is a
  stall, not an integrity stop: after a reconcile mismatch the server stops answering,
  above.)
- **Catch-up after downtime.** On restart, replay `last_applied+1 .. finalized` in
  order — each block is one epoch. Clients past the delta-ring window (300 blocks ≈
  1 hr) are told to resync from a fresh setup bundle, never served a wrong answer.

- **Keys the server cannot place or identify (ADR-0056).** A `TableFull` insert,
  a `DuplicateTag`, or two different keys with one identity in a block no longer
  stops following: the key is quarantined, the block applies without it, and
  every later change or credit for it is skipped. The set is published —
  `GET /quarantine` (`count:u32-le ‖ count × 32B`, at most 1024; `503` while
  halted) — and `/answer`, `/head`, `/setup` and `/sync` carry
  `x-risepir-quarantine: <count>`. A client refetches the list when the count
  differs from the one it holds and, **after decoding**, errors for a listed
  key whatever the read said (`NotFound`/`0x0`, another account's balance, a
  failed checksum). Aliases split across blocks are the documented residual.

## Bootstrap seam

The snapshot is at some `B_snap` (possibly a day behind). Bootstrap = snapshot at
`B_snap` → replay `B_snap+1 .. finalized` through the feed → steady-state follow. For
the one-time gap, the Xatu balance-diffs parquet is ideal (bulk, cheap over a known
range); switch to the live RPC feed for the tail, with a `getBalance` reconciliation at
the join to prove the handoff is exact.

## Stage 0 exercises all of this without a chain

The mock feed (`risepir-feed` `mock`) emits ~300 synthetic changes every 12 s
(realistic wei-scale balances), driving the same `apply_block`, delete-on-zero, delta
ring, catch-up, and reconciliation paths — so `cast balance` against the mock is the
gate before any real chain data.
