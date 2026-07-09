# BlockRat Lab v0.3 + sats support

**BlockRat Lab** is a static, browser-only forensic parser for Bitcoin Core `blk*.dat` files.

It runs locally in the browser and is designed for block-file archaeology, corruption triage, miner/pool inspection, and raw block-data education.

## Privacy model

- No backend
- No upload endpoint
- No explorer API
- No network calls
- CSP includes `connect-src 'none'`
- Files are read through the browser File API only

## v0.3 Data Explosion features

- File SHA256 fingerprint
- Magic-byte scan
- Network guess: mainnet/testnet/regtest/signet
- Block record parsing: magic → size → 80-byte header → tx count → transactions
- Local block hash calculation
- Bits/target decoding and hash-target check
- Optional heavy Merkle root verification
- Internal previous-hash continuity score
- Coinbase intelligence and BIP34-like height hints
- Miner / pool leaderboard
- Coinbase signaling profile: NYA, SEGWIT, BIP100, BIP148, EB1, AD6, UASF, etc.
- Era/story summary
- Block outliers: largest, smallest, highest tx count, highest SegWit ratio
- Transaction anatomy: inputs, outputs, versions, locktime, tx size profile
- Script/output profile: P2PKH, P2SH, P2WPKH, P2WSH, P2TR, P2PK, OP_RETURN, unknown
- Script percentages
- Address samples and address-bearing output counts
- Value distribution and high-value output samples
- OP_RETURN payload table and protocol hints
- Unknown/non-standard script samples
- Corruption and truncation readout
- JSON export report
- Optional sats-only support block with local copy button

## Optional sats support

The site includes an optional sats-only support block with the Lightning address `tamecoke638@walletofsatoshi.com`.

This is a donation link only. It does not sell private analysis, wallet recovery, priority support, explorer services, password cracking, or any guarantee.

## Boundaries

BlockRat parses local block files. It does **not** know current chain state.

It cannot determine:

- Current confirmations
- Current chain tip
- Whether outputs are spent
- Wallet balances
- Exact fees without previous output values / UTXO set
- Mempool state
- Full consensus validity

The observed output totals are sums of outputs inside the parsed block records. They are not balances.

## Suggested usage

1. Open `index.html` locally or host the static files on GitHub Pages.
2. Select a `blk*.dat` file from a Bitcoin Core `blocks/` directory.
3. Use normal parse first.
4. Enable **Heavy proof checks** only when you want local Merkle root verification and can wait longer.
5. Export the JSON report if needed.

## Files

- `index.html`
- `styles.css`
- `app.js`
- `README.md`
- `PRIVACY.md`

## License

Use, modify, and inspect freely.
