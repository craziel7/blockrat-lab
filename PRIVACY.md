# BlockRat Lab Privacy

BlockRat Lab is static and local-first.

## What happens to selected files?

When you select a `blk*.dat` file, the browser reads it into local memory using the File API. The file is parsed locally by JavaScript.

The page does not upload the file.

## Network behavior

The site is designed with:

```html
connect-src 'none'
```

This blocks JavaScript network connections from the page. There is no backend, no explorer API, no analytics, and no telemetry.

## Exported reports

Exported JSON reports are generated locally. They may include:

- File name, size, SHA256
- Block hashes and headers
- Coinbase strings
- OP_RETURN printable payloads
- Address samples
- Script profiles
- Value/output summaries
- Corruption/proof-check notes

`blk*.dat` files contain public blockchain data, but exported reports can still reveal what exact files you inspected. Share reports intentionally.

## Important boundaries

BlockRat does not know current chain state. It cannot determine balances, spend status, confirmations, or exact fees without external chain data or a local full node/UTXO set.


## Donation note

The optional Lightning/sats address is static text with a local copy button. It does not create a network connection, upload flow, analytics event, account system, or support/service contract. Donations are optional and do not buy recovery services, private analysis, priority support, or guarantees.
