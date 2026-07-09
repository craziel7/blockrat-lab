/* BlockRat Lab v0.3 — client-side blk*.dat parser. No network. No backend. */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const els = {
    file: $('blockFile'), choose: $('chooseFileBtn'), drop: $('dropZone'), analyze: $('analyzeBtn'), download: $('downloadReportBtn'),
    fileMeta: $('fileMetaPill'), progress: $('progress'), progressText: $('progressText'), results: $('results'),
    scanMode: $('scanMode'), displayLimit: $('displayLimit'), deepTx: $('deepTx'), narrative: $('reportNarrative'), score: $('blockScore'),
    findings: $('findingsCards'), fileFingerprint: $('fileFingerprint'), formatProbe: $('formatProbe'), analystSummary: $('analystSummary'), continuityScore: $('continuityScore'), minerLeaderboard: $('minerLeaderboard'), blockOutliers: $('blockOutliers'), blockMap: $('blockMap'),
    blockLegend: $('blockLegend'), blockTable: $('blockTable'), blockTableHint: $('blockTableHint'), selectedCard: $('selectedBlockCard'),
    selectedHeader: $('selectedHeader'), selectedTxSummary: $('selectedTxSummary'), selectedCoinbase: $('selectedCoinbase'), selectedIntegrity: $('selectedIntegrity'),
    closeBlock: $('closeBlockBtn'), coinbaseTable: $('coinbaseTable'), scriptProfile: $('scriptProfile'), valueSummary: $('valueSummary'),
    opReturnList: $('opReturnList'), opReturnTable: $('opReturnTable'), unknownScriptTable: $('unknownScriptTable'), linkChecks: $('linkChecks'), corruptionSignals: $('corruptionSignals'), headerStats: $('headerStats'),
    provesList: $('provesList'), limitsList: $('limitsList'),
    proofChecks: $('proofChecks'), eraSummary: $('eraSummary'), signalProfile: $('signalProfile'), storyList: $('storyList'),
    txAnatomy: $('txAnatomy'), txVersionProfile: $('txVersionProfile'), locktimeProfile: $('locktimeProfile'), txSizeProfile: $('txSizeProfile'),
    valueDistribution: $('valueDistribution'), highValueTable: $('highValueTable'), addressIntel: $('addressIntel'), addressSamples: $('addressSamples'),
    proofProfile: $('proofProfile'), merkleTable: $('merkleTable'), scriptPercentages: $('scriptPercentages'), opReturnProtocols: $('opReturnProtocols'),
    satsAddress: $('satsAddress'), copySats: $('copySatsBtn'), copySatsStatus: $('copySatsStatus')
  };

  const NETWORKS = [
    { name: 'mainnet', magic: [0xf9,0xbe,0xb4,0xd9], hex: 'f9beb4d9', hrp: 'bc', p2pkh: 0x00, p2sh: 0x05 },
    { name: 'testnet', magic: [0x0b,0x11,0x09,0x07], hex: '0b110907', hrp: 'tb', p2pkh: 0x6f, p2sh: 0xc4 },
    { name: 'regtest', magic: [0xfa,0xbf,0xb5,0xda], hex: 'fabfb5da', hrp: 'bcrt', p2pkh: 0x6f, p2sh: 0xc4 },
    { name: 'signet', magic: [0x0a,0x03,0xcf,0x40], hex: '0a03cf40', hrp: 'tb', p2pkh: 0x6f, p2sh: 0xc4 }
  ];

  const MAX_REASONABLE_BLOCK_SIZE = 8 * 1024 * 1024;
  const MAX_OPRETURNS = 120;
  const MAX_COINBASE = 300;
  const MAX_BLOCK_HASHES = 1200;
  const DUST_THRESHOLD_SATS = 546n;
  const BTC = 100000000n;

  let selectedFile = null;
  let currentReport = null;
  let currentBytes = null;

  function resetState() {
    currentReport = null;
    currentBytes = null;
    els.results.hidden = true;
    els.selectedCard.hidden = true;
    els.download.disabled = true;
    els.findings.innerHTML = '';
    els.blockTable.innerHTML = '';
    els.coinbaseTable.innerHTML = '';
    els.blockMap.innerHTML = '';
    els.blockLegend.innerHTML = '';
    setProgress('', false);
  }

  function setProgress(text, show = true) {
    els.progress.hidden = !show;
    els.progressText.textContent = text || '';
  }

  function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>'"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));
  }

  function fmtBytes(n) {
    if (!Number.isFinite(n)) return '—';
    const units = ['B','KB','MB','GB']; let v = n; let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(i ? 2 : 0)} ${units[i]}`;
  }

  function fmtInt(n) { return Number.isFinite(n) ? n.toLocaleString('en-US') : '—'; }
  function fmtDateUnix(t) {
    if (!Number.isFinite(t) || t <= 0) return '—';
    const d = new Date(t * 1000);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toISOString().replace('T', ' ').replace('.000Z', ' UTC');
  }

  function readU32LE(b, off) {
    return (b[off] | (b[off+1] << 8) | (b[off+2] << 16) | (b[off+3] << 24)) >>> 0;
  }
  function readI32LE(b, off) {
    const u = readU32LE(b, off);
    return u > 0x7fffffff ? u - 0x100000000 : u;
  }
  function readU64LEBig(b, off) {
    let x = 0n;
    for (let i = 7; i >= 0; i--) x = (x << 8n) + BigInt(b[off+i]);
    return x;
  }

  function hex(bytes, max = Infinity) {
    const n = Math.min(bytes.length, max);
    let s = '';
    for (let i = 0; i < n; i++) s += bytes[i].toString(16).padStart(2, '0');
    if (bytes.length > max) s += '…';
    return s;
  }
  function reverseHex(bytes) {
    let s = '';
    for (let i = bytes.length - 1; i >= 0; i--) s += bytes[i].toString(16).padStart(2, '0');
    return s;
  }
  function bytesToAscii(bytes, max = 220) {
    let out = '';
    const n = Math.min(bytes.length, max);
    for (let i = 0; i < n; i++) {
      const c = bytes[i];
      out += (c >= 32 && c <= 126) ? String.fromCharCode(c) : (c === 10 || c === 13 || c === 9 ? ' ' : '.');
    }
    return out.replace(/\s+/g, ' ').trim();
  }
  function printableRuns(bytes, minLen = 5, maxRuns = 30) {
    const runs = [];
    let cur = '';
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      if (c >= 32 && c <= 126) cur += String.fromCharCode(c);
      else {
        if (cur.length >= minLen) runs.push(cur);
        cur = '';
      }
      if (runs.length >= maxRuns) break;
    }
    if (cur.length >= minLen && runs.length < maxRuns) runs.push(cur);
    return [...new Set(runs)].slice(0, maxRuns);
  }

  async function sha256Bytes(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(digest);
  }
  async function doubleSha256(bytes) {
    const first = await sha256Bytes(bytes);
    const second = await sha256Bytes(first);
    return second;
  }

  function compactSize(b, off, end) {
    if (off >= end) return { ok:false, error:'EOF while reading CompactSize', offset:off };
    const first = b[off];
    if (first < 0xfd) return { ok:true, value:first, size:1, next:off+1 };
    if (first === 0xfd) {
      if (off + 3 > end) return { ok:false, error:'EOF in CompactSize uint16', offset:off };
      return { ok:true, value:b[off+1] | (b[off+2] << 8), size:3, next:off+3 };
    }
    if (first === 0xfe) {
      if (off + 5 > end) return { ok:false, error:'EOF in CompactSize uint32', offset:off };
      return { ok:true, value:readU32LE(b, off+1), size:5, next:off+5 };
    }
    if (off + 9 > end) return { ok:false, error:'EOF in CompactSize uint64', offset:off };
    const big = readU64LEBig(b, off+1);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) return { ok:false, error:'CompactSize too large for browser Number', offset:off };
    return { ok:true, value:Number(big), size:9, next:off+9 };
  }

  function matchesMagic(b, off, magic) {
    return b[off] === magic[0] && b[off+1] === magic[1] && b[off+2] === magic[2] && b[off+3] === magic[3];
  }
  function detectMagicAt(b, off) {
    if (off + 4 > b.length) return null;
    return NETWORKS.find(n => matchesMagic(b, off, n.magic)) || null;
  }
  function networkByName(name) {
    return NETWORKS.find(n => n.name === name) || NETWORKS[0];
  }

  function scanMagicHits(b) {
    const hits = [];
    for (let off = 0; off + 8 <= b.length; off++) {
      const net = detectMagicAt(b, off);
      if (!net) continue;
      const size = readU32LE(b, off + 4);
      const plausible = size >= 80 && size <= MAX_REASONABLE_BLOCK_SIZE && off + 8 + size <= b.length;
      hits.push({ offset: off, network: net.name, magic: net.hex, size, plausible });
    }
    return hits;
  }

  function classifyScript(script, net) {
    const len = script.length;
    if (len === 25 && script[0] === 0x76 && script[1] === 0xa9 && script[2] === 0x14 && script[23] === 0x88 && script[24] === 0xac) {
      const hash160 = script.slice(3, 23);
      return { type:'P2PKH', address: base58check(net.p2pkh, hash160) };
    }
    if (len === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
      const hash160 = script.slice(2, 22);
      return { type:'P2SH', address: base58check(net.p2sh, hash160) };
    }
    if (len === 22 && script[0] === 0x00 && script[1] === 0x14) return { type:'P2WPKH', address: bech32Address(net.hrp, 0, script.slice(2), 'bech32') };
    if (len === 34 && script[0] === 0x00 && script[1] === 0x20) return { type:'P2WSH', address: bech32Address(net.hrp, 0, script.slice(2), 'bech32') };
    if (len === 34 && script[0] === 0x51 && script[1] === 0x20) return { type:'P2TR', address: bech32Address(net.hrp, 1, script.slice(2), 'bech32m') };
    if (len >= 1 && script[0] === 0x6a) return { type:'OP_RETURN', payload: parseOpReturnPayload(script), ascii: opReturnAscii(script) };
    if (len === 35 && script[0] === 0x21 && (script[1] === 0x02 || script[1] === 0x03) && script[34] === 0xac) return { type:'P2PK compressed' };
    if (len === 67 && script[0] === 0x41 && script[1] === 0x04 && script[66] === 0xac) return { type:'P2PK uncompressed' };
    if (len === 0) return { type:'empty' };
    return { type:'unknown' };
  }

  function parseOpReturnPayload(script) {
    let off = 1;
    const chunks = [];
    while (off < script.length) {
      const op = script[off++];
      let n = 0;
      if (op >= 1 && op <= 75) n = op;
      else if (op === 0x4c) { if (off >= script.length) break; n = script[off++]; }
      else if (op === 0x4d) { if (off + 2 > script.length) break; n = script[off] | (script[off+1] << 8); off += 2; }
      else if (op === 0x4e) { if (off + 4 > script.length) break; n = readU32LE(script, off); off += 4; }
      else continue;
      if (off + n > script.length) break;
      chunks.push(...script.slice(off, off + n));
      off += n;
    }
    return new Uint8Array(chunks);
  }
  function opReturnAscii(script) {
    const payload = parseOpReturnPayload(script);
    return bytesToAscii(payload, 300);
  }

  function decodeBip34Height(script) {
    if (!script || script.length < 1) return null;
    const push = script[0];
    if (push < 1 || push > 5 || script.length < 1 + push) return null;
    let v = 0;
    for (let i = 0; i < push; i++) v += script[1+i] << (8*i);
    return v;
  }

  function parseTx(b, txOff, blockEnd, net, wantTxid) {
    const start = txOff;
    let off = txOff;
    const fail = (msg) => ({ ok:false, error:msg, start, next:off, size:Math.max(0, off-start) });
    if (off + 4 > blockEnd) return fail('EOF tx version');
    const version = readI32LE(b, off); off += 4;
    let segwit = false;
    let markerFlagSize = 0;
    if (off + 2 <= blockEnd && b[off] === 0x00 && b[off+1] !== 0x00) {
      segwit = true; markerFlagSize = 2; off += 2;
    }
    const vinCs = compactSize(b, off, blockEnd);
    if (!vinCs.ok) return fail(vinCs.error);
    const vinCount = vinCs.value; off = vinCs.next;
    const inputs = [];
    const inputBaseParts = [];
    inputBaseParts.push(b.slice(start + 4 + markerFlagSize, vinCs.next)); // vin count only after marker removed/normal
    for (let i = 0; i < vinCount; i++) {
      const inStart = off;
      if (off + 36 > blockEnd) return fail('EOF tx input prevout');
      const prevHash = b.slice(off, off+32); off += 32;
      const vout = readU32LE(b, off); off += 4;
      const sl = compactSize(b, off, blockEnd);
      if (!sl.ok) return fail(sl.error);
      off = sl.next;
      if (off + sl.value + 4 > blockEnd) return fail('EOF tx input script/sequence');
      const script = b.slice(off, off + sl.value); off += sl.value;
      const sequence = readU32LE(b, off); off += 4;
      inputs.push({ prevHash, vout, script, sequence });
      inputBaseParts.push(b.slice(inStart, off));
    }
    const voutCsStart = off;
    const voutCs = compactSize(b, off, blockEnd);
    if (!voutCs.ok) return fail(voutCs.error);
    const voutCount = voutCs.value; off = voutCs.next;
    const outputs = [];
    const outputBaseParts = [b.slice(voutCsStart, voutCs.next)];
    let totalOut = 0n;
    for (let i = 0; i < voutCount; i++) {
      const outStart = off;
      if (off + 8 > blockEnd) return fail('EOF tx output value');
      const value = readU64LEBig(b, off); off += 8;
      const sl = compactSize(b, off, blockEnd);
      if (!sl.ok) return fail(sl.error);
      off = sl.next;
      if (off + sl.value > blockEnd) return fail('EOF tx output script');
      const script = b.slice(off, off + sl.value); off += sl.value;
      const classed = classifyScript(script, net);
      outputs.push({ value, script, classed });
      totalOut += value;
      outputBaseParts.push(b.slice(outStart, off));
    }
    if (segwit) {
      for (let i = 0; i < vinCount; i++) {
        const wc = compactSize(b, off, blockEnd);
        if (!wc.ok) return fail(wc.error);
        off = wc.next;
        for (let j = 0; j < wc.value; j++) {
          const il = compactSize(b, off, blockEnd);
          if (!il.ok) return fail(il.error);
          off = il.next;
          if (off + il.value > blockEnd) return fail('EOF witness item');
          off += il.value;
        }
      }
    }
    if (off + 4 > blockEnd) return fail('EOF tx locktime');
    const locktimeOffset = off;
    const locktime = readU32LE(b, off); off += 4;

    const isCoinbase = vinCount > 0 && inputs[0].vout === 0xffffffff && inputs[0].prevHash.every(x => x === 0);
    const opReturns = [];
    const scriptTypes = {};
    const addresses = [];
    const unknownScripts = [];
    for (const out of outputs) {
      const t = out.classed.type || 'unknown';
      scriptTypes[t] = (scriptTypes[t] || 0) + 1;
      if (out.classed.address) addresses.push(out.classed.address);
      if (t === 'OP_RETURN') opReturns.push({ ascii: out.classed.ascii, hex: hex(out.classed.payload || new Uint8Array(), 160), length: (out.classed.payload || []).length });
      if ((t === 'unknown' || t === 'empty') && unknownScripts.length < 8) {
        unknownScripts.push({ type:t, value_satoshis:out.value.toString(), script_len:out.script.length, script_hex:hex(out.script, 180), ascii:bytesToAscii(out.script, 180) });
      }
    }

    let txid = null;
    let txidDigest = null;
    if (wantTxid) {
      let baseBytes;
      if (!segwit) {
        baseBytes = b.slice(start, off);
      } else {
        const parts = [b.slice(start, start + 4), ...inputBaseParts, ...outputBaseParts, b.slice(locktimeOffset, locktimeOffset + 4)];
        baseBytes = concatBytes(parts);
      }
      txidDigest = doubleSha256Sync(baseBytes);
      txid = reverseHex(txidDigest);
    }

    return {
      ok:true, start, next:off, size:off-start, version, segwit, vinCount, voutCount, locktime,
      inputs, outputs, isCoinbase, coinbaseScript: isCoinbase ? inputs[0].script : null,
      totalOut, scriptTypes, opReturns, addresses, unknownScripts, txid, txidDigest
    };
  }

  function concatBytes(parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }


  function doubleSha256Sync(bytes) {
    return sha256Sync(sha256Sync(bytes));
  }

  function bytesToBigIntBE(bytes) {
    let x = 0n;
    for (const b of bytes) x = (x << 8n) + BigInt(b);
    return x;
  }

  function hexToBigInt(hexString) {
    if (!hexString) return null;
    return BigInt('0x' + hexString);
  }

  function decodeBitsTarget(bits, blockHashHex) {
    try {
      const exponent = bits >>> 24;
      const mantissa = bits & 0x007fffff;
      let target = BigInt(mantissa);
      if (exponent <= 3) target >>= BigInt(8 * (3 - exponent));
      else target <<= BigInt(8 * (exponent - 3));
      const maxTarget = 0x00ffffn << (8n * (0x1dn - 3n));
      const hashInt = hexToBigInt(blockHashHex);
      const difficulty = target > 0n ? Number((maxTarget * 1000000n) / target) / 1000000 : null;
      return {
        target_hex: target.toString(16).padStart(64, '0'),
        difficulty_estimate: Number.isFinite(difficulty) ? difficulty : null,
        hash_meets_target: hashInt !== null && target > 0n ? hashInt <= target : null
      };
    } catch (_) {
      return { target_hex:null, difficulty_estimate:null, hash_meets_target:null };
    }
  }

  function merkleRootFromDigests(digests) {
    if (!digests || !digests.length) return null;
    let level = digests.map(d => new Uint8Array(d));
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        const left = level[i];
        const right = level[i + 1] || level[i];
        next.push(doubleSha256Sync(concatBytes([left, right])));
      }
      level = next;
    }
    return reverseHex(level[0]);
  }

  function updateOutputStats(stats, out, txIndex, blockIndex) {
    if (!stats || !out) return;
    const value = BigInt(out.value || 0n);
    const type = out.classed?.type || 'unknown';
    stats.totalOutputs++;
    if (value === 0n) { stats.zeroOutputs++; stats.bins.zero++; }
    else if (value < DUST_THRESHOLD_SATS) { stats.dustOutputs++; stats.bins.dust++; }
    else if (value < 1000000n) stats.bins.lt_001++;
    else if (value < 10000000n) stats.bins.lt_01++;
    else if (value < BTC) stats.bins.lt_1++;
    else stats.bins.gte_1++;
    if (type === 'OP_RETURN') stats.opReturnOutputs++;
    if (value >= BTC) {
      stats.highValueOutputs++;
      if (stats.highValueSamples.length < 12) {
        stats.highValueSamples.push({ blockIndex, txIndex, value_satoshis:value.toString(), value_btc:satsToBtc(value), type, address:out.classed?.address || null });
      }
    }
  }

  function classifyOpReturnProtocol(ascii, payloadHex) {
    const a = String(ascii || '').trim();
    const h = String(payloadHex || '').toLowerCase();
    if (!a && !h) return 'empty/unprintable';
    if (h.startsWith('6f6d6e69') || /^omni/i.test(a)) return 'Omni-like';
    if (/CNTRPRTY|Counterparty/i.test(a) || h.startsWith('434e545250525459')) return 'Counterparty-like';
    if (/https?:\/\//i.test(a) || /www\./i.test(a)) return 'URL/text';
    if (/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(a)) return 'email/text';
    if (/^[\[{]/.test(a)) return 'JSON-like';
    if (/[a-z]{4,}/i.test(a)) return 'printable text';
    return 'binary/unknown';
  }

  async function parseBlockRecord(b, offset, index, net, options) {
    const blockSize = readU32LE(b, offset + 4);
    const blockStart = offset + 8;
    const blockEnd = blockStart + blockSize;
    const status = { ok:true, severity:'ok', notes:[] };
    if (blockSize < 80) { status.ok = false; status.severity = 'bad'; status.notes.push('block size smaller than 80-byte header'); }
    if (blockSize > MAX_REASONABLE_BLOCK_SIZE) { status.severity = 'warn'; status.notes.push('unusually large block size'); }
    if (blockEnd > b.length) { status.ok = false; status.severity = 'bad'; status.notes.push('truncated block record'); }

    const headerBytes = blockEnd <= b.length && blockSize >= 80 ? b.slice(blockStart, blockStart + 80) : new Uint8Array();
    let header = null;
    if (headerBytes.length === 80) {
      const hashDigest = await doubleSha256(headerBytes);
      const bitsValue = readU32LE(headerBytes, 72);
      const blockHash = reverseHex(hashDigest);
      const targetInfo = decodeBitsTarget(bitsValue, blockHash);
      header = {
        version: readI32LE(headerBytes, 0),
        prevHash: reverseHex(headerBytes.slice(4, 36)),
        merkleRoot: reverseHex(headerBytes.slice(36, 68)),
        timestamp: readU32LE(headerBytes, 68),
        bits: bitsValue,
        nonce: readU32LE(headerBytes, 76),
        hash: blockHash,
        target: targetInfo.target_hex,
        difficulty_estimate: targetInfo.difficulty_estimate,
        hash_meets_target: targetInfo.hash_meets_target,
        rawHex: hex(headerBytes)
      };
    }

    const block = {
      index, offset, network: net.name, magic: net.hex, size: blockSize, recordSize: 8 + blockSize,
      blockStart, blockEnd, header, txCount: null, txCountOffset: null, txParseEnd: null, txParsed: 0,
      txErrors: [], coinbase: null, opReturns: [], unknownScripts: [], scriptTypes: {}, totalOut: 0n, segwitTx: 0,
      sampleTxids: [], sampleAddresses: [], status,
      txVersions: {}, locktimeNonZero: 0, maxLocktime: 0, totalInputs: 0, totalOutputs: 0, coinbaseTx: 0,
      txSizeMin: null, txSizeMax: null, txSizeTotal: 0, largestTx: null,
      outputStats: { totalOutputs:0, zeroOutputs:0, dustOutputs:0, opReturnOutputs:0, highValueOutputs:0, bins:{ zero:0, dust:0, lt_001:0, lt_01:0, lt_1:0, gte_1:0 }, highValueSamples:[] },
      addressTypeCounts: {}, proof: { hash_meets_target: header?.hash_meets_target ?? null, merkle_checked:false, merkle_valid:null, merkle_computed:null, note:null }
    };

    if (!status.ok || !header || options.headerOnly || !options.deepTx) return block;

    let off = blockStart + 80;
    const txc = compactSize(b, off, Math.min(blockEnd, b.length));
    block.txCountOffset = off;
    if (!txc.ok) {
      block.status.ok = false; block.status.severity = 'bad'; block.status.notes.push(`tx count parse failed: ${txc.error}`);
      return block;
    }
    block.txCount = txc.value;
    off = txc.next;
    if (block.txCount > 25000) {
      block.status.severity = 'warn'; block.status.notes.push('very high tx count, parser may stop early');
    }

    const wantAllTxidsForMerkle = !!options.proofChecks;
    const wantSampleTxids = block.txCount <= 80;
    const merkleDigests = [];
    for (let i = 0; i < block.txCount; i++) {
      if (off >= blockEnd) { block.txErrors.push(`EOF before tx ${i}`); break; }
      const tx = parseTx(b, off, blockEnd, net, wantAllTxidsForMerkle || (wantSampleTxids && block.sampleTxids.length < 8));
      if (!tx.ok) {
        block.txErrors.push(`tx ${i}: ${tx.error}`);
        block.status.ok = false; block.status.severity = 'bad'; block.status.notes.push(`transaction parse stopped at tx ${i}`);
        break;
      }
      block.txParsed++;
      off = tx.next;
      if (tx.segwit) block.segwitTx++;
      block.totalOut += tx.totalOut;
      block.txVersions[String(tx.version)] = (block.txVersions[String(tx.version)] || 0) + 1;
      if (tx.locktime) { block.locktimeNonZero++; block.maxLocktime = Math.max(block.maxLocktime, tx.locktime); }
      block.totalInputs += tx.vinCount || 0;
      block.totalOutputs += tx.voutCount || 0;
      if (tx.isCoinbase) block.coinbaseTx++;
      block.txSizeTotal += tx.size || 0;
      block.txSizeMin = block.txSizeMin === null ? tx.size : Math.min(block.txSizeMin, tx.size);
      block.txSizeMax = block.txSizeMax === null ? tx.size : Math.max(block.txSizeMax, tx.size);
      if (!block.largestTx || tx.size > block.largestTx.size) block.largestTx = { txIndex:i, size:tx.size, version:tx.version, vin:tx.vinCount, vout:tx.voutCount, segwit:tx.segwit };
      for (const [k,v] of Object.entries(tx.scriptTypes)) block.scriptTypes[k] = (block.scriptTypes[k] || 0) + v;
      for (const a of tx.addresses) if (block.sampleAddresses.length < 40 && !block.sampleAddresses.includes(a)) block.sampleAddresses.push(a);
      for (const out of tx.outputs || []) updateOutputStats(block.outputStats, out, i, block.index);
      for (const out of tx.outputs || []) {
        const t = out.classed?.type || 'unknown';
        if (out.classed?.address) block.addressTypeCounts[t] = (block.addressTypeCounts[t] || 0) + 1;
      }
      for (const op of tx.opReturns) if (block.opReturns.length < 30) block.opReturns.push({ txIndex:i, ...op, protocol: classifyOpReturnProtocol(op.ascii, op.hex) });
      for (const u of tx.unknownScripts || []) if (block.unknownScripts.length < 32) block.unknownScripts.push({ txIndex:i, ...u });
      if (tx.txid) {
        if (block.sampleTxids.length < 8) block.sampleTxids.push(tx.txid);
        if (wantAllTxidsForMerkle && tx.txidDigest) merkleDigests.push(tx.txidDigest);
      }
      if (tx.isCoinbase && !block.coinbase) {
        const script = tx.coinbaseScript || new Uint8Array();
        block.coinbase = {
          txIndex:i,
          scriptLen:script.length,
          scriptHex:hex(script, 240),
          ascii:bytesToAscii(script, 240),
          height:decodeBip34Height(script),
          printable:printableRuns(script, 4, 12)
        };
      }
    }
    if (options.proofChecks && block.txParsed === block.txCount && merkleDigests.length === block.txCount && block.header?.merkleRoot) {
      const computed = merkleRootFromDigests(merkleDigests);
      block.proof.merkle_checked = true;
      block.proof.merkle_computed = computed;
      block.proof.merkle_valid = computed === block.header.merkleRoot;
      if (!block.proof.merkle_valid) {
        block.status.severity = block.status.severity === 'bad' ? 'bad' : 'warn';
        block.status.notes.push('computed merkle root does not match header');
      }
    } else if (options.proofChecks) {
      block.proof.note = 'merkle skipped because transaction parsing did not complete';
    } else {
      block.proof.note = 'merkle verification disabled in options';
    }
    block.txParseEnd = off;
    if (off !== blockEnd && block.status.severity !== 'bad') {
      block.status.severity = 'warn';
      block.status.notes.push(`transaction parser ended ${off < blockEnd ? 'before' : 'after'} expected block end`);
    }
    return block;
  }

  async function analyzeFile(file) {
    resetState();
    selectedFile = file;
    els.fileMeta.textContent = `${file.name} · ${fmtBytes(file.size)}`;
    els.analyze.disabled = false;
  }

  async function runAnalysis() {
    if (!selectedFile) return;
    const scanMode = els.scanMode.value;
    const options = { headerOnly: scanMode === 'headers', deepTx: els.deepTx.checked && scanMode !== 'headers', proofChecks: !!(els.proofChecks && els.proofChecks.checked) && scanMode !== 'headers' && els.deepTx.checked };
    resetState();
    els.fileMeta.textContent = `${selectedFile.name} · ${fmtBytes(selectedFile.size)}`;
    els.analyze.disabled = true;
    setProgress('Reading local file buffer...', true);

    try {
      const arrayBuffer = await selectedFile.arrayBuffer();
      const b = new Uint8Array(arrayBuffer);
      currentBytes = b;
      setProgress('Computing file SHA256...', true);
      await tick();
      const fileHash = hex(await sha256Bytes(b));

      setProgress('Scanning for block magic bytes...', true);
      await tick();
      const hits = scanMagicHits(b);
      const plausibleHits = hits.filter(h => h.plausible);
      const networkCounts = countBy(plausibleHits.map(h => h.network));
      const dominantNetwork = Object.entries(networkCounts).sort((a,b) => b[1]-a[1])[0]?.[0] || 'unknown';
      const dominantNet = dominantNetwork === 'unknown' ? null : networkByName(dominantNetwork);
      const magicDensity = b.length ? hits.length / b.length : 0;

      const blocks = [];
      let idx = 0;
      const maxHashBlocks = Math.min(plausibleHits.length, MAX_BLOCK_HASHES);
      for (const h of plausibleHits) {
        if (!dominantNet) break;
        if (idx % 20 === 0) { setProgress(`Parsing block records ${idx}/${plausibleHits.length}...`, true); await tick(); }
        const net = networkByName(h.network);
        const block = await parseBlockRecord(b, h.offset, idx, net, options);
        blocks.push(block);
        idx++;
        if (idx >= maxHashBlocks && plausibleHits.length > maxHashBlocks) break;
      }

      const report = buildReport(selectedFile, b, fileHash, hits, plausibleHits, blocks, dominantNetwork, options);
      currentReport = report;
      renderReport(report);
      els.results.hidden = false;
      els.download.disabled = false;
      setProgress('', false);
    } catch (err) {
      console.error(err);
      setProgress(`Error: ${err.message || err}`, true);
    } finally {
      els.analyze.disabled = false;
    }
  }

  function buildReport(file, b, fileHash, hits, plausibleHits, blocks, network, options) {
    const validBlocks = blocks.filter(x => x.status.ok && x.status.severity === 'ok').length;
    const warnBlocks = blocks.filter(x => x.status.severity === 'warn').length;
    const badBlocks = blocks.filter(x => x.status.severity === 'bad').length;
    const txParsed = sum(blocks.map(x => x.txParsed));
    const txDeclared = sum(blocks.map(x => x.txCount || 0));
    const segwitTx = sum(blocks.map(x => x.segwitTx));
    const scriptTypes = {};
    let totalOut = 0n;
    const opReturns = [];
    const unknownScripts = [];
    const coinbase = [];
    const hashes = new Set();
    const prevs = [];
    const txVersions = {};
    const addressTypeCounts = {};
    const addressSamples = [];
    const outputStats = emptyReportOutputStats();
    let totalInputs = 0, totalOutputs = 0, coinbaseTx = 0, locktimeNonZero = 0, txSizeTotal = 0, txSizeCount = 0;
    let txSizeMin = null, txSizeMax = null, hashTargetOk = 0, hashTargetBad = 0, merkleChecked = 0, merkleValid = 0;
    for (const bl of blocks) {
      for (const [k,v] of Object.entries(bl.scriptTypes || {})) scriptTypes[k] = (scriptTypes[k] || 0) + v;
      for (const [k,v] of Object.entries(bl.txVersions || {})) txVersions[k] = (txVersions[k] || 0) + v;
      for (const [k,v] of Object.entries(bl.addressTypeCounts || {})) addressTypeCounts[k] = (addressTypeCounts[k] || 0) + v;
      totalOut += bl.totalOut || 0n;
      totalInputs += bl.totalInputs || 0; totalOutputs += bl.totalOutputs || 0; coinbaseTx += bl.coinbaseTx || 0; locktimeNonZero += bl.locktimeNonZero || 0;
      if (bl.txSizeMin !== null) txSizeMin = txSizeMin === null ? bl.txSizeMin : Math.min(txSizeMin, bl.txSizeMin);
      if (bl.txSizeMax !== null) txSizeMax = txSizeMax === null ? bl.txSizeMax : Math.max(txSizeMax, bl.txSizeMax);
      txSizeTotal += bl.txSizeTotal || 0; txSizeCount += bl.txParsed || 0;
      mergeOutputStats(outputStats, bl.outputStats);
      for (const a of bl.sampleAddresses || []) if (addressSamples.length < 500 && !addressSamples.includes(a)) addressSamples.push(a);
      for (const op of bl.opReturns || []) if (opReturns.length < MAX_OPRETURNS) opReturns.push({ blockIndex:bl.index, blockHash:bl.header?.hash, offset:bl.offset, ...op });
      for (const u of bl.unknownScripts || []) if (unknownScripts.length < 160) unknownScripts.push({ blockIndex:bl.index, blockHash:bl.header?.hash, offset:bl.offset, ...u });
      if (bl.coinbase && coinbase.length < MAX_COINBASE) coinbase.push({ blockIndex:bl.index, blockHash:bl.header?.hash, offset:bl.offset, time:bl.header?.timestamp, ...bl.coinbase });
      if (bl.header?.hash) hashes.add(bl.header.hash);
      if (bl.header?.prevHash) prevs.push(bl.header.prevHash);
      if (bl.header?.hash_meets_target === true) hashTargetOk++;
      if (bl.header?.hash_meets_target === false) hashTargetBad++;
      if (bl.proof?.merkle_checked) { merkleChecked++; if (bl.proof.merkle_valid) merkleValid++; }
    }
    let internalLinks = 0;
    for (const p of prevs) if (hashes.has(p)) internalLinks++;
    const continuity = buildContinuity(blocks, internalLinks);
    const minerLeaderboard = buildMinerLeaderboard(coinbase);
    const blockOutliers = buildBlockOutliers(blocks);
    const signalProfile = buildSignalProfile(coinbase);
    const opReturnProtocols = countBy(opReturns.map(o => o.protocol || classifyOpReturnProtocol(o.ascii, o.hex)));
    const scriptPercentages = percentageMap(scriptTypes);
    const txAnatomy = {
      total_inputs: totalInputs,
      total_outputs: totalOutputs,
      average_inputs_per_tx: txParsed ? Number((totalInputs / txParsed).toFixed(3)) : null,
      average_outputs_per_tx: txParsed ? Number((totalOutputs / txParsed).toFixed(3)) : null,
      coinbase_transactions: coinbaseTx,
      nonzero_locktime_transactions: locktimeNonZero,
      tx_versions: txVersions,
      tx_size_bytes: { min:txSizeMin, max:txSizeMax, average:txSizeCount ? Math.round(txSizeTotal / txSizeCount) : null }
    };
    const proofSummary = { hash_target_checked: blocks.filter(b => b.header?.hash_meets_target !== null && b.header?.hash_meets_target !== undefined).length, hash_target_ok: hashTargetOk, hash_target_bad: hashTargetBad, merkle_checked: merkleChecked, merkle_valid: merkleValid, merkle_bad: merkleChecked - merkleValid, merkle_option_enabled: !!options.proofChecks };
    const eraSummary = buildEraSummary(blocks, signalProfile, scriptTypes, segwitTx);
    const story = buildStory({ blocks, continuity, minerLeaderboard, blockOutliers, signalProfile, scriptTypes, txParsed, segwitTx, proofSummary });

    const timestamps = blocks.map(b => b.header?.timestamp).filter(Number.isFinite).filter(t => t > 0);
    const sizes = blocks.map(b => b.size).filter(Number.isFinite);
    const firstOffset = blocks[0]?.offset ?? null;
    const lastOffset = blocks.length ? blocks[blocks.length - 1].offset : null;
    const noMagicXorSuspect = plausibleHits.length === 0 && b.length > 1024 && nonzeroRatio(b.slice(0, Math.min(b.length, 8192))) > 0.05;
    const report = {
      generated_at: new Date().toISOString(),
      privacy: 'client-side only; no upload endpoint; connect-src none',
      tool: { name:'BlockRat Lab', version:'0.3' },
      file: {
        name:file.name, size_bytes:file.size, size_display:fmtBytes(file.size),
        last_modified:new Date(file.lastModified).toISOString(), sha256:fileHash
      },
      options,
      format_probe: {
        detected_network: network,
        magic_hits_total: hits.length,
        plausible_block_records: plausibleHits.length,
        magic_density: Number(magicDensitySafe(hits.length, b.length).toFixed(8)),
        xor_or_obfuscation_suspected: noMagicXorSuspect,
        first_64_hex: hex(b.slice(0, 64)),
        first_64_ascii: bytesToAscii(b.slice(0,64)),
        last_64_hex: hex(b.slice(Math.max(0,b.length-64)))
      },
      summary: {
        parsed_blocks: blocks.length,
        valid_blocks: validBlocks,
        warning_blocks: warnBlocks,
        bad_blocks: badBlocks,
        declared_transactions: txDeclared,
        parsed_transactions: txParsed,
        segwit_transactions: segwitTx,
        internal_prev_hash_links: internalLinks,
        first_block_offset: firstOffset,
        last_block_offset: lastOffset,
        min_timestamp: timestamps.length ? Math.min(...timestamps) : null,
        max_timestamp: timestamps.length ? Math.max(...timestamps) : null,
        min_block_size: sizes.length ? Math.min(...sizes) : null,
        max_block_size: sizes.length ? Math.max(...sizes) : null,
        average_block_size: sizes.length ? Math.round(sum(sizes) / sizes.length) : null,
        total_output_satoshis_observed: totalOut.toString(),
        total_output_btc_observed: satsToBtc(totalOut)
      },
      script_profile: scriptTypes,
      script_profile_percentages: scriptPercentages,
      transaction_anatomy: txAnatomy,
      output_value_profile: serializeOutputStats(outputStats),
      address_intelligence: { address_type_counts: addressTypeCounts, sample_unique_addresses: addressSamples.slice(0, 200), sampled_unique_address_count: addressSamples.length, note:'address samples are extracted from parsed outputs; this is not a balance view' },
      proof_summary: proofSummary,
      analysis: { continuity, miner_leaderboard: minerLeaderboard, block_outliers: blockOutliers, signal_profile: signalProfile, op_return_protocols: opReturnProtocols, era_summary: eraSummary, story },
      coinbase_samples: coinbase,
      op_return_samples: opReturns,
      unknown_script_samples: unknownScripts,
      blocks: blocks.map(slimBlock),
      limits: [
        'No external API or explorer lookup is performed.',
        'Exact transaction fees require prevout values / UTXO set and are not calculated.',
        'Balances, confirmations, and spend status require current chain state.',
        'Header parsing proves local file structure, not global chain validity.'
      ]
    };
    return report;
  }

  function slimBlock(bl) {
    return {
      index: bl.index, offset: bl.offset, network: bl.network, magic: bl.magic, size: bl.size, record_size: bl.recordSize,
      status: bl.status, header: bl.header, tx_count: bl.txCount, tx_parsed: bl.txParsed, tx_parse_end: bl.txParseEnd,
      segwit_tx: bl.segwitTx, script_types: bl.scriptTypes, total_output_satoshis: (bl.totalOut || 0n).toString(),
      tx_versions: bl.txVersions, locktime_nonzero: bl.locktimeNonZero, max_locktime: bl.maxLocktime,
      total_inputs: bl.totalInputs, total_outputs: bl.totalOutputs, coinbase_tx: bl.coinbaseTx,
      tx_size: { min:bl.txSizeMin, max:bl.txSizeMax, average:bl.txParsed ? Math.round(bl.txSizeTotal / bl.txParsed) : null, largest:bl.largestTx },
      output_stats: serializeOutputStats(bl.outputStats), address_type_counts: bl.addressTypeCounts, proof: bl.proof,
      coinbase: bl.coinbase, op_return_count: bl.opReturns?.length || 0, unknown_script_count: bl.unknownScripts?.length || 0, unknown_scripts_sample: (bl.unknownScripts || []).slice(0, 6), sample_txids: bl.sampleTxids, sample_addresses: bl.sampleAddresses
    };
  }


  function emptyReportOutputStats() {
    return { totalOutputs:0, zeroOutputs:0, dustOutputs:0, opReturnOutputs:0, highValueOutputs:0, bins:{ zero:0, dust:0, lt_001:0, lt_01:0, lt_1:0, gte_1:0 }, highValueSamples:[] };
  }

  function mergeOutputStats(target, src) {
    if (!target || !src) return target;
    target.totalOutputs += src.totalOutputs || 0;
    target.zeroOutputs += src.zeroOutputs || 0;
    target.dustOutputs += src.dustOutputs || 0;
    target.opReturnOutputs += src.opReturnOutputs || 0;
    target.highValueOutputs += src.highValueOutputs || 0;
    for (const k of Object.keys(target.bins)) target.bins[k] += (src.bins?.[k] || 0);
    for (const x of src.highValueSamples || []) if (target.highValueSamples.length < 80) target.highValueSamples.push(x);
    return target;
  }

  function serializeOutputStats(stats) {
    if (!stats) return emptyReportOutputStats();
    return {
      total_outputs: stats.totalOutputs || 0,
      zero_outputs: stats.zeroOutputs || 0,
      dust_outputs_lt_546_sats: stats.dustOutputs || 0,
      op_return_outputs: stats.opReturnOutputs || 0,
      high_value_outputs_gte_1_btc: stats.highValueOutputs || 0,
      value_bins: { ...(stats.bins || {}) },
      high_value_samples: (stats.highValueSamples || []).slice(0, 80)
    };
  }

  function percentageMap(obj) {
    const total = Object.values(obj || {}).reduce((a,b) => a + (Number(b) || 0), 0);
    const out = {};
    for (const [k,v] of Object.entries(obj || {})) out[k] = total ? Number(((v / total) * 100).toFixed(3)) : 0;
    return out;
  }

  const SIGNALS = [
    ['NYA', /\bNYA\b/i], ['SEGWIT', /SEGWIT/i], ['EB1', /\bEB1\b/i], ['AD6', /\bAD6\b/i], ['BIP100', /BIP100/i], ['BIP148', /BIP148/i],
    ['UASF', /UASF/i], ['BIP91', /BIP91/i], ['BIP141', /BIP141/i], ['B8', /\bB8\b/i], ['BIP9', /BIP9/i]
  ];

  function buildSignalProfile(coinbase) {
    const counts = {};
    const samples = {};
    for (const c of coinbase || []) {
      const text = `${c.ascii || ''} ${(c.printable || []).join(' ')}`;
      for (const [name, re] of SIGNALS) {
        if (re.test(text)) {
          counts[name] = (counts[name] || 0) + 1;
          if (!samples[name]) samples[name] = [];
          if (samples[name].length < 5) samples[name].push({ blockIndex:c.blockIndex, height:c.height, time:c.time, text:(c.printable || [c.ascii || ''])[0] || '' });
        }
      }
    }
    return { counts, samples, total_signaled_blocks: Object.values(counts).reduce((a,b)=>a+b,0) };
  }

  function buildEraSummary(blocks, signalProfile, scriptTypes, segwitTx) {
    const heights = (blocks || []).map(b => b.coinbase?.height).filter(Number.isFinite);
    const minHeight = heights.length ? Math.min(...heights) : null;
    const maxHeight = heights.length ? Math.max(...heights) : null;
    const times = (blocks || []).map(b => b.header?.timestamp).filter(Number.isFinite).filter(t => t > 0);
    const minTime = times.length ? Math.min(...times) : null;
    const maxTime = times.length ? Math.max(...times) : null;
    let label = 'unknown era';
    if (segwitTx > 0 || (scriptTypes.P2WPKH || 0) > 0 || (scriptTypes.P2WSH || 0) > 0) label = 'SegWit-capable era';
    else if ((signalProfile.counts?.NYA || 0) || (signalProfile.counts?.SEGWIT || 0) || (signalProfile.counts?.BIP148 || 0)) label = 'pre/activation-era signaling snapshot';
    else if (maxHeight !== null && maxHeight < 481824) label = 'pre-SegWit block era';
    if ((scriptTypes.P2TR || 0) > 0) label = 'Taproot-era outputs observed';
    return { label, min_height:minHeight, max_height:maxHeight, min_time:minTime, max_time:maxTime, span_seconds:(minTime&&maxTime) ? maxTime-minTime : null };
  }

  function buildStory(ctx) {
    const story = [];
    const blocks = ctx.blocks || [];
    const leaders = ctx.minerLeaderboard || [];
    const era = buildEraSummary(blocks, ctx.signalProfile || {}, ctx.scriptTypes || {}, ctx.segwitTx || 0);
    if (blocks.length) story.push(`Covers ${fmtInt(blocks.length)} local block records${era.min_height !== null ? ` around height ${fmtInt(era.min_height)}–${fmtInt(era.max_height)}` : ''}.`);
    if (era.label) story.push(`Era read: ${era.label}.`);
    if (ctx.continuity?.continuity_score_pct !== undefined) story.push(`Internal prev-hash continuity score: ${ctx.continuity.continuity_score_pct}%.`);
    if (leaders[0]) story.push(`Top visible miner/pool: ${leaders[0].tag} with ${fmtInt(leaders[0].blocks)} blocks in this file sample.`);
    const sigs = Object.entries(ctx.signalProfile?.counts || {}).sort((a,b)=>b[1]-a[1]).slice(0,4).map(([k,v])=>`${k}:${v}`).join(', ');
    if (sigs) story.push(`Coinbase signaling artifacts detected: ${sigs}.`);
    if (ctx.segwitTx) story.push(`SegWit transactions are present: ${fmtInt(ctx.segwitTx)} parsed tx.`); else story.push('No SegWit transactions parsed from this file sample.');
    const largest = ctx.blockOutliers?.largest_blocks?.[0];
    if (largest) story.push(`Largest block in sample: #${largest.index}, ${fmtBytes(largest.size)}, ${fmtInt(largest.tx_count)} tx.`);
    if (ctx.proofSummary?.hash_target_bad) story.push(`Warning: ${ctx.proofSummary.hash_target_bad} block hashes failed target check.`);
    return story;
  }



  function buildContinuity(blocks, internalLinks) {
    const expected = Math.max(0, blocks.length - 1);
    const breaks = [];
    let backwardTimeJumps = 0;
    for (let i = 1; i < blocks.length; i++) {
      const prev = blocks[i - 1]?.header?.hash;
      const want = blocks[i]?.header?.prevHash;
      if (prev && want && prev !== want && breaks.length < 25) breaks.push({ index: blocks[i].index, offset: blocks[i].offset, expected_prev: prev, observed_prev: want });
      const t0 = blocks[i - 1]?.header?.timestamp;
      const t1 = blocks[i]?.header?.timestamp;
      if (Number.isFinite(t0) && Number.isFinite(t1) && t1 < t0) backwardTimeJumps++;
    }
    const timestamps = blocks.map(b => b.header?.timestamp).filter(Number.isFinite).filter(t => t > 0);
    const spanSeconds = timestamps.length ? Math.max(...timestamps) - Math.min(...timestamps) : null;
    return {
      expected_links: expected,
      internal_links: internalLinks,
      continuity_score_pct: expected ? Number(((internalLinks / expected) * 100).toFixed(2)) : (blocks.length === 1 ? 100 : 0),
      sequential_breaks_sample: breaks,
      backward_time_jumps: backwardTimeJumps,
      time_span_seconds: spanSeconds,
      average_spacing_seconds: expected && spanSeconds !== null ? Number((spanSeconds / expected).toFixed(2)) : null
    };
  }

  const KNOWN_MINERS = [
    ['BTC.COM', /BTC\.COM/i], ['ViaBTC', /ViaBTC/i], ['AntPool', /AntPool/i], ['Slush', /slush/i], ['BTC.TOP', /BTC\.TOP/i],
    ['BTCC', /BTCC/i], ['BitClub Network', /BitClub\s+Network/i], ['BW.COM', /BW\.COM|BW Pool/i], ['F2Pool', /F2Pool|Discus Fish/i],
    ['Poolin', /Poolin/i], ['Foundry', /Foundry/i], ['Binance Pool', /Binance/i], ['MARA', /MARA/i]
  ];

  function extractMinerTag(c) {
    const text = `${(c.printable || []).join(' ')} ${c.ascii || ''}`.replace(/\s+/g, ' ').trim();
    if (!text) return 'unlabeled coinbase';
    for (const [name, re] of KNOWN_MINERS) if (re.test(text)) return name;
    const mined = text.match(/Mined by\s+([^,\/\]\)\x00]{2,48})/i);
    if (mined) return `Mined by ${mined[1].trim()}`;
    const slash = [...text.matchAll(/\/([^\/]{2,48})\//g)].map(m => m[1].trim()).find(x => /[a-z0-9]/i.test(x));
    if (slash) return slash;
    const cleaned = text.replace(/[^a-z0-9 .:_-]+/ig, ' ').replace(/\s+/g, ' ').trim();
    return cleaned ? cleaned.slice(0, 48) : 'unlabeled coinbase';
  }

  function buildMinerLeaderboard(coinbase) {
    const map = new Map();
    for (const c of coinbase || []) {
      const tag = extractMinerTag(c);
      const row = map.get(tag) || { tag, blocks: 0, first_block: c.blockIndex, last_block: c.blockIndex, first_time: c.time, last_time: c.time, samples: [] };
      row.blocks++;
      row.first_block = Math.min(row.first_block, c.blockIndex);
      row.last_block = Math.max(row.last_block, c.blockIndex);
      if (Number.isFinite(c.time)) { row.first_time = Math.min(row.first_time || c.time, c.time); row.last_time = Math.max(row.last_time || c.time, c.time); }
      const printable = (c.printable || []).find(x => x && x.length > 2) || c.ascii || '';
      if (printable && row.samples.length < 3) row.samples.push(printable.slice(0, 120));
      map.set(tag, row);
    }
    return [...map.values()].sort((a,b) => b.blocks - a.blocks || a.tag.localeCompare(b.tag)).slice(0, 40);
  }

  function buildBlockOutliers(blocks) {
    const safe = (blocks || []).filter(b => Number.isFinite(b.size));
    const bySizeDesc = [...safe].sort((a,b) => b.size - a.size).slice(0, 8).map(outlierBlock);
    const bySizeAsc = [...safe].sort((a,b) => a.size - b.size).slice(0, 8).map(outlierBlock);
    const byTxDesc = [...safe].sort((a,b) => (b.txCount || 0) - (a.txCount || 0)).slice(0, 8).map(outlierBlock);
    const bySegwitRatio = [...safe].filter(b => (b.txCount || 0) > 0).sort((a,b) => ((b.segwitTx || 0)/(b.txCount || 1)) - ((a.segwitTx || 0)/(a.txCount || 1))).slice(0, 8).map(b => ({ ...outlierBlock(b), segwit_ratio: Number((((b.segwitTx || 0)/(b.txCount || 1))*100).toFixed(2)) }));
    const warnings = safe.filter(b => b.status?.severity && b.status.severity !== 'ok').slice(0, 30).map(outlierBlock);
    return { largest_blocks: bySizeDesc, smallest_blocks: bySizeAsc, highest_tx_blocks: byTxDesc, highest_segwit_ratio_blocks: bySegwitRatio, warnings };
  }

  function outlierBlock(b) {
    return { index:b.index, offset:b.offset, size:b.size, tx_count:b.txCount || 0, segwit_tx:b.segwitTx || 0, hash:b.header?.hash, time:b.header?.timestamp, status:b.status?.severity || 'ok' };
  }

  function renderReport(r) {
    const s = r.summary;
    const health = s.parsed_blocks ? Math.round((s.valid_blocks / s.parsed_blocks) * 100) : 0;
    els.score.textContent = s.parsed_blocks ? `${health}%` : '—';
    els.narrative.textContent = s.parsed_blocks
      ? `Detected ${fmtInt(s.parsed_blocks)} plausible block records on ${r.format_probe.detected_network}. Parsed ${fmtInt(s.parsed_transactions)} transactions locally. No API calls were made.`
      : `No plausible block records detected. If this is a modern obfuscated file, BlockRat v0.3 cannot deobfuscate without the XOR key file.`;

    renderFindings(r);
    renderKV(els.fileFingerprint, [
      ['file name', r.file.name], ['size', r.file.size_display], ['sha256', r.file.sha256], ['last modified', r.file.last_modified],
      ['first 64 bytes', r.format_probe.first_64_hex], ['first ASCII', r.format_probe.first_64_ascii || '—']
    ]);
    renderKV(els.formatProbe, [
      ['network', r.format_probe.detected_network], ['magic hits', fmtInt(r.format_probe.magic_hits_total)],
      ['plausible records', fmtInt(r.format_probe.plausible_block_records)], ['magic density', r.format_probe.magic_density],
      ['XOR/obfuscation suspect', r.format_probe.xor_or_obfuscation_suspected ? 'yes' : 'no'], ['last 64 bytes', r.format_probe.last_64_hex]
    ]);
    renderAnalystCockpit(r);
    renderDataExplosion(r);
    renderBlockMap(r);
    renderBlockTable(r);
    renderCoinbaseTable(r);
    renderScriptProfile(r);
    renderOpReturnTable(r);
    renderUnknownScriptTable(r);
    renderLimits(r);
  }

  function renderFindings(r) {
    const s = r.summary;
    const cards = [
      ['parsed blocks', fmtInt(s.parsed_blocks), `${fmtInt(s.valid_blocks)} clean · ${fmtInt(s.warning_blocks)} warn · ${fmtInt(s.bad_blocks)} bad`, s.bad_blocks ? 'bad' : s.warning_blocks ? 'warn' : 'good'],
      ['network', r.format_probe.detected_network || 'unknown', `${fmtInt(r.format_probe.magic_hits_total)} magic hits`, r.format_probe.detected_network === 'unknown' ? 'warn' : 'good'],
      ['transactions', fmtInt(s.parsed_transactions), `${fmtInt(s.declared_transactions)} declared · ${fmtInt(s.segwit_transactions)} segwit`, 'good'],
      ['coinbase samples', fmtInt(r.coinbase_samples.length), 'readable miner/script traces', r.coinbase_samples.length ? 'good' : 'warn'],
      ['OP_RETURN hints', fmtInt(r.op_return_samples.length), 'printable payload candidates', r.op_return_samples.length ? 'good' : 'warn'],
      ['internal links', fmtInt(s.internal_prev_hash_links), 'prev-hash links inside file', s.internal_prev_hash_links ? 'good' : 'warn'],
      ['date span', s.min_timestamp ? `${fmtDateUnix(s.min_timestamp).slice(0,10)} → ${fmtDateUnix(s.max_timestamp).slice(0,10)}` : '—', 'from block headers only', 'good'],
      ['total outputs', `${r.summary.total_output_btc_observed} BTC`, 'observed outputs, not balance/fees', 'warn']
    ];
    els.findings.innerHTML = cards.map(([label,value,small,kind]) => `<div class="finding-card ${kind}"><div class="label">${escapeHtml(label)}</div><div class="value">${escapeHtml(value)}</div><div class="small">${escapeHtml(small)}</div></div>`).join('');
  }



  function renderAnalystCockpit(r) {
    const c = r.analysis?.continuity || {};
    const out = r.analysis?.block_outliers || {};
    const leaders = r.analysis?.miner_leaderboard || [];
    const cleanPct = r.summary.parsed_blocks ? Number(((r.summary.valid_blocks / r.summary.parsed_blocks) * 100).toFixed(2)) : 0;
    renderKV(els.analystSummary, [
      ['readout', r.summary.bad_blocks ? 'corruption present' : r.summary.warning_blocks ? 'parsed with warnings' : 'clean local parse'],
      ['clean block ratio', `${cleanPct}%`],
      ['tx parse coverage', `${fmtInt(r.summary.parsed_transactions)} / ${fmtInt(r.summary.declared_transactions)}`],
      ['data type', 'public block data; local file evidence only'],
      ['best use', 'block-file inspection, pool archaeology, corruption triage']
    ]);
    renderKV(els.continuityScore, [
      ['score', `${c.continuity_score_pct ?? 0}%`], ['links', `${fmtInt(c.internal_links || 0)} / ${fmtInt(c.expected_links || 0)}`],
      ['break samples', fmtInt((c.sequential_breaks_sample || []).length)], ['backward time jumps', fmtInt(c.backward_time_jumps || 0)],
      ['avg spacing', c.average_spacing_seconds ? `${c.average_spacing_seconds}s` : '—']
    ]);
    const top = leaders.slice(0, 8).map(x => `${x.tag}: ${fmtInt(x.blocks)} blocks (${fmtDateUnix(x.first_time).slice(0,10)} → ${fmtDateUnix(x.last_time).slice(0,10)})`);
    renderList(els.minerLeaderboard, top.length ? top : ['No readable miner/pool tags extracted.']);
    const largest = (out.largest_blocks || [])[0];
    const txTop = (out.highest_tx_blocks || [])[0];
    const swTop = (out.highest_segwit_ratio_blocks || [])[0];
    renderKV(els.blockOutliers, [
      ['largest block', largest ? `#${largest.index} · ${fmtBytes(largest.size)} · ${fmtInt(largest.tx_count)} tx` : '—'],
      ['smallest block', out.smallest_blocks?.[0] ? `#${out.smallest_blocks[0].index} · ${fmtBytes(out.smallest_blocks[0].size)}` : '—'],
      ['highest tx block', txTop ? `#${txTop.index} · ${fmtInt(txTop.tx_count)} tx` : '—'],
      ['highest segwit ratio', swTop ? `#${swTop.index} · ${swTop.segwit_ratio}%` : '—'],
      ['warn/bad samples', fmtInt((out.warnings || []).length)]
    ]);
  }



  function renderDataExplosion(r) {
    if (!els.eraSummary) return;
    const era = r.analysis?.era_summary || {};
    renderKV(els.eraSummary, [
      ['era label', era.label || '—'],
      ['height range', era.min_height !== null && era.min_height !== undefined ? `${fmtInt(era.min_height)} → ${fmtInt(era.max_height)}` : '—'],
      ['time range', era.min_time ? `${fmtDateUnix(era.min_time)} → ${fmtDateUnix(era.max_time)}` : '—'],
      ['span', era.span_seconds ? `${fmtInt(Math.round(era.span_seconds / 60))} minutes` : '—']
    ]);
    const sigCounts = r.analysis?.signal_profile?.counts || {};
    renderKV(els.signalProfile, Object.keys(sigCounts).length ? Object.entries(sigCounts).sort((a,b)=>b[1]-a[1]).map(([k,v]) => [k, fmtInt(v)]) : [['signals', 'none detected']]);
    renderList(els.storyList, r.analysis?.story || ['No story generated.']);

    const ta = r.transaction_anatomy || {};
    renderKV(els.txAnatomy, [
      ['parsed transactions', fmtInt(r.summary.parsed_transactions)],
      ['total inputs', fmtInt(ta.total_inputs || 0)],
      ['total outputs', fmtInt(ta.total_outputs || 0)],
      ['avg inputs / tx', ta.average_inputs_per_tx ?? '—'],
      ['avg outputs / tx', ta.average_outputs_per_tx ?? '—'],
      ['coinbase tx', fmtInt(ta.coinbase_transactions || 0)]
    ]);
    renderKV(els.txVersionProfile, Object.entries(ta.tx_versions || {}).sort((a,b)=>Number(a[0])-Number(b[0])).map(([k,v]) => [`version ${k}`, fmtInt(v)]).concat(Object.keys(ta.tx_versions || {}).length ? [] : [['versions','not parsed']]));
    renderKV(els.locktimeProfile, [
      ['nonzero locktime tx', fmtInt(ta.nonzero_locktime_transactions || 0)],
      ['zero locktime tx', fmtInt(Math.max(0, (r.summary.parsed_transactions || 0) - (ta.nonzero_locktime_transactions || 0)))],
      ['note', 'locktime is parsed from transaction bytes; no mempool interpretation']
    ]);
    const sz = ta.tx_size_bytes || {};
    renderKV(els.txSizeProfile, [
      ['min tx size', sz.min ? fmtBytes(sz.min) : '—'], ['avg tx size', sz.average ? fmtBytes(sz.average) : '—'], ['max tx size', sz.max ? fmtBytes(sz.max) : '—'],
      ['density', r.summary.average_block_size && r.summary.parsed_transactions ? `${Number((r.summary.parsed_transactions / r.summary.parsed_blocks).toFixed(2))} tx/block avg` : '—']
    ]);

    const ov = r.output_value_profile || {};
    renderKV(els.valueDistribution, [
      ['total outputs', fmtInt(ov.total_outputs || 0)],
      ['zero-value outputs', fmtInt(ov.zero_outputs || 0)],
      ['dust outputs <546 sats', fmtInt(ov.dust_outputs_lt_546_sats || 0)],
      ['OP_RETURN outputs', fmtInt(ov.op_return_outputs || 0)],
      ['outputs ≥1 BTC', fmtInt(ov.high_value_outputs_gte_1_btc || 0)],
      ['bins', Object.entries(ov.value_bins || {}).map(([k,v]) => `${k}:${fmtInt(v)}`).join(' · ') || '—']
    ]);
    const hvRows = (ov.high_value_samples || []).slice(0, 80);
    els.highValueTable.innerHTML = hvRows.length ? `<thead><tr><th>block</th><th>tx</th><th>value</th><th>type</th><th>address/sample</th></tr></thead><tbody>${hvRows.map(x => `<tr><td>${x.blockIndex}</td><td>${x.txIndex}</td><td>${escapeHtml(x.value_btc)} BTC</td><td>${escapeHtml(x.type || '—')}</td><td>${escapeHtml(x.address || '—')}</td></tr>`).join('')}</tbody>` : `<tbody><tr><td>No ≥1 BTC output samples captured in parsed data.</td></tr></tbody>`;

    const ai = r.address_intelligence || {};
    renderKV(els.addressIntel, [
      ['sampled unique addresses', fmtInt(ai.sampled_unique_address_count || 0)],
      ['address-bearing outputs', Object.entries(ai.address_type_counts || {}).map(([k,v]) => `${k}:${fmtInt(v)}`).join(' · ') || 'none'],
      ['note', ai.note || '—']
    ]);
    renderList(els.addressSamples, (ai.sample_unique_addresses || []).slice(0, 80).map(a => a) || ['No address samples extracted.']);

    const ps = r.proof_summary || {};
    renderKV(els.proofProfile, [
      ['hash target checked', fmtInt(ps.hash_target_checked || 0)],
      ['hash target OK', fmtInt(ps.hash_target_ok || 0)],
      ['hash target bad', fmtInt(ps.hash_target_bad || 0)],
      ['merkle option', ps.merkle_option_enabled ? 'enabled' : 'disabled'],
      ['merkle checked', fmtInt(ps.merkle_checked || 0)],
      ['merkle valid', fmtInt(ps.merkle_valid || 0)],
      ['merkle bad', fmtInt(ps.merkle_bad || 0)]
    ]);
    const merkleRows = (r.blocks || []).filter(b => b.proof?.merkle_checked || b.proof?.merkle_valid === false).slice(0, 120);
    els.merkleTable.innerHTML = merkleRows.length ? `<thead><tr><th>block</th><th>hash target</th><th>merkle</th><th>computed</th><th>header root</th></tr></thead><tbody>${merkleRows.map(b => `<tr><td>${b.index}</td><td>${b.header?.hash_meets_target ? 'ok' : 'bad'}</td><td>${b.proof?.merkle_valid ? 'ok' : 'bad'}</td><td>${shortHash(b.proof?.merkle_computed)}</td><td>${shortHash(b.header?.merkleRoot)}</td></tr>`).join('')}</tbody>` : `<tbody><tr><td>Merkle proof table is empty. Enable heavy proof checks to verify merkle roots locally.</td></tr></tbody>`;

    renderKV(els.scriptPercentages, Object.entries(r.script_profile_percentages || {}).sort((a,b)=>b[1]-a[1]).map(([k,v]) => [k, `${v}%`]).concat(Object.keys(r.script_profile_percentages || {}).length ? [] : [['scripts','not parsed']]));
    renderKV(els.opReturnProtocols, Object.entries(r.analysis?.op_return_protocols || {}).sort((a,b)=>b[1]-a[1]).map(([k,v]) => [k, fmtInt(v)]).concat(Object.keys(r.analysis?.op_return_protocols || {}).length ? [] : [['OP_RETURN protocols','none detected']]));
  }

  function renderBlockMap(r) {
    const blocks = r.blocks || [];
    const size = r.file.size_bytes || 1;
    const rows = 4;
    els.blockMap.innerHTML = '';
    blocks.forEach((bl, i) => {
      const left = (bl.offset / size) * 100;
      const width = Math.max(((bl.record_size || bl.size || 1) / size) * 100, 0.25);
      const row = i % rows;
      const div = document.createElement('div');
      const severity = bl.status?.severity || 'ok';
      div.className = `block-segment ${severity === 'bad' ? 'bad' : severity === 'warn' ? 'warn' : 'ok'}`;
      div.style.left = `${left}%`;
      div.style.width = `${width}%`;
      div.style.top = `${14 + row * 34}px`;
      div.title = `block ${bl.index} offset ${bl.offset} size ${bl.size} ${severity}`;
      div.addEventListener('click', () => showBlock(bl.index));
      els.blockMap.appendChild(div);
    });
    if (!blocks.length && r.format_probe.xor_or_obfuscation_suspected) {
      const div = document.createElement('div');
      div.className = 'block-segment info';
      div.style.left = '1%'; div.style.width = '98%'; div.style.top = '58px';
      div.title = 'No visible magic bytes; XOR/obfuscation or non-blk file suspected.';
      els.blockMap.appendChild(div);
    }
    els.blockLegend.innerHTML = `<span><i style="background:var(--green)"></i>parsed</span><span><i style="background:var(--amber)"></i>warning</span><span><i style="background:var(--red)"></i>corrupt</span><span><i style="background:var(--violet)"></i>XOR/unknown</span>`;
  }

  function renderBlockTable(r) {
    const limit = Math.max(25, Math.min(2000, Number(els.displayLimit.value) || 500));
    const rows = (r.blocks || []).slice(0, limit);
    els.blockTableHint.textContent = r.blocks.length > limit ? `Showing first ${limit} of ${r.blocks.length} parsed records. Export report for full summary.` : `${r.blocks.length} parsed records.`;
    els.blockTable.innerHTML = `<thead><tr><th>#</th><th>status</th><th>offset</th><th>size</th><th>hash</th><th>time</th><th>tx</th><th>segwit</th><th>nonce</th></tr></thead><tbody>${rows.map(bl => {
      const sev = bl.status?.severity || 'ok';
      const badge = sev === 'bad' ? 'bad' : sev === 'warn' ? 'warn' : 'ok';
      return `<tr class="clickable" data-index="${bl.index}"><td>${bl.index}</td><td><span class="badge ${badge}">${escapeHtml(sev)}</span></td><td>${fmtInt(bl.offset)}</td><td>${fmtBytes(bl.size)}</td><td>${shortHash(bl.header?.hash)}</td><td>${fmtDateUnix(bl.header?.timestamp)}</td><td>${fmtInt(bl.tx_count ?? 0)}</td><td>${fmtInt(bl.segwit_tx ?? 0)}</td><td>${fmtInt(bl.header?.nonce)}</td></tr>`;
    }).join('')}</tbody>`;
    els.blockTable.querySelectorAll('tr[data-index]').forEach(row => row.addEventListener('click', () => showBlock(Number(row.dataset.index))));
  }

  function showBlock(index) {
    const bl = currentReport?.blocks?.find(b => b.index === index);
    if (!bl) return;
    els.selectedCard.hidden = false;
    renderKV(els.selectedHeader, [
      ['index', bl.index], ['offset', fmtInt(bl.offset)], ['block hash', bl.header?.hash || '—'], ['version', bl.header?.version ?? '—'],
      ['previous hash', bl.header?.prevHash || '—'], ['merkle root', bl.header?.merkleRoot || '—'], ['timestamp', fmtDateUnix(bl.header?.timestamp)],
      ['bits', bl.header?.bits ? `0x${bl.header.bits.toString(16).padStart(8,'0')}` : '—'], ['nonce', fmtInt(bl.header?.nonce)],
      ['hash meets target', bl.header?.hash_meets_target === true ? 'yes' : bl.header?.hash_meets_target === false ? 'NO' : '—'],
      ['difficulty estimate', bl.header?.difficulty_estimate ? fmtInt(Math.round(bl.header.difficulty_estimate)) : '—']
    ]);
    renderKV(els.selectedTxSummary, [
      ['declared tx count', fmtInt(bl.tx_count ?? 0)], ['parsed tx', fmtInt(bl.tx_parsed ?? 0)], ['segwit tx', fmtInt(bl.segwit_tx ?? 0)],
      ['output total', `${satsToBtc(BigInt(bl.total_output_satoshis || '0'))} BTC`], ['script types', Object.entries(bl.script_types || {}).map(([k,v]) => `${k}:${v}`).join(' · ') || '—'],
      ['sample txids', (bl.sample_txids || []).slice(0,3).map(shortHash).join(' · ') || '—']
    ]);
    renderKV(els.selectedCoinbase, [
      ['height hint', bl.coinbase?.height ?? '—'], ['script length', bl.coinbase?.scriptLen ?? '—'], ['ASCII', bl.coinbase?.ascii || '—'],
      ['printable runs', (bl.coinbase?.printable || []).join(' · ') || '—'], ['script hex', bl.coinbase?.scriptHex || '—']
    ]);
    renderKV(els.selectedIntegrity, [
      ['status', bl.status?.severity || '—'], ['notes', (bl.status?.notes || []).join(' · ') || 'none'], ['tx parse end', bl.tx_parse_end ? fmtInt(bl.tx_parse_end) : '—'],
      ['expected block end', fmtInt(bl.offset + 8 + bl.size)], ['record size', fmtBytes(bl.record_size)],
      ['merkle checked', bl.proof?.merkle_checked ? 'yes' : 'no'], ['merkle valid', bl.proof?.merkle_valid === true ? 'yes' : bl.proof?.merkle_valid === false ? 'NO' : (bl.proof?.note || '—')]
    ]);
    els.selectedCard.scrollIntoView({ behavior:'smooth', block:'start' });
  }

  function renderCoinbaseTable(r) {
    const rows = (r.coinbase_samples || []).slice(0, 160);
    els.coinbaseTable.innerHTML = `<thead><tr><th>block</th><th>time</th><th>height hint</th><th>ASCII</th><th>printable runs</th></tr></thead><tbody>${rows.map(c => `<tr><td>${c.blockIndex}</td><td>${fmtDateUnix(c.time)}</td><td>${c.height ?? '—'}</td><td>${escapeHtml(c.ascii || '—')}</td><td>${escapeHtml((c.printable || []).join(' · ') || '—')}</td></tr>`).join('')}</tbody>`;
  }



  function renderOpReturnTable(r) {
    const rows = (r.op_return_samples || []).slice(0, 160);
    if (!els.opReturnTable) return;
    els.opReturnTable.innerHTML = `<thead><tr><th>block</th><th>tx</th><th>length</th><th>ASCII</th><th>hex</th></tr></thead><tbody>${rows.map(o => `<tr><td>${o.blockIndex}</td><td>${o.txIndex ?? '—'}</td><td>${fmtInt(o.length || 0)}</td><td>${escapeHtml(o.ascii || '—')}</td><td>${escapeHtml(o.hex || '—')}</td></tr>`).join('')}</tbody>`;
    if (!rows.length) els.opReturnTable.innerHTML = `<tbody><tr><td>No OP_RETURN outputs detected in parsed data.</td></tr></tbody>`;
  }

  function renderUnknownScriptTable(r) {
    const rows = (r.unknown_script_samples || []).slice(0, 160);
    if (!els.unknownScriptTable) return;
    els.unknownScriptTable.innerHTML = `<thead><tr><th>block</th><th>tx</th><th>value</th><th>script len</th><th>ASCII</th><th>hex</th></tr></thead><tbody>${rows.map(u => `<tr><td>${u.blockIndex}</td><td>${u.txIndex ?? '—'}</td><td>${satsToBtc(BigInt(u.value_satoshis || '0'))} BTC</td><td>${fmtInt(u.script_len || 0)}</td><td>${escapeHtml(u.ascii || '—')}</td><td>${escapeHtml(u.script_hex || '—')}</td></tr>`).join('')}</tbody>`;
    if (!rows.length) els.unknownScriptTable.innerHTML = `<tbody><tr><td>No unknown script samples captured in parsed data.</td></tr></tbody>`;
  }

  function renderScriptProfile(r) {
    const profile = r.script_profile || {};
    const entries = Object.entries(profile).sort((a,b) => b[1]-a[1]);
    renderKV(els.scriptProfile, entries.length ? entries.map(([k,v]) => [k, fmtInt(v)]) : [['scripts', 'not parsed / none']]);
    renderKV(els.valueSummary, [
      ['observed output total', `${r.summary.total_output_btc_observed} BTC`],
      ['satoshis', r.summary.total_output_satoshis_observed],
      ['meaning', 'sum of outputs in parsed transactions, not wallet balance'],
      ['fee calculation', 'not available without prevout values / UTXO set']
    ]);
    const ops = (r.op_return_samples || []).filter(o => o.ascii || o.hex).slice(0, 40);
    renderList(els.opReturnList, ops.length ? ops.map(o => `block ${o.blockIndex}: ${o.ascii || o.hex}`) : ['No OP_RETURN payloads detected in parsed sample.']);
    renderKV(els.linkChecks, [
      ['internal prev-hash links', fmtInt(r.summary.internal_prev_hash_links)],
      ['parsed block hashes', fmtInt(r.summary.parsed_blocks)],
      ['note', 'checks whether a previous-block hash appears inside the same loaded file only'],
      ['chain tip verification', 'not available without node/API']
    ]);
  }

  function renderLimits(r) {
    renderKV(els.corruptionSignals, [
      ['bad blocks', fmtInt(r.summary.bad_blocks)], ['warning blocks', fmtInt(r.summary.warning_blocks)],
      ['XOR suspected', r.format_probe.xor_or_obfuscation_suspected ? 'yes' : 'no'],
      ['magic hits total', fmtInt(r.format_probe.magic_hits_total)], ['plausible records', fmtInt(r.format_probe.plausible_block_records)]
    ]);
    renderKV(els.headerStats, [
      ['first date', fmtDateUnix(r.summary.min_timestamp)], ['last date', fmtDateUnix(r.summary.max_timestamp)],
      ['min block size', fmtBytes(r.summary.min_block_size)], ['avg block size', fmtBytes(r.summary.average_block_size)], ['max block size', fmtBytes(r.summary.max_block_size)]
    ]);
    renderList(els.provesList, ['Local file contains parsable block-like records.', '80-byte headers produce deterministic local block hashes.', 'Transaction count and script summaries can be carved from the bytes.', 'Coinbase and OP_RETURN strings can be inspected locally.']);
    renderList(els.limitsList, r.limits);
  }

  function renderKV(el, rows) {
    el.innerHTML = rows.map(([k,v]) => `<div class="kv-row"><div class="kv-key">${escapeHtml(k)}</div><div class="kv-value">${escapeHtml(v ?? '—')}</div></div>`).join('');
  }
  function renderList(el, items) { el.innerHTML = items.map(x => `<li>${escapeHtml(x)}</li>`).join(''); }
  function shortHash(h) { return h ? `${h.slice(0,12)}…${h.slice(-10)}` : '—'; }
  function countBy(items) { return items.reduce((a,x) => (a[x]=(a[x]||0)+1, a), {}); }
  function sum(items) { return items.reduce((a,b) => a + (Number(b) || 0), 0); }
  function magicDensitySafe(h, len) { return len ? h / len : 0; }
  function nonzeroRatio(bytes) { if (!bytes.length) return 0; let n = 0; for (const x of bytes) if (x !== 0) n++; return n / bytes.length; }
  function satsToBtc(sats) {
    sats = BigInt(sats || 0n);
    const sign = sats < 0n ? '-' : '';
    if (sats < 0n) sats = -sats;
    const whole = sats / 100000000n;
    const frac = (sats % 100000000n).toString().padStart(8, '0').replace(/0+$/, '');
    return sign + whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? '.' + frac : '');
  }
  function tick() { return new Promise(resolve => setTimeout(resolve, 0)); }

  // Base58Check and Bech32/Bech32m address helpers for output scripts.
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  function base58Encode(bytes) {
    let x = 0n;
    for (const b of bytes) x = (x << 8n) + BigInt(b);
    let out = '';
    while (x > 0n) { const mod = x % 58n; out = B58[Number(mod)] + out; x /= 58n; }
    for (const b of bytes) { if (b === 0) out = '1' + out; else break; }
    return out || '1';
  }
  function base58check(version, payload) {
    const raw = new Uint8Array(1 + payload.length);
    raw[0] = version; raw.set(payload, 1);
    const checksum = sha256Sync(sha256Sync(raw)).slice(0, 4);
    return base58Encode(concatBytes([raw, checksum]));
  }

  // Compact synchronous SHA-256 used only for address checksums during script parsing.
  function sha256Sync(msg) {
    const K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const l = msg.length;
    const bitLenHi = Math.floor((l * 8) / 0x100000000);
    const bitLenLo = (l * 8) >>> 0;
    const withOne = l + 1;
    const padLen = (withOne % 64 <= 56) ? (56 - (withOne % 64)) : (120 - (withOne % 64));
    const data = new Uint8Array(withOne + padLen + 8);
    data.set(msg, 0); data[l] = 0x80;
    data[data.length-8] = (bitLenHi >>> 24) & 255; data[data.length-7] = (bitLenHi >>> 16) & 255;
    data[data.length-6] = (bitLenHi >>> 8) & 255; data[data.length-5] = bitLenHi & 255;
    data[data.length-4] = (bitLenLo >>> 24) & 255; data[data.length-3] = (bitLenLo >>> 16) & 255;
    data[data.length-2] = (bitLenLo >>> 8) & 255; data[data.length-1] = bitLenLo & 255;
    const w = new Uint32Array(64);
    const rotr = (x,n) => (x >>> n) | (x << (32-n));
    for (let off = 0; off < data.length; off += 64) {
      for (let i=0; i<16; i++) {
        const j = off + i*4;
        w[i] = ((data[j]<<24) | (data[j+1]<<16) | (data[j+2]<<8) | data[j+3]) >>> 0;
      }
      for (let i=16; i<64; i++) {
        const s0 = (rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3)) >>> 0;
        const s1 = (rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10)) >>> 0;
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let i=0; i<64; i++) {
        const S1 = (rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = (rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const temp2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d+temp1)>>>0; d=c; c=b; b=a; a=(temp1+temp2)>>>0;
      }
      h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    const out = new Uint8Array(32);
    [h0,h1,h2,h3,h4,h5,h6,h7].forEach((x,i) => { out[i*4]=(x>>>24)&255; out[i*4+1]=(x>>>16)&255; out[i*4+2]=(x>>>8)&255; out[i*4+3]=x&255; });
    return out;
  }

  const BECH32_ALPHABET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  function bech32Polymod(values) {
    const GEN = [0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i=0; i<5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  }
  function bech32HrpExpand(hrp) {
    const out = [];
    for (let i=0; i<hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
    out.push(0);
    for (let i=0; i<hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
    return out;
  }
  function convertBits(data, fromBits, toBits, pad=true) {
    let acc = 0, bits = 0;
    const ret = [];
    const maxv = (1 << toBits) - 1;
    for (const value of data) {
      if (value < 0 || (value >> fromBits) !== 0) return null;
      acc = (acc << fromBits) | value;
      bits += fromBits;
      while (bits >= toBits) { bits -= toBits; ret.push((acc >> bits) & maxv); }
    }
    if (pad) {
      if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
    } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) return null;
    return ret;
  }
  function bech32CreateChecksum(hrp, data, variant) {
    const constVal = variant === 'bech32m' ? 0x2bc830a3 : 1;
    const values = [...bech32HrpExpand(hrp), ...data, 0,0,0,0,0,0];
    const mod = bech32Polymod(values) ^ constVal;
    const ret = [];
    for (let p=0; p<6; p++) ret.push((mod >> (5 * (5-p))) & 31);
    return ret;
  }
  function bech32Encode(hrp, data, variant) {
    const combined = [...data, ...bech32CreateChecksum(hrp, data, variant)];
    return `${hrp}1${combined.map(v => BECH32_ALPHABET[v]).join('')}`;
  }
  function bech32Address(hrp, version, program, variant) {
    const five = convertBits(program, 8, 5, true);
    if (!five) return `${hrp}1v${version}:${hex(program)}`;
    return bech32Encode(hrp, [version, ...five], variant);
  }

  async function copySatsAddress() {
    const address = els.satsAddress?.textContent?.trim();
    if (!address) return;
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(address);
      else {
        const ta = document.createElement('textarea');
        ta.value = address;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      if (els.copySatsStatus) {
        els.copySatsStatus.textContent = 'Copied. Sats only — no recovery, support queue, or guarantees.';
        els.copySatsStatus.className = 'copy-status ok';
      }
    } catch (err) {
      if (els.copySatsStatus) {
        els.copySatsStatus.textContent = 'Copy failed. Select and copy the Lightning address manually.';
        els.copySatsStatus.className = 'copy-status warn';
      }
    }
  }

  function downloadReport() {
    if (!currentReport) return;
    const safe = JSON.stringify(currentReport, null, 2);
    const blob = new Blob([safe], { type:'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    const base = (selectedFile?.name || 'blkdat').replace(/[^a-z0-9_.-]+/gi, '_');
    a.download = `${base}.blockrat_report.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  els.choose.addEventListener('click', () => { els.file.value = ''; els.file.click(); });
  els.file.addEventListener('change', () => { if (els.file.files?.[0]) analyzeFile(els.file.files[0]); });
  els.analyze.addEventListener('click', runAnalysis);
  els.download.addEventListener('click', downloadReport);
  if (els.copySats) els.copySats.addEventListener('click', copySatsAddress);
  els.closeBlock.addEventListener('click', () => { els.selectedCard.hidden = true; });
  ['dragenter','dragover'].forEach(ev => els.drop.addEventListener(ev, e => { e.preventDefault(); els.drop.classList.add('dragging'); }));
  ['dragleave','drop'].forEach(ev => els.drop.addEventListener(ev, e => { e.preventDefault(); els.drop.classList.remove('dragging'); }));
  els.drop.addEventListener('drop', e => { const f = e.dataTransfer?.files?.[0]; if (f) analyzeFile(f); });
})();
