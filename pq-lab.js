/* Mastercoin Post-Quantum Lab (PQSB-SegWit Gate 2 & WOTS+-SHA256)
 * Zero external dependencies, strict CSP safe:
 * - Zero network calls, zero eval/Function, zero unsafe HTML injection sinks.
 * - Zero DOM element inline style mutations (all visuals drawn on <canvas> or CSS classes).
 * - Exports pure math & WebCrypto WOTS+-SHA256 primitives on globalThis.MastercoinPqLab
 *   and module.exports for Node 22 tests.
 */
(function (root) {
  "use strict";

  /* ---------------- Constants: PQSB-SegWit Gate 2 ---------------- */

  var SECP256K1_Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  var PQSB_N = 105;
  var PQSB_H = 8;
  var PQSB_C = 3;
  var PQSB_HASH160_BITS = 160;
  var PQSB_P_VAL = 0.4351;
  var PQSB_F_MU1 = 0.5722;
  var PQSB_P_TOT_MU1 = 0.2490;
  var PQSB_P_TOT_MU2 = 0.3719;
  var PQSB_HASHES_PER_BLOCK_LOG2 = 79.04;
  var PQSB_SUBSIDY_BTC = 3.125;
  var BLOCK_INTERVAL_SECS = 600;
  var SECONDS_PER_YEAR = 365.25 * 86400;
  var UNIVERSE_AGE_YEARS = 13.8e9;

  var PQSB_PUBLISHED_TRIALS = {
    80: 28.73,
    88: 36.73,
    95: 44.15,
    96: 44.73
  };

  var PQSB_POLICY = {
    witnessScriptLen: 2526,
    witnessScriptCap: 3600,
    witnessScriptOps: 201,
    witnessScriptOpsCap: 201,
    witnessItems: 44,
    witnessItemsCap: 100,
    maxWitnessItemBytes: 72,
    maxWitnessItemCap: 80,
    nativeP2wshVb: 1139,
    p2shWrapperDeltaVb: 35,
    omniOpReturnTypicalVb: 43,
    prototypeTotalVb: 1217,
    sampleFeeRateSatVb: 2.3,
    sampleFeeSat: Math.round(1217 * 2.3)
  };

  var PQSB_PROFILES = {
    bits80: { id: "bits80", label: "bits80", publishedBits: 80, publishedMu: 1, shift: 12, log2P: -10, publishedTrials: 28.73 },
    bits88: { id: "bits88", label: "bits88", publishedBits: 88, publishedMu: 1, shift: 13, log2P: -11, publishedTrials: 36.73 },
    bits95: { id: "bits95", label: "bits95", publishedBits: 95, publishedMu: 2, shift: 14, log2P: -12, publishedTrials: 44.15 },
    bits96: { id: "bits96", label: "bits96", publishedBits: 96, publishedMu: 1, shift: 14, log2P: -12, publishedTrials: 44.73 }
  };

  /* ---------------- Constants: WOTS+-SHA256 & MCQR v1 ---------------- */

  var WOTS_W = 16;
  var WOTS_N = 32;
  var WOTS_LEN1 = 64;
  var WOTS_LEN2 = 3;
  var WOTS_LEN = WOTS_LEN1 + WOTS_LEN2; // 67
  var WOTS_SIG_BYTES = WOTS_LEN * WOTS_N; // 2144
  var MCQR_ANYDATA_LEN = 38;

  var DOMAIN_WOTS_SK = "Mastercoin:WOTS+:SecretKey:v1";
  var DOMAIN_WOTS_CHAIN = "Mastercoin:WOTS+:Chain:v1";
  var DOMAIN_WOTS_PK = "Mastercoin:WOTS+:PublicKey:v1";

  var WOTS_PRESET_MESSAGES = [
    "Claim MCQR v1 recovery on Bitcoin #982651",
    "Authorize vault rotation to backup root",
    "Signet smsc1 rehearsal leaf check #751"
  ];

  var TEXT_ENCODER = new TextEncoder();
  var DOMAIN_WOTS_SK_BYTES = TEXT_ENCODER.encode(DOMAIN_WOTS_SK);
  var DOMAIN_WOTS_CHAIN_BYTES = TEXT_ENCODER.encode(DOMAIN_WOTS_CHAIN);
  var DOMAIN_WOTS_PK_BYTES = TEXT_ENCODER.encode(DOMAIN_WOTS_PK);

  /* ---------------- Pure Math: PQSB-SegWit Gate 2 ---------------- */

  function log2BigInt(val) {
    var bin = val.toString(2);
    var len = bin.length;
    if (len <= 53) {
      return Math.log2(Number(val));
    }
    var top = parseInt(bin.slice(0, 53), 2);
    return Math.log2(top) + (len - 53);
  }

  var LOG2_SECP256K1_Q = log2BigInt(SECP256K1_Q);

  function fallingLog2(n, h) {
    var sum = 0;
    for (var i = 0; i < h; i++) {
      sum += Math.log2(n - i);
    }
    return sum;
  }

  function factorialLog2(h) {
    var sum = 0;
    for (var i = 2; i <= h; i++) {
      sum += Math.log2(i);
    }
    return sum;
  }

  function computeAtRestBits(n) {
    var count = n === undefined ? PQSB_N : n;
    return PQSB_HASH160_BITS - Math.log2(count);
  }

  function computeGate2Profile(profileId, options) {
    var key = profileId && PQSB_PROFILES[profileId] ? profileId : "bits80";
    var base = PQSB_PROFILES[key];
    var mu = options && (options.mu === 1 || options.mu === 2) ? options.mu : base.publishedMu;
    var pTot = mu === 2 ? PQSB_P_TOT_MU2 : PQSB_P_TOT_MU1;
    var log2P = base.log2P;
    var effectiveBits = -(PQSB_H * log2P + Math.log2(mu));
    var log2Falling = fallingLog2(PQSB_N, PQSB_H);
    var log2Comb = log2Falling - factorialLog2(PQSB_H);
    var unpinnedLossBits = factorialLog2(PQSB_H);
    var log2L = LOG2_SECP256K1_Q + log2P - 2.0;
    var log2ExpectedOwnerTrials = -(log2Falling + PQSB_H * log2P + Math.log2(pTot));
    var selectionFactorBits = log2Falling + Math.log2(pTot) - Math.log2(mu);
    var atRestBits = computeAtRestBits(PQSB_N);
    var matchesPublished = mu === base.publishedMu;
    var publishedTrials = matchesPublished ? base.publishedTrials : null;
    var trialResidual = publishedTrials === null ? null : log2ExpectedOwnerTrials - publishedTrials;

    return {
      profileId: base.id,
      label: base.label,
      publishedBits: base.publishedBits,
      publishedMu: base.publishedMu,
      mu: mu,
      shift: base.shift,
      pTot: pTot,
      log2P: log2P,
      log2L: log2L,
      log2Falling: log2Falling,
      log2Comb: log2Comb,
      effectiveBits: effectiveBits,
      atRestBits: atRestBits,
      groverAtRestBits: atRestBits / 2,
      groverInFlightBits: effectiveBits / 2,
      unpinnedLossBits: unpinnedLossBits,
      unpinnedEffectiveBits: effectiveBits - unpinnedLossBits,
      log2ExpectedOwnerTrials: log2ExpectedOwnerTrials,
      selectionFactorBits: selectionFactorBits,
      matchesPublished: matchesPublished,
      publishedTrials: publishedTrials,
      trialResidual: trialResidual,
      miningBlocks: Math.pow(2, effectiveBits + 1 - PQSB_HASHES_PER_BLOCK_LOG2),
      miningSubsidyBtc: Math.pow(2, effectiveBits + 1 - PQSB_HASHES_PER_BLOCK_LOG2) * PQSB_SUBSIDY_BTC
    };
  }

  function computeAttackMetrics(effectiveBits, hashrateHs) {
    var safeRate = Math.max(1, Number(hashrateHs) || 1e15);
    var log2Hashes = effectiveBits + 1; // conservative: 2 double-SHA256 header hashes per trial
    var log2Seconds = log2Hashes - Math.log2(safeRate);
    var expectedSeconds = Math.pow(2, log2Seconds);
    var lambda = BLOCK_INTERVAL_SECS / expectedSeconds;
    var probOneBlock;
    if (!Number.isFinite(lambda) || lambda > 700) {
      probOneBlock = 1;
    } else if (lambda > 1e-4) {
      probOneBlock = 1 - Math.exp(-lambda);
    } else {
      probOneBlock = lambda;
    }
    var miningBlocks = Math.pow(2, log2Hashes - PQSB_HASHES_PER_BLOCK_LOG2);
    var subsidyBtc = miningBlocks * PQSB_SUBSIDY_BTC;
    var log2AttackerBlockWork = Math.log2(safeRate * BLOCK_INTERVAL_SECS);
    return {
      hashrateHs: safeRate,
      log2Hashes: log2Hashes,
      log2Seconds: log2Seconds,
      expectedSeconds: expectedSeconds,
      probOneBlock: probOneBlock,
      miningBlocks: miningBlocks,
      subsidyBtc: subsidyBtc,
      log2AttackerBlockWork: log2AttackerBlockWork
    };
  }

  function formatHashrate(hs) {
    if (hs >= 1e18) return (hs / 1e18).toFixed(2) + " EH/s";
    if (hs >= 1e15) return (hs / 1e15).toFixed(2) + " PH/s";
    if (hs >= 1e12) return (hs / 1e12).toFixed(2) + " TH/s";
    if (hs >= 1e9) return (hs / 1e9).toFixed(0) + " GH/s";
    return hs.toExponential(2) + " H/s";
  }

  function formatDuration(seconds) {
    if (!Number.isFinite(seconds) || seconds > UNIVERSE_AGE_YEARS * SECONDS_PER_YEAR * 1e6) {
      return "10^" + Math.log10(seconds / SECONDS_PER_YEAR).toFixed(1) + " yr";
    }
    if (seconds < 1) return (seconds * 1000).toFixed(1) + " ms";
    if (seconds < 60) return seconds.toFixed(1) + " s";
    if (seconds < 3600) return (seconds / 60).toFixed(1) + " min";
    if (seconds < 86400) return (seconds / 3600).toFixed(1) + " hr";
    var years = seconds / SECONDS_PER_YEAR;
    if (years < 1) return (seconds / 86400).toFixed(1) + " days";
    if (years < 1e3) return years.toFixed(1) + " yr";
    if (years < 1e6) return (years / 1e3).toFixed(1) + "k yr";
    if (years < 1e9) return (years / 1e6).toFixed(1) + "M yr";
    var uni = years / UNIVERSE_AGE_YEARS;
    if (uni < 1e4) return uni.toFixed(1) + "× universe age";
    return "10^" + Math.log10(years).toFixed(1) + " yr";
  }

  function formatSciProb(p) {
    if (p >= 0.9999) return "~100% (trivial in 1 block)";
    if (p >= 0.01) return (p * 100).toFixed(2) + "%";
    if (p <= 0) return "< 10^-300";
    var exp = Math.floor(Math.log10(p));
    var mant = p / Math.pow(10, exp);
    return mant.toFixed(2) + " × 10^" + exp;
  }

  function formatCount(n) {
    if (n >= 1e9) return (n / 1e9).toFixed(2) + "B";
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1000) return Math.round(n).toLocaleString("en-US");
    if (n >= 10) return n.toFixed(1);
    return n.toFixed(2);
  }

  /* ---------------- Byte, Hex & WebCrypto SHA-256 ---------------- */

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = (bytes[i] & 0xff).toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  function hexToBytes(hex) {
    var clean = String(hex || "").replace(/\s+/g, "").toLowerCase();
    if (clean.length === 0) return new Uint8Array(0);
    if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
      throw new Error("Invalid hex string");
    }
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function utf8ToBytes(str) {
    return TEXT_ENCODER.encode(String(str));
  }

  function u32ToBeBytes(v) {
    var u = v >>> 0;
    return new Uint8Array([(u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff]);
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  function ctEq32(a, b) {
    if (!a || !b || a.length !== 32 || b.length !== 32) return false;
    var diff = 0;
    for (var i = 0; i < 32; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  function isAllZero(bytes) {
    var acc = 0;
    for (var i = 0; i < bytes.length; i++) {
      acc |= bytes[i];
    }
    return acc === 0;
  }

  function getSubtleCrypto() {
    var c = typeof globalThis !== "undefined" ? globalThis.crypto : undefined;
    if (!c || !c.subtle || typeof c.subtle.digest !== "function") {
      throw new Error("WebCrypto subtle.digest('SHA-256') is required.");
    }
    return c.subtle;
  }

  async function sha256(bytes) {
    var subtle = getSubtleCrypto();
    var view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    var ab = await subtle.digest("SHA-256", view);
    return new Uint8Array(ab);
  }

  async function hmacSha256(key, data) {
    var kBytes = key instanceof Uint8Array ? key : new Uint8Array(key);
    var dBytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    var kBlock = new Uint8Array(64);
    if (kBytes.length > 64) {
      var hk = await sha256(kBytes);
      kBlock.set(hk, 0);
    } else {
      kBlock.set(kBytes, 0);
    }
    var iPad = new Uint8Array(64 + dBytes.length);
    var oPad = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) {
      iPad[i] = kBlock[i] ^ 0x36;
      oPad[i] = kBlock[i] ^ 0x5c;
    }
    iPad.set(dBytes, 64);
    var inner = await sha256(iPad);
    oPad.set(inner, 64);
    return sha256(oPad);
  }

  /* ---------------- WOTS+-SHA256 (parity with pq_hash.rs) ---------------- */

  function wotsBase16WithChecksum(msgHash) {
    if (!msgHash || msgHash.length !== WOTS_N) {
      throw new Error("msgHash must be exactly 32 bytes");
    }
    var digits = new Uint8Array(WOTS_LEN);
    var csum = 0;
    for (var i = 0; i < 32; i++) {
      var b = msgHash[i];
      var hi = (b >>> 4) & 0x0f;
      var lo = b & 0x0f;
      digits[2 * i] = hi;
      digits[2 * i + 1] = lo;
      csum += (WOTS_W - 1) - hi;
      csum += (WOTS_W - 1) - lo;
    }
    digits[WOTS_LEN1] = (csum >>> 8) & 0x0f;
    digits[WOTS_LEN1 + 1] = (csum >>> 4) & 0x0f;
    digits[WOTS_LEN1 + 2] = csum & 0x0f;
    return digits;
  }

  function digitsChecksum(digits) {
    return (digits[WOTS_LEN1] << 8) | (digits[WOTS_LEN1 + 1] << 4) | digits[WOTS_LEN1 + 2];
  }

  function msgDigitsToBytes(digits) {
    var out = new Uint8Array(32);
    for (var i = 0; i < 32; i++) {
      out[i] = ((digits[2 * i] & 0x0f) << 4) | (digits[2 * i + 1] & 0x0f);
    }
    return out;
  }

  async function deriveWotsChainSk(skSeed, pubSeed, leafIndex, chainIndex) {
    var buf = new Uint8Array(DOMAIN_WOTS_SK_BYTES.length + 32 + 4 + 1);
    var off = 0;
    buf.set(DOMAIN_WOTS_SK_BYTES, off);
    off += DOMAIN_WOTS_SK_BYTES.length;
    buf.set(pubSeed, off);
    off += 32;
    buf.set(u32ToBeBytes(leafIndex), off);
    off += 4;
    buf[off] = chainIndex & 0xff;
    var addrDigest = await sha256(buf);
    return hmacSha256(skSeed, addrDigest);
  }

  async function wotsChain(start, startStep, steps, pubSeed, leafIndex, chainIndex) {
    var cur = new Uint8Array(start);
    if (steps <= 0) return cur;

    var dLen = DOMAIN_WOTS_CHAIN_BYTES.length;
    var maskBuf = new Uint8Array(dLen + 1 + 32 + 4 + 2);
    var stepBuf = new Uint8Array(dLen + 1 + 32 + 4 + 2 + 32);
    var leafBe = u32ToBeBytes(leafIndex);

    maskBuf.set(DOMAIN_WOTS_CHAIN_BYTES, 0);
    maskBuf[dLen] = 0x00;
    maskBuf.set(pubSeed, dLen + 1);
    maskBuf.set(leafBe, dLen + 33);
    maskBuf[dLen + 37] = chainIndex & 0xff;

    stepBuf.set(DOMAIN_WOTS_CHAIN_BYTES, 0);
    stepBuf[dLen] = 0x01;
    stepBuf.set(pubSeed, dLen + 1);
    stepBuf.set(leafBe, dLen + 33);
    stepBuf[dLen + 37] = chainIndex & 0xff;

    var stepOffset = dLen + 39;
    for (var s = startStep; s < startStep + steps; s++) {
      maskBuf[dLen + 38] = s & 0xff;
      var bitmask = await sha256(maskBuf);
      stepBuf[dLen + 38] = s & 0xff;
      for (var j = 0; j < 32; j++) {
        stepBuf[stepOffset + j] = cur[j] ^ bitmask[j];
      }
      cur = await sha256(stepBuf);
    }
    return cur;
  }

  async function compressWotsPkEnds(pubSeed, leafIndex, ends) {
    var dLen = DOMAIN_WOTS_PK_BYTES.length;
    var buf = new Uint8Array(dLen + 32 + 4 + WOTS_SIG_BYTES);
    buf.set(DOMAIN_WOTS_PK_BYTES, 0);
    buf.set(pubSeed, dLen);
    buf.set(u32ToBeBytes(leafIndex), dLen + 32);
    var off = dLen + 36;
    for (var i = 0; i < WOTS_LEN; i++) {
      buf.set(ends[i], off);
      off += 32;
    }
    return sha256(buf);
  }

  function flattenChains(chains) {
    var out = new Uint8Array(WOTS_SIG_BYTES);
    for (var i = 0; i < WOTS_LEN; i++) {
      out.set(chains[i], i * 32);
    }
    return out;
  }

  async function wotsKeygen(skSeed, pubSeed, leafIndex) {
    var idx = leafIndex === undefined ? 0 : (leafIndex >>> 0);
    var sk = skSeed ? new Uint8Array(skSeed) : new Uint8Array(32);
    var ps = pubSeed ? new Uint8Array(pubSeed) : new Uint8Array(32);
    if (sk.length !== 32 || ps.length !== 32) {
      throw new Error("skSeed and pubSeed must each be 32 bytes");
    }
    if (isAllZero(sk)) {
      throw new Error("WOTS+ sk_seed must not be all-zero");
    }
    var ends = new Array(WOTS_LEN);
    for (var i = 0; i < WOTS_LEN; i++) {
      var skI = await deriveWotsChainSk(sk, ps, idx, i);
      ends[i] = await wotsChain(skI, 0, WOTS_W - 1, ps, idx, i);
    }
    var pkDigest = await compressWotsPkEnds(ps, idx, ends);
    return {
      skSeed: sk,
      pubSeed: ps,
      leafIndex: idx,
      pkDigest: pkDigest,
      pkEnds: ends
    };
  }

  async function wotsSign(skSeed, pubSeed, leafIndex, msgHash) {
    var idx = leafIndex >>> 0;
    var digits = wotsBase16WithChecksum(msgHash);
    var chains = new Array(WOTS_LEN);
    for (var i = 0; i < WOTS_LEN; i++) {
      var skI = await deriveWotsChainSk(skSeed, pubSeed, idx, i);
      chains[i] = await wotsChain(skI, 0, digits[i], pubSeed, idx, i);
    }
    return {
      digits: digits,
      checksum: digitsChecksum(digits),
      chains: chains,
      sigBytes: flattenChains(chains)
    };
  }

  async function wotsRecoverPkDigest(pubSeed, leafIndex, msgHash, chains) {
    if (!chains || chains.length !== WOTS_LEN) {
      throw new Error("WOTS+ signature must contain 67 chains");
    }
    var idx = leafIndex >>> 0;
    var digits = wotsBase16WithChecksum(msgHash);
    var ends = new Array(WOTS_LEN);
    for (var i = 0; i < WOTS_LEN; i++) {
      var rem = (WOTS_W - 1) - digits[i];
      ends[i] = await wotsChain(chains[i], digits[i], rem, pubSeed, idx, i);
    }
    var pkDigest = await compressWotsPkEnds(pubSeed, idx, ends);
    return {
      digits: digits,
      checksum: digitsChecksum(digits),
      pkDigest: pkDigest,
      ends: ends
    };
  }

  async function wotsVerify(pubKey, msgHash, chains, expectedEnds) {
    var rec = await wotsRecoverPkDigest(pubKey.pubSeed, pubKey.leafIndex, msgHash, chains);
    var ok = ctEq32(rec.pkDigest, pubKey.pkDigest);
    var mismatchedChains = [];
    if (expectedEnds && expectedEnds.length === WOTS_LEN) {
      for (var i = 0; i < WOTS_LEN; i++) {
        if (!ctEq32(rec.ends[i], expectedEnds[i])) {
          mismatchedChains.push(i);
        }
      }
    }
    return {
      ok: ok,
      recoveredPkDigest: rec.pkDigest,
      digits: rec.digits,
      checksum: rec.checksum,
      ends: rec.ends,
      mismatchedChains: mismatchedChains
    };
  }

  function tamperOneBit(msgHash, chains, mode, targetIndex) {
    if (mode === "msg") {
      var byteIdx = targetIndex === undefined ? 0 : (targetIndex % 32);
      var outHash = new Uint8Array(msgHash);
      outHash[byteIdx] ^= 0x01;
      return {
        mode: "msg",
        targetByte: byteIdx,
        targetChain: byteIdx * 2 + 1,
        msgHash: outHash,
        chains: chains.map(function (c) { return new Uint8Array(c); })
      };
    }
    var chainIdx = targetIndex === undefined ? 10 : (targetIndex % WOTS_LEN);
    var outChains = chains.map(function (c) { return new Uint8Array(c); });
    outChains[chainIdx][0] ^= 0x01;
    return {
      mode: "sig",
      targetChain: chainIdx,
      msgHash: new Uint8Array(msgHash),
      chains: outChains
    };
  }

  function pickForgedTargetDigits(minD, d1, d2) {
    var sumMin = 0;
    for (var i = 0; i < WOTS_LEN1; i++) {
      sumMin += (WOTS_W - 1) - minD[i];
    }
    var c2Min = minD[WOTS_LEN1];
    var c1Min = minD[WOTS_LEN1 + 1];
    var c0Min = minD[WOTS_LEN1 + 2];

    function buildForChecksum(targetCsum) {
      var delta = sumMin - targetCsum;
      var candidate = new Uint8Array(WOTS_LEN1);
      for (var k = 0; k < WOTS_LEN1; k++) {
        candidate[k] = minD[k];
      }
      var rem = delta;
      for (var p = 0; p < WOTS_LEN1 && rem > 0; p++) {
        var room = (WOTS_W - 1) - candidate[p];
        if (room > 0) {
          var add = room < rem ? room : rem;
          candidate[p] += add;
          rem -= add;
        }
      }
      if (rem !== 0) return null;

      function sameAs(a, b) {
        for (var q = 0; q < WOTS_LEN1; q++) {
          if (a[q] !== b[q]) return false;
        }
        return true;
      }

      if (!sameAs(candidate, d1) && !sameAs(candidate, d2)) {
        return candidate;
      }

      // Shift +1 / -1 between two distinct message nibbles while keeping checksum invariant.
      for (var up = 0; up < WOTS_LEN1; up++) {
        if (candidate[up] >= WOTS_W - 1) continue;
        for (var dn = 0; dn < WOTS_LEN1; dn++) {
          if (dn === up || candidate[dn] <= minD[dn]) continue;
          candidate[up] += 1;
          candidate[dn] -= 1;
          if (!sameAs(candidate, d1) && !sameAs(candidate, d2)) {
            return candidate;
          }
          candidate[up] -= 1;
          candidate[dn] += 1;
        }
      }
      return null;
    }

    for (var t = sumMin; t >= 0; t--) {
      var c2 = (t >>> 8) & 0x0f;
      var c1 = (t >>> 4) & 0x0f;
      var c0 = t & 0x0f;
      if (c2 >= c2Min && c1 >= c1Min && c0 >= c0Min) {
        var built = buildForChecksum(t);
        if (built) return built;
      }
    }
    return null;
  }

  /* Pure forgery from ONLY (pubSeed, leafIndex, msgHash1, sig1Chains, msgHash2, sig2Chains).
   * Notice skSeed is intentionally NOT a parameter. */
  async function forgeFromTwoSignatures(pubSeed, leafIndex, msgHash1, sig1Chains, msgHash2, sig2Chains) {
    if (bytesEqual(msgHash1, msgHash2)) {
      return {
        ok: false,
        error: "Messages 1 and 2 have identical SHA-256 digests; enter two distinct messages to trigger leaf reuse."
      };
    }
    var idx = leafIndex >>> 0;
    var d1 = wotsBase16WithChecksum(msgHash1);
    var d2 = wotsBase16WithChecksum(msgHash2);
    var minD = new Uint8Array(WOTS_LEN);
    var baseSource = new Uint8Array(WOTS_LEN);
    var improvedBySecond = [];
    var improvedByFirst = [];
    var zeroExposed = [];
    var log2MsgProb = 0;
    var minSum = 0;

    for (var i = 0; i < WOTS_LEN; i++) {
      minSum += Math.min(d1[i], d2[i]);
      if (d2[i] < d1[i]) {
        minD[i] = d2[i];
        baseSource[i] = 2;
        improvedBySecond.push(i);
      } else if (d1[i] < d2[i]) {
        minD[i] = d1[i];
        baseSource[i] = 1;
        improvedByFirst.push(i);
      } else {
        minD[i] = d1[i];
        baseSource[i] = 0;
      }
      if (minD[i] === 0) {
        zeroExposed.push(i);
      }
      if (i < WOTS_LEN1) {
        log2MsgProb += Math.log2((WOTS_W - minD[i]) / WOTS_W);
      }
    }

    var forgedMsgDigits = pickForgedTargetDigits(minD, d1, d2);
    if (!forgedMsgDigits) {
      return {
        ok: false,
        error: "Could not synthesize a distinct forged target vector from these two signatures."
      };
    }

    var forgedDigest = msgDigitsToBytes(forgedMsgDigits);
    var d3 = wotsBase16WithChecksum(forgedDigest);

    // Strictly forward-hash from leaked signature nodes — zero secret-key access.
    var forgedChains = new Array(WOTS_LEN);
    for (var c = 0; c < WOTS_LEN; c++) {
      var stepDelta = d3[c] - minD[c];
      if (stepDelta < 0) {
        throw new Error("Internal invariant violated at chain " + c);
      }
      var baseNode = baseSource[c] === 2 ? sig2Chains[c] : sig1Chains[c];
      forgedChains[c] = await wotsChain(baseNode, minD[c], stepDelta, pubSeed, idx, c);
    }

    return {
      ok: true,
      forgedDigest: forgedDigest,
      forgedChains: forgedChains,
      forgedSigBytes: flattenChains(forgedChains),
      digits1: d1,
      digits2: d2,
      minDigits: minD,
      digits3: d3,
      csum1: digitsChecksum(d1),
      csum2: digitsChecksum(d2),
      csum3: digitsChecksum(d3),
      baseSource: baseSource,
      improvedBySecond: improvedBySecond,
      improvedByFirst: improvedByFirst,
      differingChains: improvedBySecond.length + improvedByFirst.length,
      zeroExposedChains: zeroExposed,
      avgMinDepth: minSum / WOTS_LEN,
      approxLog2RandomMsgCost: -log2MsgProb
    };
  }

  /* ---------------- Browser Theme & Canvas Helpers ---------------- */

  function readCanvasPalette() {
    var rootEl = document.documentElement;
    var cs = getComputedStyle(rootEl);
    function tok(name, fallback) {
      var v = cs.getPropertyValue(name);
      return v && v.trim() ? v.trim() : fallback;
    }
    return {
      bg: tok("--pq-canvas-bg", "#f8fafc"),
      ink: tok("--ink", "#0b1926"),
      muted: tok("--muted", "#4b6174"),
      line: tok("--line", "#d6e1ea"),
      brand: tok("--brand", "#005b99"),
      brand2: tok("--brand-2", "#0a78c4"),
      copper: tok("--copper", "#0066ac"),
      ok: tok("--ok", "#127051"),
      warn: tok("--pq-warn", "#b45309"),
      err: tok("--pq-err", "#b91c1c"),
      secret: tok("--pq-secret", "#005b99"),
      verify: tok("--pq-verify", "#0f766e"),
      sig1: tok("--pq-sig1", "#1d4ed8"),
      sig2: tok("--pq-sig2", "#b45309"),
      min: tok("--pq-min", "#dc2626"),
      forged: tok("--pq-forged", "#7c3aed"),
      grid: tok("--pq-grid", "rgba(15, 23, 42, 0.12)"),
      track: tok("--pq-bar-track", "rgba(15, 23, 42, 0.08)")
    };
  }

  function prepCanvas(canvas, cssHeight) {
    var rect = canvas.getBoundingClientRect();
    var width = Math.max(280, Math.floor(rect.width || canvas.clientWidth || 640));
    var height = Math.max(200, Math.floor(rect.height || cssHeight || 320));
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
    }
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx: ctx, width: width, height: height };
  }

  function roundRectPath(ctx, x, y, w, h, r) {
    var rad = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.lineTo(x + w - rad, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
    ctx.lineTo(x + w, y + h - rad);
    ctx.quadraticCurveTo(x + w, y + h, x + w - rad, y + h);
    ctx.lineTo(x + rad, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - rad);
    ctx.lineTo(x, y + rad);
    ctx.quadraticCurveTo(x, y, x + rad, y);
    ctx.closePath();
  }

  function drawPqsbPolicyCanvas(canvas, profile, attack) {
    if (!canvas) return;
    var p = prepCanvas(canvas, 410);
    var ctx = p.ctx;
    var w = p.width;
    var h = p.height;
    var pal = readCanvasPalette();
    var narrow = w < 520;
    var padX = narrow ? 14 : 22;
    var mono = '"JetBrains Mono", ui-monospace, Menlo, monospace';
    var sans = '"Inter", -apple-system, BlinkMacSystemFont, sans-serif';

    ctx.fillStyle = pal.bg;
    ctx.fillRect(0, 0, w, h);

    // Section 1: Bitcoin Core P2WSH policy bars
    var sec1Top = 22;
    ctx.fillStyle = pal.ink;
    ctx.font = "700 " + (narrow ? "11.5px " : "12.5px ") + sans;
    ctx.textAlign = "left";
    ctx.fillText("A. Bitcoin Core Standard P2WSH Relay Policy Budgets", padX, sec1Top);

    var policyBars = [
      {
        label: narrow ? "Script Ops" : "Non-push script ops",
        val: PQSB_POLICY.witnessScriptOps,
        cap: PQSB_POLICY.witnessScriptOpsCap,
        unit: "ops",
        note: "AT CAP",
        color: pal.warn
      },
      {
        label: narrow ? "Script Bytes" : "Witness script bytes",
        val: PQSB_POLICY.witnessScriptLen,
        cap: PQSB_POLICY.witnessScriptCap,
        unit: "B",
        note: "70.2%",
        color: pal.brand2
      },
      {
        label: narrow ? "Max Item" : "Largest witness item",
        val: PQSB_POLICY.maxWitnessItemBytes,
        cap: PQSB_POLICY.maxWitnessItemCap,
        unit: "B",
        note: "90.0%",
        color: pal.verify
      },
      {
        label: narrow ? "Stack Items" : "Witness items (pre-script)",
        val: PQSB_POLICY.witnessItems,
        cap: PQSB_POLICY.witnessItemsCap,
        unit: "items",
        note: "44% (45 incl. script)",
        color: pal.ok
      }
    ];

    var labelW = narrow ? 92 : 188;
    var valW = narrow ? 78 : 148;
    var barX = padX + labelW;
    var barW = Math.max(70, w - padX * 2 - labelW - valW);
    var barH = 16;
    var rowStep = 28;

    for (var i = 0; i < policyBars.length; i++) {
      var item = policyBars[i];
      var y = sec1Top + 16 + i * rowStep;
      var frac = Math.min(1, item.val / item.cap);

      ctx.fillStyle = pal.muted;
      ctx.font = "600 " + (narrow ? "10px " : "11.5px ") + mono;
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(item.label, padX, y + barH / 2);

      roundRectPath(ctx, barX, y, barW, barH, 5);
      ctx.fillStyle = pal.track;
      ctx.fill();

      roundRectPath(ctx, barX, y, Math.max(6, barW * frac), barH, 5);
      ctx.fillStyle = item.color;
      ctx.fill();

      // Cap tick
      ctx.strokeStyle = pal.ink;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(barX + barW, y - 2);
      ctx.lineTo(barX + barW, y + barH + 2);
      ctx.stroke();

      ctx.fillStyle = pal.ink;
      ctx.font = "600 " + (narrow ? "9.5px " : "11px ") + mono;
      ctx.textAlign = "right";
      var valText = item.val.toLocaleString("en-US") + "/" + item.cap.toLocaleString("en-US") + (narrow ? "" : " " + item.unit);
      ctx.fillText(valText, w - padX, y + barH / 2);
    }

    // Divider
    var divY = sec1Top + 16 + policyBars.length * rowStep + 10;
    ctx.strokeStyle = pal.line;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padX, divY);
    ctx.lineTo(w - padX, divY);
    ctx.stroke();

    // Section 2: Log2 security & work comparison
    var sec2Top = divY + 22;
    ctx.fillStyle = pal.ink;
    ctx.font = "700 " + (narrow ? "11.5px " : "12.5px ") + sans;
    ctx.textAlign = "left";
    ctx.textBaseline = "alphabetic";
    ctx.fillText("B. Log₂ Security Margin & Attack Work (bits / hashes)", padX, sec2Top);

    var maxBits = 170;
    var secBars = [
      {
        label: narrow ? "Unpinned μ=8!" : "Unpinned pool (μ = 8!)",
        bits: profile.unpinnedEffectiveBits,
        color: pal.err
      },
      {
        label: narrow ? "Grover (flight)" : "Grover bound (in-flight)",
        bits: profile.groverInFlightBits,
        color: pal.warn
      },
      {
        label: narrow ? "In-flight (α)" : "In-flight (" + profile.label + ", μ=" + profile.mu + ")",
        bits: profile.effectiveBits,
        color: pal.brand2
      },
      {
        label: narrow ? "Grover (rest)" : "Grover bound (at-rest)",
        bits: profile.groverAtRestBits,
        color: pal.forged
      },
      {
        label: narrow ? "1 BTC Block" : "1 BTC block (network SHA256d)",
        bits: PQSB_HASHES_PER_BLOCK_LOG2,
        color: pal.muted
      },
      {
        label: narrow ? "At-rest N=105" : "At-rest HASH160 (N=105)",
        bits: profile.atRestBits,
        color: pal.ok
      }
    ];

    var cBarX = padX + labelW;
    var cBarW = Math.max(70, w - padX * 2 - labelW - (narrow ? 56 : 76));
    var cBarH = 15;
    var cStep = 25;
    var axisBaseY = sec2Top + 14 + secBars.length * cStep + 4;

    // Grid lines
    var ticks = [0, 40, 80, 120, 160];
    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    for (var t = 0; t < ticks.length; t++) {
      var tx = cBarX + (ticks[t] / maxBits) * cBarW;
      ctx.beginPath();
      ctx.moveTo(tx, sec2Top + 10);
      ctx.lineTo(tx, axisBaseY - 4);
      ctx.stroke();

      ctx.fillStyle = pal.muted;
      ctx.font = "500 10px " + mono;
      ctx.textAlign = "center";
      ctx.fillText(String(ticks[t]), tx, axisBaseY + 12);
    }

    for (var j = 0; j < secBars.length; j++) {
      var sb = secBars[j];
      var by = sec2Top + 14 + j * cStep;
      var bw = Math.max(4, Math.min(1, sb.bits / maxBits) * cBarW);

      ctx.fillStyle = pal.muted;
      ctx.font = "600 " + (narrow ? "9.5px " : "11px ") + mono;
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(sb.label, padX, by + cBarH / 2);

      roundRectPath(ctx, cBarX, by, cBarW, cBarH, 4);
      ctx.fillStyle = pal.track;
      ctx.fill();

      roundRectPath(ctx, cBarX, by, bw, cBarH, 4);
      ctx.fillStyle = sb.color;
      ctx.fill();

      ctx.fillStyle = pal.ink;
      ctx.font = "600 " + (narrow ? "9.5px " : "10.5px ") + mono;
      ctx.textAlign = "right";
      ctx.fillText("2^" + sb.bits.toFixed(1), w - padX, by + cBarH / 2);
    }

    // Attacker 10-min work vertical marker line
    var atkBits = Math.min(maxBits, Math.max(0, attack.log2AttackerBlockWork));
    var atkX = cBarX + (atkBits / maxBits) * cBarW;
    ctx.save();
    ctx.setLineDash([4, 3]);
    ctx.strokeStyle = pal.err;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(atkX, sec2Top + 10);
    ctx.lineTo(atkX, axisBaseY - 2);
    ctx.stroke();
    ctx.restore();

    var footerY = Math.min(h - 14, axisBaseY + 34);
    ctx.fillStyle = pal.err;
    ctx.font = "700 " + (narrow ? "9.5px " : "10px ") + mono;
    ctx.textAlign = "left";
    ctx.textBaseline = "alphabetic";
    ctx.fillText("Attacker 10m work: 2^" + attack.log2AttackerBlockWork.toFixed(1), padX, footerY);

    ctx.fillStyle = pal.muted;
    ctx.font = "500 " + (narrow ? "9.5px " : "10px ") + mono;
    ctx.textAlign = "right";
    ctx.fillText(narrow ? "Owner: 2^" + profile.log2ExpectedOwnerTrials.toFixed(2) : "Owner grind: 2^" + profile.log2ExpectedOwnerTrials.toFixed(2) + " trials", w - padX, footerY);
  }

  function drawWotsMatrixCanvas(canvas, viewState) {
    if (!canvas) return null;
    var p = prepCanvas(canvas, 310);
    var ctx = p.ctx;
    var w = p.width;
    var h = p.height;
    var pal = readCanvasPalette();
    var narrow = w < 520;
    var mono = '"JetBrains Mono", ui-monospace, Menlo, monospace';
    var sans = '"Inter", -apple-system, BlinkMacSystemFont, sans-serif';

    ctx.fillStyle = pal.bg;
    ctx.fillRect(0, 0, w, h);

    var padLeft = narrow ? 32 : 42;
    var padRight = narrow ? 10 : 18;
    var padTop = 34;
    var padBottom = 38;
    var gapGroup = narrow ? 8 : 14;
    var plotW = Math.max(200, w - padLeft - padRight - gapGroup);
    var plotH = Math.max(130, h - padTop - padBottom);
    var colStep = plotW / WOTS_LEN;
    var barW = Math.max(1.8, colStep - (colStep > 6 ? 2 : 0.8));

    function chainX(i) {
      return padLeft + i * colStep + (i >= WOTS_LEN1 ? gapGroup : 0);
    }

    function stepY(d) {
      // d = 0 at bottom (secret), d = 15 at top (PK end)
      return padTop + plotH - (d / (WOTS_W - 1)) * plotH;
    }

    // Header labels
    ctx.fillStyle = pal.ink;
    ctx.font = "700 " + (narrow ? "10px " : "11px ") + sans;
    ctx.textAlign = "left";
    ctx.fillText("64 Message Nibbles (chains 0–63)", padLeft, 18);
    ctx.textAlign = "right";
    ctx.fillText(narrow ? "C2-C0" : "Checksum (64–66)", w - padRight, 18);

    // Horizontal guide lines at 0, 5, 10, 15
    var yTicks = [0, 5, 10, 15];
    ctx.font = "500 10px " + mono;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (var t = 0; t < yTicks.length; t++) {
      var gy = stepY(yTicks[t]);
      ctx.strokeStyle = pal.grid;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padLeft - 4, gy);
      ctx.lineTo(w - padRight, gy);
      ctx.stroke();
      ctx.fillStyle = pal.muted;
      ctx.fillText(String(yTicks[t]), padLeft - 8, gy);
    }

    // Vertical divider separating message nibbles and checksum nibbles
    var divX = chainX(WOTS_LEN1) - gapGroup / 2;
    ctx.save();
    ctx.setLineDash([4, 3]);
    ctx.strokeStyle = pal.line;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(divX, padTop - 6);
    ctx.lineTo(divX, padTop + plotH + 8);
    ctx.stroke();
    ctx.restore();

    var badSet = {};
    if (viewState.mismatchedChains) {
      for (var m = 0; m < viewState.mismatchedChains.length; m++) {
        badSet[viewState.mismatchedChains[m]] = true;
      }
    }

    var forge = viewState.forge;
    var digits1 = viewState.digits1;
    var hovered = viewState.hoveredChain;

    for (var i = 0; i < WOTS_LEN; i++) {
      var x = chainX(i);
      var isHover = hovered === i;
      var isBad = Boolean(badSet[i]);

      if (isHover) {
        ctx.fillStyle = pal.track;
        ctx.fillRect(x - 1.5, padTop - 4, barW + 3, plotH + 8);
      }

      if (!digits1) {
        // Key ready / unsigned placeholder bar
        ctx.fillStyle = pal.track;
        ctx.fillRect(x, padTop, barW, plotH);
        continue;
      }

      if (forge) {
        var d1 = forge.digits1[i];
        var d2 = forge.digits2[i];
        var mn = forge.minDigits[i];
        var d3 = forge.digits3[i];
        var yMin = stepY(mn);
        var yTop = stepY(WOTS_W - 1);
        var yBot = stepY(0);

        // Unrevealed below min
        ctx.fillStyle = pal.track;
        ctx.fillRect(x, yMin, barW, Math.max(0, yBot - yMin));

        // Attacker-controlled interval [min .. 15]
        ctx.fillStyle = mn === 0 ? pal.err : pal.min;
        ctx.globalAlpha = 0.25;
        ctx.fillRect(x, yTop, barW, Math.max(0, yMin - yTop));
        ctx.globalAlpha = 1;

        // Forged forward steps [min .. d3]
        var y3 = stepY(d3);
        ctx.fillStyle = pal.forged;
        ctx.globalAlpha = 0.52;
        ctx.fillRect(x, y3, barW, Math.max(1.5, yMin - y3));
        ctx.globalAlpha = 1;

        // Floor tick (min(d1, d2))
        ctx.fillStyle = pal.min;
        ctx.fillRect(x - 0.5, yMin - 1.2, barW + 1, 2.4);

        // Sig1 & Sig2 markers
        var r = Math.max(1.8, Math.min(3.5, barW * 0.48));
        ctx.fillStyle = pal.sig1;
        ctx.beginPath();
        ctx.arc(x + barW / 2, stepY(d1), r, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = pal.sig2;
        ctx.beginPath();
        ctx.arc(x + barW / 2, stepY(d2), r, 0, Math.PI * 2);
        ctx.fill();

        // Forged d3 diamond marker
        ctx.fillStyle = pal.forged;
        ctx.beginPath();
        ctx.arc(x + barW / 2, y3, Math.max(2, r * 0.9), 0, Math.PI * 2);
        ctx.fill();
      } else {
        var d = digits1[i];
        var ySig = stepY(d);
        var yPk = stepY(WOTS_W - 1);
        var yZero = stepY(0);

        // Secret unrevealed segment (0..d)
        ctx.fillStyle = isBad ? pal.err : pal.secret;
        ctx.globalAlpha = isBad ? 0.28 : 0.78;
        ctx.fillRect(x, ySig, barW, Math.max(0, yZero - ySig));

        // Verification segment (d..15)
        ctx.fillStyle = isBad ? pal.err : pal.verify;
        ctx.globalAlpha = isBad ? 0.88 : 0.42;
        ctx.fillRect(x, yPk, barW, Math.max(0, ySig - yPk));
        ctx.globalAlpha = 1;

        // Published signature node marker at d[i]
        ctx.fillStyle = isBad ? pal.err : pal.ink;
        ctx.fillRect(x - 0.5, ySig - 1.5, barW + 1, 3);

        // Mismatch indicator triangle at PK end (step 15)
        if (isBad) {
          ctx.fillStyle = pal.err;
          ctx.beginPath();
          ctx.moveTo(x + barW / 2, yPk - 8);
          ctx.lineTo(x + barW / 2 - 4, yPk - 2);
          ctx.lineTo(x + barW / 2 + 4, yPk - 2);
          ctx.closePath();
          ctx.fill();
        }
      }
    }

    // Bottom X-axis labels
    ctx.fillStyle = pal.muted;
    ctx.font = "500 9.5px " + mono;
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    var xLabels = narrow ? [0, 16, 32, 48, 63] : [0, 8, 16, 24, 32, 40, 48, 56, 63];
    for (var xl = 0; xl < xLabels.length; xl++) {
      var idx = xLabels[xl];
      ctx.fillText(String(idx), chainX(idx) + barW / 2, padTop + plotH + 8);
    }
    var cNames = ["C2", "C1", "C0"];
    for (var ci = 0; ci < 3; ci++) {
      ctx.fillText(cNames[ci], chainX(WOTS_LEN1 + ci) + barW / 2, padTop + plotH + 8);
    }

    ctx.fillStyle = pal.muted;
    ctx.font = "500 10px " + mono;
    ctx.textAlign = "left";
    ctx.fillText("step 0 = sk[i] · step 15 = pk_end[i]", padLeft, h - 14);

    return {
      padLeft: padLeft,
      padRight: padRight,
      gapGroup: gapGroup,
      colStep: colStep,
      barW: barW,
      chainX: chainX
    };
  }

  /* ---------------- Browser DOM Controller ---------------- */

  function setBanner(el, tone, title, body) {
    if (!el) return;
    el.className = "pq-banner is-" + tone;
    el.textContent = "";
    var strong = document.createElement("strong");
    strong.textContent = title;
    var span = document.createElement("span");
    span.textContent = body;
    el.appendChild(strong);
    el.appendChild(span);
  }

  function randomSeed32() {
    var out = new Uint8Array(32);
    globalThis.crypto.getRandomValues(out);
    if (isAllZero(out)) out[0] = 1;
    return out;
  }

  function initPqLabUI() {
    /* ---- Exhibit 1: PQSB-SegWit Gate 2 State & Wiring ---- */
    var pqsbProfileId = "bits80";
    var pqsbMuOverride = 1;
    var pqsbCanvas = document.getElementById("pqsb-policy-canvas");
    var pqsbRange = document.getElementById("pqsb-hashrate");
    var pqsbHrLabel = document.getElementById("pqsb-hashrate-label");
    var pqsbBanner = document.getElementById("pqsb-banner");
    var profileBtns = document.querySelectorAll("[data-pqsb-profile]");
    var muBtns = document.querySelectorAll("[data-pqsb-mu]");
    var hrPresetBtns = document.querySelectorAll("[data-hr-exp]");

    function renderPqsb() {
      var profile = computeGate2Profile(pqsbProfileId, { mu: pqsbMuOverride });
      var exp = pqsbRange ? parseFloat(pqsbRange.value) : 15;
      var hashrate = Math.pow(10, exp);
      var attack = computeAttackMetrics(profile.effectiveBits, hashrate);

      if (pqsbHrLabel) pqsbHrLabel.textContent = formatHashrate(hashrate);

      for (var i = 0; i < profileBtns.length; i++) {
        profileBtns[i].setAttribute("aria-pressed", profileBtns[i].getAttribute("data-pqsb-profile") === pqsbProfileId ? "true" : "false");
      }
      for (var j = 0; j < muBtns.length; j++) {
        muBtns[j].setAttribute("aria-pressed", Number(muBtns[j].getAttribute("data-pqsb-mu")) === profile.mu ? "true" : "false");
      }
      for (var k = 0; k < hrPresetBtns.length; k++) {
        var pv = parseFloat(hrPresetBtns[k].getAttribute("data-hr-exp"));
        if (Math.abs(pv - exp) < 0.03) hrPresetBtns[k].classList.add("is-active");
        else hrPresetBtns[k].classList.remove("is-active");
      }

      var atRestEl = document.getElementById("pqsb-at-rest");
      var atRestSubEl = document.getElementById("pqsb-at-rest-sub");
      var inFlightEl = document.getElementById("pqsb-inflight");
      var inFlightSubEl = document.getElementById("pqsb-inflight-sub");
      var ownerEl = document.getElementById("pqsb-owner-trials");
      var ownerSubEl = document.getElementById("pqsb-owner-sub");
      var selEl = document.getElementById("pqsb-selection");
      var selSubEl = document.getElementById("pqsb-selection-sub");
      var timeEl = document.getElementById("pqsb-attack-time");
      var pBlkEl = document.getElementById("pqsb-attack-pblock");
      var blkEl = document.getElementById("pqsb-attack-blocks");
      var subEl = document.getElementById("pqsb-attack-subsidy");

      if (atRestEl) atRestEl.textContent = profile.atRestBits.toFixed(2) + " bits";
      if (atRestSubEl) atRestSubEl.textContent = "160 − log₂(105) · Grover ~" + profile.groverAtRestBits.toFixed(1) + " query-bits";
      if (inFlightEl) inFlightEl.textContent = profile.effectiveBits.toFixed(0) + " bits (μ=" + profile.mu + ")";
      if (inFlightSubEl) inFlightSubEl.textContent = "p = 2^" + profile.log2P + "/pos · L = q >> " + profile.shift + " (~2^" + profile.log2L.toFixed(1) + ") · Grover ~" + profile.groverInFlightBits.toFixed(1);
      if (ownerEl) ownerEl.textContent = "2^" + profile.log2ExpectedOwnerTrials.toFixed(2) + " trials";
      if (ownerSubEl) {
        ownerSubEl.textContent = profile.matchesPublished
          ? "Published table: 2^" + profile.publishedTrials.toFixed(2) + " (Δ = " + profile.trialResidual.toFixed(2) + " bits)"
          : "Custom μ=" + profile.mu + " at L = q >> " + profile.shift + " (published default: μ=" + profile.publishedMu + ")";
      }
      if (selEl) selEl.textContent = "2^" + profile.selectionFactorBits.toFixed(2);
      if (selSubEl) selSubEl.textContent = "p_tot = " + profile.pTot.toFixed(4) + " · log₂((N)_h) = " + profile.log2Falling.toFixed(2) + " · unpinned −" + profile.unpinnedLossBits.toFixed(2) + "b";
      if (timeEl) timeEl.textContent = formatDuration(attack.expectedSeconds);
      if (pBlkEl) pBlkEl.textContent = "1-block (10 min) forgery prob: " + formatSciProb(attack.probOneBlock);
      if (blkEl) blkEl.textContent = formatCount(attack.miningBlocks) + " blocks";
      if (subEl) subEl.textContent = "~" + formatCount(attack.subsidyBtc) + " BTC subsidy (@ 3.125 BTC/blk) in 1 window";

      var tone = profile.effectiveBits >= 95 ? "ok" : (profile.effectiveBits >= 88 ? "info" : "warn");
      var headline = profile.label + " (μ=" + profile.mu + "): " + profile.effectiveBits + "-bit in-flight / " + profile.atRestBits.toFixed(2) + "-bit at-rest";
      var detail = "Owner grinds ~2^" + profile.log2ExpectedOwnerTrials.toFixed(2) + " candidates (p_tot=" + profile.pTot.toFixed(4) + "). ";
      if (profile.effectiveBits < 88) {
        detail += "At " + formatHashrate(hashrate) + ", a mempool forger needs ~" + formatDuration(attack.expectedSeconds) + " — honest operational trade-off, not 128-bit security. ";
      } else {
        detail += "At " + formatHashrate(hashrate) + ", a mempool forger needs ~" + formatDuration(attack.expectedSeconds) + " (~" + formatCount(attack.miningBlocks) + " full-network blocks). ";
      }
      detail += "Config A QSB remains the high-assurance treasury line.";
      setBanner(pqsbBanner, tone, headline, detail);

      drawPqsbPolicyCanvas(pqsbCanvas, profile, attack);
    }

    for (var pi = 0; pi < profileBtns.length; pi++) {
      profileBtns[pi].addEventListener("click", function (ev) {
        var id = ev.currentTarget.getAttribute("data-pqsb-profile");
        if (PQSB_PROFILES[id]) {
          pqsbProfileId = id;
          pqsbMuOverride = PQSB_PROFILES[id].publishedMu;
          renderPqsb();
        }
      });
    }

    for (var mi = 0; mi < muBtns.length; mi++) {
      muBtns[mi].addEventListener("click", function (ev) {
        pqsbMuOverride = Number(ev.currentTarget.getAttribute("data-pqsb-mu")) === 2 ? 2 : 1;
        renderPqsb();
      });
    }

    if (pqsbRange) {
      pqsbRange.addEventListener("input", renderPqsb);
    }

    for (var hi = 0; hi < hrPresetBtns.length; hi++) {
      hrPresetBtns[hi].addEventListener("click", function (ev) {
        if (pqsbRange) {
          pqsbRange.value = ev.currentTarget.getAttribute("data-hr-exp");
          renderPqsb();
        }
      });
    }

    /* ---- Exhibit 2: WOTS+-SHA256 Signer, Verifier & Leaf-Reuse Sandbox ---- */
    var wotsCanvas = document.getElementById("wots-matrix-canvas");
    var wotsKeygenBtn = document.getElementById("wots-keygen");
    var wotsSignBtn = document.getElementById("wots-sign");
    var wotsVerifyBtn = document.getElementById("wots-verify");
    var wotsTamperBtn = document.getElementById("wots-tamper");
    var wotsTamperModeSel = document.getElementById("wots-tamper-mode");
    var wotsReuseBtn = document.getElementById("wots-reuse");
    var wotsMsgInput = document.getElementById("wots-msg");
    var wotsMsg2Input = document.getElementById("wots-msg2");
    var wotsPkFpr = document.getElementById("wots-pk-fpr");
    var wotsLatchBadge = document.getElementById("wots-latch-badge");
    var wotsStatus = document.getElementById("wots-status");
    var wotsInspect = document.getElementById("wots-chain-inspect");
    var wotsForgeCard = document.getElementById("wots-forge-card");
    var wotsPresetBtns = document.querySelectorAll("[data-wots-preset]");

    var wotsOpToken = 0;
    var lastLayout = null;
    var state = {
      keypair: null,
      used: false,
      msgHash1: null,
      sig1: null,
      activeMsgHash: null,
      activeChains: null,
      tampered: false,
      tamperInfo: null,
      mismatchedChains: [],
      forge: null,
      forgeVerifyOk: false,
      hoveredChain: -1
    };

    function updateDetails() {
      var psEl = document.getElementById("wots-detail-pubseed");
      var pkEl = document.getElementById("wots-detail-pk");
      var mhEl = document.getElementById("wots-detail-msghash");
      var dgEl = document.getElementById("wots-detail-digits");
      if (state.keypair) {
        if (psEl) psEl.textContent = "pub_seed: " + bytesToHex(state.keypair.pubSeed);
        if (pkEl) pkEl.textContent = "pk_digest: " + bytesToHex(state.keypair.pkDigest);
      }
      if (state.activeMsgHash) {
        var digits = wotsBase16WithChecksum(state.activeMsgHash);
        if (mhEl) mhEl.textContent = "msg_hash (SHA-256): " + bytesToHex(state.activeMsgHash);
        if (dgEl) dgEl.textContent = "digits (64 msg + 3 csum): [" + Array.prototype.join.call(digits, ", ") + "]";
      } else {
        if (mhEl) mhEl.textContent = "msg_hash (SHA-256): —";
        if (dgEl) dgEl.textContent = "digits (64 msg + 3 csum): —";
      }
    }

    function updateWotsControls() {
      if (wotsVerifyBtn) wotsVerifyBtn.disabled = !state.sig1;
      if (wotsTamperBtn) wotsTamperBtn.disabled = !state.sig1;
      if (wotsReuseBtn) wotsReuseBtn.disabled = !state.sig1;
      if (wotsLatchBadge) {
        if (!state.used) {
          wotsLatchBadge.textContent = "Latch: unused (safe)";
          wotsLatchBadge.className = "pq-state-chip is-ok";
        } else if (state.forge) {
          wotsLatchBadge.textContent = "VIOLATED: leaf reused!";
          wotsLatchBadge.className = "pq-state-chip is-bad";
        } else {
          wotsLatchBadge.textContent = "Latch: used once (locked)";
          wotsLatchBadge.className = "pq-state-chip is-warn";
        }
      }
    }

    function renderWotsCanvas() {
      lastLayout = drawWotsMatrixCanvas(wotsCanvas, {
        digits1: state.activeMsgHash ? wotsBase16WithChecksum(state.activeMsgHash) : null,
        mismatchedChains: state.mismatchedChains,
        forge: state.forge,
        hoveredChain: state.hoveredChain
      });
    }

    function renderChainInspect(idx) {
      if (!wotsInspect) return;
      if (idx < 0 || idx >= WOTS_LEN) {
        wotsInspect.textContent = "Hover or tap any chain column (0–63 message nibbles, 64–66 checksum nibbles) to inspect its exact depth and verification steps.";
        return;
      }
      var role = idx < WOTS_LEN1
        ? "msg byte " + Math.floor(idx / 2) + (idx % 2 === 0 ? " (hi nibble)" : " (lo nibble)")
        : "checksum nibble C" + (WOTS_LEN - 1 - idx);
      if (state.forge) {
        var f = state.forge;
        var src = f.baseSource[idx] === 2 ? "sig₂" : (f.baseSource[idx] === 1 ? "sig₁" : "tie");
        var extra = f.digits3[idx] - f.minDigits[idx];
        wotsInspect.textContent =
          "Chain #" + idx + " (" + role + "): d₁=" + f.digits1[idx] + ", d₂=" + f.digits2[idx] +
          ", min=" + f.minDigits[idx] + " (" + src + ") → forged d₃=" + f.digits3[idx] +
          " (+" + extra + " forward hash step" + (extra === 1 ? "" : "s") + ", no sk needed)" +
          (f.minDigits[idx] === 0 ? " · FULL sk[" + idx + "] EXPOSED!" : "");
        return;
      }
      if (state.activeMsgHash) {
        var d = wotsBase16WithChecksum(state.activeMsgHash)[idx];
        var bad = state.mismatchedChains.indexOf(idx) !== -1;
        wotsInspect.textContent =
          "Chain #" + idx + " (" + role + "): signed depth d=" + d +
          ", remaining verify steps=" + (15 - d) + " → pk_end[" + idx + "]" +
          (bad ? " · MISMATCH (tamper detected!)" : " · intact");
        return;
      }
      wotsInspect.textContent = "Chain #" + idx + " (" + role + "): key generated (ready for one-time sign, steps 0..15).";
    }

    async function doKeygen() {
      var token = ++wotsOpToken;
      state.used = false;
      state.msgHash1 = null;
      state.sig1 = null;
      state.activeMsgHash = null;
      state.activeChains = null;
      state.tampered = false;
      state.tamperInfo = null;
      state.mismatchedChains = [];
      state.forge = null;
      state.forgeVerifyOk = false;
      if (wotsForgeCard) wotsForgeCard.hidden = true;
      if (wotsPkFpr) wotsPkFpr.textContent = "Generating leaf keypair…";
      setBanner(wotsStatus, "info", "Computing 67 WOTS+-SHA256 chains…", "Deriving 67 × 15 tweakable WebCrypto SHA-256 chain steps to compress pk_digest.");
      updateWotsControls();
      renderWotsCanvas();

      try {
        var kp = await wotsKeygen(randomSeed32(), randomSeed32(), 0);
        if (token !== wotsOpToken) return;
        state.keypair = kp;
        var pkHex = bytesToHex(kp.pkDigest);
        if (wotsPkFpr) wotsPkFpr.textContent = "leaf #0 · pk: " + pkHex.slice(0, 16) + "…" + pkHex.slice(-12);
        setBanner(
          wotsStatus,
          "info",
          "Fresh one-time keypair ready (leaf #0)",
          "Compressed PK digest " + pkHex.slice(0, 16) + "… covers all 67 chain ends. Click \"Sign (1-Time Leaf)\" to sign Message 1 once."
        );
        updateDetails();
        updateWotsControls();
        renderWotsCanvas();
      } catch (err) {
        if (token !== wotsOpToken) return;
        setBanner(wotsStatus, "err", "Keygen failed", String(err && err.message ? err.message : err));
      }
    }

    async function doSign() {
      if (!state.keypair) return;
      var token = ++wotsOpToken;
      var msg = wotsMsgInput ? wotsMsgInput.value : "";
      if (!msg.trim()) {
        setBanner(wotsStatus, "warn", "Empty message", "Enter a non-empty message before signing.");
        return;
      }
      setBanner(wotsStatus, "info", "Signing Message 1…", "Hashing UTF-8 message with SHA-256 and computing 67 Winternitz chain values.");
      try {
        var msgHash = await sha256(utf8ToBytes(msg));
        var sig = await wotsSign(state.keypair.skSeed, state.keypair.pubSeed, state.keypair.leafIndex, msgHash);
        if (token !== wotsOpToken) return;
        state.used = true;
        state.msgHash1 = msgHash;
        state.sig1 = sig;
        state.activeMsgHash = msgHash;
        state.activeChains = sig.chains;
        state.tampered = false;
        state.tamperInfo = null;
        state.mismatchedChains = [];
        state.forge = null;
        state.forgeVerifyOk = false;
        if (wotsForgeCard) wotsForgeCard.hidden = true;
        setBanner(
          wotsStatus,
          "ok",
          "Signed once (2,144 B signature) — Latch engaged",
          "SHA-256 digest " + bytesToHex(msgHash).slice(0, 16) + "… (checksum=" + sig.checksum + "). Leaf #0 is now marked used; in production WotsPlusSecretKey::sign_once volatile-zeroizes sk_seed."
        );
        updateDetails();
        updateWotsControls();
        renderWotsCanvas();
        renderChainInspect(state.hoveredChain);
      } catch (err) {
        if (token !== wotsOpToken) return;
        setBanner(wotsStatus, "err", "Signing failed", String(err && err.message ? err.message : err));
      }
    }

    async function doVerify() {
      if (!state.keypair || !state.activeChains || !state.activeMsgHash) return;
      var token = ++wotsOpToken;
      try {
        var res = await wotsVerify(state.keypair, state.activeMsgHash, state.activeChains, state.keypair.pkEnds);
        if (token !== wotsOpToken) return;
        state.mismatchedChains = res.mismatchedChains;
        state.forge = null;
        if (wotsForgeCard) wotsForgeCard.hidden = true;
        if (res.ok) {
          setBanner(
            wotsStatus,
            "ok",
            "VERIFIED — pk_digest matches across all 67 chains",
            "Recomputed pk_digest " + bytesToHex(res.recoveredPkDigest).slice(0, 20) + "… equals leaf #0 public key (checksum=" + res.checksum + ", constant-time 32-byte match)."
          );
        } else {
          var sample = res.mismatchedChains.slice(0, 8).join(", ") + (res.mismatchedChains.length > 8 ? "…" : "");
          setBanner(
            wotsStatus,
            "err",
            "VERIFICATION FAILED — pk_digest mismatch",
            "Recovered digest " + bytesToHex(res.recoveredPkDigest).slice(0, 20) + "… ≠ expected " + bytesToHex(state.keypair.pkDigest).slice(0, 20) + "…. Diagnostic diff: " + res.mismatchedChains.length + " chain end(s) diverged (#" + sample + ")."
          );
        }
        renderWotsCanvas();
        renderChainInspect(state.hoveredChain);
      } catch (err) {
        if (token !== wotsOpToken) return;
        setBanner(wotsStatus, "err", "Verification error", String(err && err.message ? err.message : err));
      }
    }

    async function doTamper() {
      if (!state.keypair || !state.sig1) return;
      var token = ++wotsOpToken;
      var mode = wotsTamperModeSel ? wotsTamperModeSel.value : "sig";
      var tampered = tamperOneBit(state.msgHash1, state.sig1.chains, mode, mode === "msg" ? 0 : 10);
      try {
        var res = await wotsVerify(state.keypair, tampered.msgHash, tampered.chains, state.keypair.pkEnds);
        if (token !== wotsOpToken) return;
        state.activeMsgHash = tampered.msgHash;
        state.activeChains = tampered.chains;
        state.tampered = true;
        state.tamperInfo = tampered;
        state.mismatchedChains = res.mismatchedChains;
        state.forge = null;
        if (wotsForgeCard) wotsForgeCard.hidden = true;
        var desc = mode === "msg"
          ? "Flipped 1 bit in message digest byte " + tampered.targetByte + " (shifts nibble & checksum)."
          : "Flipped 1 bit in signature chain #" + tampered.targetChain + " byte 0.";
        var chainList = res.mismatchedChains.slice(0, 8).join(", ") + (res.mismatchedChains.length > 8 ? "…" : "");
        setBanner(
          wotsStatus,
          "err",
          "TAMPER CAUGHT — Verification FAILED (" + res.mismatchedChains.length + " mismatched chain" + (res.mismatchedChains.length === 1 ? "" : "s") + ")",
          desc + " Constant-time pk_digest check rejected the signature. Diverging chain(s) highlighted in red: #" + chainList + "."
        );
        updateDetails();
        renderWotsCanvas();
        renderChainInspect(tampered.targetChain);
      } catch (err) {
        if (token !== wotsOpToken) return;
        setBanner(wotsStatus, "err", "Tamper simulation failed", String(err && err.message ? err.message : err));
      }
    }

    async function doReuseExploit() {
      if (!state.keypair || !state.sig1) return;
      var token = ++wotsOpToken;
      var msg1 = wotsMsgInput ? wotsMsgInput.value : WOTS_PRESET_MESSAGES[0];
      var msg2 = wotsMsg2Input ? wotsMsg2Input.value : WOTS_PRESET_MESSAGES[1];
      if (!msg2.trim() || msg2 === msg1) {
        msg2 = msg1 === WOTS_PRESET_MESSAGES[1] ? WOTS_PRESET_MESSAGES[2] : WOTS_PRESET_MESSAGES[1];
        if (wotsMsg2Input) wotsMsg2Input.value = msg2;
      }

      setBanner(wotsStatus, "warn", "Running unsafe leaf-reuse simulation…", "Signing Message 2 on the same leaf #0, computing min(d₁, d₂), and forging a 3rd valid signature without sk_seed.");

      try {
        var h2 = await sha256(utf8ToBytes(msg2));
        var sig2 = await wotsSign(state.keypair.skSeed, state.keypair.pubSeed, state.keypair.leafIndex, h2);
        // Deliberately pass NO skSeed into forgeFromTwoSignatures.
        var forge = await forgeFromTwoSignatures(
          state.keypair.pubSeed,
          state.keypair.leafIndex,
          state.msgHash1,
          state.sig1.chains,
          h2,
          sig2.chains
        );
        if (token !== wotsOpToken) return;
        if (!forge.ok) {
          setBanner(wotsStatus, "warn", "Reuse simulation aborted", forge.error);
          return;
        }
        var verifyForged = await wotsVerify(state.keypair, forge.forgedDigest, forge.forgedChains, state.keypair.pkEnds);
        if (token !== wotsOpToken) return;

        state.activeMsgHash = state.msgHash1;
        state.activeChains = state.sig1.chains;
        state.mismatchedChains = [];
        state.forge = forge;
        state.forgeVerifyOk = verifyForged.ok;

        if (wotsForgeCard) wotsForgeCard.hidden = false;
        var badge = document.getElementById("wots-forge-verify-badge");
        if (badge) {
          badge.textContent = verifyForged.ok ? "wotsVerify(pk, d₃, sig₃): PASS" : "wotsVerify: FAIL";
          badge.className = "pq-state-chip " + (verifyForged.ok ? "is-bad" : "is-warn");
        }
        var statsEl = document.getElementById("wots-forge-stats");
        var probEl = document.getElementById("wots-forge-prob");
        var csumEl = document.getElementById("wots-forge-csums");
        var d1El = document.getElementById("wots-forge-d1");
        var d2El = document.getElementById("wots-forge-d2");
        var d3El = document.getElementById("wots-forge-d3");

        if (statsEl) {
          statsEl.textContent = forge.improvedBySecond.length + " lowered by sig₂ · " + forge.zeroExposedChains.length + " full sk[i] leaked (min=0)";
        }
        if (probEl) {
          probEl.textContent = "Avg min depth: " + forge.avgMinDepth.toFixed(2) + "/15 · random 64-nibble msg estimate: ~2^" + forge.approxLog2RandomMsgCost.toFixed(1) + " (vs impossible with 1 sig)";
        }
        if (csumEl) {
          csumEl.textContent = "c₁=" + forge.csum1 + " · c₂=" + forge.csum2 + " · forged c₃=" + forge.csum3;
        }
        if (d1El) d1El.textContent = "digest₁ (msg₁): " + bytesToHex(state.msgHash1);
        if (d2El) d2El.textContent = "digest₂ (msg₂): " + bytesToHex(h2);
        if (d3El) d3El.textContent = "forged target digest₃: " + bytesToHex(forge.forgedDigest);

        setBanner(
          wotsStatus,
          "err",
          "LEAF REUSED — FORGED 3RD SIGNATURE PASSES wotsVerify!",
          "Attacker learned earlier preimages on " + forge.improvedBySecond.length + " chain(s) from sig₂ (" + forge.zeroExposedChains.length + " at depth 0 = raw sk[i]) and forged a distinct target digest₃ passing real PK verification with ZERO access to sk_seed."
        );
        updateWotsControls();
        renderWotsCanvas();
        renderChainInspect(state.hoveredChain);
      } catch (err) {
        if (token !== wotsOpToken) return;
        setBanner(wotsStatus, "err", "Exploit simulation failed", String(err && err.message ? err.message : err));
      }
    }

    if (wotsKeygenBtn) wotsKeygenBtn.addEventListener("click", doKeygen);
    if (wotsSignBtn) wotsSignBtn.addEventListener("click", doSign);
    if (wotsVerifyBtn) wotsVerifyBtn.addEventListener("click", doVerify);
    if (wotsTamperBtn) wotsTamperBtn.addEventListener("click", doTamper);
    if (wotsReuseBtn) wotsReuseBtn.addEventListener("click", doReuseExploit);

    for (var wi = 0; wi < wotsPresetBtns.length; wi++) {
      wotsPresetBtns[wi].addEventListener("click", function (ev) {
        if (wotsMsgInput) wotsMsgInput.value = ev.currentTarget.getAttribute("data-wots-preset");
      });
    }

    function pickChainFromPointer(ev) {
      if (!wotsCanvas || !lastLayout) return -1;
      var rect = wotsCanvas.getBoundingClientRect();
      var x = ev.clientX - rect.left;
      var best = -1;
      var bestDist = Infinity;
      for (var i = 0; i < WOTS_LEN; i++) {
        var cx = lastLayout.chainX(i) + lastLayout.barW / 2;
        var dist = Math.abs(x - cx);
        if (dist < bestDist) {
          bestDist = dist;
          best = i;
        }
      }
      return bestDist <= 18 ? best : -1;
    }

    if (wotsCanvas) {
      wotsCanvas.addEventListener("pointermove", function (ev) {
        var idx = pickChainFromPointer(ev);
        if (idx !== state.hoveredChain) {
          state.hoveredChain = idx;
          renderWotsCanvas();
          renderChainInspect(idx);
        }
      });
      wotsCanvas.addEventListener("pointerdown", function (ev) {
        var idx = pickChainFromPointer(ev);
        state.hoveredChain = idx;
        renderWotsCanvas();
        renderChainInspect(idx);
      });
      wotsCanvas.addEventListener("pointerleave", function () {
        if (state.hoveredChain !== -1) {
          state.hoveredChain = -1;
          renderWotsCanvas();
          renderChainInspect(-1);
        }
      });
    }

    function redrawAllCanvases() {
      renderPqsb();
      renderWotsCanvas();
    }

    window.addEventListener("resize", redrawAllCanvases);

    if (typeof MutationObserver !== "undefined") {
      var obs = new MutationObserver(function () {
        redrawAllCanvases();
      });
      obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }
    if (window.matchMedia) {
      var mq = window.matchMedia("(prefers-color-scheme: dark)");
      if (mq.addEventListener) mq.addEventListener("change", redrawAllCanvases);
    }

    renderPqsb();
    doKeygen();
  }

  var api = {
    SECP256K1_Q: SECP256K1_Q,
    PQSB_N: PQSB_N,
    PQSB_H: PQSB_H,
    PQSB_C: PQSB_C,
    PQSB_HASH160_BITS: PQSB_HASH160_BITS,
    PQSB_P_VAL: PQSB_P_VAL,
    PQSB_F_MU1: PQSB_F_MU1,
    PQSB_P_TOT_MU1: PQSB_P_TOT_MU1,
    PQSB_P_TOT_MU2: PQSB_P_TOT_MU2,
    PQSB_HASHES_PER_BLOCK_LOG2: PQSB_HASHES_PER_BLOCK_LOG2,
    PQSB_SUBSIDY_BTC: PQSB_SUBSIDY_BTC,
    PQSB_PUBLISHED_TRIALS: PQSB_PUBLISHED_TRIALS,
    PQSB_POLICY: PQSB_POLICY,
    PQSB_PROFILES: PQSB_PROFILES,
    WOTS_W: WOTS_W,
    WOTS_N: WOTS_N,
    WOTS_LEN1: WOTS_LEN1,
    WOTS_LEN2: WOTS_LEN2,
    WOTS_LEN: WOTS_LEN,
    WOTS_SIG_BYTES: WOTS_SIG_BYTES,
    MCQR_ANYDATA_LEN: MCQR_ANYDATA_LEN,
    DOMAIN_WOTS_SK: DOMAIN_WOTS_SK,
    DOMAIN_WOTS_CHAIN: DOMAIN_WOTS_CHAIN,
    DOMAIN_WOTS_PK: DOMAIN_WOTS_PK,
    WOTS_PRESET_MESSAGES: WOTS_PRESET_MESSAGES,
    computeAtRestBits: computeAtRestBits,
    computeGate2Profile: computeGate2Profile,
    computeAttackMetrics: computeAttackMetrics,
    formatHashrate: formatHashrate,
    formatDuration: formatDuration,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    utf8ToBytes: utf8ToBytes,
    ctEq32: ctEq32,
    sha256: sha256,
    hmacSha256: hmacSha256,
    wotsBase16WithChecksum: wotsBase16WithChecksum,
    digitsChecksum: digitsChecksum,
    deriveWotsChainSk: deriveWotsChainSk,
    wotsChain: wotsChain,
    compressWotsPkEnds: compressWotsPkEnds,
    wotsKeygen: wotsKeygen,
    wotsSign: wotsSign,
    wotsRecoverPkDigest: wotsRecoverPkDigest,
    wotsVerify: wotsVerify,
    tamperOneBit: tamperOneBit,
    forgeFromTwoSignatures: forgeFromTwoSignatures
  };

  root.MastercoinPqLab = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initPqLabUI);
    } else {
      initPqLabUI();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
