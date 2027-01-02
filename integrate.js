/* Mastercoin Integration Builder & Live Signet Quick-Probe
 * Strict CSP safe: zero inline styles, zero innerHTML, zero eval, zero unsolicited network calls.
 * Compatible with browser classic <script> loading and Node.js CommonJS unit tests.
 */
(function (root) {
  "use strict";

  var SIGNET_API_BASE = "https://signet-api.mastercoin.org";
  var SIGNET_SUMMARY_URL = SIGNET_API_BASE + "/summary";

  var DEFAULTS = {
    propertyId: "1",
    address: "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu",
    amount: "100.0",
    rpcUrl: "http://127.0.0.1:8332",
    txid: "4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e",
    network: "mainnet",
    checkpointHeight: 982029
  };

  var EXODUS_ADDRESSES = [
    "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
    "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
  ];

  var ALLOWED_NETWORKS = ["mainnet", "testnet", "regtest"];
  var VALID_MODES = ["rpc", "indexer", "tx", "signet"];

  var MAX_PROPERTY_ID = 4294967295; // u32::MAX
  var WILLETS_SCALE = BigInt("100000000");
  var MAX_AMOUNT_WILLETS = BigInt("9223372036854775807"); // Omni Core MAX_INT_8_BYTES (INT64_MAX)

  // Detects shell metacharacters, quotes, backticks, redirection, command substitution, backslashes, and control chars.
  var SHELL_META_RE = /[\x00-\x1f\x7f\x27"\x60;|&$()<>\\]/;
  var WHITESPACE_RE = /\s/;

  var BECH32_LOWER_RE = /^(?:bc1|tb1|bcrt1|msc1|smsc1|tmsc1|rmsc1)[ac-hj-np-z02-9]{14,87}$/;
  var BECH32_UPPER_RE = /^(?:BC1|TB1|BCRT1|MSC1|SMSC1|TMSC1|RMSC1)[AC-HJ-NP-Z02-9]{14,87}$/;
  var BASE58_RE = /^[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/;
  var HEX64_RE = /^[0-9a-fA-F]{64}$/;
  var UINT_RE = /^\d+$/;
  var DECIMAL_RE = /^\d+(?:\.\d{1,8})?$/;
  var DNS_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  var IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  var IPV6_BRACKET_RE = /^\[[0-9a-fA-F:]+\]$/;
  var SAFE_PATH_RE = /^\/[a-zA-Z0-9/_-]+$/;

  function trimOuterSpaces(raw) {
    return String(raw === undefined || raw === null ? "" : raw).replace(/^ +| +$/g, "");
  }

  function hasUnsafeShellChars(raw) {
    return SHELL_META_RE.test(String(raw === undefined || raw === null ? "" : raw));
  }

  function stripUnsafeShellChars(raw) {
    return String(raw === undefined || raw === null ? "" : raw)
      .replace(/[\x00-\x1f\x7f\x27"\x60;|&$()<>\\\s]/g, "");
  }

  function isExodusAddress(addr) {
    return EXODUS_ADDRESSES.indexOf(addr) !== -1;
  }

  function isValidIpv4(host) {
    if (!IPV4_RE.test(host)) return false;
    var parts = host.split(".");
    for (var i = 0; i < parts.length; i++) {
      var n = Number(parts[i]);
      if (!Number.isInteger(n) || n < 0 || n > 255) return false;
    }
    return true;
  }

  function validatePropertyId(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var unsafe = hasUnsafeShellChars(str);
    var trimmed = trimOuterSpaces(str);

    if (!trimmed) {
      return {
        ok: false,
        value: DEFAULTS.propertyId,
        rawHadUnsafe: unsafe,
        error: "Property ID is required (integer 1 to 4294967295)."
      };
    }
    if (unsafe || WHITESPACE_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.propertyId,
        rawHadUnsafe: true,
        error: "Property ID rejected unsafe characters or whitespace; using default " + DEFAULTS.propertyId + "."
      };
    }
    if (!UINT_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.propertyId,
        rawHadUnsafe: false,
        error: "Property ID must contain digits only (1 to 4294967295)."
      };
    }
    var n = Number(trimmed);
    if (!Number.isSafeInteger(n) || n < 1 || n > MAX_PROPERTY_ID) {
      return {
        ok: false,
        value: DEFAULTS.propertyId,
        rawHadUnsafe: false,
        error: "Property ID must be between 1 and 4294967295 (u32)."
      };
    }
    return {
      ok: true,
      value: String(n),
      rawHadUnsafe: false,
      error: null
    };
  }

  function validateAmount(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var unsafe = hasUnsafeShellChars(str);
    var trimmed = trimOuterSpaces(str);

    if (!trimmed) {
      return {
        ok: false,
        value: DEFAULTS.amount,
        willets: "10000000000",
        rawHadUnsafe: unsafe,
        error: "Amount is required (positive decimal, up to 8 decimals)."
      };
    }
    if (unsafe || WHITESPACE_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.amount,
        willets: "10000000000",
        rawHadUnsafe: true,
        error: "Amount rejected unsafe characters or whitespace; using default " + DEFAULTS.amount + "."
      };
    }
    if (!DECIMAL_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.amount,
        willets: "10000000000",
        rawHadUnsafe: false,
        error: "Amount must be a positive decimal with digits only and up to 8 decimal places (no scientific notation or signs)."
      };
    }

    var parts = trimmed.split(".");
    var wholeRaw = parts[0].replace(/^0+(?=\d)/, "");
    var fracRaw = parts.length === 2 ? parts[1] : "";
    var fracPadded = fracRaw + "00000000".slice(fracRaw.length);
    var willets = BigInt(wholeRaw) * WILLETS_SCALE + BigInt(fracPadded);

    if (willets < BigInt("1")) {
      return {
        ok: false,
        value: DEFAULTS.amount,
        willets: "10000000000",
        rawHadUnsafe: false,
        error: "Amount must be greater than 0 (minimum 0.00000001)."
      };
    }
    if (willets > MAX_AMOUNT_WILLETS) {
      return {
        ok: false,
        value: DEFAULTS.amount,
        willets: "10000000000",
        rawHadUnsafe: false,
        error: "Amount exceeds Omni Core INT64 max (92233720368.54775807)."
      };
    }

    var canonical = parts.length === 2 ? wholeRaw + "." + fracRaw : wholeRaw;
    return {
      ok: true,
      value: canonical,
      willets: willets.toString(),
      rawHadUnsafe: false,
      error: null
    };
  }

  function validateAddress(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var unsafe = hasUnsafeShellChars(str);
    var trimmed = trimOuterSpaces(str);

    if (!trimmed) {
      return {
        ok: false,
        value: DEFAULTS.address,
        isExodus: false,
        rawHadUnsafe: unsafe,
        error: "Address is required (Base58Check 1/3/m/n/2 or Bech32/Bech32m bc1/tb1/bcrt1/msc1/smsc1)."
      };
    }
    if (unsafe || WHITESPACE_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.address,
        isExodus: false,
        rawHadUnsafe: true,
        error: "Address rejected unsafe shell characters or whitespace; using default Signet example."
      };
    }
    var okFmt = BECH32_LOWER_RE.test(trimmed) || BECH32_UPPER_RE.test(trimmed) || BASE58_RE.test(trimmed);
    if (!okFmt) {
      return {
        ok: false,
        value: DEFAULTS.address,
        isExodus: false,
        rawHadUnsafe: false,
        error: "Address must be a valid alphanumeric Base58Check or single-case Bech32/Bech32m address."
      };
    }
    return {
      ok: true,
      value: trimmed,
      isExodus: isExodusAddress(trimmed),
      rawHadUnsafe: false,
      error: null
    };
  }

  function validateRpcUrl(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var unsafe = hasUnsafeShellChars(str);
    var trimmed = trimOuterSpaces(str);

    if (!trimmed) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: unsafe,
        error: "RPC URL is required (http:// or https:// host:port)."
      };
    }
    if (unsafe || WHITESPACE_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: true,
        error: "RPC URL rejected unsafe shell characters or whitespace; using default " + DEFAULTS.rpcUrl + "."
      };
    }
    if (/[?#{}*?~!]/.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: true,
        error: "RPC URL must not include query strings, fragments, or glob characters."
      };
    }

    var match = trimmed.match(/^(https?):\/\/([^/]+)(\/.*)?$/i);
    if (!match) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: /^(?:file|javascript|data|ftp|gopher|vbscript):/i.test(trimmed),
        error: "RPC URL must start with http:// or https:// and contain only a safe host[:port][/path]."
      };
    }

    var scheme = match[1].toLowerCase();
    var authority = match[2];
    var pathPart = match[3] || "";

    if (authority.indexOf("@") !== -1) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: true,
        error: "Do not embed RPC credentials in the URL; pass them via environment variables."
      };
    }

    var host = "";
    var portStr = "";
    if (authority.charAt(0) === "[") {
      var v6m = authority.match(/^(\[[0-9a-fA-F:]+\])(?::(\d+))?$/);
      if (!v6m || !IPV6_BRACKET_RE.test(v6m[1])) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: false,
          error: "Invalid IPv6 host or port in RPC URL."
        };
      }
      host = v6m[1].toLowerCase();
      portStr = v6m[2] || "";
    } else {
      var hpm = authority.match(/^([^:]+)(?::(\d+))?$/);
      if (!hpm) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: false,
          error: "Invalid host or port in RPC URL."
        };
      }
      host = hpm[1].toLowerCase();
      portStr = hpm[2] || "";
      if (host.indexOf("[") !== -1 || host.indexOf("]") !== -1 || host.indexOf("..") !== -1) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: true,
          error: "Invalid hostname characters in RPC URL."
        };
      }
      if (!isValidIpv4(host) && !DNS_LABEL_RE.test(host)) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: false,
          error: "RPC URL host must be a valid IPv4, bracketed IPv6, or hostname."
        };
      }
    }

    if (portStr) {
      var portNum = Number(portStr);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: false,
          error: "RPC URL port must be between 1 and 65535."
        };
      }
    }

    if (pathPart && pathPart !== "/") {
      if (pathPart.indexOf("..") !== -1 || pathPart.indexOf("//") !== -1 || !SAFE_PATH_RE.test(pathPart)) {
        return {
          ok: false,
          value: DEFAULTS.rpcUrl,
          hostPort: "127.0.0.1:8332",
          isIpHost: true,
          rawHadUnsafe: false,
          error: "RPC URL path contains unsupported characters or traversal."
        };
      }
    }

    try {
      var parsed = new URL(scheme + "://" + host + (portStr ? ":" + portStr : "") + (pathPart === "/" ? "" : pathPart));
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad scheme");
      }
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        throw new Error("disallowed url parts");
      }
      var cleanPath = pathPart === "/" ? "" : pathPart;
      var effectivePort = portStr || (scheme === "https" ? "443" : "80");
      var canonicalUrl = scheme + "://" + host + (portStr ? ":" + portStr : "") + cleanPath;
      var isIp = isValidIpv4(host) || IPV6_BRACKET_RE.test(host);
      return {
        ok: true,
        value: canonicalUrl,
        hostPort: host + ":" + effectivePort,
        isIpHost: isIp,
        rawHadUnsafe: false,
        error: null
      };
    } catch (_e) {
      return {
        ok: false,
        value: DEFAULTS.rpcUrl,
        hostPort: "127.0.0.1:8332",
        isIpHost: true,
        rawHadUnsafe: false,
        error: "RPC URL could not be parsed as a valid http:// or https:// endpoint."
      };
    }
  }

  function validateTxid(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var unsafe = hasUnsafeShellChars(str);
    var trimmed = trimOuterSpaces(str);

    if (!trimmed) {
      return {
        ok: true,
        value: DEFAULTS.txid,
        isDefault: true,
        rawHadUnsafe: unsafe,
        error: unsafe ? "Txid rejected unsafe characters; using default verified Signet txid." : null
      };
    }
    if (unsafe || WHITESPACE_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.txid,
        isDefault: true,
        rawHadUnsafe: true,
        error: "Txid rejected unsafe characters or whitespace; using default verified Signet txid."
      };
    }
    if (!HEX64_RE.test(trimmed)) {
      return {
        ok: false,
        value: DEFAULTS.txid,
        isDefault: true,
        rawHadUnsafe: false,
        error: "Txid must be exactly 64 hexadecimal characters (0-9, a-f)."
      };
    }
    return {
      ok: true,
      value: trimmed.toLowerCase(),
      isDefault: false,
      rawHadUnsafe: false,
      error: null
    };
  }

  function validateNetwork(raw) {
    var str = String(raw === undefined || raw === null ? "" : raw);
    var trimmed = trimOuterSpaces(str).toLowerCase();
    if (ALLOWED_NETWORKS.indexOf(trimmed) !== -1) {
      return { ok: true, value: trimmed, error: null };
    }
    return {
      ok: false,
      value: DEFAULTS.network,
      error: "Network must be mainnet, testnet, or regtest."
    };
  }

  function buildSnippet(mode, input) {
    var activeMode = VALID_MODES.indexOf(mode) !== -1 ? mode : "rpc";
    var opts = input || {};

    var fProp = validatePropertyId(opts.propertyId !== undefined ? opts.propertyId : DEFAULTS.propertyId);
    var fAddr = validateAddress(opts.address !== undefined ? opts.address : DEFAULTS.address);
    var fAmt = validateAmount(opts.amount !== undefined ? opts.amount : DEFAULTS.amount);
    var fRpc = validateRpcUrl(opts.rpcUrl !== undefined ? opts.rpcUrl : DEFAULTS.rpcUrl);
    var fTxid = validateTxid(opts.txid !== undefined ? opts.txid : "");
    var fNet = validateNetwork(opts.network !== undefined ? opts.network : DEFAULTS.network);

    var errors = [];
    var warnings = [];

    if (!fProp.ok) errors.push({ field: "propertyId", message: fProp.error });
    if (!fAddr.ok) errors.push({ field: "address", message: fAddr.error });
    if (!fAmt.ok) errors.push({ field: "amount", message: fAmt.error });
    if (!fRpc.ok) errors.push({ field: "rpcUrl", message: fRpc.error });
    if (!fTxid.ok || fTxid.rawHadUnsafe) {
      if (fTxid.error) errors.push({ field: "txid", message: fTxid.error });
    }
    if (!fNet.ok) errors.push({ field: "network", message: fNet.error });

    if (fProp.rawHadUnsafe || fAddr.rawHadUnsafe || fAmt.rawHadUnsafe || fRpc.rawHadUnsafe || fTxid.rawHadUnsafe) {
      warnings.push("Unsafe shell characters were rejected before generating commands.");
    }
    if (fAddr.isExodus) {
      warnings.push("ExodusAddress detected: omnicored skips it as a Class C recipient reference.");
    }

    var pid = fProp.value;
    var pidNum = Number(pid);
    var addr = fAddr.value;
    var amt = fAmt.value;
    var willets = fAmt.willets;
    var rpcUrl = fRpc.value;
    var rpcHostPort = fRpc.hostPort;
    var txid = fTxid.value;
    var net = fNet.value;

    var title = "";
    var subtitle = "";
    var command = "";
    var note = "";

    if (activeMode === "rpc") {
      title = "mastercoind JSON-RPC (Exchange)";
      subtitle = "omni_getbalance · omni_gettransaction · omni_listblocktransactions · omni_createpayload_simplesend";
      command = [
        "# Export credentials in your shell (avoid hardcoding secrets in history)",
        "# export OMNI_RPC_USER=rpcuser OMNI_RPC_PASS=rpcpass",
        "",
        "# 1. Balance for address & property #" + pid,
        "curl -sS --user \"$OMNI_RPC_USER:$OMNI_RPC_PASS\" \\",
        "  -H 'content-type: application/json' \\",
        "  --data-binary '{\"jsonrpc\":\"2.0\",\"id\":\"bal\",\"method\":\"omni_getbalance\",\"params\":[\"" + addr + "\"," + pidNum + "]}' \\",
        "  '" + rpcUrl + "'",
        "",
        "# 2. Transaction detail",
        "curl -sS --user \"$OMNI_RPC_USER:$OMNI_RPC_PASS\" \\",
        "  -H 'content-type: application/json' \\",
        "  --data-binary '{\"jsonrpc\":\"2.0\",\"id\":\"tx\",\"method\":\"omni_gettransaction\",\"params\":[\"" + txid + "\"]}' \\",
        "  '" + rpcUrl + "'",
        "",
        "# 3. Omni transactions in verified checkpoint block #" + DEFAULTS.checkpointHeight,
        "curl -sS --user \"$OMNI_RPC_USER:$OMNI_RPC_PASS\" \\",
        "  -H 'content-type: application/json' \\",
        "  --data-binary '{\"jsonrpc\":\"2.0\",\"id\":\"blk\",\"method\":\"omni_listblocktransactions\",\"params\":[" + DEFAULTS.checkpointHeight + "]}' \\",
        "  '" + rpcUrl + "'",
        "",
        "# 4. Create Class C Simple Send payload hex (" + amt + " of property #" + pid + ")",
        "curl -sS --user \"$OMNI_RPC_USER:$OMNI_RPC_PASS\" \\",
        "  -H 'content-type: application/json' \\",
        "  --data-binary '{\"jsonrpc\":\"2.0\",\"id\":\"pay\",\"method\":\"omni_createpayload_simplesend\",\"params\":[" + pidNum + ",\"" + amt + "\"]}' \\",
        "  '" + rpcUrl + "'"
      ].join("\n");
      note = "Drop-in Omni Core v0.12.0.1 JSON-RPC compatibility. Every user-supplied value is strictly allowlist-validated before interpolation.";
    } else if (activeMode === "indexer") {
      if (!fRpc.isIpHost) {
        warnings.push("mastercoin-indexer --rpc parses a SocketAddr (IP:port like 127.0.0.1:8332), not a DNS hostname.");
      }
      title = "mastercoin-indexer (Std-Only Rust)";
      subtitle = "Flags verified against rust/crates/mastercoin-indexer/src/main.rs";
      command = [
        "# Build zero-dependency binary offline",
        "cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-indexer",
        "",
        "# 1. Sync L1 state, save atomic snapshot, and cross-verify against omnicored",
        "./rust/target/release/mastercoin-indexer sync \\",
        "  --rpc '" + rpcHostPort + "' \\",
        "  --rpc-user \"$OMNI_RPC_USER\" \\",
        "  --rpc-pass \"$OMNI_RPC_PASS\" \\",
        "  --network " + net + " \\",
        "  --save-snapshot omni-state.bin \\",
        "  --verify-omnicored",
        "",
        "# 2. Serve reorg-safe JSON-RPC on localhost (defaults to 127.0.0.1:8338)",
        "./rust/target/release/mastercoin-indexer serve \\",
        "  --listen 127.0.0.1:8338 \\",
        "  --rpc '" + rpcHostPort + "' \\",
        "  --rpc-user \"$OMNI_RPC_USER\" \\",
        "  --rpc-pass \"$OMNI_RPC_PASS\" \\",
        "  --network " + net + " \\",
        "  --load-snapshot omni-state.bin \\",
        "  --save-snapshot omni-state.bin \\",
        "  --poll-ms 1000"
      ].join("\n");
      note = "Supports --network mainnet|testnet|regtest, --from-height, --to-height, and optional --serve-user / --serve-pass.";
    } else if (activeMode === "tx") {
      title = "mastercoin-tx (Offline Class C Builder)";
      subtitle = amt + " units = " + willets + " willets (10^8 base units) · verified against main.rs";
      command = [
        "# Build zero-dependency offline tx builder",
        "cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-tx",
        "",
        "# 1. Encode Class C Simple Send payload & OP_RETURN script (" + willets + " willets)",
        "./rust/target/release/mastercoin-tx payload simple-send \\",
        "  --property " + pid + " \\",
        "  --amount " + willets,
        "",
        "# 2. Assemble unsigned Class C send (replace --utxo and YOUR_CHANGE_ADDRESS)",
        "./rust/target/release/mastercoin-tx build-send \\",
        "  --property " + pid + " \\",
        "  --amount " + willets + " \\",
        "  --to '" + addr + "' \\",
        "  --utxo '" + txid + ":0:50000:p2wpkh' \\",
        "  --change 'YOUR_CHANGE_ADDRESS' \\",
        "  --rate 2",
        "",
        "# 3. Inspect a raw transaction hex offline before broadcasting",
        "./rust/target/release/mastercoin-tx decode-tx 'YOUR_RAW_TX_HEX'"
      ].join("\n");
      note = "Amounts in mastercoin-tx use integer willets (exact BigInt scaling). Add --quantum-safe-hygiene for non-P2TR recipients; keep the recipient output at the highest spendable vout.";
    } else {
      title = "signet-api REST Endpoints";
      subtitle = "Public Signet verifier · GET /summary · /tx/<txid> · /address/<addr>";
      command = [
        "# 1. Network summary (tip height, Mastercoin Core sync, shielded pool totals)",
        "curl -sS '" + SIGNET_SUMMARY_URL + "'",
        "",
        "# 2. Decode and inspect a Signet transaction",
        "curl -sS '" + SIGNET_API_BASE + "/tx/" + txid + "'",
        "",
        "# 3. Lookup address stats on public Signet",
        "curl -sS '" + SIGNET_API_BASE + "/address/" + addr + "'"
      ].join("\n");
      note = "Read-only public Signet endpoints (also exposes /verify/<txid> and /health). Use the Live Signet Quick-Probe below to test /summary right now.";
    }

    return {
      mode: activeMode,
      title: title,
      subtitle: subtitle,
      command: command,
      note: note,
      errors: errors,
      warnings: warnings,
      sanitized: {
        propertyId: pid,
        address: addr,
        amount: amt,
        willets: willets,
        rpcUrl: rpcUrl,
        rpcHostPort: rpcHostPort,
        txid: txid,
        network: net,
        isExodus: fAddr.isExodus,
        isDefaultTxid: fTxid.isDefault
      },
      fields: {
        propertyId: fProp,
        address: fAddr,
        amount: fAmt,
        rpcUrl: fRpc,
        txid: fTxid,
        network: fNet
      }
    };
  }

  function formatSignetSummary(data) {
    if (!data || typeof data !== "object") {
      return {
        tipHeight: "—",
        syncStatus: "Unavailable",
        shieldedCount: "—",
        prettyJson: "{}"
      };
    }
    var tip = typeof data.tip_height === "number" && Number.isFinite(data.tip_height)
      ? data.tip_height.toLocaleString("en-US")
      : "—";
    var mc = data.mastercoin_core && typeof data.mastercoin_core === "object" ? data.mastercoin_core : {};
    var syncStatus = "Offline";
    if (mc.available) {
      var behind = typeof mc.blocks_behind_tip === "number" && Number.isFinite(mc.blocks_behind_tip)
        ? mc.blocks_behind_tip
        : 0;
      syncStatus = mc.synced || behind <= 0 ? "Synced" : behind + " behind";
    }
    var sp = data.shielded_pool && typeof data.shielded_pool === "object" ? data.shielded_pool : {};
    var shieldedCount = typeof sp.applied_total === "number" && Number.isFinite(sp.applied_total)
      ? sp.applied_total.toLocaleString("en-US")
      : "—";

    var prettyJson = "{}";
    try {
      prettyJson = JSON.stringify(data, null, 2);
    } catch (_e) {
      prettyJson = "{}";
    }

    return {
      tipHeight: tip,
      syncStatus: syncStatus,
      shieldedCount: shieldedCount,
      prettyJson: prettyJson
    };
  }

  var api = {
    DEFAULTS: DEFAULTS,
    EXODUS_ADDRESSES: EXODUS_ADDRESSES,
    SIGNET_SUMMARY_URL: SIGNET_SUMMARY_URL,
    MAX_PROPERTY_ID: MAX_PROPERTY_ID,
    hasUnsafeShellChars: hasUnsafeShellChars,
    stripUnsafeShellChars: stripUnsafeShellChars,
    isExodusAddress: isExodusAddress,
    validatePropertyId: validatePropertyId,
    validateAmount: validateAmount,
    validateAddress: validateAddress,
    validateRpcUrl: validateRpcUrl,
    validateTxid: validateTxid,
    validateNetwork: validateNetwork,
    buildSnippet: buildSnippet,
    formatSignetSummary: formatSignetSummary
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.MastercoinIntegrate = api;
  }

  function copyCommandText(text, btn) {
    function flashCopied() {
      var orig = btn.dataset.origLabel || btn.textContent;
      btn.dataset.origLabel = orig;
      btn.textContent = "Copied ✓";
      btn.classList.add("is-copied");
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(function () {
        btn.textContent = orig;
        btn.classList.remove("is-copied");
      }, 1700);
    }

    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-copy-buf";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        flashCopied();
      } catch (_err) {}
      document.body.removeChild(ta);
    }

    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(flashCopied, fallback);
    } else {
      fallback();
    }
  }

  function initBrowser() {
    var shell = document.getElementById("builder");
    if (!shell) return;

    var tabs = Array.prototype.slice.call(shell.querySelectorAll('[role="tab"][data-mode]'));
    var panel = document.getElementById("builder-panel");
    var elProp = document.getElementById("inp-property-id");
    var elAddr = document.getElementById("inp-address");
    var elAmt = document.getElementById("inp-amount");
    var elRpc = document.getElementById("inp-rpc-url");
    var elTxid = document.getElementById("inp-txid");
    var elNet = document.getElementById("inp-network");
    var elNetField = document.getElementById("field-network");
    var elRpcField = document.getElementById("field-rpc-url");
    var presetBtns = Array.prototype.slice.call(shell.querySelectorAll(".preset-pill[data-property-preset]"));

    var errProp = document.getElementById("err-property-id");
    var errAddr = document.getElementById("err-address");
    var errAmt = document.getElementById("err-amount");
    var errRpc = document.getElementById("err-rpc-url");
    var errTxid = document.getElementById("err-txid");
    var elAlert = document.getElementById("builder-alert");

    var elCodeTitle = document.getElementById("builder-code-title");
    var elCodeSub = document.getElementById("builder-code-sub");
    var elOutput = document.getElementById("builder-output");
    var elCodeNote = document.getElementById("builder-code-note");
    var btnCopy = document.getElementById("btn-copy-cmd");
    var btnReset = document.getElementById("btn-builder-reset");
    var elWilletsHint = document.getElementById("amount-willets-hint");

    var elClasscBox = document.getElementById("classc-callout");
    var elExodusAlert = document.getElementById("classc-exodus-alert");
    var btnVoutSafe = document.getElementById("btn-vout-safe");
    var btnVoutUnsafe = document.getElementById("btn-vout-unsafe");
    var elVoutList = document.getElementById("classc-vout-list");
    var elVoutVerdict = document.getElementById("classc-vout-verdict");

    var elProbeCard = document.getElementById("signet-probe-card");
    var btnProbe = document.getElementById("btn-signet-probe");
    var elProbeTip = document.getElementById("probe-tip");
    var elProbeSync = document.getElementById("probe-sync");
    var elProbeShielded = document.getElementById("probe-shielded");
    var elProbeStatus = document.getElementById("probe-status");
    var elProbeJsonWrap = document.getElementById("probe-json-wrap");
    var elProbeJson = document.getElementById("probe-json");

    var currentMode = "rpc";
    var currentCommand = "";
    var currentVoutSafe = true;

    function setFieldError(inputEl, errEl, msg) {
      if (inputEl) {
        inputEl.setAttribute("aria-invalid", msg ? "true" : "false");
      }
      if (errEl) {
        if (msg) {
          errEl.textContent = msg;
          errEl.classList.remove("is-hidden");
        } else {
          errEl.textContent = "";
          errEl.classList.add("is-hidden");
        }
      }
    }

    function renderVoutSim() {
      if (!elVoutList || !elVoutVerdict) return;
      if (btnVoutSafe) btnVoutSafe.setAttribute("aria-pressed", currentVoutSafe ? "true" : "false");
      if (btnVoutUnsafe) btnVoutUnsafe.setAttribute("aria-pressed", currentVoutSafe ? "false" : "true");

      elVoutList.textContent = "";
      var rows = currentVoutSafe
        ? [
            { idx: "vout[0]", role: "OP_RETURN (Class C payload)", cls: "vout-row" },
            { idx: "vout[1]", role: "BTC Change (sender)", cls: "vout-row" },
            { idx: "vout[2]", role: "Recipient ← tokens delivered", cls: "vout-row vout-row-winner" }
          ]
        : [
            { idx: "vout[0]", role: "OP_RETURN (Class C payload)", cls: "vout-row" },
            { idx: "vout[1]", role: "Recipient (ignored)", cls: "vout-row" },
            { idx: "vout[2]", role: "BTC Change ← tokens misrouted!", cls: "vout-row vout-row-danger" }
          ];

      for (var i = 0; i < rows.length; i++) {
        var li = document.createElement("li");
        li.className = rows[i].cls;
        var k = document.createElement("span");
        k.textContent = rows[i].idx;
        var v = document.createElement("span");
        v.textContent = rows[i].role;
        li.appendChild(k);
        li.appendChild(v);
        elVoutList.appendChild(li);
      }

      if (currentVoutSafe) {
        elVoutVerdict.textContent = "Safe: highest spendable vout is vout[2] (recipient).";
        elVoutVerdict.classList.remove("vout-verdict-bad");
      } else {
        elVoutVerdict.textContent = "Bug: highest spendable vout is vout[2] (change), silently sending tokens back to sender.";
        elVoutVerdict.classList.add("vout-verdict-bad");
      }
    }

    function render() {
      var res = buildSnippet(currentMode, {
        propertyId: elProp ? elProp.value : DEFAULTS.propertyId,
        address: elAddr ? elAddr.value : DEFAULTS.address,
        amount: elAmt ? elAmt.value : DEFAULTS.amount,
        rpcUrl: elRpc ? elRpc.value : DEFAULTS.rpcUrl,
        txid: elTxid ? elTxid.value : "",
        network: elNet ? elNet.value : DEFAULTS.network
      });

      currentCommand = res.command;

      if (panel) {
        panel.setAttribute("aria-labelledby", "tab-" + res.mode);
      }
      for (var i = 0; i < tabs.length; i++) {
        var t = tabs[i];
        var active = t.dataset.mode === res.mode;
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.setAttribute("tabindex", active ? "0" : "-1");
      }

      if (elNetField) {
        elNetField.classList.toggle("is-hidden", res.mode !== "indexer");
      }
      if (elRpcField) {
        elRpcField.classList.toggle("is-hidden", res.mode === "tx" || res.mode === "signet");
      }
      if (elProbeCard) {
        elProbeCard.classList.toggle("probe-card-active", res.mode === "signet");
      }

      var pidVal = elProp ? trimOuterSpaces(elProp.value) : "";
      for (var p = 0; p < presetBtns.length; p++) {
        var preset = presetBtns[p];
        preset.setAttribute("aria-pressed", preset.dataset.propertyPreset === pidVal ? "true" : "false");
      }

      if (elWilletsHint) {
        elWilletsHint.textContent = res.fields.amount.ok
          ? res.sanitized.willets + " willets"
          : "max 8 decimals";
      }

      setFieldError(elProp, errProp, res.fields.propertyId.error);
      setFieldError(elAddr, errAddr, res.fields.address.error);
      setFieldError(elAmt, errAmt, res.fields.amount.error);
      setFieldError(elRpc, errRpc, res.fields.rpcUrl.error);
      setFieldError(elTxid, errTxid, res.fields.txid.error);

      if (elAlert) {
        var alertItems = res.warnings.slice();
        if (res.errors.length > 0) {
          alertItems.push("Invalid field(s) fell back to safe defaults in the command below.");
        }
        elAlert.textContent = "";
        if (alertItems.length > 0) {
          var titleStrong = document.createElement("strong");
          titleStrong.textContent = "Input safety notice";
          elAlert.appendChild(titleStrong);
          var ul = document.createElement("ul");
          ul.className = "builder-alert-list";
          for (var a = 0; a < alertItems.length; a++) {
            var li = document.createElement("li");
            li.textContent = alertItems[a];
            ul.appendChild(li);
          }
          elAlert.appendChild(ul);
          elAlert.classList.remove("is-hidden");
        } else {
          elAlert.classList.add("is-hidden");
        }
      }

      if (elClasscBox && elExodusAlert) {
        elClasscBox.classList.toggle("classc-callout-critical", res.sanitized.isExodus);
        elExodusAlert.classList.toggle("is-hidden", !res.sanitized.isExodus);
      }

      if (elCodeTitle) elCodeTitle.textContent = res.title;
      if (elCodeSub) elCodeSub.textContent = res.subtitle;
      if (elOutput) elOutput.textContent = res.command;
      if (elCodeNote) elCodeNote.textContent = res.note;
    }

    function activateTab(mode, focusTab) {
      if (VALID_MODES.indexOf(mode) === -1) return;
      currentMode = mode;
      render();
      if (focusTab) {
        for (var i = 0; i < tabs.length; i++) {
          if (tabs[i].dataset.mode === mode && tabs[i].focus) {
            tabs[i].focus();
            break;
          }
        }
      }
    }

    for (var i = 0; i < tabs.length; i++) {
      (function (tab, idx) {
        tab.addEventListener("click", function () {
          activateTab(tab.dataset.mode, false);
        });
        tab.addEventListener("keydown", function (ev) {
          var nextIdx = -1;
          if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
          else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = tabs.length - 1;
          if (nextIdx !== -1) {
            ev.preventDefault();
            activateTab(tabs[nextIdx].dataset.mode, true);
          }
        });
      })(tabs[i], i);
    }

    for (var j = 0; j < presetBtns.length; j++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          if (elProp) elProp.value = btn.dataset.propertyPreset;
          render();
        });
      })(presetBtns[j]);
    }

    var inputs = [elProp, elAddr, elAmt, elRpc, elTxid, elNet];
    for (var k = 0; k < inputs.length; k++) {
      if (inputs[k]) {
        inputs[k].addEventListener("input", render);
        inputs[k].addEventListener("change", render);
      }
    }

    if (btnCopy) {
      btnCopy.addEventListener("click", function () {
        copyCommandText(currentCommand, btnCopy);
      });
    }

    if (btnReset) {
      btnReset.addEventListener("click", function () {
        if (elProp) elProp.value = DEFAULTS.propertyId;
        if (elAddr) elAddr.value = DEFAULTS.address;
        if (elAmt) elAmt.value = DEFAULTS.amount;
        if (elRpc) elRpc.value = DEFAULTS.rpcUrl;
        if (elTxid) elTxid.value = "";
        if (elNet) elNet.value = DEFAULTS.network;
        render();
      });
    }

    if (btnVoutSafe) {
      btnVoutSafe.addEventListener("click", function () {
        currentVoutSafe = true;
        renderVoutSim();
      });
    }
    if (btnVoutUnsafe) {
      btnVoutUnsafe.addEventListener("click", function () {
        currentVoutSafe = false;
        renderVoutSim();
      });
    }

    if (btnProbe) {
      btnProbe.addEventListener("click", function () {
        if (typeof fetch !== "function") {
          if (elProbeStatus) {
            elProbeStatus.textContent = "Fetch API is unavailable in this browser. Run the curl command above instead.";
            elProbeStatus.className = "probe-status probe-status-error";
          }
          return;
        }
        btnProbe.disabled = true;
        btnProbe.textContent = "Probing…";
        if (elProbeStatus) {
          elProbeStatus.textContent = "Querying " + SIGNET_SUMMARY_URL + "…";
          elProbeStatus.className = "probe-status";
        }

        var controller = typeof AbortController === "function" ? new AbortController() : null;
        var timer = controller
          ? setTimeout(function () {
              controller.abort();
            }, 10000)
          : null;

        var fetchOpts = { cache: "no-store" };
        if (controller) fetchOpts.signal = controller.signal;

        fetch(SIGNET_SUMMARY_URL, fetchOpts)
          .then(function (resp) {
            if (!resp.ok) throw new Error("HTTP " + resp.status);
            return resp.json();
          })
          .then(function (data) {
            var summary = formatSignetSummary(data);
            if (elProbeTip) elProbeTip.textContent = summary.tipHeight;
            if (elProbeSync) elProbeSync.textContent = summary.syncStatus;
            if (elProbeShielded) elProbeShielded.textContent = summary.shieldedCount;
            if (elProbeJson) elProbeJson.textContent = summary.prettyJson;
            if (elProbeJsonWrap) elProbeJsonWrap.classList.remove("is-hidden");
            if (elProbeStatus) {
              elProbeStatus.textContent = "Live response received from " + SIGNET_SUMMARY_URL + " at " + new Date().toLocaleTimeString() + ".";
              elProbeStatus.className = "probe-status probe-status-ok";
            }
          })
          .catch(function (err) {
            var reason = err && err.name === "AbortError" ? "request timed out" : "endpoint unreachable or offline";
            if (elProbeTip) elProbeTip.textContent = "—";
            if (elProbeSync) elProbeSync.textContent = "Offline";
            if (elProbeShielded) elProbeShielded.textContent = "—";
            if (elProbeJson) elProbeJson.textContent = "";
            if (elProbeJsonWrap) elProbeJsonWrap.classList.add("is-hidden");
            if (elProbeStatus) {
              elProbeStatus.textContent = "Could not probe signet-api.mastercoin.org (" + reason + "). Retry later or visit status.html.";
              elProbeStatus.className = "probe-status probe-status-error";
            }
          })
          .then(function () {
            if (timer) clearTimeout(timer);
            btnProbe.disabled = false;
            btnProbe.textContent = "Probe Signet API";
          });
      });
    }

    renderVoutSim();
    render();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initBrowser);
    } else {
      initBrowser();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
