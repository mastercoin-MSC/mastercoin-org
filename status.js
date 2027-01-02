(function (root) {
  "use strict";

  const SIGNET_API_BASE = "https://signet-api.mastercoin.org";
  const API = "https://signet-api.mastercoin.org/summary";
  const FAUCET_API = "https://faucet.mastercoin.org/status";
  const SIGNET_VERIFIER_BASE = "https://signet.mastercoin.org/?q=";
  const AUTO_REFRESH_SECONDS = 30;
  const INSPECTOR_TIMEOUT_MS = 10000;

  const FEATURE_GATES = Object.freeze([
    { gate: "AMOUNTBOUNDS_FEATURE_BLOCK", featureId: "FEATURE_AMOUNTBOUNDS (21)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "PLANNED (Phase 3 prereq)", sourceRef: "src/omnicore/rules.h:194" },
    { gate: "AUTHORITY_ROTATION_BLOCK", featureId: "—", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (Phase 3 prereq)", sourceRef: "src/omnicore/rules.h:208" },
    { gate: "DEXMATH_FEATURE_BLOCK", featureId: "FEATURE_DEXMATH (5)", mainnet: "395000", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "ACTIVE (block 395000)", sourceRef: "src/omnicore/rules.h:180" },
    { gate: "FEES_FEATURE_BLOCK", featureId: "FEATURE_FEES (9)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "RETIRED (Never (retired))", sourceRef: "src/omnicore/rules.h:186" },
    { gate: "FREEDEX_FEATURE_BLOCK", featureId: "FEATURE_FREEDEX (15)", mainnet: "NEVER (INT_MAX) default; active from 627250 (on-chain activation)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "ACTIVE (block 627250, on-chain activation)", sourceRef: "src/omnicore/rules.h:190" },
    { gate: "FREEZENOTICE_FEATURE_BLOCK", featureId: "FEATURE_FREEZENOTICE (14)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "PLANNED (Phase 5)", sourceRef: "src/omnicore/rules.h:188" },
    { gate: "GRANTEFFECTS_FEATURE_BLOCK", featureId: "FEATURE_GRANTEFFECTS (4)", mainnet: "394500", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "ACTIVE (block 394500)", sourceRef: "src/omnicore/rules.h:178" },
    { gate: "MSC_ALERT_BLOCK", featureId: "—", mainnet: "0", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 0)", sourceRef: "src/omnicore/rules.h:147" },
    { gate: "MSC_ANYDATA_BLOCK", featureId: "—", mainnet: "0", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 0)", sourceRef: "src/omnicore/rules.h:167" },
    { gate: "MSC_BET_BLOCK", featureId: "FEATURE_BETTING (3)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "NEVER (INT_MAX) / NEVER (INT_MAX)", signet: "NEVER (INT_MAX)", status: "RETIRED (Never (retired))", sourceRef: "src/omnicore/rules.h:163" },
    { gate: "MSC_DELEGATED_ISSUANCE_BLOCK", featureId: "FEATURE_DELEGATEDISSUANCE (17)", mainnet: "NEVER (INT_MAX) default; active from 702250 (on-chain activation)", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 702250, on-chain activation)", sourceRef: "src/omnicore/rules.h:171" },
    { gate: "MSC_DEX_BLOCK", featureId: "—", mainnet: "290630", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 290630)", sourceRef: "src/omnicore/rules.h:151" },
    { gate: "MSC_MANUALSP_BLOCK", featureId: "—", mainnet: "323230", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 323230)", sourceRef: "src/omnicore/rules.h:155" },
    { gate: "MSC_METADEX_BLOCK", featureId: "FEATURE_METADEX (2)", mainnet: "400000", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 400000)", sourceRef: "src/omnicore/rules.h:159" },
    { gate: "MSC_NFT_BLOCK", featureId: "FEATURE_NFTS (20)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "NEVER (INT_MAX) / 0", signet: "NEVER (INT_MAX)", status: "PLANNED (Phase 3)", sourceRef: "src/omnicore/rules.h:175" },
    { gate: "MSC_NONFUNGIBLE_BLOCK", featureId: "FEATURE_NONFUNGIBLE (16)", mainnet: "NEVER (INT_MAX) default; active from 711500 (on-chain activation)", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 711500, on-chain activation)", sourceRef: "src/omnicore/rules.h:169" },
    { gate: "MSC_SEND_ALL_BLOCK", featureId: "FEATURE_SENDALL (6)", mainnet: "395000", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 395000)", sourceRef: "src/omnicore/rules.h:161" },
    { gate: "MSC_SEND_BLOCK", featureId: "—", mainnet: "249498", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 249498)", sourceRef: "src/omnicore/rules.h:149" },
    { gate: "MSC_SEND_TO_MANY_BLOCK", featureId: "FEATURE_SEND_TO_MANY (19)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (Phase 3)", sourceRef: "src/omnicore/rules.h:173" },
    { gate: "MSC_SP_BLOCK", featureId: "—", mainnet: "297110", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 297110)", sourceRef: "src/omnicore/rules.h:153" },
    { gate: "MSC_STOV1_BLOCK", featureId: "FEATURE_STOV1 (10)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "PLANNED (Phase 3/5)", sourceRef: "src/omnicore/rules.h:165" },
    { gate: "MSC_STO_BLOCK", featureId: "—", mainnet: "342650", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 342650)", sourceRef: "src/omnicore/rules.h:157" },
    { gate: "MULTISIG_BLOCK", featureId: "—", mainnet: "0", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 0)", sourceRef: "src/omnicore/rules.h:134" },
    { gate: "NONFUNGIBLETOKEN_ISSUER_DATA", featureId: "FEATURE_NONFUNGIBLE_ISSUER (18)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "PLANNED (Phase 3)", sourceRef: "src/omnicore/rules.h:192" },
    { gate: "NULLDATA_BLOCK", featureId: "FEATURE_CLASS_C (1)", mainnet: "395000", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 395000)", sourceRef: "src/omnicore/rules.h:136" },
    { gate: "PEGGED_FEATURE_BLOCK", featureId: "FEATURE_PEGGED (22)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "NEVER (INT_MAX) / NEVER (INT_MAX)", signet: "NEVER (INT_MAX)", status: "PLANNED (Phase 3 (#38))", sourceRef: "src/omnicore/rules.h:198" },
    { gate: "PRIVATE_TRANSFER_FEATURE_BLOCK", featureId: "FEATURE_PRIVATE_TRANSFER (26)", mainnet: "NEVER (INT_MAX)", testnetRegtest: "NEVER (INT_MAX) / 0", signet: "0", status: "PLANNED (Issue #751 (Signet/Regtest active; Mainnet parked))", sourceRef: "src/omnicore/rules.h:202" },
    { gate: "PUBKEYHASH_BLOCK", featureId: "—", mainnet: "0", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 0)", sourceRef: "src/omnicore/rules.h:130" },
    { gate: "QSB_BLOCK", featureId: "—", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (QSB milestone (#41/#65))", sourceRef: "src/omnicore/rules.h:142" },
    { gate: "QSB_ID_V2_BLOCK", featureId: "—", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (QSB audit remediation (#118 H-2 / #179))", sourceRef: "src/omnicore/rules.h:144" },
    { gate: "SCRIPTHASH_BLOCK", featureId: "—", mainnet: "322000", testnetRegtest: "0 / 0", signet: "0", status: "ACTIVE (block 322000)", sourceRef: "src/omnicore/rules.h:132" },
    { gate: "SPCROWDCROSSOVER_FEATURE_BLOCK", featureId: "FEATURE_SPCROWDCROSSOVER (7)", mainnet: "395000", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "ACTIVE (block 395000)", sourceRef: "src/omnicore/rules.h:182" },
    { gate: "TRADEALLPAIRS_FEATURE_BLOCK", featureId: "FEATURE_TRADEALLPAIRS (8)", mainnet: "438500", testnetRegtest: "0 / NEVER (INT_MAX)", signet: "0", status: "ACTIVE (block 438500)", sourceRef: "src/omnicore/rules.h:184" },
    { gate: "WITNESS_V0_BLOCK", featureId: "—", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (Phase 2/3 L1 friction)", sourceRef: "src/omnicore/rules.h:138" },
    { gate: "WITNESS_V1_BLOCK", featureId: "—", mainnet: "NEVER (INT_MAX)", testnetRegtest: "0 / 0", signet: "0", status: "PLANNED (Phase 2/3 L1 friction)", sourceRef: "src/omnicore/rules.h:140" },
  ].map((entry) => Object.freeze(entry)));

  const TXID_RE = /^[0-9a-fA-F]{64}$/;
  const SIGNET_BECH32_RE = /^(?:tb1q[ac-hj-np-z02-9]{38}|tb1q[ac-hj-np-z02-9]{58}|tb1p[ac-hj-np-z02-9]{58})$/;
  const SIGNET_BASE58_RE = /^(?:[mn][1-9A-HJ-NP-Za-km-z]{25,34}|2[1-9A-HJ-NP-Za-km-z]{33,34})$/;
  const CONTROL_OR_WS_RE = /[\s\x00-\x1f\x7f]/;
  const FORBIDDEN_CHARS_RE = /[/\\?#&;'"`<>|]/;
  const MAINNET_ADDR_RE = /^(?:bc1|[13])/;

  function fmt(n) {
    return typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : String(n ?? "—");
  }

  function fmtSbtc(sats) {
    if (typeof sats !== "number" || !Number.isFinite(sats)) return "—";
    return (sats / 1e8).toFixed(4) + " sBTC";
  }

  function getFeatureGateCounts(gates) {
    const list = Array.isArray(gates) ? gates : FEATURE_GATES;
    let mainnetActive = 0;
    let planned = 0;
    let retired = 0;
    let signetActive = 0;
    for (let i = 0; i < list.length; i += 1) {
      const g = list[i];
      const st = String(g.status || "");
      if (st.startsWith("ACTIVE")) mainnetActive += 1;
      else if (st.startsWith("PLANNED")) planned += 1;
      else if (st.startsWith("RETIRED")) retired += 1;
      if (g.signet !== "NEVER (INT_MAX)") signetActive += 1;
    }
    return {
      all: list.length,
      mainnetActive,
      planned,
      retired,
      signetActive,
    };
  }

  function filterFeatureGates(gates, filterKey, query) {
    const list = Array.isArray(gates) ? gates : FEATURE_GATES;
    const key = typeof filterKey === "string" ? filterKey : "all";
    const q = typeof query === "string" ? query.trim().toLowerCase() : "";

    return list.filter((g) => {
      if (key === "mainnet-active" && !String(g.status || "").startsWith("ACTIVE")) return false;
      if (key === "planned" && !String(g.status || "").startsWith("PLANNED")) return false;
      if (key === "signet-active" && g.signet === "NEVER (INT_MAX)") return false;
      if (!q) return true;
      const haystack = [
        g.gate,
        g.featureId,
        g.mainnet,
        g.testnetRegtest,
        g.signet,
        g.status,
        g.sourceRef,
      ].join(" ").toLowerCase();
      return haystack.includes(q);
    });
  }

  function validateSignetQuery(raw) {
    if (typeof raw !== "string" || raw.length === 0) {
      return { ok: false, error: "Enter a 64-hex Signet txid or Signet address (tb1q…, tb1p…, m…, n…, or 2…)." };
    }
    if (CONTROL_OR_WS_RE.test(raw)) {
      return { ok: false, error: "Whitespace and control characters are not allowed." };
    }
    if (FORBIDDEN_CHARS_RE.test(raw) || raw.includes("..")) {
      return { ok: false, error: "Invalid characters detected. Only bare 64-hex txids or Signet addresses are accepted." };
    }
    if (TXID_RE.test(raw)) {
      const txid = raw.toLowerCase();
      return {
        ok: true,
        kind: "tx",
        value: txid,
        endpoint: SIGNET_API_BASE + "/tx/" + txid,
        verifierUrl: SIGNET_VERIFIER_BASE + encodeURIComponent(txid),
      };
    }
    if (SIGNET_BECH32_RE.test(raw) || SIGNET_BASE58_RE.test(raw)) {
      return {
        ok: true,
        kind: "address",
        value: raw,
        endpoint: SIGNET_API_BASE + "/address/" + encodeURIComponent(raw),
        verifierUrl: SIGNET_VERIFIER_BASE + encodeURIComponent(raw),
      };
    }
    if (MAINNET_ADDR_RE.test(raw)) {
      return { ok: false, error: "Mainnet addresses are rejected here. Enter a public Signet address (tb1q…, tb1p…, m…, n…, or 2…)." };
    }
    return { ok: false, error: "Invalid format or length. Enter a 64-hex Signet txid or Signet address (tb1q…, tb1p…, m…, n…, or 2…)." };
  }

  function computeFaucetGaugeMetrics(data) {
    if (!data || typeof data !== "object") {
      return {
        state: "offline",
        stateLabel: "Offline",
        ratio: 0,
        pctLabel: "—",
        subLabel: "Waiting / Offline",
        detail: "Waiting / Offline — faucet.mastercoin.org/status unreachable",
      };
    }
    const sent = data.sent_last_24h_sats;
    const cap = data.daily_cap_sats;
    if (typeof sent === "number" && Number.isFinite(sent) && sent >= 0 && typeof cap === "number" && Number.isFinite(cap) && cap > 0) {
      const rawRatio = sent / cap;
      const ratio = Math.max(0, Math.min(1, rawRatio));
      const pct = Math.round(rawRatio * 100);
      const pctLabel = pct > 100 ? "100%+" : pct + "%";
      const isAvailable = Boolean(data.available);
      const state = !isAvailable ? "warn" : ratio >= 0.85 ? "warn" : "live";
      const stateLabel = !isAvailable ? "Empty" : ratio >= 0.85 ? "High usage" : "Healthy";
      return {
        state,
        stateLabel,
        ratio,
        pctLabel,
        subLabel: "24h cap used",
        detail: fmt(sent) + " / " + fmt(cap) + " sats (" + pctLabel + ")",
      };
    }
    return {
      state: data.available ? "live" : "offline",
      stateLabel: data.available ? "Available" : "Waiting",
      ratio: 0,
      pctLabel: data.available ? "—" : "Off",
      subLabel: data.available ? "Cap unavailable" : "Waiting / Offline",
      detail: data.available ? "Faucet online; 24h cap telemetry unavailable" : "Waiting / Offline",
    };
  }

  function classifyModeKey(modeName) {
    const low = String(modeName || "").toLowerCase();
    if (low.includes("unshield")) return "unshield";
    if (low.includes("shield")) return "shield";
    if (low.includes("transfer") || low.includes("private")) return "transfer";
    return "other";
  }

  function computePoolGaugeMetrics(summary) {
    if (!summary || typeof summary !== "object") {
      return {
        state: "offline",
        stateLabel: "Offline",
        total: 0,
        segments: [],
        lagBlocks: null,
        lagLabel: "Waiting / Offline",
        detail: "Waiting / Offline — signet-api.mastercoin.org/summary unreachable",
      };
    }
    const mc = summary.mastercoin_core || {};
    const sp = summary.shielded_pool || {};
    const byMode = sp.applied_by_mode && typeof sp.applied_by_mode === "object" ? sp.applied_by_mode : {};

    const segments = [];
    let segSum = 0;
    const entries = Object.entries(byMode);
    for (let i = 0; i < entries.length; i += 1) {
      const [label, val] = entries[i];
      if (typeof val === "number" && Number.isFinite(val) && val > 0) {
        segSum += val;
        segments.push({ label, value: val, bucket: classifyModeKey(label) });
      }
    }
    const total = segSum > 0
      ? segSum
      : (typeof sp.applied_total === "number" && Number.isFinite(sp.applied_total) ? sp.applied_total : 0);

    let lagBlocks = null;
    let state = "offline";
    let stateLabel = "Offline";
    let lagLabel = "Node offline";

    if (mc.available) {
      lagBlocks = mc.synced ? 0 : Math.max(0, Number(mc.blocks_behind_tip) || 0);
      if (lagBlocks <= 0) {
        state = "live";
        stateLabel = "Synced";
        lagLabel = "0 blocks lag";
      } else {
        state = "warn";
        stateLabel = lagBlocks + " behind";
        lagLabel = lagBlocks + " blocks behind tip";
      }
    }

    const detail = fmt(total) + " applied transfers · " + lagLabel;
    return {
      state,
      stateLabel,
      total,
      segments,
      lagBlocks,
      lagLabel,
      detail,
    };
  }

  function buildInspectorKvEntries(kind, data) {
    if (!data || typeof data !== "object") return [];
    const entries = [];
    const push = (label, value) => {
      if (value === undefined || value === null || value === "") return;
      entries.push({ label, value: String(value) });
    };
    const st = data.status && typeof data.status === "object" ? data.status : {};

    if (kind === "tx") {
      push("Txid", data.txid);
      if (typeof data.valid === "boolean") push("Mastercoin valid", data.valid ? "true" : "false");
      else if (typeof data.mastercoin_valid === "boolean") push("Mastercoin valid", data.mastercoin_valid ? "true" : "false");
      push("Verdict", data.verdict || data.reason);
      if (typeof st.confirmed === "boolean") push("Confirmed", st.confirmed ? "Yes" : "Unconfirmed");
      else if (typeof data.confirmed === "boolean") push("Confirmed", data.confirmed ? "Yes" : "Unconfirmed");
      push("Block height", st.block_height ?? data.block_height ?? data.block);
      push("Type", data.tx_type || data.type || data.mode);
      if (typeof data.fee === "number") push("Fee", fmt(data.fee) + " sats");
      if (typeof data.vsize === "number") push("vSize", fmt(data.vsize) + " vB");
      else if (typeof data.size === "number") push("Size", fmt(data.size) + " B");
    } else {
      push("Address", data.address);
      const cs = data.chain_stats && typeof data.chain_stats === "object" ? data.chain_stats : null;
      if (cs) {
        if (typeof cs.tx_count === "number") push("Chain txs", fmt(cs.tx_count));
        if (typeof cs.funded_txo_sum === "number" && typeof cs.spent_txo_sum === "number") {
          const bal = cs.funded_txo_sum - cs.spent_txo_sum;
          push("Confirmed balance", fmtSbtc(bal) + " (" + fmt(bal) + " sats)");
        }
      }
      if (typeof data.balance_sats === "number") push("Balance", fmtSbtc(data.balance_sats) + " (" + fmt(data.balance_sats) + " sats)");
      else if (typeof data.balance === "number" || typeof data.balance === "string") push("Balance", data.balance);
      if (typeof data.tx_count === "number") push("Transactions", fmt(data.tx_count));
      if (Array.isArray(data.omni_balances)) push("Omni balances", data.omni_balances.length + " assets");
      else if (Array.isArray(data.balances)) push("Balances", data.balances.length + " entries");
    }

    if (entries.length === 0) {
      push("Fields", Object.keys(data).length);
    }
    return entries.slice(0, 8);
  }

  const api = {
    FEATURE_GATES,
    getFeatureGateCounts,
    filterFeatureGates,
    validateSignetQuery,
    computeFaucetGaugeMetrics,
    computePoolGaugeMetrics,
    buildInspectorKvEntries,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.MastercoinStatus = api;

  if (typeof document === "undefined") {
    return;
  }

  const $ = (id) => document.getElementById(id);

  function isDarkTheme() {
    const attr = document.documentElement.getAttribute("data-theme");
    if (attr === "dark") return true;
    if (attr === "light") return false;
    return Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }

  function gaugePalette() {
    if (isDarkTheme()) {
      return {
        track: "#1d2c3c",
        ink: "#eef4f9",
        muted: "#93a8ba",
        tick: "#2b4156",
        live: "#34d399",
        warn: "#fbbf24",
        offline: "#64748b",
        shield: "#38bdf8",
        transfer: "#2dd4bf",
        unshield: "#818cf8",
        other: "#94a3b8",
      };
    }
    return {
      track: "#d6e1ea",
      ink: "#0b1926",
      muted: "#4b6174",
      tick: "#b6c8d7",
      live: "#127051",
      warn: "#b45309",
      offline: "#64748b",
      shield: "#005b99",
      transfer: "#0f766e",
      unshield: "#4338ca",
      other: "#64748b",
    };
  }

  function prepareCanvas(canvas, logicalW, logicalH) {
    if (!canvas || typeof canvas.getContext !== "function") return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const targetW = Math.round(logicalW * dpr);
    const targetH = Math.round(logicalH * dpr);
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, logicalW, logicalH);
    return ctx;
  }

  function setStateBadge(el, state, label) {
    if (!el) return;
    el.className = "status-gauge-state " + (
      state === "live" ? "is-live" : state === "warn" ? "is-warn" : "is-offline"
    );
    el.textContent = label;
  }

  function drawFaucetGauge(metrics) {
    const canvas = $("gauge-faucet-canvas");
    const meta = $("gauge-faucet-meta");
    const badge = $("gauge-faucet-state");
    setStateBadge(badge, metrics.state, metrics.stateLabel);
    if (meta) meta.textContent = metrics.detail;

    const W = 240;
    const H = 160;
    const ctx = prepareCanvas(canvas, W, H);
    if (!ctx) return;
    const pal = gaugePalette();
    const cx = W / 2;
    const cy = 114;
    const r = 74;

    ctx.lineCap = "round";
    ctx.lineWidth = 14;
    ctx.strokeStyle = pal.track;
    ctx.beginPath();
    ctx.arc(cx, cy, r, Math.PI, Math.PI * 2, false);
    ctx.stroke();

    // Ticks at 0%, 50%, 100%
    ctx.lineWidth = 2;
    ctx.strokeStyle = pal.tick;
    [Math.PI, Math.PI * 1.5, Math.PI * 2].forEach((ang) => {
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(ang) * (r - 12), cy + Math.sin(ang) * (r - 12));
      ctx.lineTo(cx + Math.cos(ang) * (r + 12), cy + Math.sin(ang) * (r + 12));
      ctx.stroke();
    });

    if (metrics.ratio > 0) {
      ctx.lineWidth = 14;
      ctx.strokeStyle = metrics.state === "warn" ? pal.warn : pal.live;
      ctx.beginPath();
      ctx.arc(cx, cy, r, Math.PI, Math.PI + Math.PI * metrics.ratio, false);
      ctx.stroke();
    }

    ctx.fillStyle = pal.ink;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.font = "700 28px 'JetBrains Mono', ui-monospace, monospace";
    ctx.fillText(metrics.pctLabel, cx, cy - 18);

    ctx.fillStyle = pal.muted;
    ctx.font = "500 12px 'Inter', -apple-system, sans-serif";
    ctx.fillText(metrics.subLabel, cx, cy + 12);

    ctx.font = "500 10px 'JetBrains Mono', ui-monospace, monospace";
    ctx.fillText("0%", cx - r, cy + 28);
    ctx.fillText("100%", cx + r, cy + 28);
  }

  function drawPoolGauge(metrics) {
    const canvas = $("gauge-pool-canvas");
    const meta = $("gauge-pool-meta");
    const badge = $("gauge-pool-state");
    const legend = $("gauge-pool-legend");
    setStateBadge(badge, metrics.state, metrics.stateLabel);
    if (meta) meta.textContent = metrics.detail;

    if (legend) {
      legend.textContent = "";
      metrics.segments.forEach((seg) => {
        const item = document.createElement("span");
        item.className = "legend-item";
        const dot = document.createElement("span");
        dot.className = "legend-dot legend-dot-" + seg.bucket;
        dot.setAttribute("aria-hidden", "true");
        const txt = document.createElement("span");
        txt.textContent = seg.label + ": " + fmt(seg.value);
        item.appendChild(dot);
        item.appendChild(txt);
        legend.appendChild(item);
      });
    }

    const W = 240;
    const H = 160;
    const ctx = prepareCanvas(canvas, W, H);
    if (!ctx) return;
    const pal = gaugePalette();
    const cx = W / 2;
    const cy = H / 2;
    const r = 58;

    ctx.lineWidth = 14;
    if (metrics.segments.length === 0) {
      ctx.save();
      ctx.strokeStyle = pal.track;
      ctx.setLineDash([6, 6]);
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2, false);
      ctx.stroke();
      ctx.restore();
    } else {
      ctx.strokeStyle = pal.track;
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2, false);
      ctx.stroke();

      const sum = metrics.segments.reduce((acc, s) => acc + s.value, 0) || 1;
      let start = -Math.PI / 2;
      const gap = metrics.segments.length > 1 ? 0.05 : 0;
      metrics.segments.forEach((seg) => {
        const span = (seg.value / sum) * Math.PI * 2;
        const end = start + Math.max(0.03, span - gap);
        ctx.strokeStyle = pal[seg.bucket] || pal.other;
        ctx.lineCap = "butt";
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, end, false);
        ctx.stroke();
        start += span;
      });
    }

    ctx.fillStyle = pal.ink;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.font = "700 22px 'JetBrains Mono', ui-monospace, monospace";
    ctx.fillText(metrics.state === "offline" && metrics.total === 0 ? "—" : fmt(metrics.total), cx, cy - 8);

    ctx.fillStyle = metrics.state === "live" ? pal.live : metrics.state === "warn" ? pal.warn : pal.muted;
    ctx.font = "600 11px 'JetBrains Mono', ui-monospace, monospace";
    ctx.fillText(metrics.state === "offline" ? "Waiting / Offline" : metrics.stateLabel, cx, cy + 16);
  }

  let lastFaucetMetrics = computeFaucetGaugeMetrics(null);
  let lastPoolMetrics = computePoolGaugeMetrics(null);
  lastFaucetMetrics.stateLabel = "Waiting";
  lastFaucetMetrics.detail = "Waiting for faucet.mastercoin.org/status…";
  lastPoolMetrics.stateLabel = "Waiting";
  lastPoolMetrics.detail = "Waiting for signet-api.mastercoin.org/summary…";

  function redrawGauges() {
    drawFaucetGauge(lastFaucetMetrics);
    drawPoolGauge(lastPoolMetrics);
  }

  function addFeaturedRow(parent, label, txid, block) {
    const row = document.createElement("div");
    row.className = "status-row";

    const left = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = label || "Featured proof";
    left.appendChild(title);
    if (block) {
      const meta = document.createElement("div");
      meta.className = "kpi-sub";
      meta.textContent = "Block #" + fmt(block);
      left.appendChild(meta);
    }

    const link = document.createElement("a");
    link.href = SIGNET_VERIFIER_BASE + encodeURIComponent(txid);
    link.textContent = "Verify " + txid.slice(0, 12) + "… →";

    row.appendChild(left);
    row.appendChild(link);
    parent.appendChild(row);
  }

  function loadSignet() {
    const note = $("st-note");
    if (note) note.textContent = "Querying " + API + "…";
    return fetch(API, { cache: "no-store" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((d) => {
        const mc = d.mastercoin_core || {};
        const sp = d.shielded_pool || {};
        const byMode = sp.applied_by_mode || {};
        const modeStr = Object.entries(byMode)
          .map(([k, v]) => k + ": " + v)
          .join(" · ");

        if ($("st-tip")) $("st-tip").textContent = fmt(d.tip_height);
        const h = d.tip_hash || "";
        if ($("st-tip-hash")) $("st-tip-hash").textContent = h ? h.slice(0, 12) + "…" + h.slice(-8) : d.network || "Public Signet";

        if (mc.available) {
          const behind = mc.blocks_behind_tip || 0;
          if ($("st-sync")) $("st-sync").textContent = mc.synced || behind <= 0 ? "Synced" : behind + " behind";
          if ($("st-build")) $("st-build").textContent = mc.build || "Mastercoin Core #767";
        } else {
          if ($("st-sync")) $("st-sync").textContent = "Offline";
          if ($("st-build")) $("st-build").textContent = "Verifier node unreachable";
        }

        if ($("st-mcpt")) $("st-mcpt").textContent = fmt(sp.applied_total);
        if ($("st-modes")) $("st-modes").textContent = modeStr || "No applied transfers yet";
        if ($("st-supply")) $("st-supply").textContent = ((sp.shielded_supply_by_property || {})["1"] || "0") + " MSC";
        if (note) note.textContent = "Live data fetched from " + API + " at " + new Date().toLocaleTimeString() + ".";

        const feat = $("st-featured");
        const items = [
          ...((d.featured && d.featured.shielded) || []),
          ...((d.featured && d.featured.qsb) || []),
          ...((d.featured && d.featured.musd) || []),
        ];
        if (feat && items.length) {
          feat.textContent = "";
          items.slice(0, 10).forEach((item) => {
            if (item && item.txid) addFeaturedRow(feat, item.label, item.txid, item.block);
          });
        }

        lastPoolMetrics = computePoolGaugeMetrics(d);
        drawPoolGauge(lastPoolMetrics);
      })
      .catch(() => {
        if (note) note.textContent = "Could not reach signet-api.mastercoin.org right now. Visit signet.mastercoin.org directly to check status.";
        lastPoolMetrics = computePoolGaugeMetrics(null);
        drawPoolGauge(lastPoolMetrics);
      });
  }

  let currentRefillAddr = "";

  function loadFaucet() {
    const note = $("ft-note");
    if (!note) return Promise.resolve();
    note.textContent = "Querying " + FAUCET_API + "…";
    return fetch(FAUCET_API, { cache: "no-store" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((d) => {
        if ($("ft-avail")) $("ft-avail").textContent = d.available ? "Available" : "Empty";
        if ($("ft-limit")) $("ft-limit").textContent = d.limit || "Rate-limited public Signet faucet";
        if ($("ft-bal")) $("ft-bal").textContent = fmtSbtc(d.wallet_balance_sats);
        if ($("ft-bal-sats")) {
          $("ft-bal-sats").textContent = typeof d.wallet_balance_sats === "number"
            ? fmt(d.wallet_balance_sats) + " sats"
            : "Public Signet coins (no value)";
        }
        if ($("ft-24h")) {
          $("ft-24h").textContent = typeof d.sent_last_24h_sats === "number"
            ? fmt(d.sent_last_24h_sats) + " sats"
            : "—";
        }
        if ($("ft-cap")) {
          $("ft-cap").textContent = typeof d.daily_cap_sats === "number"
            ? "of " + fmt(d.daily_cap_sats) + " sats daily cap"
            : "Daily cap unavailable";
        }
        if ($("ft-drip")) {
          $("ft-drip").textContent = typeof d.drip_sats === "number"
            ? fmt(d.drip_sats) + " sats"
            : "—";
        }
        currentRefillAddr = typeof d.refill_address === "string" ? d.refill_address : "";
        if ($("ft-refill")) $("ft-refill").textContent = currentRefillAddr || "Unavailable right now";
        const copyBtn = $("ft-copy-refill");
        if (copyBtn) copyBtn.disabled = !currentRefillAddr;
        note.textContent = "Live data fetched from " + FAUCET_API + " at " + new Date().toLocaleTimeString() + ".";

        lastFaucetMetrics = computeFaucetGaugeMetrics(d);
        drawFaucetGauge(lastFaucetMetrics);
      })
      .catch(() => {
        if ($("ft-avail")) $("ft-avail").textContent = "Offline";
        note.textContent = "Could not reach faucet.mastercoin.org/status right now. Visit faucet.mastercoin.org directly to check availability.";
        lastFaucetMetrics = computeFaucetGaugeMetrics(null);
        drawFaucetGauge(lastFaucetMetrics);
      });
  }

  let autoEnabled = false;
  let autoRemaining = AUTO_REFRESH_SECONDS;
  let autoIntervalId = null;

  function updateAutoUi() {
    const toggleBtn = $("st-auto-refresh");
    const countdownEl = $("st-auto-countdown");
    if (toggleBtn) {
      toggleBtn.setAttribute("aria-pressed", autoEnabled ? "true" : "false");
      toggleBtn.textContent = autoEnabled ? "Auto-refresh (30s): On" : "Auto-refresh (30s): Off";
      toggleBtn.classList.toggle("is-active", autoEnabled);
    }
    if (countdownEl) {
      countdownEl.classList.toggle("is-active", autoEnabled);
      countdownEl.textContent = autoEnabled ? "Next in " + autoRemaining + "s" : "";
    }
  }

  function refreshAll() {
    const btn = $("st-refresh");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Refreshing…";
    }
    if (autoEnabled) {
      autoRemaining = AUTO_REFRESH_SECONDS;
      updateAutoUi();
    }
    return Promise.allSettled([loadSignet(), loadFaucet()]).then(() => {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Refresh";
      }
    });
  }

  function toggleAutoRefresh() {
    autoEnabled = !autoEnabled;
    if (autoIntervalId !== null) {
      clearInterval(autoIntervalId);
      autoIntervalId = null;
    }
    if (autoEnabled) {
      autoRemaining = AUTO_REFRESH_SECONDS;
      autoIntervalId = setInterval(() => {
        autoRemaining -= 1;
        if (autoRemaining <= 0) {
          autoRemaining = AUTO_REFRESH_SECONDS;
          refreshAll();
        } else {
          updateAutoUi();
        }
      }, 1000);
    }
    updateAutoUi();
  }

  // 35-Gate Consensus Activation Matrix
  let activeGateFilter = "all";
  let gateSearchQuery = "";

  function updateFilterPillCounts() {
    const counts = getFeatureGateCounts(FEATURE_GATES);
    const map = [
      ["fg-filter-all", "All (" + counts.all + ")"],
      ["fg-filter-mainnet-active", "Mainnet Active (" + counts.mainnetActive + ")"],
      ["fg-filter-planned", "Planned (NEVER_ACTIVATED_BLOCK) (" + counts.planned + ")"],
      ["fg-filter-signet-active", "Signet Active (" + counts.signetActive + ")"],
    ];
    map.forEach(([id, label]) => {
      const el = $(id);
      if (el) el.textContent = label;
    });
  }

  function statusBadgeParts(statusStr) {
    const m = /^([A-Z]+)\s*\((.*)\)$/.exec(String(statusStr || ""));
    if (!m) return { tag: String(statusStr || ""), note: "", cls: "fg-badge-retired" };
    const tag = m[1];
    const note = m[2];
    const cls = tag === "ACTIVE"
      ? "fg-badge-active"
      : tag === "PLANNED"
        ? "fg-badge-planned"
        : "fg-badge-retired";
    return { tag, note, cls };
  }

  function renderFeatureGates() {
    const tbody = $("fg-tbody");
    const countEl = $("fg-count");
    if (!tbody) return;
    const filtered = filterFeatureGates(FEATURE_GATES, activeGateFilter, gateSearchQuery);
    tbody.textContent = "";

    if (countEl) {
      countEl.textContent = "Showing " + filtered.length + " of " + FEATURE_GATES.length + " gates";
    }

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "fg-empty";
      td.textContent = gateSearchQuery.trim()
        ? 'No consensus gates match "' + gateSearchQuery.trim() + '".'
        : "No consensus gates match the selected filter.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    filtered.forEach((g) => {
      const tr = document.createElement("tr");

      const tdGate = document.createElement("td");
      const gateCode = document.createElement("code");
      gateCode.className = "fg-gate-name";
      gateCode.textContent = g.gate;
      tdGate.appendChild(gateCode);

      const tdFeat = document.createElement("td");
      const featCode = document.createElement("code");
      featCode.textContent = g.featureId;
      tdFeat.appendChild(featCode);

      const tdMainnet = document.createElement("td");
      tdMainnet.className = "fg-num";
      tdMainnet.textContent = g.mainnet;

      const tdTr = document.createElement("td");
      tdTr.className = "fg-num";
      tdTr.textContent = g.testnetRegtest;

      const tdSignet = document.createElement("td");
      const signetBadge = document.createElement("span");
      const signetOn = g.signet !== "NEVER (INT_MAX)";
      signetBadge.className = "fg-badge " + (signetOn ? "fg-badge-signet-on" : "fg-badge-signet-off");
      signetBadge.textContent = signetOn ? "Block " + g.signet : g.signet;
      tdSignet.appendChild(signetBadge);

      const tdStatus = document.createElement("td");
      const parts = statusBadgeParts(g.status);
      const stBadge = document.createElement("span");
      stBadge.className = "fg-badge " + parts.cls;
      stBadge.textContent = parts.tag;
      tdStatus.appendChild(stBadge);
      if (parts.note) {
        const noteSpan = document.createElement("span");
        noteSpan.className = "fg-status-note";
        noteSpan.textContent = parts.note;
        tdStatus.appendChild(noteSpan);
      }

      const tdSource = document.createElement("td");
      const srcCode = document.createElement("code");
      srcCode.className = "fg-source";
      srcCode.textContent = g.sourceRef;
      tdSource.appendChild(srcCode);

      tr.appendChild(tdGate);
      tr.appendChild(tdFeat);
      tr.appendChild(tdMainnet);
      tr.appendChild(tdTr);
      tr.appendChild(tdSignet);
      tr.appendChild(tdStatus);
      tr.appendChild(tdSource);
      tbody.appendChild(tr);
    });
  }

  function initFeatureGates() {
    updateFilterPillCounts();
    const pills = document.querySelectorAll("[data-fg-filter]");
    pills.forEach((pill) => {
      pill.addEventListener("click", () => {
        activeGateFilter = pill.getAttribute("data-fg-filter") || "all";
        pills.forEach((p) => {
          const active = p === pill;
          p.classList.toggle("is-active", active);
          p.setAttribute("aria-pressed", active ? "true" : "false");
        });
        renderFeatureGates();
      });
    });

    const searchInput = $("fg-search");
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        gateSearchQuery = searchInput.value || "";
        renderFeatureGates();
      });
    }
    renderFeatureGates();
  }

  // Inline Signet Txid / Address Inspector
  let activeInspectController = null;

  function clearInspectorResult() {
    const err = $("inspector-error");
    const status = $("inspector-status");
    const res = $("inspector-result");
    if (err) {
      err.hidden = true;
      err.textContent = "";
    }
    if (status) {
      status.hidden = true;
      status.textContent = "";
    }
    if (res) res.hidden = true;
  }

  function showInspectorError(msg) {
    const err = $("inspector-error");
    const status = $("inspector-status");
    const res = $("inspector-result");
    if (status) {
      status.hidden = true;
      status.textContent = "";
    }
    if (res) res.hidden = true;
    if (err) {
      err.textContent = msg;
      err.hidden = false;
    }
  }

  function renderInspectorResult(parsed, data) {
    const res = $("inspector-result");
    const kindEl = $("inspector-kind");
    const targetEl = $("inspector-target");
    const linkEl = $("inspector-verifier-link");
    const kvEl = $("inspector-kv");
    const jsonEl = $("inspector-json");
    if (!res) return;

    if (kindEl) kindEl.textContent = parsed.kind === "tx" ? "Transaction" : "Address";
    if (targetEl) targetEl.textContent = parsed.value;
    if (linkEl) linkEl.href = parsed.verifierUrl;

    if (kvEl) {
      kvEl.textContent = "";
      buildInspectorKvEntries(parsed.kind, data).forEach((entry) => {
        const box = document.createElement("div");
        box.className = "inspector-kv-item";
        const dt = document.createElement("dt");
        dt.textContent = entry.label;
        const dd = document.createElement("dd");
        dd.textContent = entry.value;
        box.appendChild(dt);
        box.appendChild(dd);
        kvEl.appendChild(box);
      });
    }

    if (jsonEl) {
      jsonEl.textContent = JSON.stringify(data, null, 2);
    }
    res.hidden = false;
  }

  function initInspector() {
    const form = $("inspector-form");
    const input = $("inspector-input");
    const submitBtn = $("inspector-submit");
    const clearBtn = $("inspector-clear");
    const statusEl = $("inspector-status");
    if (!form || !input) return;

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        if (activeInspectController) {
          activeInspectController.abort();
          activeInspectController = null;
        }
        input.value = "";
        clearInspectorResult();
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Inspect";
        }
        input.focus();
      });
    }

    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      clearInspectorResult();
      const parsed = validateSignetQuery(input.value);
      if (!parsed.ok) {
        showInspectorError(parsed.error);
        return;
      }

      if (activeInspectController) {
        activeInspectController.abort();
      }
      const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
      activeInspectController = controller;
      const timer = controller ? setTimeout(() => controller.abort(), INSPECTOR_TIMEOUT_MS) : null;

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Querying…";
      }
      if (statusEl) {
        statusEl.textContent = "Querying " + parsed.endpoint + "…";
        statusEl.hidden = false;
      }

      const fetchOpts = { cache: "no-store" };
      if (controller) fetchOpts.signal = controller.signal;

      fetch(parsed.endpoint, fetchOpts)
        .then((r) => {
          if (r.status === 404) {
            throw new Error("Not found on public Signet verifier (HTTP 404).");
          }
          if (!r.ok) {
            throw new Error("Signet API returned HTTP " + r.status + ".");
          }
          return r.json().catch(() => {
            throw new Error("Signet API returned a non-JSON response.");
          });
        })
        .then((data) => {
          if (activeInspectController !== controller) return;
          if (statusEl) {
            statusEl.textContent = "Loaded from " + parsed.endpoint + " at " + new Date().toLocaleTimeString() + ".";
            statusEl.hidden = false;
          }
          renderInspectorResult(parsed, data);
        })
        .catch((err) => {
          if (activeInspectController !== controller) return;
          if (err && err.name === "AbortError") {
            showInspectorError("Request timed out or was cancelled. Try again or open signet.mastercoin.org directly.");
          } else {
            const msg = err && err.message && err.message.includes("HTTP")
              ? err.message
              : err && err.message && err.message.includes("non-JSON")
                ? err.message
                : "Could not reach signet-api.mastercoin.org right now. Open signet.mastercoin.org directly.";
            showInspectorError(msg);
          }
        })
        .finally(() => {
          if (timer !== null) clearTimeout(timer);
          if (activeInspectController === controller) activeInspectController = null;
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = "Inspect";
          }
        });
    });
  }

  // Event bindings
  const refreshBtn = $("st-refresh");
  if (refreshBtn) refreshBtn.addEventListener("click", refreshAll);

  const autoBtn = $("st-auto-refresh");
  if (autoBtn) autoBtn.addEventListener("click", toggleAutoRefresh);

  const copyRefillBtn = $("ft-copy-refill");
  if (copyRefillBtn) {
    copyRefillBtn.addEventListener("click", () => {
      if (!currentRefillAddr) return;
      const done = () => {
        const orig = copyRefillBtn.dataset.origLabel || copyRefillBtn.textContent;
        copyRefillBtn.dataset.origLabel = orig;
        copyRefillBtn.textContent = "Copied ✓";
        clearTimeout(copyRefillBtn._timer);
        copyRefillBtn._timer = setTimeout(() => {
          copyRefillBtn.textContent = orig;
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(currentRefillAddr).then(done, () => {});
      }
    });
  }

  if (typeof MutationObserver !== "undefined" && document.documentElement) {
    const themeObserver = new MutationObserver(() => {
      redrawGauges();
    });
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
  }

  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", redrawGauges);
    }
  }

  initFeatureGates();
  initInspector();
  redrawGauges();
  updateAutoUi();
  loadSignet();
  loadFaucet();
})(typeof globalThis !== "undefined" ? globalThis : this);
