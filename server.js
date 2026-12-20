const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "chain-data.json");

const UNITS_PER_BIT = 100_000_000n;
const MAX_SUPPLY_UNITS = 2_100_000n * UNITS_PER_BIT;
const INITIAL_REWARD_UNITS = 10n * UNITS_PER_BIT;
const HALVING_INTERVAL = 2100n;
const MIN_FEE_UNITS = 1n;
const MAX_FEE_UNITS = 210n;
const BASE_DIFFICULTY = 18;
const MAX_DIFFICULTY = 64;
const MAX_TARGET_256 = (1n << 256n) - 1n;
const ADDRESS_PREFIX = "bs:";
const HEARTBEAT_TTL_SEC = 15;
const MAX_CHAIN_SYNC_BLOCKS = 5000;

const rateBuckets = new Map();
function allowRate(key, maxPerWindow, windowMs) {
  const now = Date.now();
  const entry = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  rateBuckets.set(key, entry);
  return entry.count <= maxPerWindow;
}

function dsha256Hex(inputStr) {
  const h1 = crypto.createHash("sha256").update(String(inputStr), "utf8").digest();
  return crypto.createHash("sha256").update(h1).digest("hex");
}

function buildPowHeaderPrefix(blk) {
  const blkDiff = typeof blk.difficulty === "number" ? blk.difficulty : BASE_DIFFICULTY;
  return JSON.stringify({
    chain_id: "BIT-P2P-MAINNET-V2",
    symbol: "BIT",
    index: blk.index,
    prevHash: blk.prevHash,
    timestamp: blk.timestamp,
    difficulty: blkDiff,
    activeMiners: Number(blk.activeMiners || 1),
    miner: blk.miner,
    rewardUnits: String(blk.rewardUnits ?? "0"),
    feesUnits: String(blk.feesUnits ?? "0"),
    tx: blk.tx || null
  });
}

function hashBlockCandidate(blk) {
  return dsha256Hex(`${buildPowHeaderPrefix(blk)}|${Number(blk.nonce || 0)}`);
}

function makeGenesisBlock() {
  const g = {
    index: 0,
    prevHash: "0".repeat(64),
    timestamp: 1767225600,
    difficulty: 16,
    activeMiners: 1,
    nonce: 0,
    miner: "GENESIS",
    rewardUnits: "0",
    feesUnits: "0",
    tx: null
  };
  g.hash = hashBlockCandidate(g);
  return g;
}

function calculateBlockRewardUnits(blockHeight, currentMintedUnits) {
  const h = BigInt(blockHeight);
  if (h <= 0n || currentMintedUnits >= MAX_SUPPLY_UNITS) return 0n;
  const halvings = h / HALVING_INTERVAL;
  const shift = halvings >= 64n ? 64n : halvings;
  const scheduled = INITIAL_REWARD_UNITS >> shift;
  const capLeft = MAX_SUPPLY_UNITS - currentMintedUnits;
  return scheduled < capLeft ? scheduled : capLeft;
}

function getTargetForDifficulty(difficultyVal) {
  const safeDiff = Math.min(250, Math.max(1, Number(difficultyVal) || BASE_DIFFICULTY));
  return MAX_TARGET_256 >> BigInt(safeDiff);
}

function verifyPowTargetForBlock(blk) {
  if (!blk || typeof blk !== "object") return false;
  if (!/^[0-9a-f]{64}$/i.test(String(blk.hash || ""))) return false;
  const computed = hashBlockCandidate(blk);
  if (computed !== String(blk.hash).toLowerCase()) return false;
  const blkDiff = typeof blk.difficulty === "number" ? blk.difficulty : BASE_DIFFICULTY;
  return BigInt("0x" + computed) <= getTargetForDifficulty(blkDiff);
}

function validateBitAddress(addr) {
  if (typeof addr !== "string") return false;
  const lower = addr.trim().toLowerCase();
  if (!lower.startsWith(ADDRESS_PREFIX)) return false;
  const hexPart = lower.slice(ADDRESS_PREFIX.length);
  if (!/^[0-9a-f]{38}$/.test(hexPart)) return false;
  const digest32 = hexPart.slice(0, 32);
  const checksum6 = hexPart.slice(32);
  const expectedChk = dsha256Hex("BIT_ADDR_CHK:" + digest32).slice(0, 6);
  return checksum6 === expectedChk;
}

function canonicalTxMessage(txObj) {
  return JSON.stringify({
    from: String(txObj.from || "").trim().toLowerCase(),
    to: String(txObj.to || "").trim().toLowerCase(),
    amountUnits: String(txObj.amountUnits || "0"),
    feeUnits: String(txObj.feeUnits || "0"),
    txNonce: String(txObj.txNonce || ""),
    timestamp: Number(txObj.timestamp || 0)
  });
}

function verifyTransactionSignature(txPayload) {
  if (!txPayload || typeof txPayload !== "object") return false;
  if (!txPayload.signatureHex || !txPayload.senderPubKeyHex) return false;
  if (!/^[0-9a-f]{64,}$/i.test(String(txPayload.signatureHex))) return false;
  if (!/^[0-9a-f]{64,}$/i.test(String(txPayload.senderPubKeyHex))) return false;
  if (!/^[0-9a-f]{8,}$/i.test(String(txPayload.txNonce || ""))) return false;
  if (!validateBitAddress(txPayload.from) || !validateBitAddress(txPayload.to)) return false;
  if (String(txPayload.from).trim().toLowerCase() === String(txPayload.to).trim().toLowerCase()) {
    return false;
  }

  try {
    const pubKeyDer = Buffer.from(String(txPayload.senderPubKeyHex).trim(), "hex");
    const sigBuf = Buffer.from(String(txPayload.signatureHex).trim(), "hex");
    const msgBuf = Buffer.from(canonicalTxMessage(txPayload), "utf8");
    const keyObj = crypto.createPublicKey({
      key: pubKeyDer,
      format: "der",
      type: "spki"
    });
    return crypto.verify("sha256", msgBuf, keyObj, sigBuf);
  } catch (_) {
    return false;
  }
}

function auditChainBalancesAndReplay(chainArr) {
  const balances = new Map();
  let mintedTotal = 0n;

  const addBal = (addr, delta) => {
    if (!addr) return;
    const key = String(addr).trim().toLowerCase();
    balances.set(key, (balances.get(key) || 0n) + delta);
  };

  for (let i = 1; i < chainArr.length; i++) {
    const b = chainArr[i];
    if (!b || typeof b !== "object") {
      return { ok: false, badIndex: i, reason: "malformed_block", balances };
    }
    const rew = BigInt(b.rewardUnits || "0");
    const fee = BigInt(b.feesUnits || "0");
    const expectedRew = calculateBlockRewardUnits(i, mintedTotal);
    if (rew < 0n || rew > expectedRew) {
      return { ok: false, badIndex: i, reason: "invalid_block_reward", balances };
    }
    mintedTotal += rew;
    if (mintedTotal > MAX_SUPPLY_UNITS) {
      return { ok: false, badIndex: i, reason: "supply_cap_exceeded", balances };
    }

    const miner = String(b.miner || "").trim().toLowerCase();
    if (b.tx && typeof b.tx === "object") {
      const txFrom = String(b.tx.from || "").trim().toLowerCase();
      const txTo = String(b.tx.to || "").trim().toLowerCase();
      const amt = BigInt(b.tx.amountUnits || "0");
      const txFee = BigInt(b.tx.feeUnits || "0");
      if (!txFrom || !txTo || txFrom === txTo || amt < 1n || txFee < MIN_FEE_UNITS || txFee > MAX_FEE_UNITS || fee !== txFee) {
        return { ok: false, badIndex: i, reason: "invalid_tx_fields", balances };
      }
      const senderCurr = balances.get(txFrom) || 0n;
      if (senderCurr < amt + txFee) {
        return { ok: false, badIndex: i, reason: "overspend_at_block_" + i, balances };
      }
      balances.set(txFrom, senderCurr - (amt + txFee));
      addBal(txTo, amt);
      if (miner && miner !== "genesis") addBal(miner, rew + txFee);
    } else {
      if (fee !== 0n) return { ok: false, badIndex: i, reason: "unexpected_fee", balances };
      if (miner && miner !== "genesis") addBal(miner, rew);
    }
  }
  return { ok: true, badIndex: -1, reason: "ok", balances };
}

function verifyChainIntegrity(chainArr) {
  if (!Array.isArray(chainArr) || chainArr.length === 0) {
    return { valid: false, badIndex: 0, reason: "empty_chain" };
  }
  const expectedGenesis = makeGenesisBlock();
  const g = chainArr[0];
  if (!g || g.index !== 0 || g.prevHash !== expectedGenesis.prevHash || String(g.hash || "").toLowerCase() !== expectedGenesis.hash) {
    return { valid: false, badIndex: 0, reason: "invalid_genesis" };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const seenTxIds = new Set();
  const seenTxNonces = new Set();

  for (let i = 1; i < chainArr.length; i++) {
    const curr = chainArr[i];
    const prev = chainArr[i - 1];
    if (!curr || curr.index !== i || curr.prevHash !== prev.hash) {
      return { valid: false, badIndex: i, reason: "broken_link" };
    }
    const ts = Number(curr.timestamp || 0);
    if (!Number.isFinite(ts) || ts < Number(prev.timestamp || 0) - 300 || ts > nowSec + 300) {
      return { valid: false, badIndex: i, reason: "invalid_timestamp" };
    }
    if (!verifyPowTargetForBlock(curr)) {
      return { valid: false, badIndex: i, reason: "invalid_pow_hash" };
    }
    if (curr.tx && typeof curr.tx === "object") {
      const txId = String(curr.tx.txId || "");
      const nonceKey = `${String(curr.tx.from || "").toLowerCase()}:${String(curr.tx.txNonce || "")}`;
      if (txId) {
        if (seenTxIds.has(txId)) {
          return { valid: false, badIndex: i, reason: "duplicate_tx" };
        }
        seenTxIds.add(txId);
      }
      if (curr.tx.txNonce) {
        if (seenTxNonces.has(nonceKey)) {
          return { valid: false, badIndex: i, reason: "duplicate_tx_nonce" };
        }
        seenTxNonces.add(nonceKey);
      }
      if (!verifyTransactionSignature(curr.tx)) {
        return { valid: false, badIndex: i, reason: "invalid_tx_signature" };
      }
    }
  }

  const ledger = auditChainBalancesAndReplay(chainArr);
  if (!ledger.ok) {
    return { valid: false, badIndex: ledger.badIndex, reason: ledger.reason };
  }
  return { valid: true, badIndex: -1, reason: "ok" };
}

let nodeState = {
  chain: [makeGenesisBlock()],
  mempool: [],
  peers: [],
  heartbeats: {}
};

function saveNodeState() {
  try {
    const tmpFile = DATA_FILE + ".tmp";
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({
        chain: nodeState.chain,
        mempool: nodeState.mempool,
        peers: nodeState.peers
      }, null, 2),
      "utf8"
    );
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    console.error("Failed to save chain-data.json:", err.message);
  }
}

function loadNodeState() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      saveNodeState();
      return;
    }
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && Array.isArray(raw.chain) && raw.chain.length > 0) {
      const check = verifyChainIntegrity(raw.chain);
      if (check.valid) {
        nodeState.chain = raw.chain;
      }
    }
    if (raw && Array.isArray(raw.mempool)) {
      nodeState.mempool = raw.mempool.filter((tx) => verifyTransactionSignature(tx));
    }
    if (raw && Array.isArray(raw.peers)) {
      nodeState.peers = raw.peers.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u));
    }
  } catch (err) {
    console.error("Failed to load chain-data.json:", err.message);
  }
}

function pruneExpiredHeartbeats() {
  const nowSec = Math.floor(Date.now() / 1000);
  for (const [addr, info] of Object.entries(nodeState.heartbeats)) {
    if (!info || nowSec - Number(info.ts || 0) > HEARTBEAT_TTL_SEC) {
      delete nodeState.heartbeats[addr];
    }
  }
}

function pruneMempool() {
  const confirmed = new Set();
  for (let i = 1; i < nodeState.chain.length; i++) {
    const tx = nodeState.chain[i] && nodeState.chain[i].tx;
    if (tx && tx.txId) confirmed.add(String(tx.txId));
  }
  nodeState.mempool = nodeState.mempool.filter(
    (tx) => tx && tx.txId && !confirmed.has(String(tx.txId)) && verifyTransactionSignature(tx)
  );
}

function getActiveMinersCount() {
  pruneExpiredHeartbeats();
  let count = 0;
  for (const [addr, info] of Object.entries(nodeState.heartbeats)) {
    if (addr && info && info.active) {
      count += 1;
    }
  }
  return Math.max(1, count);
}

function getNextDifficulty() {
  const nextH = nodeState.chain.length;
  const halvingSteps = Math.floor(nextH / Number(HALVING_INTERVAL));
  const miners = getActiveMinersCount();
  const boost = miners > 1 ? (miners - 1) * 2 + Math.floor(Math.log2(miners)) : 0;
  return Math.min(MAX_DIFFICULTY, Math.max(BASE_DIFFICULTY, BASE_DIFFICULTY + halvingSteps + boost));
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString("utf8");
      if (body.length > 5_000_000) reject(new Error("Payload too large"));
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

loadNodeState();

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    });
    res.end();
    return;
  }

  const cleanUrl = (req.url || "/").split("?")[0];
  const clientIp = String(req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "unknown");

  if (req.method === "GET" && (cleanUrl === "/" || cleanUrl === "/health")) {
    return sendJson(res, 200, {
      ok: true,
      chainId: "BIT-P2P-MAINNET-V2",
      height: Math.max(0, nodeState.chain.length - 1),
      mempoolCount: nodeState.mempool.length,
      activeMiners: getActiveMinersCount()
    });
  }

  if (req.method === "GET" && cleanUrl === "/api/chain") {
    pruneMempool();
    return sendJson(res, 200, {
      chain: nodeState.chain,
      mempool: nodeState.mempool,
      activeMiners: getActiveMinersCount(),
      nextDifficulty: getNextDifficulty(),
      peers: nodeState.peers
    });
  }

  if (req.method === "POST" && cleanUrl === "/api/chain") {
    if (!allowRate(`chain:${clientIp}`, 20, 60000)) {
      return sendJson(res, 429, { ok: false, error: "Too many chain sync requests" });
    }
    try {
      const data = await readJsonBody(req);
      const incomingChain = Array.isArray(data.chain) ? data.chain : null;
      if (!incomingChain || incomingChain.length <= nodeState.chain.length) {
        return sendJson(res, 409, {
          ok: false,
          error: "Incoming chain is not longer than server chain",
          height: Math.max(0, nodeState.chain.length - 1)
        });
      }
      if (incomingChain.length > MAX_CHAIN_SYNC_BLOCKS) {
        return sendJson(res, 413, { ok: false, error: "Chain length exceeds sync limit" });
      }
      const check = verifyChainIntegrity(incomingChain);
      if (!check.valid) {
        return sendJson(res, 400, { ok: false, error: check.reason, badIndex: check.badIndex });
      }
      nodeState.chain = incomingChain;
      pruneMempool();
      saveNodeState();
      return sendJson(res, 200, { ok: true, height: nodeState.chain.length - 1 });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  if (req.method === "POST" && cleanUrl === "/api/heartbeat") {
    if (!allowRate(`hb:${clientIp}`, 120, 60000)) {
      return sendJson(res, 429, { ok: false, error: "Too many heartbeats" });
    }
    try {
      const data = await readJsonBody(req);
      const addr = String(data.address || "").trim().toLowerCase();
      if (addr) {
        nodeState.heartbeats[addr] = {
          active: Boolean(data.active),
          ts: Math.floor(Date.now() / 1000)
        };
      }
      if (typeof data.peerUrl === "string" && /^https?:\/\//i.test(data.peerUrl.trim())) {
        const cleanPeer = data.peerUrl.trim().replace(/\/+$/, "");
        if (!nodeState.peers.includes(cleanPeer)) {
          nodeState.peers.push(cleanPeer);
          saveNodeState();
        }
      }
      return sendJson(res, 200, {
        ok: true,
        activeMiners: getActiveMinersCount()
      });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  if (req.method === "POST" && cleanUrl === "/api/tx") {
    if (!allowRate(`tx:${clientIp}`, 60, 60000)) {
      return sendJson(res, 429, { ok: false, error: "Too many transactions" });
    }
    try {
      const data = await readJsonBody(req);
      const tx = data && data.tx ? data.tx : data;
      if (!tx || !tx.txId || !tx.from || !tx.to) {
        return sendJson(res, 400, { ok: false, error: "Invalid transaction payload" });
      }
      if (!verifyTransactionSignature(tx)) {
        return sendJson(res, 400, { ok: false, error: "Invalid transaction signature" });
      }
      const amt = BigInt(tx.amountUnits || "0");
      const fee = BigInt(tx.feeUnits || "0");
      if (amt < 1n || fee < MIN_FEE_UNITS || fee > MAX_FEE_UNITS) {
        return sendJson(res, 400, { ok: false, error: "Invalid amount or fee" });
      }
      const ledger = auditChainBalancesAndReplay(nodeState.chain);
      const senderBal = ledger.ok ? (ledger.balances.get(String(tx.from).trim().toLowerCase()) || 0n) : 0n;
      const pendingSpend = nodeState.mempool
        .filter((m) => String(m.from || "").trim().toLowerCase() === String(tx.from).trim().toLowerCase() && String(m.txId) !== String(tx.txId))
        .reduce((acc, m) => acc + BigInt(m.amountUnits || "0") + BigInt(m.feeUnits || "0"), 0n);
      if (senderBal < amt + fee + pendingSpend) {
        return sendJson(res, 400, { ok: false, error: "Insufficient balance" });
      }
      const exists = nodeState.mempool.some((m) => String(m.txId) === String(tx.txId));
      if (!exists) {
        nodeState.mempool.push(tx);
        saveNodeState();
      }
      return sendJson(res, 200, { ok: true, mempoolCount: nodeState.mempool.length });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  if (req.method === "POST" && cleanUrl === "/api/block") {
    if (!allowRate(`blk:${clientIp}`, 60, 60000)) {
      return sendJson(res, 429, { ok: false, error: "Too many block submissions" });
    }
    try {
      const data = await readJsonBody(req);
      const blk = data && data.block ? data.block : null;
      if (!blk || typeof blk.index !== "number") {
        return sendJson(res, 400, { ok: false, error: "Missing block" });
      }

      const tip = nodeState.chain[nodeState.chain.length - 1];
      if (blk.index === tip.index + 1) {
        const candidateChain = nodeState.chain.concat([blk]);
        const check = verifyChainIntegrity(candidateChain);
        if (!check.valid) {
          return sendJson(res, 400, { ok: false, error: check.reason, badIndex: check.badIndex });
        }
        nodeState.chain = candidateChain;
        pruneMempool();
        saveNodeState();
        return sendJson(res, 200, { ok: true, height: nodeState.chain.length - 1 });
      }

      if (blk.index <= tip.index) {
        return sendJson(res, 409, { ok: false, error: "Chain already at or ahead of this height", height: tip.index });
      }

      return sendJson(res, 409, { ok: false, error: "Block height gap", height: tip.index });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  return sendJson(res, 404, { ok: false, error: "Not found" });
});

server.listen(PORT, () => {
  console.log(`Bit Node server listening on port ${PORT} (height #${nodeState.chain.length - 1})`);
});
