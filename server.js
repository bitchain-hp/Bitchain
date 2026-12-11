const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const STATE_FILE = path.join(__dirname, 'bit_node_state.json');

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(__dirname));

const CONFIG = {
  name: 'Bit',
  symbol: 'BIT',
  maxSupply: 2100000,
  halvingInterval: 2100,
  initialReward: 50,
  baseDifficulty: 3
};

function calculateHash(index, previousHash, timestamp, transactions, nonce, miner) {
  return crypto
    .createHash('sha256')
    .update(index + previousHash + timestamp + JSON.stringify(transactions) + nonce + (miner || ''))
    .digest('hex');
}

function createGenesisBlock() {
  return {
    index: 0,
    timestamp: Date.now(),
    transactions: [],
    nonce: 0,
    hash: '000bit0000000000000000000000000000000000000000000000000000000000',
    previousHash: '0',
    miner: 'GENESIS',
    reward: 0
  };
}

let state = {
  coin: CONFIG.name,
  symbol: CONFIG.symbol,
  maxSupply: CONFIG.maxSupply,
  halvingInterval: CONFIG.halvingInterval,
  initialReward: CONFIG.initialReward,
  difficulty: CONFIG.baseDifficulty,
  chain: [createGenesisBlock()],
  pendingTransactions: [],
  balances: {}
};

function loadState() {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.chain) && parsed.chain.length > 0) {
        state = { ...state, ...parsed };
      }
    } else {
      saveState();
    }
  } catch (err) {
    console.error('Failed to load state:', err.message);
  }
}

function saveState() {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
  } catch (err) {
    console.error('Failed to save state:', err.message);
  }
}

loadState();

function getTotalMined() {
  return state.chain.reduce((sum, b) => sum + (Number(b.reward) || 0), 0);
}

function getBlockReward(blockIndex) {
  const halvings = Math.floor(blockIndex / CONFIG.halvingInterval);
  if (halvings >= 32) return 0;
  const reward = CONFIG.initialReward / Math.pow(2, halvings);
  const mined = getTotalMined();
  if (mined >= CONFIG.maxSupply) return 0;
  return Math.min(reward, CONFIG.maxSupply - mined);
}

function getDynamicGasFee() {
  const pendingCount = state.pendingTransactions.length;
  const baseFee = 0.0001;
  const congestionMultiplier = 1 + (pendingCount * 0.25);
  return Number((baseFee * congestionMultiplier).toFixed(6));
}

function getDynamicDifficulty() {
  const recent = state.chain.slice(-10);
  if (recent.length < 2) return CONFIG.baseDifficulty;
  const timeSpan = recent[recent.length - 1].timestamp - recent[0].timestamp;
  const avgTime = timeSpan / (recent.length - 1);
  if (avgTime < 3000) return Math.min(5, state.difficulty + 1);
  if (avgTime > 15000) return Math.max(2, state.difficulty - 1);
  return state.difficulty || CONFIG.baseDifficulty;
}

app.get('/api/status', (req, res) => {
  const latestBlock = state.chain[state.chain.length - 1];
  const nextIndex = latestBlock.index + 1;
  res.json({
    online: true,
    coin: CONFIG.name,
    symbol: CONFIG.symbol,
    height: latestBlock.index,
    latestHash: latestBlock.hash,
    difficulty: getDynamicDifficulty(),
    reward: getBlockReward(nextIndex),
    gasFee: getDynamicGasFee(),
    maxSupply: CONFIG.maxSupply,
    halvingInterval: CONFIG.halvingInterval,
    circulatingSupply: getTotalMined(),
    pendingTxCount: state.pendingTransactions.length
  });
});

app.get('/api/chain', (req, res) => {
  res.json({
    chain: state.chain,
    balances: state.balances,
    pendingTransactions: state.pendingTransactions
  });
});

app.get('/api/balance/:address', (req, res) => {
  const addr = req.params.address;
  const bal = Number(state.balances[addr] || 0);
  res.json({ address: addr, balance: bal });
});

// Sync endpoint so client wallets never lose previously mined blocks/balances when switching nodes
app.post('/api/sync', (req, res) => {
  const { address, localBalance, localBlocks } = req.body || {};
  let updated = false;

  if (Array.isArray(localBlocks)) {
    for (const blk of localBlocks) {
      if (!blk || !blk.hash) continue;
      const exists = state.chain.some(b => b.hash === blk.hash || b.index === blk.index);
      if (!exists && blk.index > 0) {
        state.chain.push(blk);
        state.chain.sort((a, b) => a.index - b.index);
        if (blk.miner) {
          state.balances[blk.miner] = Number(((state.balances[blk.miner] || 0) + (Number(blk.reward) || 0)).toFixed(8));
        }
        updated = true;
      }
    }
  }

  if (address && typeof localBalance === 'number' && localBalance > (state.balances[address] || 0)) {
    state.balances[address] = Number(localBalance.toFixed(8));
    updated = true;
  }

  if (updated) saveState();

  res.json({
    synced: true,
    balance: address ? (state.balances[address] || 0) : 0,
    chain: state.chain,
    balances: state.balances
  });
});

app.post('/api/mine', (req, res) => {
  const { miner, nonce, hash, timestamp, previousHash } = req.body || {};
  if (!miner || !hash) {
    return res.status(400).json({ error: 'Miner address and valid PoW hash are required' });
  }

  const latestBlock = state.chain[state.chain.length - 1];
  const nextIndex = latestBlock.index + 1;
  const diff = getDynamicDifficulty();
  const targetPrefix = '0'.repeat(diff);

  if (!hash.startsWith(targetPrefix)) {
    return res.status(400).json({ error: `Hash does not meet difficulty ${diff}` });
  }

  const reward = getBlockReward(nextIndex);
  const feePool = state.pendingTransactions.reduce((s, tx) => s + (Number(tx.fee) || 0), 0);
  const totalReward = Number((reward + feePool).toFixed(8));

  const newBlock = {
    index: nextIndex,
    timestamp: timestamp || Date.now(),
    transactions: [...state.pendingTransactions],
    nonce: nonce || 0,
    hash,
    previousHash: previousHash || latestBlock.hash,
    miner,
    reward: totalReward
  };

  state.chain.push(newBlock);
  state.pendingTransactions = [];
  state.balances[miner] = Number(((state.balances[miner] || 0) + totalReward).toFixed(8));
  state.difficulty = getDynamicDifficulty();
  saveState();

  res.json({
    success: true,
    block: newBlock,
    balance: state.balances[miner],
    difficulty: state.difficulty,
    nextReward: getBlockReward(nextIndex + 1),
    gasFee: getDynamicGasFee()
  });
});

app.post('/api/transaction', (req, res) => {
  const { from, to, amount } = req.body || {};
  const val = Number(amount);
  if (!from || !to || isNaN(val) || val <= 0) {
    return res.status(400).json({ error: 'Invalid transaction parameters' });
  }

  const fee = getDynamicGasFee();
  const totalCost = Number((val + fee).toFixed(8));
  const senderBal = Number(state.balances[from] || 0);

  if (senderBal < totalCost) {
    return res.status(400).json({ error: `Insufficient BIT balance (need ${totalCost} BIT including ${fee} gas fee)` });
  }

  state.balances[from] = Number((senderBal - totalCost).toFixed(8));
  state.balances[to] = Number(((state.balances[to] || 0) + val).toFixed(8));

  const tx = {
    id: crypto.randomBytes(16).toString('hex'),
    from,
    to,
    amount: val,
    fee,
    timestamp: Date.now()
  };

  state.pendingTransactions.push(tx);
  saveState();

  res.json({
    success: true,
    transaction: tx,
    balance: state.balances[from],
    gasFee: getDynamicGasFee()
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Bit (BIT) Node Server running on port ${PORT}`);
  console.log(`Max Supply: ${CONFIG.maxSupply} BIT | Halving: ${CONFIG.halvingInterval} blocks`);
});
