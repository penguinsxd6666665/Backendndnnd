
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const bodyParser = require('body-parser');
const sqlite3 = require('sqlite3').verbose();
const jwt = require('jsonwebtoken');
const bs58 = require('bs58');
const nacl = require('tweetnacl');
const rateLimit = require('express-rate-limit');
const winston = require('winston');
const cron = require('node-cron');
const { Connection, PublicKey } = require('@solana/web3.js');

// Load config
const CONFIG = JSON.parse(fs.readFileSync(path.join(__dirname,'config.json')));

const app = express();
const PORT = process.env.PORT || 3001;
const SECRET = process.env.JWT_SECRET || 'dev_secret';
const RPC_URL = process.env.RPC_URL || 'https://api.devnet.solana.com'; // default devnet for safety
const connection = new Connection(RPC_URL, 'confirmed');
const TREASURY_WALLET = new PublicKey(process.env.TREASURY_WALLET || 'Eu94CJ1rjdLSXQHNfj6zRFqn4iuhUvTNpJhP9poXigsh');
const DONOR_THRESHOLD = parseFloat(process.env.DONOR_THRESHOLD || CONFIG.donorThreshold);

app.use(bodyParser.json());

// Logging with winston
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
  transports: [
    new winston.transports.File({ filename: 'combined.log' }),
    new winston.transports.Console()
  ]
});

// Rate limiter for public endpoints
const publicLimiter = rateLimit({ windowMs: 10*1000, max: 20, message: 'Too many requests' });
app.use(['/api/leaderboard'], publicLimiter);

// DB
const dbFile = path.join(__dirname,'db.sqlite');
const db = new sqlite3.Database(dbFile);
db.serialize(()=>{
  db.run("CREATE TABLE IF NOT EXISTS nonces (wallet TEXT PRIMARY KEY, nonce TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS xp (wallet TEXT PRIMARY KEY, xp INTEGER DEFAULT 0, level INTEGER DEFAULT 1)");
  db.run("CREATE TABLE IF NOT EXISTS donations (id INTEGER PRIMARY KEY AUTOINCREMENT, wallet TEXT, amount REAL, date TEXT, tx TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS premium (wallet TEXT PRIMARY KEY, active INTEGER DEFAULT 0, tx TEXT, date TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY AUTOINCREMENT, wallet TEXT, claimed REAL, commission REAL, tx TEXT, date TEXT, actual_claimed REAL DEFAULT 0)");
});

// Scheduled cleanup: remove nonces older than 24h and trim old claims (example)
cron.schedule('0 * * * *', ()=>{ // hourly
  try{
    db.run("DELETE FROM nonces WHERE rowid IN (SELECT rowid FROM nonces WHERE length(nonce)=0)"); // placeholder cleanup
    logger.info('Scheduled cleanup ran');
  }catch(e){ logger.error('cleanup error', e); }
});

// Nonce auth endpoints
app.get('/api/auth/nonce/:wallet',(req,res)=>{
  const wallet = req.params.wallet;
  const nonce = Math.floor(Math.random()*1e9).toString();
  db.run('INSERT OR REPLACE INTO nonces(wallet,nonce) VALUES(?,?)',[wallet,nonce], err=>{ if(err) logger.error(err); });
  res.json({ nonce, expires_in: CONFIG.jwtExpirySeconds });
});

app.post('/api/auth/verify', (req,res)=>{
  try{
    const { wallet, signature } = req.body;
    db.get('SELECT nonce FROM nonces WHERE wallet = ?', [wallet], (err,row)=>{
      if(err || !row) return res.status(400).send('no nonce');
      try{
        const pub = new Uint8Array(bs58.decode(wallet));
        const sig = new Uint8Array(bs58.decode(signature));
        const ok = nacl.sign.detached.verify(new TextEncoder().encode(row.nonce), sig, pub);
        if(!ok) return res.status(401).send('invalid signature');
      }catch(e){ return res.status(400).send('verify failed'); }
      const token = jwt.sign({ wallet }, SECRET, { expiresIn: CONFIG.jwtExpirySeconds });
      db.run('DELETE FROM nonces WHERE wallet = ?', [wallet]);
      res.json({ token, expires_in: CONFIG.jwtExpirySeconds });
    });
  }catch(e){ logger.error(e); res.status(500).send('err'); }
});

// JWT refresh endpoint - ask frontend to reauthenticate when token expires; simple implementation: provide new nonce
app.post('/api/auth/refresh', (req,res)=>{
  const { wallet } = req.body;
  if(!wallet) return res.status(400).send('missing wallet');
  const nonce = Math.floor(Math.random()*1e9).toString();
  db.run('INSERT OR REPLACE INTO nonces(wallet,nonce) VALUES(?,?)',[wallet,nonce]);
  res.json({ nonce, expires_in: CONFIG.jwtExpirySeconds });
});

// Auth middleware
function auth(req,res,next){
  const h = req.headers.authorization;
  if(!h) return res.status(401).send('no auth');
  const token = h.split(' ')[1];
  try{ req.user = jwt.verify(token, SECRET); next(); }catch(e){ return res.status(401).send('invalid'); }
}

// Donation verification
app.post('/api/donate', auth, async (req,res)=>{
  try{
    const { tx } = req.body;
    if(!tx) return res.status(400).send('missing tx');
    const info = await connection.getTransaction(tx, { commitment: 'confirmed' });
    if(!info || !info.meta) return res.status(400).send('tx not found or no meta');
    const treasuryPresent = info.transaction.message.accountKeys.some(k=>k.toBase58() === TREASURY_WALLET.toBase58());
    if(!treasuryPresent) return res.status(400).send('treasury not in tx');
    const pre = info.meta.preBalances[0] || 0;
    const post = info.meta.postBalances[0] || 0;
    const lam = pre - post;
    const sol = Math.round((lam/1e9) * 1e6)/1e6; // round to 6 decimals
    const wallet = req.user.wallet;
    db.run('INSERT INTO donations (wallet,amount,date,tx) VALUES (?,?,datetime("now"),?)', [wallet, sol, tx]);
    logger.info('donation', { wallet, amount: sol, tx });
    res.json({ success:true, amount: sol });
  }catch(e){ logger.error('donate verify error', e); res.status(500).send('verify error'); }
});

// Premium verification
app.post('/api/premium/verify', auth, async (req,res)=>{
  try{
    const { tx } = req.body;
    if(!tx) return res.status(400).send('missing tx');
    const info = await connection.getTransaction(tx, { commitment: 'confirmed' });
    if(!info || !info.meta) return res.status(400).send('tx not found or no meta');
    const treasuryPresent = info.transaction.message.accountKeys.some(k=>k.toBase58() === TREASURY_WALLET.toBase58());
    if(!treasuryPresent) return res.status(400).send('treasury not in tx');
    const pre = info.meta.preBalances[0] || 0;
    const post = info.meta.postBalances[0] || 0;
    const lam = pre - post;
    if(lam < Math.round(CONFIG.premiumFee * 1e9)) return res.status(400).send('amount too low');
    const wallet = req.user.wallet;
    const date = new Date().toISOString();
    db.run('INSERT OR REPLACE INTO premium (wallet,active,tx,date) VALUES (?,?,?,?)', [wallet,1,tx,date]);
    logger.info('premium', { wallet, tx });
    res.json({ success:true });
  }catch(e){ logger.error('premium verify error', e); res.status(500).send('verify error'); }
});

// Report claim and verify close txs
app.post('/api/update', auth, async (req,res)=>{
  try{
    const wallet = req.user.wallet;
    const claimed = Math.round((parseFloat(req.body.claimed) || 0) * 1e6) / 1e6;
    const commission = Math.round((parseFloat(req.body.commission) || 0) * 1e6) / 1e6;
    const txRaw = req.body.tx || '';
    const txs = txRaw.split(',').map(s=>s.trim()).filter(Boolean);
    let actual = 0;
    for(const s of txs){
      try{
        const info = await connection.getTransaction(s, { commitment: 'confirmed' });
        if(info && info.meta){
          const pre = info.meta.preBalances[0] || 0;
          const post = info.meta.postBalances[0] || 0;
          actual += (pre - post) / 1e9;
        }
      }catch(e){ logger.warn('tx verify error', e); }
    }
    actual = Math.round(actual * 1e6) / 1e6;
    const date = new Date().toISOString();
    db.run('INSERT INTO claims (wallet,claimed,commission,tx,date,actual_claimed) VALUES (?,?,?,?,?,?)', [wallet, claimed, commission, txs.join(','), date, actual]);
    const base = actual > 0 ? actual : claimed;
    const gain = Math.floor(base * 1000);
    db.get('SELECT xp,level FROM xp WHERE wallet = ?', [wallet], (err,row)=>{
      const cur = row && row.xp ? row.xp : 0;
      const newXp = cur + gain;
      const newLevel = Math.floor(Math.sqrt(newXp / 100)) + 1;
      db.run('INSERT INTO xp (wallet,xp,level) VALUES (?,?,?) ON CONFLICT(wallet) DO UPDATE SET xp=?,level=?', [wallet,newXp,newLevel,newXp,newLevel]);
    });
    logger.info('claim reported', { wallet, claimed, actual });
    res.json({ success:true, actual_claimed: actual });
  }catch(e){ logger.error('update error', e); res.status(500).send('err'); }
});

// Donation history (private)
app.get('/api/donations/:wallet', auth, (req,res)=>{
  const w = req.params.wallet;
  if(req.user.wallet !== w) return res.status(403).send('forbidden');
  db.all('SELECT amount,date FROM donations WHERE wallet = ? ORDER BY date DESC LIMIT 100', [w], (e,rows)=>{
    if(e) return res.status(500).send('db err');
    res.json({ donations: rows.map(r=>({ amount: r.amount, date: r.date })) });
  });
});

// Leaderboard (masked)
function maskWallet(w){
  if(!w || w.length < 8) return '****';
  return w.slice(0,4) + '...' + w.slice(-4);
}
app.get('/api/leaderboard', (req,res)=>{
  db.all('SELECT wallet, SUM(amount) as total FROM donations GROUP BY wallet ORDER BY total DESC LIMIT 10', [], (e,donors)=>{
    if(e) return res.status(500).send('db err');
    const donorsMasked = donors.map(d=>({ walletMasked: maskWallet(d.wallet), total: Math.round(d.total*1e6)/1e6 }));
    db.all('SELECT wallet, SUM(actual_claimed) as totalClaimed FROM claims GROUP BY wallet ORDER BY totalClaimed DESC LIMIT 10', [], (e2,claimers)=>{
      if(e2) return res.status(500).send('db err');
      const claimersMasked = claimers.map(c=>({ walletMasked: maskWallet(c.wallet), totalClaimed: Math.round(c.totalClaimed*1e6)/1e6 }));
      res.json({ donors: donorsMasked, claimers: claimersMasked });
    });
  });
});

app.listen(PORT, ()=>console.log('Backend running on', PORT));
