const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { MongoClient } = require('mongodb');

const app = express();
const PORT = process.env.PORT || 3000;
const CONFIG_PATH = path.join(__dirname, 'data', 'site-config.json');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Optional MongoDB Atlas persistence
let configCollection = null;
async function initDatabase() {
  if (!process.env.MONGODB_URI) {
    console.log('MONGODB_URI not set — using data/site-config.json (plus GitHub Sync if configured).');
    return;
  }
  try {
    const client = new MongoClient(process.env.MONGODB_URI);
    await client.connect();
    const db = client.db(process.env.MONGODB_DB || 'skstudio_cms');
    configCollection = db.collection('site_config');
    const existing = await configCollection.findOne({ _id: 'main' });
    if (!existing) {
      const seed = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
      await configCollection.insertOne({ _id: 'main', ...seed });
    }
    console.log('Connected to MongoDB Atlas for persistent CMS storage.');
  } catch (err) {
    console.error('MongoDB connection failed, falling back to local JSON:', err.message);
    configCollection = null;
  }
}

// Optional GitHub Repo Sync so Admin edits become the permanent default in data/site-config.json
async function syncConfigToGitHub(newConfig) {
  const token = process.env.GITHUB_TOKEN;
  const repo = process.env.GITHUB_REPO;
  const branch = process.env.GITHUB_BRANCH || 'main';
  if (!token || !repo || typeof fetch !== 'function') return false;

  const apiUrl = `https://api.github.com/repos/${repo}/contents/data/site-config.json`;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'SK-STUDIO-CMS'
  };

  let sha;
  const getRes = await fetch(`${apiUrl}?ref=${branch}`, { headers });
  if (getRes.ok) {
    const meta = await getRes.json();
    sha = meta.sha;
  }

  const contentB64 = Buffer.from(JSON.stringify(newConfig, null, 2), 'utf8').toString('base64');
  const putRes = await fetch(apiUrl, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: 'Update default site-config.json from SK STUDIO Admin Panel',
      content: contentB64,
      branch,
      ...(sha ? { sha } : {})
    })
  });
  return putRes.ok;
}

async function readSiteConfig() {
  if (configCollection) {
    const doc = await configCollection.findOne({ _id: 'main' });
    if (doc) {
      const { _id, ...rest } = doc;
      return rest;
    }
  }
  return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
}

async function writeSiteConfig(newConfig) {
  if (configCollection) {
    await configCollection.updateOne(
      { _id: 'main' },
      { $set: newConfig },
      { upsert: true }
    );
  }
  try {
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(newConfig, null, 2), 'utf8');
  } catch (e) {}

  let syncedToGitHub = false;
  try {
    syncedToGitHub = await syncConfigToGitHub(newConfig);
  } catch (e) {
    console.error('GitHub sync skipped/failed:', e.message);
  }
  return { syncedToGitHub };
}

// 2-Step Dual Credentials (hashed with scrypt at startup)
const STEP1_SALT = crypto.randomBytes(16).toString('hex');
const STEP2_SALT = crypto.randomBytes(16).toString('hex');
const CREDENTIALS = {
  step1: {
    username: 'SKSTUDIO',
    hash: crypto.scryptSync(process.env.ADMIN_PASS_1 || 'Salman07', STEP1_SALT, 64)
  },
  step2: {
    username: 'EVERSINE',
    hash: crypto.scryptSync(process.env.ADMIN_PASS_2 || '04037', STEP2_SALT, 64)
  }
};

function verifySecret(input, salt, expectedHash) {
  const derived = crypto.scryptSync(String(input || ''), salt, 64);
  return crypto.timingSafeEqual(derived, expectedHash);
}

function safeEqualText(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  if (!safeEqualText(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

app.use(helmet({
  contentSecurityPolicy: false,
  xFrameOptions: { action: 'deny' }
}));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please wait 15 minutes and try again.' }
});

function noIndexHeaders(req, res, next) {
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  next();
}

function requireAdminAuth(req, res, next) {
  const token = req.cookies.sk_admin_session;
  const session = verifyToken(token);
  if (!session || session.role !== 'admin_verified_2step') {
    if (req.path.startsWith('/api/')) {
      return res.status(401).json({ error: 'Unauthorized. Complete 2-step verification.' });
    }
    return res.redirect('/admin-login');
  }
  req.adminSession = session;
  next();
}

// Serve robots.txt
app.get('/robots.txt', (req, res) => {
  res.sendFile(path.join(__dirname, 'robots.txt'));
});

// Public API to read customized site configuration
app.get('/api/site-config', async (req, res) => {
  try {
    const cfg = await readSiteConfig();
    res.json(cfg);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load site configuration' });
  }
});

// Separate Admin Login Page (completely hidden from public navigation & Google)
app.get('/admin-login', noIndexHeaders, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin-login.html'));
});

// Protected Admin Panel Dashboard
app.get('/admin', noIndexHeaders, requireAdminAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.post('/api/admin/login-step1', authLimiter, noIndexHeaders, (req, res) => {
  const { username, password } = req.body || {};
  const userOk = safeEqualText(username, CREDENTIALS.step1.username);
  const passOk = verifySecret(password, STEP1_SALT, CREDENTIALS.step1.hash);
  if (!userOk || !passOk) {
    return res.status(401).json({ error: 'Invalid Step 1 credentials.' });
  }
  const challengeToken = signToken({ stage: 'step1_passed', exp: Date.now() + 5 * 60 * 1000 });
  res.cookie('sk_admin_challenge', challengeToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 5 * 60 * 1000
  });
  res.json({ ok: true, nextStep: 2 });
});

app.post('/api/admin/login-step2', authLimiter, noIndexHeaders, (req, res) => {
  const challenge = verifyToken(req.cookies.sk_admin_challenge);
  if (!challenge || challenge.stage !== 'step1_passed') {
    return res.status(401).json({ error: 'Step 1 verification expired or missing. Start from Step 1.' });
  }
  const { username, password } = req.body || {};
  const userOk = safeEqualText(username, CREDENTIALS.step2.username);
  const passOk = verifySecret(password, STEP2_SALT, CREDENTIALS.step2.hash);
  if (!userOk || !passOk) {
    return res.status(401).json({ error: 'Invalid Step 2 credentials.' });
  }
  res.clearCookie('sk_admin_challenge');
  const sessionToken = signToken({ role: 'admin_verified_2step', exp: Date.now() + 2 * 60 * 60 * 1000 });
  res.cookie('sk_admin_session', sessionToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 2 * 60 * 60 * 1000
  });
  res.json({ ok: true, redirect: '/admin' });
});

app.put('/api/admin/config', noIndexHeaders, requireAdminAuth, async (req, res) => {
  try {
    const incoming = req.body;
    if (!incoming || !incoming.brand || !incoming.contact) {
      return res.status(400).json({ error: 'Invalid configuration payload' });
    }
    const { syncedToGitHub } = await writeSiteConfig(incoming);
    res.json({
      ok: true,
      syncedToGitHub,
      message: syncedToGitHub
        ? 'Saved! Updated as permanent default in GitHub & live site.'
        : 'Saved! Live on server (set GITHUB_TOKEN + GITHUB_REPO to auto-commit as permanent default).'
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save configuration' });
  }
});

app.post('/api/admin/logout', noIndexHeaders, (req, res) => {
  res.clearCookie('sk_admin_session');
  res.clearCookie('sk_admin_challenge');
  res.json({ ok: true });
});

// Block direct file probing of admin templates & backend files
app.get(['/admin.html', '/admin-login.html', '/server.js', '/package.json', '/data/*'], (req, res) => {
  res.redirect('/');
});

// Serve public static assets
app.use(express.static(path.join(__dirname, 'public')));

// Zero-404 catch-all for any public route
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDatabase().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SK STUDIO server running on port ${PORT}`);
    console.log(`Separate Admin Login: /admin-login`);
  });
});
