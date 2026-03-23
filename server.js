const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '3000', 10);
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';

// Client ID Google pour vérifier les tokens côté serveur.
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';

const ROOT_DIR = __dirname;
const TEST_HTML_PATH = path.join(ROOT_DIR, 'test.html');
const DB_PATH = path.join(ROOT_DIR, 'db.json');

function readJsonFile(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw) return fallback;
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function base64urlEncode(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64urlDecode(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, 'base64').toString('utf8');
}

function base64urlToBuffer(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, 'base64');
}

function signJwt(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const encHeader = base64urlEncode(Buffer.from(JSON.stringify(header)));
  const encPayload = base64urlEncode(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${encHeader}.${encPayload}`;
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(signingInput).digest();
  const encSig = base64urlEncode(sig);
  return `${encHeader}.${encPayload}.${encSig}`;
}

function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [encHeader, encPayload, encSig] = parts;
  const signingInput = `${encHeader}.${encPayload}`;
  const expectedSig = base64urlEncode(crypto.createHmac('sha256', JWT_SECRET).update(signingInput).digest());

  const a = base64urlToBuffer(encSig);
  const b = base64urlToBuffer(expectedSig);
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;

  try {
    const payloadStr = base64urlDecode(encPayload);
    return JSON.parse(payloadStr);
  } catch {
    return null;
  }
}

function getAuthUser(req) {
  const auth = req.headers['authorization'];
  if (!auth || typeof auth !== 'string') return null;
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const token = m[1];
  const payload = verifyJwt(token);
  if (!payload || !payload.sub) return null;
  return { id: payload.sub, email: payload.email || null };
}

function readBodyJson(req) {
  return new Promise((resolve, reject) => {
    let buf = '';
    req.on('data', chunk => { buf += chunk.toString('utf8'); });
    req.on('end', () => {
      try {
        const json = buf ? JSON.parse(buf) : {};
        resolve(json);
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function normalizeEmail(email) {
  return (email || '').trim().toLowerCase();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return { salt, hash: derivedKey.toString('hex') };
}

function verifyPassword(password, passRecord) {
  if (!passRecord || !passRecord.salt || !passRecord.hash) return false;
  const derivedKey = crypto.scryptSync(password, passRecord.salt, 64, { N: 16384, r: 8, p: 1 });
  const a = Buffer.from(passRecord.hash, 'hex');
  const b = derivedKey;
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function readDb() {
  return readJsonFile(DB_PATH, { users: [], states: {} });
}

function writeDb(db) {
  writeJsonFile(DB_PATH, db);
}

async function googleTokenInfo(idToken) {
  // Vérifie le token côté serveur (Google signe et la réponse est sécurisée par Google).
  const url = `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`;
  const fetchImpl = globalThis.fetch ? globalThis.fetch.bind(globalThis) : null;
  if (fetchImpl) {
    const res = await fetchImpl(url);
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  // Fallback pour anciens Node.
  return new Promise((resolve, reject) => {
    const req = require('https').get(url, (resp) => {
      let raw = '';
      resp.on('data', (c) => { raw += c.toString('utf8'); });
      resp.on('end', () => {
        try {
          const data = JSON.parse(raw || '{}');
          resolve({ ok: resp.statusCode >= 200 && resp.statusCode < 300, status: resp.statusCode, data });
        } catch (e) {
          reject(e);
        }
      });
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);

    // CORS minimal (optionnel). Ici on reste strict car même origine.
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (req.method === 'GET' && url.pathname === '/') {
      const htmlTemplate = fs.readFileSync(TEST_HTML_PATH, 'utf8');
      const safeClientId = String(GOOGLE_CLIENT_ID).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const html = htmlTemplate.replaceAll('__GOOGLE_CLIENT_ID__', safeClientId);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(html);
      return;
    }

    // API
    if (url.pathname === '/api/auth/signup' && req.method === 'POST') {
      const { email, password } = await readBodyJson(req);
      const e = normalizeEmail(email);
      if (!e || !password || password.length < 6) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Email ou mot de passe invalide.' }));
        return;
      }

      const db = readDb();
      const exists = db.users.find(u => u.email === e);
      if (exists) {
        res.statusCode = 409;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Un compte existe déjà pour cet email.' }));
        return;
      }

      const id = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString('hex');
      db.users.push({
        id,
        email: e,
        provider: 'password',
        pass: hashPassword(password),
        googleSub: null,
        createdAt: new Date().toISOString()
      });
      if (!db.states) db.states = {};
      db.states[id] = {};
      writeDb(db);

      const token = signJwt({ sub: id, email: e, iat: Math.floor(Date.now() / 1000) });
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ token, user: { id, email: e } }));
      return;
    }

    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      const { email, password } = await readBodyJson(req);
      const e = normalizeEmail(email);
      if (!e || !password) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Email ou mot de passe invalide.' }));
        return;
      }

      const db = readDb();
      const user = db.users.find(u => u.email === e && u.provider === 'password');
      if (!user || !verifyPassword(password, user.pass)) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Email ou mot de passe incorrect.' }));
        return;
      }

      const token = signJwt({ sub: user.id, email: user.email, iat: Math.floor(Date.now() / 1000) });
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ token, user: { id: user.id, email: user.email } }));
      return;
    }

    if (url.pathname === '/api/auth/google' && req.method === 'POST') {
      const { idToken } = await readBodyJson(req);
      if (!GOOGLE_CLIENT_ID) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Google non configuré côté serveur (GOOGLE_CLIENT_ID manquant).' }));
        return;
      }
      if (!idToken) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Token Google manquant.' }));
        return;
      }

      const info = await googleTokenInfo(idToken);
      if (!info.ok) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Token Google invalide.' }));
        return;
      }

      const aud = info.data && info.data.aud;
      const email = normalizeEmail(info.data && info.data.email);
      const sub = info.data && info.data.sub;
      if (!aud || aud !== GOOGLE_CLIENT_ID || !sub) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Token Google non autorisé.' }));
        return;
      }

      const db = readDb();
      let user = db.users.find(u => u.googleSub === sub);
      if (!user && email) {
        user = db.users.find(u => u.email === email);
      }

      const id = user ? user.id : (crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString('hex'));
      if (!user) {
        db.users.push({
          id,
          email: email || '',
          provider: 'google',
          pass: null,
          googleSub: sub,
          createdAt: new Date().toISOString()
        });
        if (!db.states) db.states = {};
        if (!db.states[id]) db.states[id] = {};
      } else {
        // Assure que googleSub est lié si l'utilisateur existait via email/password
        user.provider = user.provider === 'password' ? 'password' : 'google';
        user.googleSub = sub;
        if (email && !user.email) user.email = email;
      }

      writeDb(db);
      const token = signJwt({ sub: id, email: email || (user && user.email) || '', iat: Math.floor(Date.now() / 1000) });
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ token, user: { id, email: email || (user && user.email) || '' } }));
      return;
    }

    if (url.pathname === '/api/data/load' && req.method === 'GET') {
      const user = getAuthUser(req);
      if (!user) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Non autorisé.' }));
        return;
      }

      const db = readDb();
      const s = (db.states && db.states[user.id]) ? db.states[user.id] : {};
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(s || {}));
      return;
    }

    if (url.pathname === '/api/data/save' && req.method === 'POST') {
      const user = getAuthUser(req);
      if (!user) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Non autorisé.' }));
        return;
      }

      const body = await readBodyJson(req);
      const db = readDb();
      if (!db.states) db.states = {};

      // On ne sauvegarde que les champs utiles.
      db.states[user.id] = {
        profile: body.profile || null,
        goals: body.goals || null,
        meals: body.meals || {},
        supplements: body.supplements || []
      };

      writeDb(db);
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (url.pathname === '/api/data/reset' && req.method === 'DELETE') {
      const user = getAuthUser(req);
      if (!user) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Non autorisé.' }));
        return;
      }

      const db = readDb();
      if (db.states && db.states[user.id]) db.states[user.id] = {};
      writeDb(db);
      res.statusCode = 204;
      res.end();
      return;
    }

    res.statusCode = 404;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Not found' }));
  } catch (err) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Erreur serveur', detail: String(err && err.message ? err.message : err) }));
  }
});

server.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`NutriTrack server listening on http://localhost:${PORT}`);
  // eslint-disable-next-line no-console
  console.log(`GOOGLE_CLIENT_ID configured: ${GOOGLE_CLIENT_ID ? 'yes' : 'no'}`);
});

