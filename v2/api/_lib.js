/* ══════════════════════════════════════════════════════════════════════════
   ADBOX Tele SHOP v2 — শেয়ার্ড লাইব্রেরি
   সব সার্ভার-কাজ এখানে: Firebase RTDB, Telegram যাচাই, টোকেন তৈরি
   কোনো Apps Script নেই — শুধু Vercel + Firebase
   ══════════════════════════════════════════════════════════════════════════ */
const crypto = require('crypto');

/* ───────────────────────── ENV ───────────────────────── */
const ENV = {
  projectId: process.env.FIREBASE_PROJECT_ID || 'adbox-shop-8e3c3',
  apiKey: process.env.FIREBASE_API_KEY || '',
  dbUrl: (process.env.FIREBASE_DB_URL || 'https://adbox-shop-8e3c3-default-rtdb.asia-southeast1.firebasedatabase.app').replace(/\/+$/, ''),
  botToken: process.env.TELEGRAM_BOT_TOKEN || '',
  adminEmail: process.env.FB_ADMIN_EMAIL || '',
  adminPassword: process.env.FB_ADMIN_PASSWORD || '',
  saJson: process.env.FB_SA_JSON || '',            // পুরো service-account JSON (এক লাইনে)
  adminTgIds: (process.env.ADMIN_TG_IDS || '').split(',').map(s => s.trim()).filter(Boolean),
  adminUids: (process.env.ADMIN_UIDS || '').split(',').map(s => s.trim()).filter(Boolean),   // Firebase uid দিয়ে অ্যাডমিন
  cronSecret: process.env.CRON_SECRET || '',
};

/* ───────────────────────── HTTP helpers ───────────────────────── */
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}
function ok(res, obj) { send(res, 200, Object.assign({ ok: true }, obj || {})); }
function fail(res, msg, code, extra) { send(res, code || 400, Object.assign({ ok: false, error: String(msg || 'error') }, extra || {})); }

function readBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 1e6) req.destroy(); });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (e) {
        /* form-encoded fallback */
        const o = {};
        raw.split('&').forEach(kv => {
          const i = kv.indexOf('=');
          if (i > 0) o[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1));
        });
        resolve(o);
      }
    });
  });
}

/* ───────────────────────── FIREBASE AUTH ───────────────────────── */
let _saCache = null, _gToken = { token: '', exp: 0 };

function serviceAccount() {
  if (_saCache) return _saCache;
  if (!ENV.saJson) return null;
  try {
    const j = JSON.parse(ENV.saJson);
    if (!j.client_email || !j.private_key) return null;
    _saCache = { email: j.client_email, key: j.private_key.replace(/\\n/g, '\n'), projectId: j.project_id || ENV.projectId };
  } catch (e) { _saCache = null; }
  return _saCache;
}

const b64url = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** সার্ভিস অ্যাকাউন্ট → Google access token (১ ঘণ্টা, মেমোয়াইজড) */
async function googleAccessToken() {
  const sa = serviceAccount();
  if (!sa) return '';
  if (_gToken.token && Date.now() < _gToken.exp - 60000) return _gToken.token;
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: sa.email, scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/cloud-platform',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  };
  const unsigned = b64url(JSON.stringify(header)) + '.' + b64url(JSON.stringify(claim));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(unsigned);
  const sig = signer.sign(sa.key);
  const jwt = unsigned + '.' + b64url(sig);
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=' + encodeURIComponent(jwt),
  });
  const j = await r.json().catch(() => ({}));
  if (!j.access_token) throw new Error('service-account token ব্যর্থ: ' + (j.error_description || j.error || 'unknown'));
  _gToken = { token: j.access_token, exp: now * 1000 + 3600 * 1000 };
  return _gToken.token;
}

/* ───────────────────────── RTDB (service account) ───────────────────────── */
async function dbGet(path) {
  const at = await googleAccessToken();
  const url = ENV.dbUrl + '/' + String(path).replace(/^\/+/, '') + '.json?access_token=' + encodeURIComponent(at);
  const r = await fetch(url);
  const txt = await r.text();
  if (!r.ok) throw new Error('dbGet ' + path + ' → HTTP ' + r.status + ' ' + txt.slice(0, 120));
  return txt ? JSON.parse(txt) : null;
}
async function dbSet(path, value) {
  const at = await googleAccessToken();
  const url = ENV.dbUrl + '/' + String(path).replace(/^\/+/, '') + '.json?access_token=' + encodeURIComponent(at);
  const r = await fetch(url, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value === undefined ? null : value) });
  if (!r.ok) throw new Error('dbSet ' + path + ' → HTTP ' + r.status);
  return r.json().catch(() => null);
}
async function dbUpdate(path, patch) {
  const at = await googleAccessToken();
  const url = ENV.dbUrl + '/' + String(path).replace(/^\/+/, '') + '.json?access_token=' + encodeURIComponent(at);
  const r = await fetch(url, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(patch) });
  if (!r.ok) throw new Error('dbUpdate ' + path + ' → HTTP ' + r.status);
  return r.json().catch(() => null);
}
async function dbPush(path, value) {
  const at = await googleAccessToken();
  const url = ENV.dbUrl + '/' + String(path).replace(/^\/+/, '') + '.json?access_token=' + encodeURIComponent(at);
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value) });
  const j = await r.json().catch(() => ({}));
  return j && j.name ? j.name : null;
}

/* ───────────────────────── TELEGRAM ───────────────────────── */
/** initData যাচাই — অফিসিয়াল অ্যালগরিদম (HMAC-SHA256, কী = "WebAppData") */
function verifyInitData(initData, botToken) {
  const token = botToken || ENV.botToken;
  if (!token) return { ok: false, error: 'TELEGRAM_BOT_TOKEN সেট নেই' };
  if (!initData || String(initData).length < 20) return { ok: false, error: 'initData খালি — বটে /start দিয়ে আবার খুলুন' };

  const params = new URLSearchParams(initData);
  const hash = params.get('hash') || '';
  if (!hash) return { ok: false, error: 'initData-তে hash নেই' };
  params.delete('hash');

  const dataCheckString = [...params.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => k + '=' + v).join('\n');

  const secret = crypto.createHmac('sha256', 'WebAppData').update(token).digest();
  const calc = crypto.createHmac('sha256', secret).update(dataCheckString).digest('hex');
  if (calc.length !== hash.length || !crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(hash))) {
    return { ok: false, error: 'Invalid Telegram signature — BOT_TOKEN আর এই মিনি-অ্যাপের বট এক নয়' };
  }

  const authDate = parseInt(params.get('auth_date') || '0', 10) * 1000;
  if (authDate && Date.now() - authDate > 24 * 3600 * 1000) return { ok: false, error: 'initData পুরনো — অ্যাপ আবার খুলুন' };

  let user = null;
  try { user = JSON.parse(params.get('user') || 'null'); } catch (e) {}
  if (!user || !user.id) return { ok: false, error: 'initData-তে ব্যবহারকারী নেই' };
  return { ok: true, user, authDate };
}

/** কাস্টম টোকেন (service account দিয়ে) — ব্যবহারকারী নিজেই এটা দিয়ে লগইন করবে */
async function createCustomToken(uid, claims) {
  const sa = serviceAccount();
  if (!sa) throw new Error('FB_SA_JSON সেট নেই — কাস্টম টোকেন তৈরি করা যাবে না');
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: sa.email, sub: sa.email,
    aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
    iat: now, exp: now + 3600, uid: String(uid), claims: claims || {},
  };
  const unsigned = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + b64url(JSON.stringify(payload));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(unsigned);
  return unsigned + '.' + b64url(signer.sign(sa.key));
}

/** কাস্টম টোকেন দিয়ে লগইন করে ব্যবহারকারীর refresh token নেওয়া (RTDB পড়ার জন্য) */
async function customTokenSession(uid, claims) {
  const token = await createCustomToken(uid, claims);
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=' + ENV.apiKey, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, returnSecureToken: true }),
  });
  const j = await r.json();
  if (!j.idToken) throw new Error('লগইন ব্যর্থ: ' + ((j.error && j.error.message) || 'unknown'));
  return j;
}

/** পুরনো GAS-বানানো অ্যাকাউন্ট ফিরে পাওয়ার জন্য — ইমেইল/পাসওয়ার্ড লগইন */
async function emailPasswordSession(email, password) {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + ENV.apiKey, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, returnSecureToken: true }),
  });
  const j = await r.json();
  if (!j.idToken) return { ok: false, error: (j.error && j.error.message) || 'unknown' };
  return { ok: true, session: j };
}

/** অ্যাডমিন ইমেইল/পাসওয়ার্ড (E2E) — ফায়ারবেস Auth-এর মালিক */
async function adminSession() {
  if (!ENV.adminEmail || !ENV.adminPassword) return null;
  const r = await emailPasswordSession(ENV.adminEmail, ENV.adminPassword);
  return r.ok ? r.session : null;
}

async function tgApi(method, payload) {
  if (!ENV.botToken) return { ok: false, error: 'TELEGRAM_BOT_TOKEN সেট নেই' };
  const r = await fetch('https://api.telegram.org/bot' + ENV.botToken + '/' + method, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload || {}),
  });
  return r.json().catch(() => ({ ok: false }));
}

/* ───────────────────────── USERS ───────────────────────── */
const db = { get: dbGet, set: dbSet, update: dbUpdate, push: dbPush };


/* পুরনো GAS যে নিয়মে পাসওয়ার্ড বানাত — ঠিক একই ফল দেয়:
   secret = sha256(BOT_TOKEN + '|adbox-tg-auth')  →  base64url(HMAC-SHA256(secret, 'tgauth:'+tgId)) */
function legacyPassword(tgId) {
  if (!ENV.botToken) return '';
  const secret = crypto.createHash('sha256').update(ENV.botToken + '|adbox-tg-auth').digest();
  return crypto.createHmac('sha256', secret).update('tgauth:' + tgId).digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** initData → লগইন সেশন + ব্যবহারকারী রেকর্ড (পুরনো GAS অ্যাকাউন্ট থাকলে সেটাই ব্যবহার) */
async function loginTelegram(initData) {
  const v = verifyInitData(initData);
  if (!v.ok) return { ok: false, error: v.error };
  const tg = v.user;

  /* ১) পুরনো GAS অ্যাকাউন্ট (tg_auth/tgId) থাকলে সেটাই ব্যবহার — ডেটা অক্ষত থাকবে */
  const legacy = await dbGet('tg_auth/' + tg.id).catch(() => null);
  if (legacy && legacy.email && legacy.password) {
    const s = await emailPasswordSession(legacy.email, legacy.password);
    if (s.ok) return { ok: true, session: s.session, uid: s.session.localId, user: tg, account: 'legacy' };
  }

  /* ২) পুরনো GAS-এর নিয়মে তৈরি অ্যাকাউন্ট (tg_<id>@DOMAIN + লবণভিত্তিক পাসওয়ার্ড)
        — tg_auth রেকর্ড না থাকলেও পুরনো ডেটা ফিরে পাওয়া যাবে */
  const legacyMail = 'tg_' + tg.id + '@' + (process.env.AUTH_EMAIL_DOMAIN || 'adbox.pro.bd');
  const legacyPass = legacyPassword(tg.id);
  if (legacyPass) {
    const s2 = await emailPasswordSession(legacyMail, legacyPass);
    if (s2.ok) {
      const uid2 = s2.session.localId;
      await dbSet('tg_auth/' + tg.id, { email: legacyMail, password: legacyPass, at: Date.now() }).catch(() => {});
      return { ok: true, session: s2.session, uid: uid2, user: tg, account: 'legacy-derived' };
    }
  }

  /* ৩) telegram_links → আগের অ্যাকাউন্ট */
  const linked = await dbGet('telegram_links/' + tg.id).catch(() => null);
  const linkedUid = linked && (linked.uid || linked);
  if (linkedUid) {
    try {
      const s3 = await customTokenSession(String(linkedUid), { telegramId: String(tg.id) });
      return { ok: true, session: s3, uid: String(linkedUid), user: tg, account: 'linked' };
    } catch (e) {}
  }

  /* ৪) নতুন অ্যাকাউন্ট */
  const uid = 'tg' + tg.id;
  const s = await customTokenSession(uid, { telegramId: String(tg.id) });
  await dbSet('telegram_links/' + tg.id, { uid, at: Date.now() }).catch(() => {});
  return { ok: true, session: s, uid, user: tg, account: 'new' };
}

/** users/{uid} রেকর্ড তৈরি/আপডেট (পুরনো ফিল্ড কখনো মুছি না) */
async function upsertUser(uid, tg) {
  const cur = await dbGet('users/' + uid).catch(() => null);
  const profile = {
    id: tg.id,
    telegramId: String(tg.id),
    telegramUsername: tg.username || '',
    telegramName: [tg.first_name, tg.last_name].filter(Boolean).join(' ').slice(0, 128),
    firstName: tg.first_name || 'User',
    photoUrl: tg.photo_url || (cur && cur.photoUrl) || '',
    languageCode: tg.language_code || '',
    lastActive: Date.now(),
  };
  if (!cur || !cur.id) {
    await dbSet('users/' + uid, Object.assign(profile, {
      username: tg.username || '', status: 'active', joinDate: Date.now(),
      totalRefers: 0, spentRefers: 0, walletBalance: 0, wishlist: [],
    }));
  } else {
    await dbUpdate('users/' + uid, profile);
  }
  return await dbGet('users/' + uid);
}

/* ───────── অ্যাডমিন শনাক্তকরণ: একটাই ক্যানোনিক্যাল রিজলভার ─────────
   সব সূত্র একসাথে দেখে ঠিক করে — যাতে isAdmin() আর adminRole() কখনো
   পরস্পরবিরোধী উত্তর না দেয় (আগে দিত → "অ্যাডমিন অনুমতি নেই" ভুল এরর)।
   🔒 লিগ্যাসি admins/{uid} নোড আর ব্যবহার হয় না — সেটা স্পুফ করা সম্ভব ছিল। */
async function adminIdentity(uid) {
  const out = { isAdmin: false, role: null, source: null };
  if (!uid) return out;
  const uids = String(uid);
  const uidTg = uids.replace(/^tg/, '');

  /* ১) .env ADMIN_UIDS (সবচেয়ে নির্ভরযোগ্য) */
  if (ENV.adminUids.map(String).indexOf(uids) !== -1) {
    return { isAdmin: true, role: 'full', source: 'env-uid' };
  }

  /* ২) ইউজার রেকর্ডের telegramId ↔ .env ADMIN_TG_IDS */
  const user = await dbGet('users/' + uids).catch(() => null);
  const tgId = String((user && user.telegramId) || '').replace(/^tg/, '');
  const envTg = ENV.adminTgIds.map(String).filter(Boolean);
  if (envTg.length && ((tgId && envTg.indexOf(tgId) !== -1) || envTg.indexOf(uidTg) !== -1)) {
    return { isAdmin: true, role: 'full', source: 'env-tg' };
  }

  /* ৩) config/adminTelegramIds (প্যানেল-নিয়ন্ত্রিত, Admin SDK-only) */
  const cfgTg = await dbGet('config/adminTelegramIds').catch(() => null);
  const cfgList = cfgTg ? (Array.isArray(cfgTg) ? cfgTg : Object.values(cfgTg)).map(String) : [];
  if (cfgList.length && ((tgId && cfgList.indexOf(tgId) !== -1) || cfgList.indexOf(uidTg) !== -1)) {
    return { isAdmin: true, role: 'full', source: 'config-tg' };
  }

  /* ৪) verified customClaims (Admin SDK-only) */
  const claim = await dbGet('auth/users/' + uids + '/customClaims').catch(() => null);
  if (claim && claim.admin === true) {
    return { isAdmin: true, role: (claim.role && ROLE_PERMS[claim.role]) ? claim.role : 'full', source: 'claim' };
  }

  /* ৫) প্যানেলের রোল রেকর্ড */
  const rec = await dbGet('config/adminRoles/' + uids).catch(() => null);
  if (rec && rec.role && ROLE_PERMS[rec.role]) {
    return { isAdmin: true, role: rec.role, source: 'role-record' };
  }

  return out;
}

async function isAdmin(uid, user) {
  /* দ্রুত পথ: কলার যদি টেলিগ্রাম ইউজার দেয় */
  if (user && user.id && ENV.adminTgIds.map(String).indexOf(String(user.id)) !== -1) return true;
  const id = await adminIdentity(uid).catch(() => null);
  return !!(id && id.isAdmin);
}

/* পুরনো নাম — ভেতরে একই রিজলভার */
async function verifiedAdminNodes(uid) {
  const id = await adminIdentity(uid).catch(() => null);
  return !!(id && id.isAdmin && ['claim', 'config-tg', 'env-tg', 'env-uid'].indexOf(id.source) !== -1);
}

/* অ্যাডমিনের রোল + পারমিশন (RBAC) */
const ROLE_PERMS = {
  full: ['*'],
  orders: ['adminOrders', 'adminSetOrder', 'adminOverview', 'adminUsers'],
  wallet: ['adminDeposits', 'adminSetDeposit', 'adminWithdrawals', 'adminSetWithdraw', 'adminUsers', 'adminSetUser', 'adminPayouts', 'adminSetPayout', 'adminOverview'],
  catalog: ['saveProduct', 'deleteProduct', 'adminSubmissions', 'adminReviewSubmission', 'adminMethods', 'adminProducts'],
  marketing: ['adminBroadcast', 'adminNotice', 'scheduleBroadcast', 'abStats', 'startAbTest', 'segmentInfo', 'adminHotDigest'],
  support: ['adminTickets', 'addTicketMessage', 'adminMessageUser', 'adminUsers'],
};
function permsOf(role) { return ROLE_PERMS[role] || ROLE_PERMS.full; }

async function adminRole(uid) {
  const id = await adminIdentity(uid).catch(() => null);
  return (id && id.isAdmin && id.role) ? id.role : null;
}

/* একশন চালানোর অনুমতি আছে? */
async function canDo(uid, action) {
  const role = await adminRole(uid);
  if (!role) return false;
  const perms = permsOf(role);
  return perms.indexOf('*') !== -1 || perms.indexOf(action) !== -1;
}

/* idToken যাচাই (ব্রাউজার থেকে আসা) → uid *//** idToken যাচাই (ব্রাউজার থেকে আসা) → uid */
async function verifyIdToken(idToken) {
  if (!idToken) return null;
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + ENV.apiKey, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken }),
  });
  const j = await r.json().catch(() => ({}));
  if (j.users && j.users[0]) return j.users[0].localId;
  return null;
}

/* ফোরাম টপিক (থ্রেড) তৈরি — গ্রুপে Topics চালু + বট অ্যাডমিন থাকতে হবে */
async function createForumTopic(chatId, name) {
  /* module.exports.tgApi দিয়ে কল — যাতে টেস্ট/প্রক্সি থেকে বদলানো যায় */
  const call = (module.exports && module.exports.tgApi) || tgApi;
  return call('createForumTopic', { chat_id: String(chatId), name: String(name || 'Support').slice(0, 120) });
}

/* ═════════ অ্যাডমিনদের Telegram আইডি — need નોટિફિકેશનের জন্য ═════════
   .env-এর ADMIN_TG_IDS + config.adminRoles (role থাকলে) + পুরোনো config.adminUids/owners
   → ডুপ্লিকেট বাদ, প্রতিটা numeric id স্ট্রিং হিসেবে। */
async function adminTgIds() {
  const out = [];
  const push = (v) => {
    const n = String(v || '').replace(/^tg/, '').replace(/[^0-9]/g, '');
    if (n && out.indexOf(n) === -1) out.push(n);
  };
  ENV.adminTgIds.forEach(push);
  const cfg = await db.get('config').catch(() => null) || {};
  const roles = cfg.adminRoles;
  if (roles && typeof roles === 'object') {
    Object.keys(roles).forEach(k => {
      const r = roles[k];
      if (r && typeof r === 'object' && r.role && r.role !== 'none') push(r.telegramId || r.tgId || k);
    });
  }
  const uids = listish(cfg.adminUids) || listish(cfg.owners);
  if (uids && typeof uids === 'object') Object.keys(uids).forEach(k => { if (uids[k]) push(k); });
  return out;
}
function listish(v) { return v && typeof v === 'object' ? v : null; }

module.exports = {
  ENV, send, ok, fail, readBody,
  db, googleAccessToken, serviceAccount,
  verifyInitData, legacyPassword, createCustomToken, customTokenSession, emailPasswordSession, adminSession,
  tgApi, createForumTopic, loginTelegram, upsertUser, isAdmin, verifyIdToken,
  verifiedAdminNodes, adminIdentity, adminRole, permsOf, canDo, ROLE_PERMS, adminTgIds,
};
