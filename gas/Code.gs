/**
 * ADBOX Tele Shop — Google Apps Script Backend
 * =======================================
 * Handles everything that must NOT run in the browser:
 *   1. Telegram Mini App login  (verifies initData with Bot Token, issues Firebase credentials)
 *   2. Server-side checkout     (price/coupon/wallet calculation — clients cannot fake it)
 *   3. Order delivery           (admin-only: writes download link + notifies buyer on Telegram)
 *   4. Referral coupon claiming (validates referral timestamps server-side)
 *   5. Bot notifications        (new order / deposit / withdraw alerts to admin chat)
 *   6. Scheduled posts & daily report (admin-only triggers)
 *
 * SETUP (see README.md):
 *   Script Properties (Project Settings → Script properties):
 *     BOT_TOKEN            – from @BotFather
 *     FIREBASE_API_KEY     – Firebase console → Project settings → Web API Key
 *     FIREBASE_DB_URL      – https://<project>-default-rtdb.firebaseio.com  (NO trailing slash)
 *     BACKEND_EMAIL        – e.g. adbox.backend@adbox.pro.bd   (must exist in Firebase Auth + admins list)
 *     BACKEND_PASSWORD     – that account's strong password
 *     ADMIN_CHAT_ID        – your Telegram user/chat id (numeric) for admin alerts
 *     IMGBB_API_KEY        – https://api.imgbb.com key (uploads go through this proxy, never shipped to clients)
 *     AUTH_EMAIL_DOMAIN    – synthetic login domain, MUST equal AUTH_EMAIL_DOMAIN in index.html
 *                            (default: adbox.pro.bd)
 *     USDT_RATE            – optional, default 125
 *
 * ACTIONS (doPost router):
 *   telegramAuth      – verify initData → create/reuse the account → return credentials
 *   startAccountLink  – link OR merge the signed-in account with this Telegram id
 *   linkAccount       – force-link (same as startAccountLink when unambiguous)
 *   unlinkAccount     – detach Telegram, issue a fresh random password
 *   swapSession       – one-time token → credentials of the surviving account
 *   getTgCredentials  – show this Telegram user their web login (verified initData)
 *   createOrder       – server-side price/coupon/wallet calc + delivery
 *   uploadImage       – ImgBB proxy (idToken verified, hourly quota)
 *   ... plus admin.* actions (orders, deposits, withdrawals, users, wallet, sellers)
 */

/* ============================ UTILITIES ============================ */

const PROPS = PropertiesService.getScriptProperties();

function getProp_(key, fallback) {
  const v = PROPS.getProperty(key);
  return (v === null || v === undefined || v === '') ? fallback : v;
}

function setProp_(key, value) {
  try {
    if (value === null || value === undefined || value === '') PROPS.deleteProperty(key);
    else PROPS.setProperty(key, String(value));
    return true;
  } catch (e) { return false; }
}

function b64url_(bytes) {
  return Utilities.base64EncodeWebSafe(bytes).replace(/=+$/g, '');
}

function sha256Bytes_(str) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, str, Utilities.Charset.UTF_8);
}

/** UTF-8 স্ট্রিং → বাইট অ্যারে (number[]) */
function strBytes_(s) {
  return Utilities.newBlob(String(s == null ? '' : s)).getBytes();
}

/**
 * 🔑 বাইট-কী HMAC — Telegram-এর initData/widget যাচাইয়ের জন্য এটাই সঠিক পথ।
 *
 * কেন: `Utilities.computeHmacSha256Signature(value, key)`-এ key শুধু **স্ট্রিং** নেয়।
 * key হিসেবে number[] (বাইট) দিলে আসল GAS বলে:
 *   "The parameters (String,number[]) don't match the method signature…"
 * আর বাইটগুলোকে স্ট্রিং বানিয়ে দিলে ভুল HMAC আসে (০x৮০-এর বেশি বাইট নষ্ট হয়)
 * → Telegram সিগনেচার কখনো মিলত না, লগইন আটকে যেত।
 * তাই Byte[] key-এর জন্য legacy `computeHmacSignature` (Byte[], Byte[]) ব্যবহার করি।
 */
function hmacBytesKey_(value, keyBytes) {
  return Utilities.computeHmacSignature(
    Utilities.MacAlgorithm.HMAC_SHA_256, strBytes_(value), keyBytes
  );
}

/**
 * একটাই HMAC হেল্পার:
 *   • key স্ট্রিং  → computeHmacSha256Signature (Bot API-র সূত্র: secret=HMAC(bot, "WebAppData"))
 *   • key বাইট[]  → computeHmacSignature (আসল বাইট-কী, Telegram-এর নিয়ম)
 */
function hmacSha256_(value, key) {
  if (key && typeof key === 'object' && key.length !== undefined) {
    return hmacBytesKey_(value, key);          // ✅ আসল বাইট-কী
  }
  return Utilities.computeHmacSha256Signature(
    String(value == null ? '' : value), String(key == null ? '' : key)
  );
}

function hex_(bytes) {
  return bytes.map(function (b) {
    const v = (b + 256) % 256;
    return ('0' + v.toString(16)).slice(-2);
  }).join('');
}

function jsonOut_(obj, code) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function safeParse_(s) {
  try { return JSON.parse(s); } catch (e) { return null; }
}

/** fire GAS HTTP POST helper */
function httpPost_(url, payload) {
  const res = UrlFetchApp.fetch(url, {
    method: 'post',
    contentType: 'application/json',
    payload: JSON.stringify(payload),
    muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}') || {};
}

function httpGet_(url) {
  const res = UrlFetchApp.fetch(url, { muteHttpExceptions: true });
  return safeParse_(res.getContentText() || '{}') || {};
}

/* ============================ TELEGRAM AUTH ============================ */

/**
 * Verifies Telegram Mini App initData (HMAC-SHA256, per Bot API spec).
 * Returns { ok:true, user:{...} } or { ok:false, error }.
 */
function verifyTelegramInitData_(initData) {
  if (!initData || typeof initData !== 'string') return { ok: false, error: 'Missing initData' };
  const botToken = getProp_('BOT_TOKEN', '');
  if (!botToken) return { ok: false, error: 'BOT_TOKEN not configured' };

  const pairs = initData.split('&');
  const data = {};
  let hash = '';
  pairs.forEach(function (pair) {
    const eq = pair.indexOf('=');
    if (eq === -1) return;
    const key = decodeURIComponent(pair.substring(0, eq));
    const value = pair.substring(eq + 1);
    if (key === 'hash') { hash = decodeURIComponent(value); return; }
    data[key] = decodeURIComponent(value);
  });
  if (!hash) return { ok: false, error: 'No hash in initData' };

  // data-check-string: key=value sorted by key, joined with \n
  const dataCheckString = Object.keys(data).sort().map(function (k) {
    return k + '=' + data[k];
  }).join('\n');

  const secret = hmacSha256_(botToken, 'WebAppData'); // HMAC_SHA256(bot_token, key="WebAppData")
  const calculated = hex_(hmacSha256_(dataCheckString, secret));

  /* debug=1 দিলে কোন জায়গায় মিলছে না দেখা যায় (কোনো গোপন তথ্য ছাপে না) */
  if (data.debug === '1' || data.debug === 'true') {
    return { ok: false, error: 'DEBUG', diag: {
      hasBotToken: !!botToken,
      botTokenShape: /^\d{6,}:[A-Za-z0-9_-]{30,}$/.test(botToken),
      botIdPrefix: String(botToken).split(':')[0],
      authDateLen: String(data.auth_date || '').length,
      authDateOk: /^\d{9,11}$/.test(String(data.auth_date || '')),
      userLen: String(data.user || '').length,
      userParses: !!safeParse_(data.user || 'null'),
      hashLen: String(hash).length,
      calcLen: String(calculated).length,
      match: String(calculated) === String(hash).toLowerCase()
    } };
  }

  if (calculated !== String(hash).toLowerCase()) {
    return { ok: false, error: 'Invalid Telegram signature — BOT_TOKEN আর এই মিনি-অ্যাপের বট এক নয়, অথবা initData পুরনো/বিকৃত' };
  }

  // freshness check — 24 hours
  const authDate = parseInt(data.auth_date || '0', 10);
  const now = Math.floor(Date.now() / 1000);
  if (!authDate || (now - authDate) > 86400) {
    return { ok: false, error: 'initData expired — reopen the app' };
  }

  const tgUser = safeParse_(data.user || 'null');
  if (!tgUser || !tgUser.id) return { ok: false, error: 'No user payload' };

  return { ok: true, user: tgUser };
}

/**
 * Auth email domain used for synthetic usernames (mijhost-style).
 * MUST match AUTH_EMAIL_DOMAIN in index.html, otherwise browser
 * login/signup fails with "user-not-found". Override with the
 * AUTH_EMAIL_DOMAIN Script Property if you want a different domain.
 */
function authEmailDomain_() {
  return String(getProp_('AUTH_EMAIL_DOMAIN', 'adbox.pro.bd')).replace(/^@+/, '').trim();
}

/** Deterministic (server-secret) credentials for a Telegram user. */
function telegramCredentials_(tgId) {
  const botToken = getProp_('BOT_TOKEN', '');
  const secret = sha256Bytes_(botToken + '|adbox-tg-auth');
  const pass = b64url_(hmacSha256_('tgauth:' + tgId, secret));
  return { email: 'tg_' + tgId + '@' + authEmailDomain_(), password: pass };
}

/**
 * A Telegram-linked *web* account keeps its own synthetic email
 * (e.g. rafiq@domain) and only needs a deterministic password — derived from
 * the bot token + uid + a version salt, so nobody (not even the user) can
 * recover it. GAS re-derives it on every Telegram login.
 */
function telegramLinkedPassword_(uid) {
  const botToken = getProp_('BOT_TOKEN', '');
  const secret = sha256Bytes_(botToken + '|adbox-link-auth-v1');
  return 'L' + b64url_(hmacSha256_('tglink:' + uid, secret));
}

function telegramLinkedCredentials_(uid) {
  return { email: getAuthEmailByUid_(uid), password: telegramLinkedPassword_(uid) };
}

/** localId → auth email (Admin-ish lookup via the backend's own sign-in token). */
function getAuthEmailByUid_(uid) {
  const cache = CacheService.getScriptCache();
  const cacheKey = 'authEmail_' + uid;
  const hit = cache.get(cacheKey);
  if (hit) return hit;
  const res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + getProp_('FIREBASE_API_KEY', ''), {
    idToken: backendIdToken_(), localId: [uid]
  });
  const list = res.users || [];
  const email = list.length ? String(list[0].email || '') : '';
  if (email) { try { cache.put(cacheKey, email, 3000); } catch (e) {} }
  return email;
}

/** Create the Firebase email/password account if it does not exist yet. */
function ensureFirebaseUser_(email, password) {
  const key = getProp_('FIREBASE_API_KEY', '');
  const res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=' + key, {
    email: email, password: password, returnSecureToken: true
  });
  // EMAIL_EXISTS is fine — account already created
  if (res.error && res.error.message && String(res.error.message).indexOf('EMAIL_EXISTS') === -1) {
    throw new Error('signUp failed: ' + res.error.message);
  }
  return true;
}

/* ============================ FIREBASE RTDB ADMIN REST ============================ */

let _backendToken = null;
let _backendTokenAt = 0;

function backendIdToken_() {
  if (_backendToken && (Date.now() - _backendTokenAt) < 50 * 60 * 1000) return _backendToken;

  const cache = CacheService.getScriptCache();
  const cached = cache.get('backend_id_token');
  if (cached) { _backendToken = cached; _backendTokenAt = Date.now(); return cached; }

  const key = getProp_('FIREBASE_API_KEY', '');
  const email = getProp_('BACKEND_EMAIL', '');
  const password = getProp_('BACKEND_PASSWORD', '');
  if (!key || !email || !password) throw new Error('BACKEND_EMAIL/BACKEND_PASSWORD/FIREBASE_API_KEY not configured');

  // 🔴 TOO_MANY_ATTEMPTS_TRY_LATER হলে কয়েক সেকেন্ড পর আবার চেষ্টা — একবারেই হাল ছাড়ি না
  var lastMsg = '';
  for (var attempt = 1; attempt <= 3; attempt++) {
    var res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + key, {
      email: email, password: password, returnSecureToken: true
    });
    if (!res.error && res.idToken) {
      _backendToken = res.idToken;
      _backendTokenAt = Date.now();
      try { cache.put('backend_id_token', _backendToken, 3000); } catch (e) {}
      return _backendToken;
    }
    lastMsg = (res.error && res.error.message) || 'unknown';
    if (String(lastMsg).indexOf('TOO_MANY_ATTEMPTS') === -1) break;   // অন্য ভুল হলে অপেক্ষা করে লাভ নেই
    Utilities.sleep(1200 * attempt);
  }
  throw new Error('backend sign-in failed: ' + lastMsg);
}

function dbUrl_(path) {
  return getProp_('FIREBASE_DB_URL', '').replace(/\/+$/g, '') + '/' + path + '.json?auth=' + encodeURIComponent(backendIdToken_());
}

/**
 * Every write in this backend runs as the BACKEND (admin) account, which the
 * RTDB rules allow to write anywhere. When we merge two accounts we need an
 * authenticated connection that is *not* one of the two users — otherwise the
 * destination user's own rules would reject writing into the source user.
 */
function dbUrlOpen_(path) {
  return getProp_('FIREBASE_DB_URL', '').replace(/\/+$/g, '') + '/' + path + '.json?auth=' + encodeURIComponent(backendIdToken_());
}

function dbGetOpen_(path) {
  return httpGet_(dbUrlOpen_(path));
}

function dbPutOpen_(path, value) {
  const res = UrlFetchApp.fetch(dbUrlOpen_(path), {
    method: 'put', contentType: 'application/json',
    payload: JSON.stringify(value), muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}');
}

/** List orders by user id (RTDB filtered query on the userId index). */
function dbOrdersOf_(uid) {
  const url = getProp_('FIREBASE_DB_URL', '').replace(/\/+$/g, '')
    + '/orders.json?auth=' + encodeURIComponent(backendIdToken_())
    + '&orderBy=' + encodeURIComponent('"userId"') + '&equalTo=' + encodeURIComponent('"' + uid + '"');
  const res = httpGet_(url);
  return res && typeof res === 'object' && !res.error ? res : {};
}

function dbPatchOpen_(path, value) {
  const res = UrlFetchApp.fetch(dbUrlOpen_(path), {
    method: 'patch', contentType: 'application/json',
    payload: JSON.stringify(value), muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}');
}

/**
 * Firebase RTDB-তে একটা না-থাকা নোডের উত্তর আসে `null`, কিন্তু GAS-এ
 * httpGet_ সেটাকে `{}` বানিয়ে ফেলে। তাই স্কেলার (আইডি/ফ্ল্যাগ) পড়ার সময়
 * `{}` কে "কিছু নেই" ধরতে হয় — নাহলে String({}) = "[object Object]" হয়ে
 * পুরো লিংক/অ্যাডমিন-চেক ভেঙে যায়।
 */
function dbScalar_(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'object') return '';
  return String(v);
}

/** স্কেলার নোড পড়া — না থাকলে '' */
function dbGetScalar_(path) {
  try { return dbScalar_(httpGet_(dbUrl_(path))); } catch (e) { return ''; }
}

/** নোডটা সত্যিই আছে কি না — না-থাকা নোড GAS-এ `{}` আসে, তাই ফাঁকা অবজেক্ট = নেই */
function dbExists_(v) {
  if (v === null || v === undefined || v === false || v === '') return false;
  if (typeof v === 'object') return Object.keys(v).length > 0;
  return true;
}

function dbGet_(path) {
  const v = httpGet_(dbUrl_(path));
  return v;
}

function dbPut_(path, value) {
  const res = UrlFetchApp.fetch(dbUrl_(path), {
    method: 'put', contentType: 'application/json',
    payload: JSON.stringify(value), muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}');
}

function dbPatch_(path, value) {
  const res = UrlFetchApp.fetch(dbUrl_(path), {
    method: 'patch', contentType: 'application/json',
    payload: JSON.stringify(value), muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}');
}

function dbPush_(path, value) {
  const res = UrlFetchApp.fetch(dbUrl_(path), {
    method: 'post', contentType: 'application/json',
    payload: JSON.stringify(value), muteHttpExceptions: true
  });
  return safeParse_(res.getContentText() || '{}');
}

function dbDelete_(path) {
  UrlFetchApp.fetch(dbUrl_(path), { method: 'delete', muteHttpExceptions: true });
}

/** Verify any Firebase ID token → returns localId or null */
function verifyIdToken_(idToken) {
  if (!idToken) return null;
  const key = getProp_('FIREBASE_API_KEY', '');
  const res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + key, { idToken: idToken });
  const users = res.users || [];
  return users.length ? users[0].localId : null;
}

function isAdminUid_(uid) {
  if (!uid) return false;
  const v = dbGet_('admins/' + uid);
  if (v === true) return true;
  if (!v || typeof v !== 'object') return false;   // না-থাকা নোড = {} → অ্যাডমিন না
  return Object.keys(v).length > 0;
}

/* ============================ BOT MESSAGES ============================ */

function sendBotMessage_(chatId, text, replyMarkup) {
  const token = getProp_('BOT_TOKEN', '');
  if (!token || !chatId) return false;
  const payload = { chat_id: chatId, text: text, parse_mode: 'Markdown', disable_web_page_preview: true };
  if (replyMarkup) payload.reply_markup = JSON.stringify(replyMarkup);
  const res = httpPost_('https://api.telegram.org/bot' + token + '/sendMessage', payload);
  if (!res.ok) {
    try {
      if (featureOn_('notifyRetry')) {
        dbPush_('notify_queue', { chatId: chatId, text: text, status: 'failed', tries: 0, at: Date.now() });
      }
    } catch (e) {}
  }
  return !!(res.ok);
}

function sendBotPhoto_(chatId, photoUrl, caption, replyMarkup) {
  const token = getProp_('BOT_TOKEN', '');
  if (!token || !chatId) return false;
  const payload = { chat_id: chatId, photo: photoUrl, caption: caption, parse_mode: 'HTML' };
  if (replyMarkup) payload.reply_markup = JSON.stringify(replyMarkup);
  const res = httpPost_('https://api.telegram.org/bot' + token + '/sendPhoto', payload);
  return !!(res.ok);
}

/**
 * Every distinct Telegram chat id we know about, taken from users/<uid>/telegramId.
 * Telegram-linked web accounts also carry it, so one person = one chat id.
 * Returns { ids: [...], users: [{uid, telegramId, name}] }
 */
/** Is this Telegram chat id an admin? (ADMIN_CHAT_ID property, or config.adminTelegramIds) */
function isAdminTelegramId_(tgId) {
  const id = String(tgId || '');
  if (!id) return false;
  const prop = String(getProp_('ADMIN_CHAT_ID', ''));
  if (prop && prop === id) return true;
  try {
    const cfg = dbGet_('config') || {};
    const list = cfg.adminTelegramIds;
    if (list) {
      const arr = Array.isArray(list) ? list : Object.values(list);
      if (arr.map(String).indexOf(id) !== -1) return true;
    }
  } catch (e) {}
  /* 🆔 uid → Telegram ম্যাপ থাকলে এবং ওই uid অ্যাডমিন হলে (প্যানেলের ID দিয়েও কাজ করে) */
  try {
    const uid = dbGetScalar_('telegram_links/' + id) || dbGetScalar_('uid_to_telegram_by_tg/' + id);
    if (uid && isAdminUid_(uid)) return true;
  } catch (e) {}
  return false;
}

function allTelegramUsers_() {
  const users = dbGet_('users') || {};
  const seen = {};
  const ids = [];
  const list = [];
  Object.keys(users).forEach(function (uid) {
    const u = users[uid] || {};
    if (!u.telegramId) return;
    if (u.status === 'banned' || u.status === 'merged') return;
    if (u.notifyOptOut === true) return;
    const tid = String(u.telegramId);
    if (!/^-?[0-9]{5,}$/.test(tid)) return;
    if (seen[tid]) return;
    seen[tid] = true;
    ids.push(tid);
    list.push({ uid: uid, telegramId: tid, name: (u.firstName || u.username || '') });
  });
  return { ids: ids, users: list };
}

function sendAdminNotification_(text) {
  let adminChat = getProp_('ADMIN_CHAT_ID', '');
  // config.notifyChatId → অ্যাডমিন প্যানেল থেকে সেট করা হলে সেটাই প্রায়োরিটি
  if (!adminChat) {
    try { adminChat = String((dbGet_('config') || {}).notifyChatId || ''); } catch (e) {}
  }
  if (!adminChat) return false;
  return sendBotMessage_(adminChat, text);
}

/* ============================ SHARED BUSINESS LOGIC ============================ */

function getUserRecord_(uid) { return dbGet_('users/' + uid) || {}; }

function pushUserNotice_(uid, type, level, title, message, link) {
  const now = Date.now();
  dbPush_('users/' + uid + '/notices', {
    id: 'sys_' + now + '_' + Math.random().toString(36).slice(2, 7),
    title: title, message: message, type: type, level: level, link: link || '',
    targetType: 'personal', method: 'app',
    createdAt: now, expiryTime: now + 30 * 86400000
  });
}

function computePrice_(product) {
  const reg = parseFloat(product.regularPrice || 0);
  const dis = parseFloat(product.discountPrice || 0);
  return (dis > 0 && dis < reg) ? dis : reg;
}

function applyCoupon_(code, uid, basePrice, productId) {
  const out = { ok: true, finalPrice: basePrice, code: code || '', discount: 0, type: 'fixed' };
  if (!code) return out;
  const c = dbGet_('coupons/' + code);
  if (!c) return { ok: false, error: 'Invalid coupon code' };
  if (c.active === false) return { ok: false, error: 'Coupon is disabled' };

  const now = Date.now();
  if (c.expiresAt && parseInt(c.expiresAt, 10) < now) return { ok: false, error: 'Coupon has expired' };
  if (c.startsAt && parseInt(c.startsAt, 10) > now) return { ok: false, error: 'Coupon is not active yet' };
  const usedByCount = c.usedBy ? Object.keys(c.usedBy).length : 0;
  if (c.maxUses && parseInt(c.maxUses, 10) > 0 && usedByCount >= parseInt(c.maxUses, 10)) {
    return { ok: false, error: 'Coupon usage limit reached' };
  }

  if (c.usedBy && c.usedBy[uid]) return { ok: false, error: 'Coupon already used' };

  const isReferral = !!c.isReferralCode;
  if (isReferral) {
    const mine = dbGet_('users/' + uid + '/claimedCoupons/' + code);
    if (!mine) return { ok: false, error: 'Referral coupon not unlocked' };
  } else if (c.ownerId && String(c.ownerId) !== String(uid)) {
    return { ok: false, error: 'This coupon belongs to another user' };
  }

  let validIds = [];
  if (Array.isArray(c.productIds)) validIds = c.productIds;
  else if (c.productId) validIds = [c.productId];
  if (validIds.length && validIds.indexOf(productId) === -1) {
    return { ok: false, error: 'Coupon not valid for this product' };
  }

  const discountVal = parseFloat(c.discountAmount || c.discount || 0);
  let discount = discountVal;
  if ((c.discountType || 'fixed') === 'percentage') {
    discount = (basePrice * discountVal) / 100;
  }
  discount = Math.min(discount, basePrice);

  out.finalPrice = Math.max(0, basePrice - discount);
  out.discount = discount;
  out.type = c.discountType || 'fixed';
  out.code = code;
  return out;
}

function deliveryLinkFor_(productId) {
  const raw = dbGet_('product_vault/' + productId);
  if (!raw) return '';
  try { return decodeURIComponent(escape(Utilities.newBlob(Utilities.base64Decode(String(raw))).getDataAsString())); }
  catch (e) { try { return Utilities.base64Decode(String(raw), Utilities.Charset.UTF_8).toString(); } catch (e2) { return ''; } }
}

/**
 * সেলার স্ট্যাট আপডেট + অটো-ভেরিফাই + Trust Score।
 * approve/reject দুটোতেই ডাকা হয় যাতে স্কোর সবসময় সত্য থাকে।
 */
function bumpSellerActivity_(sellerId, delta, amount) {
  const sid = String(sellerId || '');
  if (!sid) return { verified: false };
  try {
    const config = dbGet_('config') || {};
    const stats = dbGet_('seller_stats/' + sid) || {};
    const sales = Math.max(0, parseFloat(stats.totalSales || 0) + (delta === 'sale' ? 1 : 0));
    const cancels = Math.max(0, parseFloat(stats.totalCancels || 0) + (delta === 'cancel' ? 1 : 0));
    const earned = Math.max(0, parseFloat(stats.totalEarned || 0) + (delta === 'sale' ? parseFloat(amount || 0) : 0));

    // Trust Score: ডেলিভারি রেশিও + রেটিং + ভেরিফায়েড বোনাস
    const reviews = dbGet_('reviews') || {};
    const revs = Object.keys(reviews).map(function (k) { return reviews[k]; })
      .filter(function (r) { return r && String(r.sellerId) === sid && r.rating; });
    const avgRating = revs.length ? revs.reduce(function (a, r) { return a + parseFloat(r.rating || 0); }, 0) / revs.length : 0;

    const totalOrders = sales + cancels;
    const deliveryRate = totalOrders > 0 ? sales / totalOrders : 0.5;   // নতুন সেলার = নিরপেক্ষ
    const volumeBonus = Math.min(1, sales / 50);                         // ৫০ সেলে ফুল
    let score = (deliveryRate * 55) + ((avgRating / 5) * 30) + (volumeBonus * 15);

    const autoOn = config.sellerAutoVerify !== false;
    const minSales = parseFloat(config.autoVerifyMinSales != null ? config.autoVerifyMinSales : 5);
    const minAmount = parseFloat(config.autoVerifyMinAmount != null ? config.autoVerifyMinAmount : 5000);
    const worthVerify = sales >= minSales && earned >= minAmount;
    const wasVerified = stats.verified === true;
    const verified = wasVerified || (autoOn && worthVerify);
    if (verified) score = Math.min(100, score + 10);
    score = Math.round(Math.max(0, score));

    dbPatch_('seller_stats/' + sid, {
      totalSales: sales, totalCancels: cancels, totalEarned: parseFloat(earned.toFixed(2)),
      avgRating: parseFloat(avgRating.toFixed(2)), reviewCount: revs.length,
      trustScore: score, verified: verified, autoVerified: verified && !wasVerified ? true : (stats.autoVerified || false),
      verifiedAt: verified && !wasVerified ? Date.now() : (stats.verifiedAt || null),
      updatedAt: Date.now()
    });

    if (verified && !wasVerified) {
      pushUserNotice_(sid, 'seller', 'success', '✅ আপনি Verified Seller!',
        'অভিনন্দন! আপনার ' + sales + 'টি সেল ও ' + (config.currencySymbol || '৳') + earned.toFixed(0) +
        ' আয়ের ভিত্তিতে অ্যাকাউন্ট <b>Verified</b> হয়েছে। এখন প্রোফাইলে ব্যাজ দেখাবে।', 'seller-dashboard');
      const u = getUserRecord_(sid);
      if (u.telegramId) sendBotMessage_(u.telegramId, '✅ *Verified Seller!*\n\n' + sales + 'টি সেল ও মোট আয়ের ভিত্তিতে আপনার সেলার অ্যাকাউন্ট verified হয়েছে। 🎉');
    }
    return { verified: verified, score: score, sales: sales };
  } catch (e) { return { verified: false }; }
}

function sellerEarn_(price, feePct) {
  const fee = parseFloat(feePct || 20);
  return parseFloat(((price * (100 - fee)) / 100).toFixed(2));
}

function mirrorCommissionLogs_(order, price, buyerName, productTitle) {
  const config = dbGet_('config') || {};
  const feePct = parseFloat(config.sellerPlatformFee || 20);
  const logs = [];

  const sellerId = String(order.sellerId || '');
  if (sellerId && sellerId !== String(order.userId) && price > 0) {
    const earn = sellerEarn_(price, feePct);
    const log = {
      orderId: order.orderId, buyerId: order.userId, buyerName: buyerName,
      affiliateId: sellerId, type: 'Product Sale', amount: earn,
      productTitle: productTitle, timestamp: Date.now(), status: 'pending'
    };
    dbPut_('users/' + sellerId + '/seller_logs/' + order.orderId, log);
    dbPush_('affiliate_logs', log);
    logs.push({ uid: sellerId, amount: earn, type: 'sale' });
  }

  const directPct = parseFloat(config.directCommission || 0);
  const lifePct = parseFloat(config.lifetimeCommission || 0);

  const directRef = String(order.directReferrerId || '');
  if (directRef && directRef !== String(order.userId) && directPct > 0 && price > 0) {
    const earn = parseFloat(((price * directPct) / 100).toFixed(2));
    const log = {
      orderId: order.orderId, buyerId: order.userId, buyerName: buyerName,
      affiliateId: directRef, type: 'Direct Share', amount: earn,
      productTitle: productTitle, timestamp: Date.now(), status: 'pending'
    };
    dbPut_('users/' + directRef + '/seller_logs/' + order.orderId + '_dir', log);
    dbPush_('affiliate_logs', log);
    logs.push({ uid: directRef, amount: earn, type: 'direct' });
  }

  const buyer = getUserRecord_(order.userId);
  const lifeRef = String(buyer.referredBy || '');
  if (lifeRef && lifePct > 0 && price > 0) {
    const earn = parseFloat(((price * lifePct) / 100).toFixed(2));
    const log = {
      orderId: order.orderId, buyerId: order.userId, buyerName: buyerName,
      affiliateId: lifeRef, type: 'Lifetime Referral', amount: earn,
      productTitle: productTitle, timestamp: Date.now(), status: 'pending'
    };
    dbPut_('users/' + lifeRef + '/seller_logs/' + order.orderId + '_life', log);
    dbPush_('affiliate_logs', log);
    logs.push({ uid: lifeRef, amount: earn, type: 'lifetime' });
  }

  return logs;
}

function notifySellerOfSale_(sellerId, productTitle, amount, currency) {
  const p = getUserRecord_(sellerId);
  const tgId = p.telegramId;
  if (tgId) {
    sendBotMessage_(tgId, '🛍 *New Sale of Your Product!*\n\n*Product:* ' + productTitle +
      '\n*Your Earning:* ' + currency + amount.toFixed(2) + ' (Pending Admin Approval)\n\n_Admin approve করলে আপনার wallet-এ যোগ হবে।_');
  }
  pushUserNotice_(sellerId, 'earn', 'info', '🛍 নতুন Sale!',
    '<b>"' + esc_(productTitle) + '"</b> বিক্রি হয়েছে। আপনার earnings (পেন্ডিং): ' + currency + amount.toFixed(2),
    'seller-sales');
}

function esc_(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}


/* ══════════════════════════════════════════════════════════════════
   FEATURE FLAGS — অ্যাডমিন প্যানেল থেকে সব ফিচার On/Off হবে
   config.features.<key> = true|false  (না থাকলে ডিফল্ট মান)
   ══════════════════════════════════════════════════════════════════ */
var GAS_VERSION = 'v2026-12-01-tg10';

var FEATURE_DEFAULTS_ = {
  botWebhook: true, gateNewUsers: false, gateMinDeposit: 0,
  'cmd.start': true, 'cmd.orders': true, 'cmd.wallet': true, 'cmd.help': true, 'cmd.referral': true,
  inlineSearch: true, refShareBtn: true, forceSubscribe: false,
  search: true, filters: true, cart: true, reviewPhotos: true, pwa: true,
  depositInstructions: true, depositBonus: true, depositBonusPercent: 5, depositBonusMin: 1000,
  pendingBalance: true, withdrawFee: 0, withdrawMinExtra: 0, statement: true, trxDupCheck: true,
  sellerGraphs: true, bulkUpload: true, payoutRequest: true, sellerTiers: true, trustBreakdown: true,
  leaderboard: true, spinWheel: false, flashSale: true, cartReminder: true, autoBroadcast: false,
  rbac: true, bulkActions: true, multiAccount: true, csvExport: true, appCheck: false, autoBackup: true, errorLog: true,
  warmup: false, notifyRetry: true, serviceWorker: true,
  policyPages: true, ogImage: true, lightTheme: true
};

function features_() {
  var cfg = {};
  try { cfg = (dbGet_('config') || {}).features || {}; } catch (e) {}
  var out = {};
  Object.keys(FEATURE_DEFAULTS_).forEach(function (k) {
    out[k] = (cfg[k] === undefined || cfg[k] === null) ? FEATURE_DEFAULTS_[k] : cfg[k];
  });
  return out;
}
/** স্পিন হুইলের রিওয়ার্ড সার্ভারে ঠিক হয় — ক্লায়েন্ট শুধু ফলাফল দেখায় */
function spinResult_() {
  var prizes = [0, 0, 5, 0, 0, 10, 0, 0, 20, 0, 0, 0, 50, 0, 0, 0];   // ১৫% হারে কিছু
  var win = prizes[Math.floor(Math.random() * prizes.length)];
  return { amount: win };
}

function featureOn_(key) {
  var f = features_();
  var v = f[key];
  return v === true || (typeof v === 'number' && v !== 0) || (typeof v === 'string' && v !== '0' && v !== 'false');
}
function featureNum_(key) {
  var v = features_()[key];
  var n = parseFloat(v);
  return isNaN(n) ? parseFloat(FEATURE_DEFAULTS_[key] || 0) : n;
}
function requireFeature_(key) {
  if (!featureOn_(key)) throw new Error('FEATURE_OFF:' + key);
}

/* ══════════════════════════════════════════════════════════════════
   RBAC — অ্যাডমিন রোল ও ক্ষমতা
   কনফিগ: config/adminRoles = { "<uid>": "owner" | "moderator" | "support" }
   ক্ষমতা ম্যাট্রিক্স: config/rbacPermissions = { moderator: {"money": false, ...} }
   ══════════════════════════════════════════════════════════════════ */
var DEFAULT_RBAC_ = {
  owner:     { money: true,  deliver: true, products: true, users: true, settings: true, broadcast: true, support: true, delete: true },
  moderator: { money: false, deliver: true, products: true, users: true, settings: false, broadcast: false, support: true, delete: false },
  support:   { money: false, deliver: false, products: false, users: false, settings: false, broadcast: false, support: true, delete: false }
};

function rbacMatrix_() {
  var cfg = {};
  try { cfg = dbGet_('config') || {}; } catch (e) {}
  var saved = cfg.rbacPermissions || {};
  var out = {};
  Object.keys(DEFAULT_RBAC_).forEach(function (role) {
    out[role] = Object.assign({}, DEFAULT_RBAC_[role], saved[role] || {});
  });
  return out;
}

function adminRole_(uid) {
  if (!uid) return '';
  try {
    var cfg = dbGet_('config') || {};
    var roles = cfg.adminRoles || {};
    var role = String(roles[uid] || '');
    if (role) return role;
  } catch (e) {}
  return 'owner';   // admins/<uid> আছে কিন্তু রোল লেখা নেই → পুরনো অ্যাডমিন = owner
}

/** action = money | deliver | products | users | settings | broadcast | support | delete */
function canDo_(uid, action) {
  if (!isAdminUid_(uid)) return false;
  if (!featureOn_('rbac')) return true;                 // ফ্ল্যাগ বন্ধ → সব অ্যাডমিন সমান
  var role = adminRole_(uid);
  var m = rbacMatrix_()[role] || {};
  return m[action] !== false;
}

function canDoOrFail_(uid, action) {
  if (canDo_(uid, action)) return null;
  var role = adminRole_(uid) || 'unknown';
  return { ok: false, error: 'PERMISSION: আপনার রোল (' + role + ') এই কাজ করতে পারে না — ' + action };
}

/* ══════════════════════════════════════════════════════════════════
   ERROR LOG — অ্যাডমিন প্যানেলে দেখা যাবে
   ══════════════════════════════════════════════════════════════════ */
function logErr_(where, err, extra) {
  try {
    if (!featureOn_('errorLog')) return;
    dbPush_('error_log', {
      where: String(where || '').slice(0, 60),
      msg: String((err && (err.message || err)) || 'unknown').slice(0, 300),
      extra: String(extra || '').slice(0, 200),
      at: Date.now()
    });
  } catch (e) {}
}

/* ══════════════════════════════════════════════════════════════════
   BOT WEBHOOK — /start, কমান্ড, inline search, force-subscribe
   ══════════════════════════════════════════════════════════════════ */
function doPostTelegram_(e) {
  var token = getProp_('BOT_TOKEN', '');
  if (!token) return okJson_();
  var update = {};
  try { update = JSON.parse((e && e.postData && e.postData.contents) || '{}'); } catch (err) { return okJson_(); }

  // webhook সিক্রেট (ঐচ্ছিক কিন্তু সুপারিশকৃত)
  try {
    var secret = getProp_('WEBHOOK_SECRET', '');
    if (secret) {
      var got = (e && e.parameter && e.parameter.s) || (e && e.parameter && e.parameter.secret) || '';
      if (String(got) !== String(secret)) return okJson_();
    }
  } catch (err) {}

  // 🔒 একই update দুইবার এলে (Telegram retry / GAS timeout) আরেকবার মেসেজ যাবে না
  try {
    var uKey = 'upd_' + String(update.update_id || '');
    if (update.update_id) {
      var c2 = CacheService.getScriptCache();
      if (c2.get(uKey)) return okJson_();
      c2.put(uKey, '1', 600);
    }
  } catch (err) {}

  try {
    if (update.inline_query) { handleInlineQuery_(update.inline_query, token); return okJson_(); }
    var msg = update.message || update.edited_message;
    if (msg && msg.text) handleBotMessage_(msg, token);
  } catch (err) { logErr_('webhook', err); }
  return okJson_();
}

function okJson_() {
  return ContentService.createTextOutput('ok').setMimeType(ContentService.MimeType.TEXT);
}

function tgSend_(token, chatId, text, keyboard) {
  var payload = { chat_id: chatId, text: text, parse_mode: 'HTML', disable_web_page_preview: true };
  if (keyboard) payload.reply_markup = JSON.stringify(keyboard);
  return httpPost_('https://api.telegram.org/bot' + token + '/sendMessage', payload);
}

/**
 * 🌐 সাইটের ঠিকানা — এখন GAS নিজেই সাইট হোস্ট করে (কোনো Vercel/বাইরের লিংক নেই)।
 * ক্রম: ScriptApp-এর নিজের URL → WEBAPP_URL প্রপার্টি (ঐচ্ছিক ওভাররাইড) → খালি।
 * ⚠️ Telegram-এ web_app বাটনের URL হুবহু মিলতে হয় (ট্রেইলিং ? বা # থাকলে 404)।
 */
function selfUrl_() {
  try { return String(ScriptApp.getService().getUrl() || '').trim(); } catch (e) { return ''; }
}

function webAppUrl_() {
  /* ক্রম (উপরে থেকে নিচে — যেটা আগে পাওয়া যায়):
     ১) প্যানেলের "মিনি অ্যাপ URL" (ডেটাবেস) — কোড ছোঁয়া/রিডিপ্লয় ছাড়াই বদলানো যায়
     ২) WEBAPP_URL প্রপার্টি
     ৩) এই GAS ডেপ্লয়মেন্টের নিজের URL (ডিফল্ট) */
  var fromPanel = '';
  try { fromPanel = String(((dbGet_('config') || {}).miniAppUrl) || '').trim(); } catch (e) {}
  var u = fromPanel || String(getProp_('WEBAPP_URL', '')).trim() || selfUrl_();
  return String(u).replace(/[?#].*$/, '').replace(/\/+$/, '');
}

/** 🎛️ মিনি অ্যাপের URL প্যানেল থেকে বসানোর হেল্পার (সেটিংস সেভ করলেই কাজ শেষ) */
function setMiniAppUrl(url) {
  var u = String(url || '').trim().replace(/[?#].*$/, '').replace(/\/+$/, '');
  var cfg = dbGet_('config') || {};
  cfg.miniAppUrl = u;
  dbPut_('config', cfg);
  var msg = u ? ('✅ মিনি অ্যাপ URL: ' + u) : '✅ মিনি অ্যাপ URL খালি — GAS-এর নিজের URL ব্যবহার হবে';
  Logger.log(msg);
  return msg;
}

/** Vercel-এর সাইট ব্যবহার করতে চাইলে একবার Run করুন */
function useVercelSite() {
  return setMiniAppUrl('https://adbox-shop.vercel.app/app');
}

/** আবার GAS-এর নিজের URL-এ ফিরতে */
function useGasSite() {
  return setMiniAppUrl('');
}
/**
 * web_app বাটন বানানোর একক জায়গা।
 * ⚠️ আগে সাইট-লিংক সুইচ বন্ধ থাকলে null ফিরত → বাটন হয়ে যেত t.me লিংক (মিনি অ্যাপ খুলত না)।
 * এখন সাইট = GAS নিজেই, তাই bাইরের লিংক প্রকাশ করার প্রশ্নই নেই: সবসময় মিনি অ্যাপ।
 */
function webAppButton_(text, suffix) {
  var base = webAppUrl_();
  if (!base) return null;
  if (suffix) base = base + (base.indexOf('?') > -1 ? '&' : '?') + suffix;
  return { text: text, web_app: { url: base } };
}

function handleBotMessage_(msg, token) {
  var chatId = msg.chat.id;
  var uid = msg.from && msg.from.id;
  var text = String(msg.text || '').trim();
  var cmd = text.split(/\s+/)[0].toLowerCase().replace(/@.*$/, '');
  var cfg = dbGet_('config') || {};
  var currency = cfg.currencySymbol || '৳';

  // /start — রেফারেল প্যারামিটার সহ
  if (cmd === '/start') {
    var payload = text.split(/\s+/)[1] || '';
    var user = findUserByTelegramId_(uid);
    var name = (msg.from && (msg.from.first_name || msg.from.username)) || 'বন্ধু';
    var store = esc_(cfg.storeName || 'ADBOX Tele Shop');

    /* 🔒 রিপিট আটকাও: একই ইউজার ৯০ সেকেন্ডে আবার /start চাপলে আরেকবার ওয়েলকাম যাবে না
       (Firebase-এর নকল/ডুপ্লিকেট আপডেট বা বারবার /start চাপার কারণে স্প্যাম হচ্ছিল) */
    var greetKey = 'greet_' + chatId;
    var cache = null, dup = false;
    try {
      cache = CacheService.getScriptCache();
      if (cache.get(greetKey)) dup = true; else cache.put(greetKey, '1', 90);
    } catch (e) {}
    if (dup) return;

    /* 🆕 নতুন ইউজার হলে অ্যাকাউন্ট আগেই তৈরি করে নিই — গাইডে "অ্যাকাউন্ট আছে" দেখানোর জন্য */
    try {
      if (!user && msg.from) {
        authenticateTelegramUser_({ id: msg.from.id, first_name: msg.from.first_name || '', username: msg.from.username || '', language_code: msg.from.language_code || 'bn' });
        user = findUserByTelegramId_(uid);
      }
    } catch (e) {}

    var lines = [
      '👋 <b>স্বাগতম ' + esc_(String(name)) + '!</b>',
      '',
      '🛍 <b>' + store + '</b> — টেলিগ্রামেই কেনাকাটা, ওয়ালেট, রেফার আর সেলার আয়।',
      '',
      '<b>এখান থেকে কী কী করতে পারবেন</b>',
      '• 🛒 ডিজিটাল প্রোডাক্ট কিনতে',
      '• 💰 ওয়ালেটে টাকা রাখতে ও অর্ডার ট্র্যাক করতে',
      '• 🎁 বন্ধুকে রেফার করে কমিশন নিতে',
      '• 🏪 সেলার হয়ে নিজের প্রোডাক্ট বিক্রি করতে',
      ''
    ];

    /* ── ধাপে ধাপে গাইড (নতুনদের জন্য) ── */
    lines.push('<b>🔰 কিভাবে শুরু করবেন (৩ ধাপ)</b>');
    lines.push('১️⃣ নিচের <b>🛍 শপ খুলুন</b> বাটনে চাপ দিন — অ্যাকাউন্ট নিজে থেকেই তৈরি হবে।');
    lines.push('২️⃣ দরকারি প্রোডাক্ট বেছে <b>কার্টে</b> নিন, তারপর <b>অর্ডার</b> দিন।');
    lines.push('৩️⃣ পেমেন্টের পর প্রোডাক্ট অ্যাপে <b>Orders</b> পেজে চলে আসবে।');
    lines.push('');
    lines.push('<b>🛒 কিনতে চাইলে</b> — শপ → প্রোডাক্ট → কার্ট → অর্ডার → পেমেন্ট (bKash/Nagad/ওয়ালেট)।');
    lines.push('');
    lines.push('<b>🏪 সেলার হতে চাইলে</b> — শপ খুলুন → <b>Profile → সেলার হোন</b> → তথ্য দিন → অ্যাডমিন অনুমোদনের পর ড্যাশবোর্ড চালু হবে; সেখান থেকেই নিজের প্রোডাক্ট তোলা, স্টক আর আয় দেখা যাবে।');
    lines.push('');
    var pay = cfg.paymentNote || '';
    if (pay) lines.push('💳 <b>পেমেন্ট:</b> ' + esc_(pay), '');
    lines.push('❓ কোনো সমস্যা হলে নিচের <b>📞 সাপোর্ট</b> বাটনে চাপ দিন।');

    if (payload && payload.indexOf('ref') === 0) lines.push('', '🎁 রেফারেল কোড প্রয়োগ হবে: <code>' + esc_(payload.slice(4, 24)) + '</code>');

    /* বাটন: শপ (মিনি অ্যাপ) + ওয়ালেট + সাপোর্ট/চ্যানেল */
    var kb = [];
    kb.push(siteOrBotRow_('🛍 শপ খুলুন'));
    var row2 = [];
    if (featureOn_('cmd.wallet')) row2.push({ text: '💰 ওয়ালেট', callback_data: 'wallet' });
    if (featureOn_('cmd.orders')) row2.push({ text: '📦 অর্ডার', callback_data: 'orders' });
    if (row2.length) kb.push(row2);
    var supportUrl = 'https://t.me/' + String(cfg.supportHandle || 'adboxshopbot').replace(/^@/, '');
    kb.push([{ text: '📞 সাপোর্ট', url: supportUrl }]);

    tgSend_(token, chatId, lines.join('\n'), { inline_keyboard: kb, disable_web_page_preview: true });
    return;
  }

  if (cmd === '/admin') {
    var admins = dbGet_('admins') || {};
    var me = findUserByTelegramId_(uid) || {};
    if (!admins[me.__uid || ''] && !admins[uid]) {
      tgSend_(token, chatId, '⛔ এই অ্যাকাউন্ট অ্যাডমিন নয়।\n\nUID: <code>' + esc_(String(me.__uid || '—')) + '</code>');
      return;
    }
    var adminUrl = webAppUrl_() + '?admin=1';
    tgSend_(token, chatId, '🛡️ <b>অ্যাডমিন প্যানেল</b>\n\nনিচের বাটনে চাপ দিন — ঢোকা হয়ে যাবে, আবার পাসওয়ার্ড দিতে হবে না।',
      { inline_keyboard: [[{ text: '🛡️ প্যানেল খুলুন', web_app: { url: adminUrl } }]] });
    return;
  }

  if (!featureOn_('gateNewUsers') && cmd !== '/help' && !findUserByTelegramId_(uid)) {
    tgSend_(token, chatId, 'প্রথমে নিচের বাটনে চাপ দিয়ে শপ খুলুন 👇', { inline_keyboard: [siteOrBotRow_('🛍 শপ খুলুন')] });
    return;
  }

  var user = findUserByTelegramId_(uid) || {};

  if (cmd === '/orders' && featureOn_('cmd.orders')) {
    var orders = dbGet_('orders') || {};
    var mine = Object.keys(orders).map(function (k) { return orders[k]; })
      .filter(function (o) { return o && String(o.userId) === String(user.__uid); })
      .sort(function (a, b) { return (b.createdAt || 0) - (a.createdAt || 0); }).slice(0, 5);
    if (!mine.length) { tgSend_(token, chatId, '📦 এখনো কোনো অর্ডার নেই।\n\nশপে গিয়ে প্রথম অর্ডার করুন!', { inline_keyboard: [siteOrBotRow_('🛍 শপ')] }); return; }
    var icon = { pending: '⏳', completed: '✅', rejected: '❌' };
    tgSend_(token, chatId, '📦 <b>আপনার শেষ ৫টি অর্ডার</b>\n\n' + mine.map(function (o) {
      return (icon[o.status] || '•') + ' ' + esc_(o.productTitle || '') + '\n   ' + currency + parseFloat(o.exactPriceNum || o.price || 0).toFixed(0) + ' · ' + (o.status || 'pending');
    }).join('\n\n'), { inline_keyboard: [siteOrBotRow_('📋 সব অর্ডার', 'nav=orders')] });
    return;
  }

  if (cmd === '/wallet' && featureOn_('cmd.wallet')) {
    var bal = parseFloat(user.walletBalance || 0);
    var pend = parseFloat(user.pendingBalance || 0);
    tgSend_(token, chatId, '💰 <b>আপনার ওয়ালেট</b>\n\nব্যালেন্স: <b>' + currency + bal.toFixed(2) + '</b>'
      + (pend > 0 ? '\nপেন্ডিং: ' + currency + pend.toFixed(2) : '')
      + '\n\nডিপোজিট বা উইথড্র করতে নিচের বাটনে চাপ দিন।',
      { inline_keyboard: [siteOrBotRow_('➕ ডিপোজিট', 'nav=wallet') || { text: '➕ ডিপোজিট', url: linkStyle_().botUrl }, siteOrBotRow_('💸 উইথড্র', 'nav=wallet') || { text: '💸 উইথড্র', url: linkStyle_().botUrl }].filter(Boolean) });
    return;
  }

  if (cmd === '/referral' && featureOn_('cmd.referral')) {
    var bot = (cfg.botUsername || '').replace('@', '');
    var link = 'https://t.me/' + bot + '/app?startapp=ref' + (user.__uid || '');
    var total = parseInt(user.totalRefers || 0, 10);
    tgSend_(token, chatId, '👥 <b>রেফারেল</b>\n\nআপনার লিংক:\n<code>' + esc_(link) + '</code>\n\nমোট রেফার: <b>' + total + '</b>',
      { inline_keyboard: [[{ text: '📤 শেয়ার করুন', url: 'https://t.me/share/url?url=' + encodeURIComponent(link) + '&text=' + encodeURIComponent('ADBOX Tele Shop — প্রিমিয়াম ডিজিটাল প্রোডাক্ট') }]] });
    return;
  }

  if (cmd === '/help' && featureOn_('cmd.help')) {
    tgSend_(token, chatId, '🤖 <b>কমান্ড</b>\n\n/start — শপ খুলুন\n/orders — অর্ডার স্টেটাস\n/wallet — ব্যালেন্স\n/referral — রেফারেল লিংক'
      + (featureOn_('inlineSearch') ? '\n\n🔎 যেকোনো চ্যাটে <code>@' + esc_((cfg.botUsername || '').replace('@', '')) + ' কীওয়ার্ড</code> — প্রোডাক্ট খুঁজুন' : '')
      + '\n\nসাহায্য: ' + esc_(cfg.supportHandle || '@support'));
    return;
  }

  // অজানা টেক্সট → শপ
  tgSend_(token, chatId, 'বোঝা যায়নি 🙂\n\n/help লিখে সব কমান্ড দেখুন, বা শপ খুলুন 👇', { inline_keyboard: [siteOrBotRow_('🛍 শপ খুলুন')] });
}

function findUserByTelegramId_(tgId) {
  try {
    var users = dbGet_('users') || {};
    var keys = Object.keys(users);
    for (var i = 0; i < keys.length; i++) {
      var u = users[keys[i]] || {};
      if (String(u.telegramId || '') === String(tgId)) { u.__uid = keys[i]; return u; }
    }
  } catch (e) {}
  return null;
}

/* ---------- Inline search (@bot keyword) ---------- */
function handleInlineQuery_(q, token) {
  if (!featureOn_('inlineSearch')) return;
  var cfg = dbGet_('config') || {};
  var currency = cfg.currencySymbol || '৳';
  var query = String(q.query || '').toLowerCase().trim();
  var products = dbGet_('products') || {};
  var results = [];
  Object.keys(products).forEach(function (id) {
    if (results.length >= 20) return;
    var p = products[id] || {};
    if (p.status === 'hidden' || p.status === 'draft') return;
    if (query && String(p.title || '').toLowerCase().indexOf(query) === -1) return;
    var price = parseFloat(p.discountPrice || p.regularPrice || 0);
    results.push({
      type: 'article', id: id,
      title: String(p.title || 'Product').slice(0, 60),
      description: currency + price.toFixed(0) + ' · ' + String(p.description || '').replace(/<[^>]+>/g, ' ').slice(0, 80),
      thumb_url: p.thumbnail || undefined,
      input_message_content: {
        message_text: '🛍 <b>' + esc_(p.title || '') + '</b>\n\n💰 ' + currency + price.toFixed(0) + '\n\n' + esc_(String(p.description || '').replace(/<[^>]+>/g, ' ').slice(0, 200)),
        parse_mode: 'HTML'
      },
      reply_markup: { inline_keyboard: [[{ text: '🛍 কিনুন', url: 'https://t.me/' + (cfg.botUsername || '').replace('@', '') + '/app?startapp=' + id }]] }
    });
  });
  httpPost_('https://api.telegram.org/bot' + token + '/answerInlineQuery', {
    inline_query_id: q.id, results: results, cache_time: 30
  });
}

/* ---------- Force subscribe চেক ---------- */
function checkMembership_(tgId, channel) {
  var token = getProp_('BOT_TOKEN', '');
  if (!token || !channel) return true;
  var res = httpPost_('https://api.telegram.org/bot' + token + '/getChatMember', { chat_id: channel, user_id: tgId });
  var st = (res.result && res.result.status) || '';
  return ['creator', 'administrator', 'member'].indexOf(st) !== -1;
}

/* ══════════════════════════════════════════════════════════════════
   PAYMENT HELPERS — ইনস্ট্রাকশন, ডিপোজিট বোনাস, TrxID ডুপ্লিকেট, পেন্ডিং ব্যালেন্স
   ══════════════════════════════════════════════════════════════════ */
function methodInstruction_(cfg, methodName) {
  var methods = cfg.paymentMethods || {};
  var arr = Array.isArray(methods) ? methods : Object.values(methods);
  var m = arr.filter(function (x) { return x && (String(x.name || x.id || '').toLowerCase() === String(methodName || '').toLowerCase()); })[0];
  if (!m) return null;
  return {
    name: m.name || methodName, number: m.number || m.account || '', type: m.type || 'Personal',
    steps: m.instructions || '', note: m.note || ''
  };
}

function trxAlreadyUsed_(trxId, excludeUid) {
  if (!trxId) return false;
  var users = dbGet_('users') || {};
  var found = false;
  Object.keys(users).forEach(function (uid) {
    if (found) return;
    var deps = (users[uid] || {}).deposit_requests || {};
    Object.keys(deps).forEach(function (k) {
      var d = deps[k] || {};
      if (String(d.trxId || '').toLowerCase() === String(trxId).toLowerCase() && String(uid) !== String(excludeUid || '')) found = true;
    });
  });
  return found;
}

function depositBonusFor_(amount) {
  if (!featureOn_('depositBonus')) return 0;
  var pct = featureNum_('depositBonusPercent');
  var min = featureNum_('depositBonusMin');
  if (!pct || amount < min) return 0;
  return parseFloat((amount * pct / 100).toFixed(2));
}

/* ══════════════════════════════════════════════════════════════════
   LEADERBOARD / CART REMINDER / BACKUP / WARMUP
   ══════════════════════════════════════════════════════════════════ */
function refreshLeaderboard_() {
  if (!featureOn_('leaderboard')) return { ok: true, skipped: true };
  var users = dbGet_('users') || {};
  var rows = Object.keys(users).map(function (uid) {
    var u = users[uid] || {};
    return {
      uid: uid, name: (u.firstName || u.username || 'User').slice(0, 24),
      photo: u.photoUrl || '', refers: parseInt(u.totalRefers || 0, 10),
      earned: parseFloat(u.totalEarned || 0)
    };
  }).filter(function (r) { return r.refers > 0; })
    .sort(function (a, b) { return b.refers - a.refers; }).slice(0, 20);
  dbPut_('leaderboard', { updatedAt: Date.now(), rows: rows });
  return { ok: true, count: rows.length };
}

function cartReminder_() {
  if (!featureOn_('cartReminder')) return { ok: true, skipped: true };
  var carts = dbGet_('carts') || {};
  var cfg = dbGet_('config') || {};
  var currency = cfg.currencySymbol || '৳';
  var sent = 0;
  Object.keys(carts).forEach(function (uid) {
    var c = carts[uid] || {};
    var items = c.items || {};
    var keys = Object.keys(items);
    if (!keys.length) return;
    var last = parseFloat(c.updatedAt || 0);
    if (Date.now() - last < 2 * 3600000) return;      // ২ ঘণ্টার কম হলে বিরক্ত করব না
    if (c.remindedAt && Date.now() - c.remindedAt < 24 * 3600000) return;  // দিনে একবার
    var u = getUserRecord_(uid);
    if (!u.telegramId) return;
    var total = keys.reduce(function (a, k) { return a + parseFloat((items[k] || {}).price || 0); }, 0);
    sendBotMessage_(u.telegramId, '🛒 <b>আপনার কার্টে ' + keys.length + 'টি পণ্য অপেক্ষা করছে!</b>\n\nমোট: ' + currency + total.toFixed(0)
      + '\n\n_স্টক শেষ হওয়ার আগেই অর্ডার করে ফেলুন._',
      { inline_keyboard: [siteOrBotRow_('🛍 কার্টে ফিরুন', 'nav=cart')] });
    dbPatch_('carts/' + uid, { remindedAt: Date.now() });
    sent++;
  });
  return { ok: true, sent: sent };
}

function backupDb_() {
  if (!featureOn_('autoBackup')) return { ok: true, skipped: true };
  var keys = ['config', 'products', 'users', 'orders', 'notices_global'];
  var out = { at: Date.now() };
  keys.forEach(function (k) { try { out[k] = dbGet_(k); } catch (e) {} });
  try {
    var file = DriveApp.createFile('adbox-backup-' + new Date().toISOString().slice(0, 10) + '.json',
      JSON.stringify(out).slice(0, 50 * 1024 * 1024), 'application/json');
    dbPatch_('system/backups', { last: Date.now(), fileId: file.getId(), url: file.getUrl() });
    return { ok: true, fileId: file.getId() };
  } catch (e) { logErr_('backup', e); return { ok: false, error: String(e.message || e) }; }
}

function warmup_() {
  try { dbGet_('config'); } catch (e) {}
  return { ok: true, at: Date.now() };
}

function retryFailedNotifies_() {
  if (!featureOn_('notifyRetry')) return { ok: true, skipped: true };
  var q = dbGet_('notify_queue') || {};
  var done = 0;
  Object.keys(q).forEach(function (k) {
    var item = q[k] || {};
    if (item.status !== 'failed') return;
    if (parseInt(item.tries || 0) >= 3) return;
    var ok = sendBotMessage_(item.chatId, item.text);
    dbPatch_('notify_queue/' + k, { status: ok ? 'sent' : 'failed', tries: parseInt(item.tries || 0) + 1, lastTry: Date.now() });
    if (ok) done++;
  });
  return { ok: true, retried: done };
}


/* ══════════════════════════════════════════════════════════════════
   UNIVERSAL BROADCAST — TG · PWA · ওয়েব · সেলার · অ্যাডমিন
   টার্গেট + ছবি + ইনলাইন বাটন + অ্যাডভান্স + শিডিউল + টেস্ট
   ══════════════════════════════════════════════════════════════════ */

/** সব অডিয়েন্স আলাদা করে গোনা — প্যানেলে এক নজরে দেখাবে */
function audienceStats_() {
  var users = dbGet_('users') || {};
  var st = {
    all: 0, tg: 0, pwa: 0, web: 0, buyers: 0, sellers: 0, admins: 0, banned: 0, optout: 0
  };
  Object.keys(users).forEach(function (uid) {
    var u = users[uid] || {};
    if (u.status === 'merged') return;
    st.all++;
    if (u.status === 'banned') { st.banned++; return; }
    var tid = String(u.telegramId || '');
    if (/^-?[0-9]{5,}$/.test(tid)) st.tg++;
    if (u.pwaInstalled === true) st.pwa++;
    else if (!tid) st.web++;
    if (u.notifyOptOut === true) st.optout++;
    if (parseInt(u.orderCount || 0, 10) > 0 || u.lastOrderAt) st.buyers++;
    if ((u.seller_logs && Object.keys(u.seller_logs).length) || u.isSeller === true) st.sellers++;
    if (u.isAdmin === true) st.admins++;
  });
  var admins = dbGet_('admins') || {};
  st.admins = Math.max(st.admins, Object.keys(admins).length);
  return st;
}

function audienceUids_(target) {
  var users = dbGet_('users') || {};
  var out = [];
  Object.keys(users).forEach(function (uid) {
    var u = users[uid] || {};
    if (u.status === 'merged') return;
    if (isAdminUid_(uid) && target !== 'admins') return;   // অ্যাডমিনকে ব্রডকাস্ট যায় না (টেস্ট = onlyAdmin)
    if (u.status === 'banned' && target !== 'banned') return;
    var tid = String(u.telegramId || '');
    var hasTg = /^-?[0-9]{5,}$/.test(tid);
    switch (target) {
      case 'tg': if (!hasTg) return; break;
      case 'pwa': if (u.pwaInstalled !== true) return; break;
      case 'web': if (hasTg) return; break;
      case 'buyers': if (!(parseInt(u.orderCount || 0, 10) > 0 || u.lastOrderAt)) return; break;
      case 'sellers': if (!((u.seller_logs && Object.keys(u.seller_logs).length) || u.isSeller === true)) return; break;
      case 'admins': {
        var admins = dbGet_('admins') || {};
        if (!admins[uid]) return; break;
      }
      case 'banned': if (u.status !== 'banned') return; break;
      case 'new': if (!(parseFloat(u.joinDate || 0) > Date.now() - 7 * 86400000)) return; break;
      case 'cart': {
        var carts = dbGet_('carts') || {};
        var hasCart = false;
        Object.keys(carts).forEach(function (ck) {
          var c = carts[ck] || {};
          if (String(c.uid || c.userId || ck) === String(uid) && c.items && Object.keys(c.items).length) hasCart = true;
        });
        if (!hasCart) return; break;
      }
      case 'all': default: break;
    }
    if (target !== 'admins' && u.notifyOptOut === true) return;
    out.push(uid);
  });
  return out;
}

/** ইনলাইন বাটন নরমালাইজ — [ {text, url|webapp|callback} ] */
/* ══════════════════════════════════════════════════════════════════
   🔗 লিংক ও বাটন — সব জায়গায় সাইটের লিংক + বটের লিংক + থিম
   config.linkStyle = {
     siteUrl, botUrl, channel, storeName,
     autoButtons: true,      // নিচের স্ট্যান্ডার্ড বাটন অটো বসাবে
     buttons: {site:'🌐 সাইটে দেখুন', bot:'🤖 বটে কিনুন', channel:'📢 চ্যানেল'},
     footer: '',            // প্রতিটি মেসেজের নিচে বসবে
     theme: { showPrice, showButtons, showSale, showStock }
   }
   ══════════════════════════════════════════════════════════════════ */
function linkStyle_() {
  var cfg = {};
  try { cfg = (dbGet_('config') || {}).linkStyle || {}; } catch (e) {}
  var bot = cfg.botUrl || ('https://t.me/' + (getProp_('BOT_USERNAME', 'adboxshopbot')).replace(/^@/, ''));
  var site = String(cfg.siteUrl || '').replace(/\/+$/, '');
  var b = cfg.buttons || {};
  var out = {
    siteUrl: site,
    botUrl: bot,
    channel: cfg.channel || '',
    storeName: cfg.storeName || 'ADBOX Tele Shop',
    autoButtons: cfg.autoButtons !== false,
    buttons: {
      site: b.site || '🌐 সাইটে দেখুন',
      bot: b.bot || '🤖 বটে কিনুন',
      channel: b.channel || '📢 চ্যানেল'
    },
    footer: cfg.footer || '',
    theme: Object.assign({ showPrice: true, showButtons: true, showSale: true, showStock: true }, cfg.theme || {})
  };
  /* 🔒 publishSite OFF → সাইটের লিংক কোথাও যায় না (শুধু বট/চ্যানেল)
     ভবিষ্যতে ভালো ডোমেইন এলে প্যানেলের একটা সুইচেই আবার সব জায়গায় চালু */
  if (!L_publishSite(cfg)) { out.siteUrl = ''; out.showSite = false; }
  return out;
}

/** সাইট লিংক পাবলিশ করা হবে কি না (ডিফল্ট: চালু) */
function linkCfgRaw_() {
  var cfg = {};
  try { cfg = dbGet_('config') || {}; } catch (e) {}
  return cfg.linkStyle || {};
}
function L_publishSite(cfg) {
  var ls = (cfg && cfg.linkStyle) || linkCfgRaw_();
  return ls.publishSite !== false;
}
/** বট/চ্যানেলের বাটন — সাইট বন্ধ থাকলে সাইটের বাটন বাদ পড়ে */
function siteButtonAllowed_() {
  return !!linkStyle_().siteUrl;
}

/** বাটন-সারি: সাইট চালু থাকলে web_app (মিনি অ্যাপ), বন্ধ থাকলে বটের লিংক */
function siteOrBotRow_(text, suffix) {
  var b = webAppButton_(text, suffix);
  if (b) return [b];
  // GAS URL পাওয়া যায়নি (বিরল) → তবেই বটের লিংক
  return [{ text: text, url: linkStyle_().botUrl || ('https://t.me/' + getProp_('BOT_USERNAME', 'adboxshopbot').replace(/^@/, '')) }];
}

/** স্ট্যান্ডার্ড ২-বাটন সারি: সাইট + বট (যেটা সেট করা আছে সেটাই আসে) */
function standardButtons_(extraRows) {
  var L = linkStyle_();
  var row = [];
  if (L.siteUrl) row.push({ text: L.buttons.site, url: L.siteUrl });
  if (L.botUrl) row.push({ text: L.buttons.bot, url: L.botUrl });
  var rows = [];
  if (row.length) rows.push(row);
  if (L.channel) rows.push([{ text: L.buttons.channel, url: 'https://t.me/' + String(L.channel).replace(/^@/, '') }]);
  (extraRows || []).forEach(function (r) { if (r && r.length) rows.push(r); });
  return rows.length ? { inline_keyboard: rows } : null;
}

/** মেসেজের নিচে ফুটার (সাইটের লিংক থাকলে তা যোগ হয়) */
function withFooter_(text) {
  var L = linkStyle_();
  var t = String(text || '');
  if (L.footer) t += '\n\n' + L.footer;
  if (L.siteUrl) t += '\n\n🌐 <a href="' + L.siteUrl + '">' + esc_(L.storeName) + '</a>';
  return t;
}

/** প্রোডাক্ট কার্ড — ছবি/শিরোনাম/দাম/সেভ/স্টক + সাইট ও বট বাটন */
function productCard_(productId, opts) {
  opts = opts || {};
  var L = linkStyle_(), th = L.theme;
  var cfg = dbGet_('config') || {};
  var cur = cfg.currencySymbol || '৳';
  var p = dbGet_('products/' + productId) || {};
  if (!p.title) return null;

  var regular = parseFloat(p.regularPrice || p.price || 0);
  var disc = parseFloat(p.discountPrice || 0);
  var finalPrice = disc > 0 ? disc : regular;
  var savePct = (disc > 0 && regular > 0) ? Math.round((1 - disc / regular) * 100) : 0;

  var desc = String(p.description || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  if (desc.length > 260) desc = desc.slice(0, 260) + '…';

  var lines = ['🛍 <b>' + esc_(p.title) + '</b>', ''];
  if (desc) lines.push('📝 ' + esc_(desc), '');
  if (th.showPrice) {
    lines.push('💰 <b>দাম:</b> ' + cur + fmtNum_(finalPrice) + (disc > 0 && th.showSale ? '  <s>' + cur + fmtNum_(regular) + '</s>  <b>-' + savePct + '%</b>' : ''));
  }
  if (th.showStock && p.stock !== undefined && p.stock !== null && p.stock !== '') {
    var st = parseInt(p.stock, 10);
    lines.push(st > 0 ? '📦 স্টক: ' + st + ' টি' : '📦 <i>স্টক শেষ</i>');
  }
  if (opts.reason) lines.push('', '🎁 ' + esc_(opts.reason));

  var caption = withFooter_(lines.join('\n'));
  var deep = opts.deepLink || (L.siteUrl ? L.siteUrl + '/?p=' + encodeURIComponent(productId) : '');

  var rows = [];
  if (th.showButtons) {
    var r1 = [];
    if (deep) r1.push({ text: '🛒 কিনুন', url: deep });
    if (L.botUrl) r1.push({ text: L.buttons.bot, url: L.botUrl });
    if (r1.length) rows.push(r1);
    if (L.siteUrl) rows.push([{ text: L.buttons.site, url: L.siteUrl }]);
    if (L.channel) rows.push([{ text: L.buttons.channel, url: 'https://t.me/' + String(L.channel).replace(/^@/, '') }]);
  }
  return {
    photo: p.thumbnail || p.image || '',
    caption: caption,
    markup: rows.length ? { inline_keyboard: rows } : null,
    product: p, price: finalPrice
  };
}

/** সংখ্যা সুন্দর করে (1250 → 1,250) */
function fmtNum_(n) {
  var v = parseFloat(n || 0);
  return v.toFixed(v % 1 === 0 ? 0 : 2).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

/** অটো ব্রডকাস্ট / ট্রিগার থেকে পাঠানোর মূল ফাংশন
 *  kind: 'featured' | 'newarrival' | 'best' | 'offer'
 */
function autoPromo_(body) {
  body = body || {};
  // 🔁 অটো প্রোমো সুইচ (প্যানেল → ফিচার কন্ট্রোল → "অটো ব্রডকাস্ট")
  //    force ছাড়া ডাকা মানেই অটো/ট্রিগার পথ — বন্ধ থাকলে কিছুই যাবে না
  if (body.force !== true && !featureOn_('autoBroadcast')) {
    return { ok: false, error: 'অটো ব্রডকাস্ট বন্ধ আছে (প্যানেল → ফিচার কন্ট্রোল → অটো ব্রডকাস্ট চালু করুন)' };
  }
  var L = linkStyle_();
  var kind = String(body.kind || 'featured');
  var cfg = dbGet_('config') || {};
  var botUsername = (cfg.botUsername || getProp_('BOT_USERNAME', '')).replace(/^@/, '');
  var targetChat = body.chatId || L.channel || cfg.notifyChatId || '';

  var prods = dbGet_('products') || {};
  var list = Object.keys(prods).map(function (k) {
    var p = prods[k]; p.__id = k;
    var price = parseFloat(p.discountPrice || p.regularPrice || p.price || 0);
    return { id: k, p: p, price: price, sold: parseInt(p.soldCount || 0, 10) };
  }).filter(function (x) { return x.p.title && x.p.hidden !== true && x.price > 0; });

  if (!list.length) return { ok: false, error: 'কোনো প্রোডাক্ট নেই — আগে প্রোডাক্ট যোগ করুন' };

  var pick = list[0];
  if (kind === 'best') pick = list.sort(function (a, b) { return b.sold - a.sold; })[0];
  else if (kind === 'offer') pick = list.filter(function (x) { return parseFloat(x.p.discountPrice || 0) > 0; })[0] || pick;
  else if (kind === 'newarrival') pick = list.sort(function (a, b) { return parseFloat(b.p.createdAt || 0) - parseFloat(a.p.createdAt || 0); })[0];

  var reason = { featured: 'আজকের সেরা পছন্দ', newarrival: 'নতুন এসেছে', best: 'সবচেয়ে বেশি বিক্রি', offer: 'বিশেষ ছাড়' }[kind] || '';
  var card = productCard_(pick.id, { reason: reason });
  if (!card) return { ok: false, error: 'কার্ড তৈরি হলো না' };

  var sent = false;
  if (targetChat) {
    sent = card.photo ? sendBotPhoto_(targetChat, card.photo, card.caption, card.markup)
                      : sendBotMessage_(targetChat, card.caption, card.markup);
  }
  dbPatch_('config/linkStyle', { lastPromoAt: Date.now(), lastPromoKind: kind, lastPromoId: pick.id });
  return { ok: sent, kind: kind, productId: pick.id, chat: String(targetChat).slice(0, 40), sent: sent, card: { caption: card.caption } };
}

/** ACTION: getLinkStyle / saveLinkStyle — অ্যাডমিন থেকে সেটিংস */
function getLinkStyle_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var raw = linkCfgRaw_();
  var L = linkStyle_();
  // ⚠️ publishSite বন্ধ থাকলে linkStyle_().siteUrl '' আসে — প্যানেলের ইনপুটে আসল URL দেখাতে আলাদা করে পাঠাই
  L.editSiteUrl = String(raw.siteUrl || '');
  L.publishSite = raw.publishSite !== false;
  return { ok: true, linkStyle: L, botUsername: getProp_('BOT_USERNAME', '') };
}
function saveLinkStyle_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var cur = (dbGet_('config') || {}).linkStyle || {};
  var inc = body.linkStyle || {};
  /* 📱 মিনি অ্যাপের URL আলাদা জায়গায় (config.miniAppUrl) — web_app বাটন এটাই ব্যবহার করে */
  if (inc.miniAppUrl !== undefined) {
    var found = dbGet_('config') || {};
    found.miniAppUrl = String(inc.miniAppUrl || '').trim().replace(/[?#].*$/, '').replace(/\/+$/, '');
    dbPut_('config', found);
    delete inc.miniAppUrl;
  }
  var next = Object.assign({}, cur, inc);
  if (inc.siteUrl !== undefined) next.siteUrl = String(inc.siteUrl || '').trim().replace(/\/+$/, '');
  if (inc.botUrl !== undefined) next.botUrl = String(inc.botUrl || '').trim();
  if (inc.buttons) next.buttons = Object.assign({}, cur.buttons || {}, inc.buttons);
  if (inc.theme) next.theme = Object.assign({}, cur.theme || {}, inc.theme);
  if (inc.footer !== undefined) next.footer = String(inc.footer || '').slice(0, 120);
  // 🔒 সাইট লিংক কোথাও ছাপানো হবে কি না (ভবিষ্যতে ডোমেইন বদলালে এক সুইচেই)
  if (inc.publishSite !== undefined) next.publishSite = inc.publishSite !== false;
  // ⚠️ web_app URL-এ ফাঁকা query (?startup=) থাকলে Telegram 404 দেখায় — সেভ করার আগেই ছেঁটে দিই
  // ফাঁকা query (?startup= / &) থাকলে Telegram-এ 404 — সেভের আগেই ছেঁটে দিই
  if (next.siteUrl) {
    next.siteUrl = String(next.siteUrl).trim()
      .replace(/[?&][A-Za-z0-9_]*=\s*$/, '')   // শেষের ""/?x= / &y=  → বাদ
      .replace(/[?&]+$/, '')
      .replace(/\/+$/, '');
  }
  dbPut_('config/linkStyle', next);
  adminAudit_(uid, 'link_style', JSON.stringify(next).slice(0, 300));
  return { ok: true, linkStyle: linkStyle_(), publishSite: next.publishSite !== false,
           inline_keyboard: standardButtons_(),
           note: next.publishSite === false ? 'সাইটের লিংক এখন কোথাও যাবে না (শুধু বট/চ্যানেল)' : '' };
}

/** ACTION: previewPromo — পাঠানোর আগে দেখা + নিজেকে টেস্ট */
function previewPromo_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var L = linkStyle_();
  var rows = standardButtons_();
  var prods = dbGet_('products') || {};
  var firstId = Object.keys(prods)[0] || '';
  var sample = firstId ? productCard_(firstId, { reason: 'আজকের সেরা পছন্দ' }) : null;

  if (body.onlyAdmin === true && uid) {
    var me = getUserRecord_(uid);
    if (me.telegramId) {
      var ok = sample ? (sample.photo ? sendBotPhoto_(me.telegramId, sample.photo, sample.caption, sample.markup) : sendBotMessage_(me.telegramId, sample.caption, sample.markup))
                      : sendBotMessage_(me.telegramId, '🌐 টেস্ট: ' + (L.siteUrl || 'সাইট URL সেট করুন'), rows);
    }
    return { ok: true, sentToMe: !!ok };
  }
  return {
    ok: true, linkStyle: L, buttons: rows,
    sampleCard: sample ? { photo: sample.photo ? 'আছে' : 'নেই', caption: sample.caption } : null,
    haveSite: !!L.siteUrl, haveBot: !!L.botUrl, haveChannel: !!L.channel,
    publishSite: L_publishSite()
  };
}


function normButtons_(rows) {
  if (!rows) return null;
  var arr = Array.isArray(rows) ? rows : Object.values(rows);
  var clean = arr.map(function (row) {
    var btns = Array.isArray(row) ? row : Object.values(row || {});
    return btns.map(function (b) {
      var o = {};
      if (!b || !b.text) return null;
      o.text = String(b.text).slice(0, 64);
      if (b.url) o.url = String(b.url).slice(0, 400);
      else if (b.webapp) o.web_app = { url: String(b.webapp).slice(0, 400) };
      else if (b.callback) o.callback_data = String(b.callback).slice(0, 64);
      return (o.url || o.web_app || o.callback_data) ? o : null;
    }).filter(Boolean);
  }).filter(function (r) { return r.length; });
  return clean.length ? { inline_keyboard: clean } : null;
}

/** এক রিসিপিয়েন্টকে পাঠানোর একক ফাংশন */
function personalize_(str, u) {
  var cfg = {};
  try { cfg = dbGet_('config') || {}; } catch (e) {}
  var cur = cfg.currencySymbol || '৳';
  var name = String(u.firstName || u.username || 'বন্ধু');
  return String(str || '')
    .replace(/\{\{name\}\}/g, esc_(name))
    .replace(/\{\{username\}\}/g, esc_(u.username || ''))
    .replace(/\{\{balance\}\}/g, cur + parseFloat(u.walletBalance || 0).toFixed(2))
    .replace(/\{\{uid\}\}/g, String(u.__uid || u.id || '').slice(0, 10))
    .replace(/\{\{tgid\}\}/g, String(u.telegramId || ''));
}

function deliverOne_(u, msg) {
  var tgId = String(u.telegramId || '');
  var pTitle = personalize_(msg.title || '', u);
  var pBody = personalize_(msg.body || '', u);
  var text = (pTitle ? '<b>' + pTitle + '</b>\n\n' : '') + pBody;
  var kb = normButtons_(msg.buttons);
  // 🔗 বাটন না দিলে সাইট + বটের স্ট্যান্ডার্ড বাটন নিজে বসে যায়
  if (!kb && linkStyle_().autoButtons) kb = standardButtons_();
  // 🔗 প্রতিটি মেসেজের নিচে সাইটের লিংক
  if (msg.channels && msg.channels.tg !== false) text = withFooter_(text);
  var sentApp = false;
  // অ্যাপের ভেতরের নোটিশ — TG-তেও পাঠালেও সাইটে নোটিশ থাকবে (দুই চ্যানেলই কাজ করে)
  if (msg.channels && msg.channels.app !== false) {
    try {
      dbPush_('users/' + u.__uid + '/notices', {
        id: 'bc_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
        title: String(personalize_(msg.title || 'নোটিশ', u)).slice(0, 120),
        message: String(personalize_(msg.body || '', u)).slice(0, 1200),
        image: msg.image || '',
        link: msg.link || '',
        type: msg.type || 'admin', level: msg.level || 'info',
        targetType: 'personal', method: 'app',
        abRun: msg.abRun || '', variant: msg.variant || '',
        createdAt: Date.now(), expiryTime: Date.now() + 30 * 86400000
      });
      sentApp = true;
    } catch (e) { /* অ্যাপ নোটিশ ব্যর্থ হলেও TG চেষ্টা চলবে */ }
  }

  if (tgId && msg.channels && msg.channels.tg !== false) {
    var okTg = msg.image
      ? sendBotPhoto_(tgId, msg.image, text, kb)
      : tgSend_(getProp_('BOT_TOKEN', ''), tgId, text, kb);
    if (okTg) return 'tg';
  }
  return sentApp ? 'app' : 'none';
}

/**
 * ACTION: broadcastV2 — ধাপে ধাপে পাঠায় (chunk) যাতে ৬ মিনিটের সীমায় না পড়ে
 * body: { idToken, title, body, image, link, buttons, target, channels:{tg,app},
 *         level, type, offset, chunk, dryRun, onlyAdmin }
 */
function broadcastV2_(body) {
  var uid = verifyIdToken_(body.idToken);
  var fail = canDoOrFail_(uid, 'broadcast');
  if (fail) return fail;
  if (!featureOn_('botWebhook') && body.channels && body.channels.tg) {
    // bot বন্ধ থাকলেও অ্যাপ-নোটিশ যাবে; শুধু TG বাদ
    body.channels = Object.assign({}, body.channels, { tg: false });
  }

  var msg = {
    title: String(body.title || '').slice(0, 120),
    body: String(body.body || '').slice(0, 3200),
    image: String(body.image || '').slice(0, 600),
    link: String(body.link || '').slice(0, 300),
    buttons: body.buttons || null,
    channels: body.channels || { tg: true, app: true },
    level: body.level || 'info', type: body.type || 'admin'
  };
  if (!msg.body.trim()) return { ok: false, error: 'মেসেজ খালি' };

  // টেস্ট — শুধু নিজেকে
  if (body.onlyAdmin === true) {
    var me = getUserRecord_(uid);
    me.__uid = uid;
    var via = deliverOne_(me, msg);
    return { ok: via !== 'fail' && via !== 'none', total: 1, sent: via !== 'fail' ? 1 : 0, failed: 0, done: true, via: via };
  }

  // 🔹 অ্যাডভান্সড সেগমেন্ট ফিল্টার
  var uids = segmentAudience_(String(body.target || 'tg'), body.segments || null);

  // 🧪 A/B টেস্ট — দুই রকম লেখা, অর্ধেক-অর্ধেক
  var abVariants = null, abRunId = '';
  if (body.ab && Array.isArray(body.ab.variants) && body.ab.variants.length >= 2) {
    abVariants = body.ab.variants.slice(0, 2).map(function (v) {
      return {
        title: String(v.title || '').slice(0, 120),
        body: String(v.body || '').slice(0, 3200),
        image: String(v.image || '').slice(0, 600),
        buttons: v.buttons || null
      };
    });
    abRunId = String(body.ab.runId || abRunId_());
    if (!dbExists_('broadcast_ab/' + abRunId)) {
      dbPut_('broadcast_ab/' + abRunId, {
        runId: abRunId, startedAt: Date.now(), variants: abVariants,
        target: body.target || 'tg', channels: msg.channels, link: msg.link,
        buttons: msg.buttons, level: msg.level, type: msg.type,
        sentTo: {}, totals: { opens_A: 0, opens_B: 0 }, winner: ''
      });
    }
  }

  var total = uids.length;
  if (body.dryRun === true) return { ok: true, dryRun: true, total: total, ab: !!abVariants, abRunId: abRunId };

  var chunk = Math.min(Math.max(parseInt(body.chunk || 20, 10), 1), 40);
  var offset = Math.max(parseInt(body.offset || 0, 10), 0);
  var slice = uids.slice(offset, offset + chunk);
  var users = dbGet_('users') || {};
  var sentTg = 0, sentApp = 0, failed = 0;

  slice.forEach(function (u2, i) {
    var u = users[u2] || {};
    u.__uid = u2;
    try {
      var useMsg = msg;
      if (abVariants) {
        var idx = pickVariant_(u2, abVariants);
        var v = abVariants[idx];
        useMsg = Object.assign({}, msg, {
          title: v.title, body: v.body, image: v.image || msg.image,
          buttons: v.buttons || msg.buttons, abRun: abRunId, variant: idx === 0 ? 'A' : 'B'
        });
        dbPut_('broadcast_ab/' + abRunId + '/sentTo/' + u2, idx);
      }
      var via = deliverOne_(u, useMsg);
      if (via === 'tg') sentTg++;
      else if (via === 'app') sentApp++;
      else if (via === 'fail') failed++;
    } catch (e) { failed++; }
    if (i < slice.length - 1) Utilities.sleep(45);
  });

  var nextOffset = offset + slice.length;
  return {
    ok: true, total: total, sent: sentTg + sentApp, sentTg: sentTg, sentApp: sentApp,
    failed: failed, nextOffset: nextOffset, done: nextOffset >= total,
    abRunId: abRunId, ab: !!abVariants
  };
}


/* ══════════════════════════════════════════════════════════════════
   ADVANCED SEGMENTS — ফিল্টার দিয়ে নির্দিষ্ট দল বাছা
   seg = { minBalance, maxBalance, inactiveDays, joinedWithinDays,
           hasOrders:'yes'|'no', isSeller, isPwa, hasTg, minRefers,
           minSpend, lang, onlyActive }
   ══════════════════════════════════════════════════════════════════ */
function segmentMatch_(u, seg, stats) {
  seg = seg || {};
  var bal = parseFloat(u.walletBalance || 0);
  if (seg.minBalance !== undefined && seg.minBalance !== '' && bal < parseFloat(seg.minBalance)) return false;
  if (seg.maxBalance !== undefined && seg.maxBalance !== '' && bal > parseFloat(seg.maxBalance)) return false;

  var joined = parseFloat(u.joinDate || 0);
  if (seg.joinedWithinDays) {
    var since = Date.now() - parseFloat(seg.joinedWithinDays) * 86400000;
    if (!joined || joined < since) return false;
  }
  if (seg.minRefers && parseInt(u.totalRefers || 0, 10) < parseInt(seg.minRefers, 10)) return false;
  if (seg.minSpend && parseFloat((stats && stats.spend) || 0) < parseFloat(seg.minSpend)) return false;

  var lastOrder = parseFloat(u.lastOrderAt || 0);
  var orderCount = parseInt(u.orderCount || 0, 10);
  if (seg.hasOrders === 'yes' && !lastOrder && !orderCount) return false;
  if (seg.hasOrders === 'no' && (lastOrder || orderCount)) return false;
  if (seg.inactiveDays) {
    var cutoff = Date.now() - parseFloat(seg.inactiveDays) * 86400000;
    if (lastOrder && lastOrder > cutoff) return false;         // সম্প্রতি কিনেছে → বাদ
    var lastActive = parseFloat(u.lastActive || 0);
    if (!lastOrder && lastActive && lastActive > cutoff) return false;
  }
  if (seg.isSeller === true && !((u.seller_logs && Object.keys(u.seller_logs).length) || u.isSeller === true)) return false;
  if (seg.isPwa === true && u.pwaInstalled !== true) return false;
  if (seg.hasTg === true && !/^-?[0-9]{5,}$/.test(String(u.telegramId || ''))) return false;
  if (seg.hasTg === false && /^-?[0-9]{5,}$/.test(String(u.telegramId || ''))) return false;
  if (seg.lang && String(u.languageCode || '').toLowerCase().indexOf(String(seg.lang).toLowerCase()) === -1) return false;
  if (seg.onlyActive === true && u.status === 'banned') return false;
  return true;
}

/** প্রতি ইউজারের মোট খরচ বের করা (একবার স্ক্যান) */
function spendMap_() {
  var orders = dbGet_('orders') || {};
  var map = {};
  Object.keys(orders).forEach(function (k) {
    var o = orders[k] || {};
    if (o.status === 'rejected') return;
    var uid = String(o.userId || '');
    if (!uid) return;
    map[uid] = (map[uid] || 0) + parseFloat(o.exactPriceNum || o.price || 0);
  });
  return map;
}

function segmentAudience_(target, seg) {
  var uids = audienceUids_(target || 'all');
  if (!seg) return uids;
  var users = dbGet_('users') || {};
  var spends = spendMap_();
  return uids.filter(function (uid) {
    var u = users[uid] || {};
    u.__uid = uid;
    return segmentMatch_(u, seg, { spend: spends[uid] || 0 });
  });
}

/** ACTION: segmentPreview — কতজন মিলল + ৫টি নমুনা */
function segmentPreview_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var seg = body.segments || {};
  var list = segmentAudience_(body.target || 'all', seg);
  var users = dbGet_('users') || {};
  var spends = spendMap_();
  var sample = list.slice(0, 5).map(function (u2) {
    var u = users[u2] || {};
    return {
      name: u.firstName || u.username || 'User',
      balance: parseFloat(u.walletBalance || 0),
      spend: parseFloat((spends[u2] || 0).toFixed(0)),
      orders: parseInt(u.orderCount || 0, 10),
      tg: !!u.telegramId, pwa: u.pwaInstalled === true
    };
  });
  var total = audienceUids_(body.target || 'all').length;
  return { ok: true, matched: list.length, total: total, sample: sample };
}

/* ══════════════════════════════════════════════════════════════════
   A/B টেস্ট — দুই রকম লেখা, অর্ধেক-অর্ধেক, ফলাফল মেপে বিজয়ী বাছা
   ══════════════════════════════════════════════════════════════════ */
function hashStr_(s) {
  var h = 0;
  s = String(s || '');
  for (var i = 0; i < s.length; i++) { h = ((h << 5) - h) + s.charCodeAt(i); h |= 0; }
  return Math.abs(h);
}

/** একজন ইউজার কোন ভ্যারিয়েন্ট পাবে — সবসময় একই (স্থির) */
function pickVariant_(uid, variants) {
  if (!variants || variants.length < 2) return 0;
  return hashStr_(uid) % variants.length;
}

function abRunId_() { return 'ab_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5); }

/**
 * রাউটার অ্যাকশনের নাম আর অ্যাডমিনের সিদ্ধান্ত — দুটোই `action` কী-তে আসে।
 * প্যানেল `{ action:'adminDepositStatus', actionStatus:'approve' }` পাঠায়, তাই
 * সিদ্ধান্ত সবসময় actionStatus থেকে নিই আর রাউটার-নাম হলে খালি ধরি।
 */
function resolveActionOp_(body, routerName) {
  var v = String((body && (body.actionStatus || body.action)) || '').trim();
  if (!v || v === routerName) return '';
  return v;
}

/** ACTION: broadcastAbStats */
function broadcastAbStats_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var runId = String(body.runId || '');
  if (runId) {
    var run = dbGet_('broadcast_ab/' + runId);
    return { ok: true, run: dbExists_(run) ? run : null };
  }
  var all = dbGet_('broadcast_ab') || {};
  var rows = Object.keys(all).map(function (k) { var o = all[k] || {}; o.__key = k; return o; })
    .sort(function (a, b) { return (b.startedAt || 0) - (a.startedAt || 0); }).slice(0, 15);
  return { ok: true, rows: rows };
}

/** ACTION: trackNoticeOpen — A/B খোলার হিসাব */
function trackNoticeOpen_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  var runId = String(body.abRun || '');
  var variant = String(body.variant || '');
  if (!runId) return { ok: true, skipped: true };
  try {
    var key = 'broadcast_ab/' + runId + '/opens/' + variant + '/' + uid;
    dbPut_(key, Date.now());
    dbPatch_('broadcast_ab/' + runId + '/totals', (function () {
      var o = {}; o['opens_' + variant] = (parseFloat(dbGet_('broadcast_ab/' + runId + '/totals/opens_' + variant) || 0) + 1); return o;
    })());
  } catch (e) {}
  return { ok: true };
}

/** ACTION: broadcastAbFinish — বিজয়ী ভ্যারিয়েন্ট বাকিদের কাছে পাঠাও */
function broadcastAbFinish_(body) {
  var uid = verifyIdToken_(body.idToken);
  var fail = canDoOrFail_(uid, 'broadcast');
  if (fail) return fail;
  var runId = String(body.runId || '');
  var winner = String(body.winner || 'A');
  var run = dbGet_('broadcast_ab/' + runId);
  if (!dbExists_(run)) return { ok: false, error: 'রান পাওয়া যায়নি' };
  var variants = run.variants || [];
  var winIdx = winner === 'B' ? 1 : 0;
  var variant = variants[winIdx];
  if (!variant) return { ok: false, error: 'ভ্যারিয়েন্ট নেই' };

  // যারা ভিন্ন ভ্যারিয়েন্ট পেয়েছিল তাদের কাছে বিজয়ী লেখাটা পাঠাও
  var users = dbGet_('users') || {};
  var targets = [];
  Object.keys(run.sentTo || {}).forEach(function (u2) {
    if (String(run.sentTo[u2]) !== String(winIdx)) targets.push(u2);
  });
  if (!targets.length) return { ok: false, error: 'পাঠানোর মতো কেউ নেই' };

  var msg = {
    title: variant.title || '', body: variant.body || '', image: variant.image || '',
    link: run.link || '', buttons: variant.buttons || run.buttons || null,
    channels: run.channels || { tg: true, app: true },
    level: run.level || 'info', type: run.type || 'admin', abRun: runId, variant: winner
  };
  var sent = 0, failed = 0;
  var offset = Math.max(parseInt(body.offset || 0, 10), 0);
  var chunk = Math.min(Math.max(parseInt(body.chunk || 20, 10), 1), 40);
  var slice = targets.slice(offset, offset + chunk);
  slice.forEach(function (u2, i) {
    var u = users[u2] || {}; u.__uid = u2;
    try { var via = deliverOne_(u, msg); if (via !== 'fail' && via !== 'none') sent++; else failed++; }
    catch (e) { failed++; }
    if (i < slice.length - 1) Utilities.sleep(45);
  });
  var nextOffset = offset + slice.length;
  dbPatch_('broadcast_ab/' + runId, {
    winner: winner, finishedAt: nextOffset >= targets.length ? Date.now() : null,
    finishOffset: nextOffset
  });
  return { ok: true, total: targets.length, sent: sent, failed: failed, nextOffset: nextOffset, done: nextOffset >= targets.length };
}

/** ACTION: broadcastStatsV2 — অডিয়েন্স অনুযায়ী সংখ্যা */
function broadcastStatsV2_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  return { ok: true, stats: audienceStats_(), features: features_() };
}

/* ---------- শিডিউলড ব্রডকাস্ট ---------- */
function scheduleBroadcast_(body) {
  var uid = verifyIdToken_(body.idToken);
  var fail = canDoOrFail_(uid, 'broadcast');
  if (fail) return fail;
  if (body.delete) { dbDelete_('broadcast_queue/' + String(body.delete)); return { ok: true, deleted: body.delete }; }
  var at = parseFloat(body.sendAt || 0);
  if (!at) return { ok: false, error: 'সময় দিন' };
  var key = 'bc_' + at + '_' + Math.random().toString(36).slice(2, 6);
  var item = {
    title: String(body.title || '').slice(0, 120),
    body: String(body.body || '').slice(0, 3200),
    image: String(body.image || '').slice(0, 600),
    link: String(body.link || '').slice(0, 300),
    buttons: body.buttons || null,
    target: String(body.target || 'tg'),
    channels: body.channels || { tg: true, app: true },
    level: body.level || 'info', type: body.type || 'admin',
    sendAt: at, status: 'pending', createdBy: uid, createdAt: Date.now(),
    offset: 0, sentTg: 0, sentApp: 0, failed: 0
  };
  dbPut_('broadcast_queue/' + key, item);
  return { ok: true, key: key, sendAt: at };
}

function listBroadcastQueue_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var q = dbGet_('broadcast_queue') || {};
  var rows = Object.keys(q).map(function (k) { var o = q[k] || {}; o.__key = k; return o; })
    .sort(function (a, b) { return (a.sendAt || 0) - (b.sendAt || 0); });
  return { ok: true, rows: rows };
}

/** ট্রিগার: প্রতি ৫ মিনিটে — সময় হওয়া শিডিউল ধাপে ধাপে পাঠায় */
function runBroadcastQueue_() {
  var q = dbGet_('broadcast_queue') || {};
  var now = Date.now();
  var processed = 0, sent = 0;
  Object.keys(q).forEach(function (key) {
    var item = q[key] || {};
    if (item.status !== 'pending') return;
    if (parseFloat(item.sendAt || 0) > now) return;
    processed++;
    // চাঙ্ক করে পাঠানো
    var r = broadcastV2_({
      idToken: backendIdToken_(), title: item.title, body: item.body, image: item.image,
      link: item.link, buttons: item.buttons, target: item.target, channels: item.channels,
      level: item.level, type: item.type, offset: parseInt(item.offset || 0, 10), chunk: 20
    });
    if (r && r.ok) {
      sent += (r.sent || 0);
      dbPatch_('broadcast_queue/' + key, {
        offset: r.nextOffset || 0, sentTg: parseInt(item.sentTg || 0) + (r.sentTg || 0),
        sentApp: parseInt(item.sentApp || 0) + (r.sentApp || 0),
        failed: parseInt(item.failed || 0) + (r.failed || 0),
        status: r.done ? 'sent' : 'pending', sentAt: r.done ? Date.now() : null
      });
    } else {
      dbPatch_('broadcast_queue/' + key, { status: 'failed', error: String((r && r.error) || '').slice(0, 200) });
    }
  });
  return { ok: true, processed: processed, sent: sent };
}

/* ---------- PWA ইনস্টল ট্র্যাকিং ---------- */
function registerPwa_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  dbPatch_('users/' + uid, { pwaInstalled: true, pwaAt: Date.now(), pwaPlatform: String(body.platform || '').slice(0, 20) });
  return { ok: true };
}

/** নোটিফিকেশন প্রেফারেন্স (কোন চ্যানেলে পেতে চায়) */
function setNotifyPrefs_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  dbPatch_('users/' + uid, {
    notifyOptOut: body.optOut === true,
    notifyTg: body.tg !== false,
    notifyApp: body.app !== false
  });
  return { ok: true };
}

/* ══════════════════════════════════════════════════════════════════
   ADMIN API — features, error log, backups, leaderboard
   ══════════════════════════════════════════════════════════════════ */
function spinPlay_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  if (!featureOn_('spinWheel')) return { ok: false, error: 'FEATURE_OFF:spinWheel' };
  var key = 'users/' + uid + '/lastSpin';
  var last = parseFloat(dbGet_(key) || 0);
  var cooldown = 24 * 3600000;
  if (last && Date.now() - last < cooldown) {
    return { ok: false, error: 'দিনে একবার', nextAt: last + cooldown };
  }
  var res = spinResult_();
  dbPut_(key, Date.now());
  if (res.amount > 0) {
    var u = getUserRecord_(uid);
    var bal = parseFloat(u.walletBalance || 0);
    var nb = parseFloat((bal + res.amount).toFixed(2));
    dbPatch_('users/' + uid, { walletBalance: nb });
    ledger_(uid, 'spin_win', res.amount, 'spin_' + Date.now(), 'Lucky spin reward', nb);
    pushUserNotice_(uid, 'wallet', 'success', '🎉 স্পিন পুরস্কার', 'আপনি জিতেছেন ' + res.amount + '৳ — ওয়ালেটে যোগ হয়েছে।', 'wallet');
    var spUser = getUserRecord_(uid);
    feedPush_({ kind: 'spin', name: spUser.firstName || spUser.username || 'একজন', text: (spUser.firstName || spUser.username || 'একজন') + ' লাকি স্পিনে জিতেছেন ' + res.amount + '৳' });
  }
  return { ok: true, amount: res.amount, newBalance: res.amount > 0 ? parseFloat((parseFloat(getUserRecord_(uid).walletBalance || 0)).toFixed(2)) : null };
}

function adminRoles_(body) {
  var uid = verifyIdToken_(body.idToken);
  var fail = canDoOrFail_(uid, 'settings');
  if (fail) return fail;
  if (body.set) {
    var targetUid = String(body.set.uid || '');
    var role = String(body.set.role || '');
    if (!targetUid) return { ok: false, error: 'uid প্রয়োজন' };
    if (['owner', 'moderator', 'support', 'none'].indexOf(role) === -1) return { ok: false, error: 'রোল ভুল' };
    if (role === 'none') dbDelete_('config/adminRoles/' + targetUid);
    else dbPut_('config/adminRoles/' + targetUid, role);
    adminAudit_(uid, 'admin_role', targetUid + ' → ' + role);
  }
  if (body.permissions) {
    var perms = body.permissions;
    var cur = (dbGet_('config') || {}).rbacPermissions || {};
    var merged = Object.assign({}, cur);
    Object.keys(perms).forEach(function (role) { merged[role] = Object.assign({}, cur[role] || {}, perms[role]); });
    dbPut_('config/rbacPermissions', merged);
    adminAudit_(uid, 'rbac_perms', JSON.stringify(perms).slice(0, 300));
  }
  var roles = (dbGet_('config') || {}).adminRoles || {};
  var admins = dbGet_('admins') || {};
  return {
    ok: true, roles: roles, matrix: rbacMatrix_(),
    admins: Object.keys(admins).map(function (a) { return { uid: a, role: roles[a] || 'owner' }; }),
    myRole: adminRole_(uid)
  };
}

function adminFlashSale_(body) {
  var uid = verifyIdToken_(body.idToken);
  var fail = canDoOrFail_(uid, 'settings');
  if (fail) return fail;
  if (body.clear) { dbDelete_('config/flashSale'); return { ok: true, cleared: true }; }
  var cur = (dbGet_('config') || {}).flashSale || {};
  var next = {
    active: body.active !== undefined ? !!body.active : (cur.active === true),
    percent: body.percent !== undefined ? Math.min(90, Math.max(1, parseFloat(body.percent || 0))) : parseFloat(cur.percent || 0),
    endsAt: body.endsAt !== undefined ? parseFloat(body.endsAt || 0) : parseFloat(cur.endsAt || 0),
    productIds: body.productIds !== undefined ? body.productIds : (cur.productIds || []),
    updatedAt: Date.now()
  };
  dbPut_('config/flashSale', next);
  adminAudit_(uid, 'flash_sale', JSON.stringify(next).slice(0, 300));
  return { ok: true, flashSale: next };
}

/** বাল্ক অ্যাকশন — একসাথে অনেক অর্ডার ডেলিভার/রিজেক্ট */
function adminBulkOrders_(body) {
  var uid = verifyIdToken_(body.idToken);
  var action = String(body.bulkAction || '');
  var fail = canDoOrFail_(uid, action === 'reject' ? 'money' : 'deliver');
  if (fail) return fail;
  var ids = Array.isArray(body.orderIds) ? body.orderIds : [];
  if (!ids.length) return { ok: false, error: 'কোনো অর্ডার বাছা হয়নি' };
  var done = 0, failed = [];
  ids.forEach(function (oid) {
    try {
      var r = action === 'reject'
        ? adminOrderStatus_({ idToken: body.idToken, orderId: oid, status: 'rejected', adminNote: body.note || 'Bulk reject' })
        : adminDeliverOrder_({ idToken: body.idToken, orderId: oid, deliveryLink: body.deliveryLink || '' });
      if (r && r.ok) done++; else failed.push(oid);
    } catch (e) { failed.push(oid); }
  });
  adminAudit_(uid, 'bulk_' + action, done + ' done / ' + failed.length + ' failed');
  return { ok: true, done: done, failed: failed };
}

function adminSetFeatures_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var incoming = body.features || {};
  var clean = {};
  Object.keys(FEATURE_DEFAULTS_).forEach(function (k) {
    if (incoming[k] !== undefined) {
      var def = FEATURE_DEFAULTS_[k];
      clean[k] = (typeof def === 'boolean') ? !!incoming[k] : incoming[k];
    }
  });
  var cur = (dbGet_('config') || {});
  dbPut_('config/features', Object.assign({}, cur.features || {}, clean));
  adminAudit_(uid, 'features_update', JSON.stringify(clean).slice(0, 400));
  return { ok: true, features: features_() };
}

function adminRunTask_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var task = String(body.task || '');
  try {
    switch (task) {
      case 'leaderboard': return Object.assign({ ok: true }, refreshLeaderboard_());
      case 'cartReminder': return Object.assign({ ok: true }, cartReminder_());
      case 'backup': return backupDb_();
      case 'warmup': return warmup_();
      case 'retryNotifies': return retryFailedNotifies_();
      case 'setWebhook': {
        var token = getProp_('BOT_TOKEN', '');
        var secret = getProp_('WEBHOOK_SECRET', '');
        if (!token) return { ok: false, error: 'BOT_TOKEN সেট করা নেই' };
        var url = ScriptApp.getService().getUrl() + '?tg=1' + (secret ? '&s=' + encodeURIComponent(secret) : '');
        var r = httpPost_('https://api.telegram.org/bot' + token + '/setWebhook', { url: url, allowed_updates: ['message', 'inline_query'] });
        return { ok: !!(r.ok), result: r.description || r };
      }
      case 'deleteWebhook': {
        var t2 = getProp_('BOT_TOKEN', '');
        var r2 = httpPost_('https://api.telegram.org/bot' + t2 + '/deleteWebhook', {});
        return { ok: !!(r2.ok), result: r2.description || r2 };
      }
      case 'webhookInfo': {
        var t3 = getProp_('BOT_TOKEN', '');
        var res = UrlFetchApp.fetch('https://api.telegram.org/bot' + t3 + '/getWebhookInfo', { muteHttpExceptions: true });
        return { ok: true, info: safeParse_(res.getContentText() || '{}') };
      }
      default: return { ok: false, error: 'Unknown task: ' + task };
    }
  } catch (e) { logErr_('adminRunTask:' + task, e); return { ok: false, error: String(e.message || e) }; }
}

function userCart_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  if (body.action === 'remindNow') {
    return cartReminder_();
  }
  var items = body.items;
  if (items !== undefined) {
    dbPut_('carts/' + uid, { items: items || {}, updatedAt: Date.now() });
    return { ok: true };
  }
  return { ok: true, cart: (dbGet_('carts/' + uid) || {}) };
}

function getDepositInstruction_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  if (!featureOn_('depositInstructions')) return { ok: false, error: 'FEATURE_OFF:depositInstructions' };
  var cfg = dbGet_('config') || {};
  var info = methodInstruction_(cfg, body.method);
  var min = parseFloat(cfg.minDeposit || 0);
  var bonusPct = featureNum_('depositBonusPercent'), bonusMin = featureNum_('depositBonusMin');
  return {
    ok: true, method: info, minDeposit: min, currency: cfg.currencySymbol || '৳',
    bonus: featureOn_('depositBonus') ? { percent: bonusPct, min: bonusMin } : null,
    trxDupCheck: featureOn_('trxDupCheck')
  };
}

function sellerPayoutRequest_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  if (!featureOn_('payoutRequest')) return { ok: false, error: 'FEATURE_OFF:payoutRequest' };
  var amount = parseFloat(body.amount || 0);
  if (!(amount > 0)) return { ok: false, error: 'পরিমাণ দিন' };
  var u = getUserRecord_(uid);
  var available = parseFloat(u.pendingBalance || 0);
  if (available <= 0) return { ok: false, error: 'পেন্ডিং আয় নেই' };
  if (amount > available) return { ok: false, error: 'পেন্ডিং আয়ের চেয়ে বেশি চাওয়া হয়েছে (' + available.toFixed(2) + ')' };
  dbPush_('payout_requests', { uid: uid, amount: amount, status: 'pending', at: Date.now(), name: u.firstName || u.username || '' });
  dbPatch_('users/' + uid, { pendingBalance: parseFloat((available - amount).toFixed(2)) });
  sendAdminNotification_('💸 *Payout রিকোয়েস্ট*\n\n' + (u.firstName || uid) + '\nপরিমাণ: ' + amount.toFixed(2));
  return { ok: true };
}

function storeMeta_(body) {
  var cfg = dbGet_('config') || {};
  var flash = cfg.flashSale || {};
  var active = flash.active === true && parseFloat(flash.endsAt || 0) > Date.now();
  return {
    ok: true,
    features: features_(),
    flashSale: active ? { active: true, percent: parseFloat(flash.percent || 0), endsAt: parseFloat(flash.endsAt || 0), productIds: flash.productIds || [] } : { active: false },
    policies: cfg.policies || {},
    forceChannel: cfg.forceChannel || '',
    supportChannel: cfg.supportChannel || (cfg.supportHandle || ''),
    storeName: cfg.storeName || 'ADBOX Tele Shop'
  };
}

function checkSubGate_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  var cfg = dbGet_('config') || {};
  if (!featureOn_('forceSubscribe') || !cfg.forceChannel) return { ok: true, pass: true };
  var u = getUserRecord_(uid);
  var pass = checkMembership_(u.telegramId, cfg.forceChannel);
  return { ok: true, pass: pass, channel: cfg.forceChannel, link: 'https://t.me/' + String(cfg.forceChannel).replace('@', '') };
}

/* ══════════════════════════════════════════════════════════════════
   🛒 PROOF TICKER — সাইটের ফাঁকা জায়গায় "আসল" লাইভ প্রুফ
   feed/<id> = { kind, name, text, at }   (আসল অর্ডার/ডিপোজিট/স্পিন থেকে)
   config/liveFeed = { on, speed, showOrders, showDeposits, showSpins,
                       showJoin, demo, custom:[{name,text}] }
   ══════════════════════════════════════════════════════════════════ */
var FEED_DEFAULT_ = { on: true, speed: 32, showOrders: true, showDeposits: true, showSpins: true, showJoin: true, demo: true, custom: [] };
var FEED_MAX_ = 60;

function feedCfg_() {
  var c = {};
  try { c = (dbGet_('config') || {}).liveFeed || {}; } catch (e) {}
  var out = {};
  Object.keys(FEED_DEFAULT_).forEach(function (k) { out[k] = (c[k] === undefined || c[k] === null) ? FEED_DEFAULT_[k] : c[k]; });
  out.speed = Math.min(90, Math.max(12, parseFloat(out.speed || 32)));
  out.custom = Array.isArray(out.custom) ? out.custom : [];
  return out;
}

function feedPush_(item) {
  try {
    var cfg = feedCfg_();
    if (!cfg.on) return;
    var masked = maskName_(item.name);
    var txt = String(item.text || '').slice(0, 120);
    if (item.name && String(item.name).length > 2) txt = txt.split(String(item.name)).join(masked);
    var row = { kind: String(item.kind || 'info'), name: masked, text: txt, at: Date.now() };
    if (!row.text) return;
    dbPush_('feed', row);
    try { dbPatch_('config/liveFeed', { lastAt: Date.now() }); } catch (e) {}
  } catch (e) {}
}

/** ACTION: getLiveFeed — সাইট এটা পড়ে (লগইন লাগে না, পাবলিক) */
function getLiveFeed_(body) {
  var cfg = feedCfg_();
  var all = dbGet_('feed') || {};
  var rows = Object.keys(all).map(function (k) { var o = all[k] || {}; o.__key = k; return o; })
    .sort(function (a, b) { return (b.at || 0) - (a.at || 0); })
    .filter(function (r) {
      if (r.kind === 'order' && !cfg.showOrders) return false;
      if (r.kind === 'deposit' && !cfg.showDeposits) return false;
      if (r.kind === 'spin' && !cfg.showSpins) return false;
      if (r.kind === 'join' && !cfg.showJoin) return false;
      return !!r.text;
    })
    .slice(0, 25);
  if (cfg.demo && rows.length < 6) {
    var d = demoFeed_(rows);
    rows = rows.concat(d);
  }
  cfg.custom.forEach(function (c) {
    if (c && c.text) rows.push({ kind: 'custom', name: maskName_(c.name), text: String(c.text).slice(0, 120), at: Date.now() });
  });
  return { ok: true, on: cfg.on !== false, speed: cfg.speed, rows: rows.slice(0, 30), demo: !!cfg.demo };
}

/** ডেমো লাইন — শুধু ফাঁকা বোর্ড দেখানোর জন্য (admin বন্ধ করতে পারবে) */
function demoFeed_(existing) {
  var firsts = ['Arif', 'Hajid', 'Maruf', 'Rakib', 'Sadia', 'Nusrat', 'Tanvir', 'Sabrina', 'Imran', 'Mehedi', 'Rifat', 'Jannat'];
  var lastI = ['H.', 'A.', 'K.', 'S.', 'R.'];
  var files = ['Premium Script', 'PHP Boilerplate', 'NFT Template', 'Cyber Panel Script', 'VPS Access', 'SEO Tool'];
  var out = [];
  var now = Date.now();
  for (var i = 0; i < 6; i++) {
    var nm = firsts[Math.floor(Math.random() * firsts.length)] + ' ' + lastI[Math.floor(Math.random() * lastI.length)];
    var kind = i % 3 === 0 ? 'deposit' : (i % 3 === 1 ? 'order' : 'spin');
    var text = kind === 'deposit'
      ? nm + ' — ' + (200 + Math.floor(Math.random() * 18) * 50) + '৳ ডিপোজিট সফল হয়েছে'
      : (kind === 'order'
        ? nm + ' কিনেছেন ' + files[Math.floor(Math.random() * files.length)]
        : nm + ' লাকি স্পিনে জিতেছেন ' + [5, 10, 20, 50][Math.floor(Math.random() * 4)] + '৳');
    out.push({ kind: kind, name: nm, text: text, at: now - i * 90000, demo: true });
  }
  return out;
}

/** ACTION: saveFeedCfg — admin থেকে ticker on/off, গতি, কী দেখাবে, নিজের লাইন */
function saveFeedCfg_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var cur = feedCfg_();
  var next = Object.assign({}, cur);
  ['on', 'showOrders', 'showDeposits', 'showSpins', 'showJoin', 'demo'].forEach(function (k) {
    if (body[k] !== undefined) next[k] = !!body[k];
  });
  if (body.speed !== undefined) next.speed = Math.min(90, Math.max(12, parseFloat(body.speed || 32)));
  if (body.custom !== undefined && Array.isArray(body.custom)) {
    next.custom = body.custom.slice(0, 10).map(function (c) { return { name: String(c.name || '').slice(0, 30), text: String(c.text || '').slice(0, 120) }; });
  }
  if (body.clearFeed === true) { dbDelete_('feed'); next.lastAt = Date.now(); }
  dbPut_('config/liveFeed', next);
  adminAudit_(uid, 'live_feed_cfg', JSON.stringify({ on: next.on, speed: next.speed }).slice(0, 200));
  return { ok: true, cfg: next };
}

/* ══════════════════════════════════════════════════════════════════
   📤 সহজ ব্রডকাস্ট — নিজে / চ্যানেল / গ্রুপ / সব ইউজার
   ══════════════════════════════════════════════════════════════════ */

/** chat_id ঠিক করা: '@channel', '-100123…', '123456' — যেভাবে দিলেও চলবে */
function normChat_(v) {
  var c = String(v || '').trim().replace(/^https?:\/\/t\.me\//i, '@').replace(/\/+$/, '');
  if (!c) return '';
  if (c.charAt(0) !== '@' && c.charAt(0) !== '-' && /^[A-Za-z0-9_]{3,}$/.test(c)) c = '@' + c;
  return c;
}

/** ACTION: sendToChat — যেকোনো চ্যাটে (নিজে/চ্যানেল/গ্রুপ) টেস্ট বা আসল পাঠানো */
function sendToChat_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };

  var where = String(body.where || 'me');
  var chat = '';
  if (where === 'me') {
    var me = getUserRecord_(uid);
    chat = String(me.telegramId || '');
    if (!chat) return { ok: false, error: 'আপনার Telegram আইডি নেই — বটে /start দিন, তারপর আবার চেষ্টা করুন' };
  } else {
    chat = normChat_(body.chatId || '');
    if (!chat) return { ok: false, error: 'চ্যানেল/গ্রুপের @username বা chat id দিন' };
  }

  if (!getProp_('BOT_TOKEN', '')) return { ok: false, error: 'BOT_TOKEN সেট করা নেই (GAS → Project Settings → Script Properties)' };

  var title = String(body.title || '').trim();
  var msg = String(body.body || '').trim();
  if (!msg && !body.image) return { ok: false, error: 'মেসেজ খালি' };

  var L = linkStyle_();
  var text = (title ? '<b>' + esc_(title) + '</b>\n\n' : '') + esc_(msg);
  text = withFooter_(text);
  var kb = normButtons_(body.buttons) || (L.autoButtons ? standardButtons_() : null);

  var image = String(body.image || '').trim();
  var sent = image ? sendBotPhoto_(chat, image, text, kb) : sendBotMessage_(chat, text, kb);

  if (!sent) {
    // telegram-এর আসল কারণ বের করি
    var why = 'অজানা কারণ';
    try {
      var r = httpPost_('https://api.telegram.org/bot' + getProp_('BOT_TOKEN', '') + '/sendMessage',
        { chat_id: chat, text: 'test' });
      why = (r && r.description) || JSON.stringify(r).slice(0, 160);
    } catch (e) { why = String(e.message || e); }
    return { ok: false, chatId: chat, error: 'পাঠানো যায়নি — ' + why, hint: /not found|chat not found/i.test(why) ? 'বটকে চ্যানেলে অ্যাডমিন করুন, অথবা @username ঠিক লিখুন (যেমন @mychannel)' : (/member|administrator/i.test(why) ? 'বট চ্যানেল/গ্রুপের সদস্য/অ্যাডমিন নয় — Add Admin করুন' : '') };
  }
  dbPatch_('config/linkStyle', { lastSendAt: Date.now(), lastSendChat: String(chat).slice(0, 40) });
  adminAudit_(uid, 'send_to_chat', where + ' → ' + String(chat).slice(0, 40));
  return { ok: true, chatId: chat, sent: true, where: where };
}

/** ACTION: listChats — বট যে চ্যাট/গ্রুপ/চ্যানেলে আছে সেগুলোর ID বের করা */
function listChats_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var token = getProp_('BOT_TOKEN', '');
  if (!token) return { ok: false, error: 'BOT_TOKEN সেট নেই' };
  var out = { ok: true, chats: [], hint: '' };
  try {
    var me = httpGet_('https://api.telegram.org/bot' + token + '/getMe');
    if (me && me.ok) out.bot = me.result.username;
  } catch (e) {}
  try {
    var r = httpGet_('https://api.telegram.org/bot' + token + '/getUpdates?limit=100');
    if (r && r.ok && r.result) {
      var seen = {};
      r.result.forEach(function (u) {
        var c = (u.message && u.message.chat) || (u.channel_post && u.channel_post.chat) || (u.my_chat_member && u.my_chat_member.chat);
        if (!c || seen[c.id]) return;
        seen[c.id] = 1;
        out.chats.push({ id: c.id, title: c.title || ((c.first_name || '') + (c.last_name ? ' ' + c.last_name : '')), type: c.type, username: c.username ? '@' + c.username : '' });
      });
      if (!out.chats.length) out.hint = 'কোনো চ্যাট পাওয়া যায়নি — বটকে চ্যানেলে অ্যাডমিন করুন বা গ্রুপে যোগ করে একটা মেসেজ দিন, তারপর আবার চাপুন';
    } else if (r && r.error_code === 409) {
      out.hint = 'Webhook চালু আছে, তাই getUpdates বন্ধ। Public চ্যানেল হলে সরাসরি @username দিন (যেমন @mychannel)';
    }
  } catch (e) { out.hint = 'চ্যাট তালিকা আনা যায়নি: ' + (e.message || e); }
  return out;
}

/** ACTION: diag — কোন version চলছে, বট টোকেন/সাইট লিংক ঠিক আছে কি না */
function diag_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var cfg = dbGet_('config') || {};
  var L = linkStyle_();
  var token = getProp_('BOT_TOKEN', '');
  var bot = null, botErr = '';
  try {
    if (token) {
      var me = httpGet_('https://api.telegram.org/bot' + token + '/getMe');
      if (me && me.ok) bot = me.result.username; else botErr = (me && me.description) || 'invalid token';
    }
  } catch (e) { botErr = String(e.message || e); }
  var users = dbGet_('users') || {};
  var withTg = Object.keys(users).filter(function (k) { return /^-?[0-9]{5,}$/.test(String(users[k].telegramId || '')); }).length;
  return {
    ok: true, version: GAS_VERSION,
    hasBotToken: !!token, botUsername: bot || '', botError: botErr,
    siteUrl: L.siteUrl || '', channel: L.channel || '',
    publishSite: L_publishSite(),
    miniAppUrl: (function(){ try { return getProp_('WEBAPP_URL', ''); } catch (e) { return ''; } })(),
    miniAppUrlOk: /^https:\/\/[^?]+\/?$/.test(String(getProp_('WEBAPP_URL', ''))),
    storeName: cfg.storeName || '', notifyChatId: cfg.notifyChatId || '',
    users: Object.keys(users).length, usersWithTelegram: withTg,
    featuresOn: Object.keys(features_()).filter(function (k) { return featureOn_(k) === true; }).length
  };
}

/* ══════════════════════════════════════════════════════════════════
   🩺 selfTest() — GAS editor থেকে এক ক্লিকে পুরো সিস্টেম পরীক্ষা
   (প্যানেল আপলোড না করেও কাজ করে — শুধু Run চাপুন, লগ দেখুন)
   ══════════════════════════════════════════════════════════════════ */
/** setupLinkStyle() — প্যানেল আপলোড না করেও লিংক/বাটন সেট করা যায়
 *  Script Properties-এ চাইলে বদলাতে পারেন:
 *    SITE_URL = https://adbox-shop.vercel.app
 *    CHANNEL  = @yourchannel
 */
/**
 * 🚀 setupAll() — এক ক্লিকে পুরো সেটআপ (GAS editor → এই ফাংশন বেছে ▶ Run)
 *  ১) ডিফল্ট কনফিগ  ২) সাইট/বট লিংক  ৩) ৯টি ট্রিগার  ৪) selfTest রিপোর্ট
 *  বারবার চালালেও ক্ষতি নেই (idempotent)।
 */
function setupAll() {
  var out = [];
  try { setupConfigDefaults(); out.push('✅ ডিফল্ট কনফিগ বসানো হলো'); }
  catch (e) { out.push('❌ কনফিগ: ' + (e.message || e)); }
  try {
    var L = setupLinkStyle();
    out.push('✅ লিংক: 🌐 ' + (L.siteUrl || '(বন্ধ)') + ' · 🤖 ' + L.botUrl +
             ' · 📢 ' + (L.channel || 'সেট হয়নি') +
             ' · সাইট পাবলিশ: ' + (L.publishSite === false ? '❌ বন্ধ' : '✅ চালু'));
  } catch (e2) { out.push('❌ লিংক: ' + (e2.message || e2)); }
  try {
    var t = installAllTriggers();
    out.push('✅ ট্রিগার: ' + (t && t.installed !== undefined ? t.installed : '?') + 'টি বসানো হলো' +
             (t && t.removed ? ' (পুরনো ' + t.removed + 'টি মুছে)' : ''));
    if (t && t.schedule) t.schedule.forEach(function (x) { out.push('   • ' + x); });
  } catch (e3) { out.push('❌ ট্রিগার: ' + (e3.message || e3)); }
  try { selfTest(); out.push('✅ selfTest চালানো হলো (নিচের লগ দেখুন)'); }
  catch (e4) { out.push('❌ selfTest: ' + (e4.message || e4)); }
  Logger.log('═══ setupAll ═══\n' + out.join('\n'));
  return out;
}

/** 🔒 সাইটের লিংক বন্ধ (ব্রডকাস্টে সাইট URL যাবে না, শুধু বট/চ্যানেল) */
function siteLinkOff() {
  var cur = (dbGet_('config') || {}).linkStyle || {};
  dbPut_('config/linkStyle', Object.assign({}, cur, { publishSite: false }));
  var r = '🔴 সাইটের লিংক বন্ধ — এখন কোনো পোস্টে/বাটনে সাইট URL যাবে না।';
  Logger.log(r); return r;
}

/** 🌐 সাইটের লিংক আবার চালু */
function siteLinkOn() {
  var cur = (dbGet_('config') || {}).linkStyle || {};
  var site = String(cur.siteUrl || '').trim() || selfUrl_();   // খালি হলে নিজের URL
  dbPut_('config/linkStyle', Object.assign({}, cur, { publishSite: true, siteUrl: site }));
  var r = '🟢 সাইটের লিংক চালু — ব্রডকাস্ট/বাটনে আবার সাইট URL যাবে: ' + site;
  Logger.log(r); return r;
}

function setupLinkStyle() {
  // 🌐 এখন সাইট = এই GAS ডেপ্লয়মেন্টই (Vercel/বাইরের ডোমেইন লাগে না)
  var site = (selfUrl_() || getProp_('SITE_URL', '')).replace(/[?#].*$/, '').replace(/\/+$/, '');
  var chan = getProp_('CHANNEL', '');
  var botUser = getProp_('BOT_USERNAME', 'adboxshopbot').replace(/^@/, '');
  var cur = (dbGet_('config') || {}).linkStyle || {};
  var next = Object.assign({
    siteUrl: site,
    botUrl: 'https://t.me/' + botUser,
    storeName: (dbGet_('config') || {}).storeName || 'ADBOX Tele Shop',
    autoButtons: true,
    buttons: { site: '🌐 সাইটে দেখুন', bot: '🤖 বটে কিনুন', channel: '📢 চ্যানেল' },
    theme: { showPrice: true, showSale: true, showStock: true, showButtons: true },
    publishSite: true
  }, cur);
  next.siteUrl = cur.siteUrl || site;
  next.botUrl = cur.botUrl || ('https://t.me/' + botUser);
  if (chan) next.channel = normChat_(chan);
  dbPut_('config/linkStyle', next);
  var msg = '✅ লিংক সেট হলো\n🌐 সাইট: ' + next.siteUrl + '\n🤖 বট: ' + next.botUrl +
    '\n📢 চ্যানেল: ' + (next.channel || '❌ সেট হয়নি — Script Properties-এ CHANNEL = @yourchannel দিন, আবার Run করুন');
  Logger.log(msg);
  return next;
}

function selfTest() {
  var L = [];
  var cfg = {};
  try { cfg = dbGet_('config') || {}; L.push('✅ ডেটাবেস পড়া গেছে'); }
  catch (e) { L.push('❌ ডেটাবেস পড়া যায়নি: ' + (e.message || e)); }

  L.push('📦 GAS version: ' + GAS_VERSION);
  L.push('🔑 BACKEND_EMAIL: ' + (getProp_('BACKEND_EMAIL', '') || '❌ নেই'));
  L.push('🔑 FIREBASE_API_KEY: ' + (getProp_('FIREBASE_API_KEY', '') ? '✅ আছে' : '❌ নেই'));
  L.push('🤖 AUTH_EMAIL_DOMAIN: ' + getProp_('AUTH_EMAIL_DOMAIN', 'adbox.pro.bd'));

  var token = getProp_('BOT_TOKEN', '');
  if (!token) L.push('❌ BOT_TOKEN: নেই');
  else {
    try {
      var me = httpGet_('https://api.telegram.org/bot' + token + '/getMe');
      L.push(me && me.ok ? ('✅ বট ঠিক আছে: @' + me.result.username) : ('❌ বট টোকেন ভুল: ' + ((me && me.description) || '')));
    } catch (e) { L.push('❌ বট চেক ব্যর্থ: ' + (e.message || e)); }
  }

  try {
    var ls = (cfg.linkStyle || {});
    L.push('🌐 সাইট URL: ' + (ls.siteUrl || '❌ সেট করা নেই (config/linkStyle.siteUrl)'));
    L.push('📢 চ্যানেল: ' + (ls.channel || '❌ সেট করা নেই'));
    L.push('🤖 বট লিংক: ' + (ls.botUrl || '❌ সেট করা নেই'));
    L.push('🏷️ স্টোরের নাম: ' + (cfg.storeName || '❌ সেট করা নেই'));
  } catch (e) {}

  var users = dbGet_('users') || {};
  var withTg = Object.keys(users).filter(function (k) { return /^-?[0-9]{5,}$/.test(String(users[k].telegramId || '')); }).length;
  var prods = dbGet_('products') || {};
  L.push('👥 ইউজার: ' + Object.keys(users).length + ' জন (Telegram সহ ' + withTg + ' জন)');
  L.push('🛍️ প্রোডাক্ট: ' + Object.keys(prods).length + ' টি');
  L.push('⚙️ চালু ফিচার: ' + Object.keys(features_()).filter(function (k) { return featureOn_(k); }).length + ' টি');

  // চ্যানেল/গ্রুপে বট ঢুকতে পারে কি না
  try {
    var ch = (cfg.linkStyle || {}).channel;
    if (ch && token) {
      var g = httpGet_('https://api.telegram.org/bot' + token + '/getChat?chat_id=' + encodeURIComponent(normChat_(ch)));
      L.push(g && g.ok ? ('✅ চ্যানেল পাওয়া গেছে: ' + (g.result.title || ch))
                       : ('❌ চ্যানেলে বট ঢুকতে পারে না: ' + ((g && g.description) || '')));
    }
  } catch (e) {}

  // যেকোনো অ্যাডমিনের Telegram আইডি (telegramId থাকা) খুঁজি
  var me2 = null, uid2 = '';
  try {
    var admins = dbGet_('admins') || {};
    Object.keys(admins).forEach(function (a) {
      if (me2) return;
      var u = dbGet_('users/' + a) || {};
      if (/^-?[0-9]{5,}$/.test(String(u.telegramId || ''))) { me2 = u; uid2 = a; }
    });
    if (!me2) {
      var allU = dbGet_('users') || {};
      Object.keys(allU).forEach(function (k) {
        if (me2) return;
        var u = allU[k] || {};
        if (/^-?[0-9]{5,}$/.test(String(u.telegramId || ''))) { me2 = u; uid2 = k; }
      });
    }
  } catch (e) {}
  if (me2 && me2.telegramId) {
    L.push('📤 টেস্ট মেসেজ পাঠানো হচ্ছে → ' + me2.telegramId + ' (' + (me2.firstName || uid2) + ')');
    var t = sendBotMessage_(me2.telegramId, '🩺 <b>ADBOX selfTest</b>\n\nসব ঠিক থাকলে এই মেসেজ পেয়েছেন।\n\n🌐 ' + ((cfg.linkStyle || {}).siteUrl || ''), standardButtons_());
    L.push(t ? '✅ টেস্ট মেসেজ গেছে' : '❌ টেস্ট মেসেজ যায়নি (বটে /start দিয়েছেন?)');
  } else {
    L.push('ℹ️ প্রথম অ্যাডমিনের telegramId নেই — বটে /start দিন');
  }

  L.push('──────────────────');
  L.push('➡️ পরের ধাপ:');
  if (!((cfg.linkStyle || {}).siteUrl)) L.push('   ১) setupLinkStyle() ▶ Run  → সাইট/বট লিংক বসবে');
  L.push('   ২) testSend() ▶ Run  → টেস্ট মেসেজ পাবেন');
  L.push('   ৩) installAllTriggers() ▶ Run  → ৯টা ট্রিগার');
  Logger.log(L.join('\n'));
  return L.join('\n');
}

/** testSend() — GAS editor থেকে এক ক্লিকে টেস্ট মেসেজ (নিজের TG-তে বা চ্যানেলে)
 *  চ্যানেলে পাঠাতে: Script Properties-এ CHANNEL = @yourchannel দিয়ে Run করুন
 */
function testSend() {
  var token = getProp_('BOT_TOKEN', '');
  if (!token) return Logger.log('❌ BOT_TOKEN নেই');
  var L = linkStyle_();
  var text = '🩺 <b>টেস্ট মেসেজ — ADBOX</b>\n\nসব ঠিক থাকলে এই মেসেজ ও নিচের বাটন দেখতে পাবেন।';
  var kb = standardButtons_();
  var out = [];

  // ১) চ্যানেল/গ্রুপ
  var ch = normChat_(getProp_('CHANNEL', L.channel || ''));
  if (ch) {
    var ok1 = sendBotMessage_(ch, text, kb);
    out.push(ok1 ? '✅ চ্যানেলে গেছে → ' + ch : '❌ চ্যানেলে যায়নি → ' + ch + ' (বটকে অ্যাডমিন করুন)');
  }

  // ২) যেকোনো অ্যাডমিনের Telegram-এ
  var sent = 0;
  try {
    var admins = dbGet_('admins') || {};
    Object.keys(admins).forEach(function (a) {
      var u = dbGet_('users/' + a) || {};
      if (/^-?[0-9]{5,}$/.test(String(u.telegramId || ''))) {
        if (sendBotMessage_(u.telegramId, text, kb)) sent++;
      }
    });
  } catch (e) {}
  out.push(sent ? ('✅ ' + sent + ' জন অ্যাডমিনের Telegram-এ গেছে') : '⚠️ কোনো অ্যাডমিনের telegramId নেই — প্রথমে বটে /start দিন');

  var msg = out.join('\n');
  Logger.log(msg);
  return msg;
}

/** linkTgMySelf(tgId) — GAS editor থেকে একবার Run করলেই আপনার অ্যাডমিন অ্যাকাউন্টে
 *  Telegram ID বসে যায় (প্যানেল আপলোড লাগবে না)। উদাহরণ: linkTgMySelf("123456789")
 */
function linkTgMySelf(tgId) {
  var tid = String(tgId || '').trim();
  if (!/^-?[0-9]{5,}$/.test(tid)) {
    var m = '❌ আইডি দিতে হবে — ফাংশনের পাশে লিখুন: linkTgMySelf("123456789")\n' +
      'নিজের আইডি পাবেন: Telegram → @userinfobot → /start';
    Logger.log(m); return m;
  }
  var admins = dbGet_('admins') || {};
  var first = Object.keys(admins)[0];
  if (!first) { Logger.log('❌ কোনো অ্যাডমিন নেই'); return 'no admin'; }
  var u = getUserRecord_(first) || {};
  dbPatch_('users/' + first, { telegramId: tid, telegramName: u.firstName || u.username || 'Admin', telegramLinkedAt: Date.now() });
  try { dbPut_('telegram_links/' + tid, first); } catch (e) {}
  try { dbPut_('uid_to_telegram/' + first, tid); } catch (e) {}
  var msg = '✅ Telegram ID বসে গেছে\n👤 অ্যাডমিন: ' + first + '\n🆔 Telegram: ' + tid +
    '\n\n➡️ এখন testSend() চালান — মেসেজ পাবেন';
  Logger.log(msg);
  return msg;
}

/** ACTION: linkMyTelegram — নিজের অ্যাকাউন্টে বটের telegramId বসানো (ইমেইল লাগে না)
 *  body: { idToken, telegramId, name }
 */
function linkMyTelegram_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };
  var tid = String(body.telegramId || '').trim();
  if (!/^-?[0-9]{5,}$/.test(tid)) return { ok: false, error: 'Telegram ID ঠিক নয় (শুধু সংখ্যা)' };
  var u = getUserRecord_(uid) || {};
  dbPatch_('users/' + uid, {
    telegramId: tid,
    telegramName: String(body.name || u.firstName || '').slice(0, 60),
    telegramLinkedAt: Date.now()
  });
  try { dbPut_('telegram_links/' + tid, uid); } catch (e) {}
  try { dbPut_('uid_to_telegram/' + uid, tid); } catch (e) {}
  adminAudit_(uid, 'link_my_telegram', tid);
  return { ok: true, uid: uid, telegramId: tid };
}

/** ACTION: autoLinkByTelegram — Admin panel-এ Telegram ID বসালে সেই uid নিজে খুঁজে লিংক করে
 *  body: { idToken, telegramId, name }
 */
function autoLinkByTelegram_(body) {
  var adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  var tid = String(body.telegramId || '').trim();
  if (!/^-?[0-9]{5,}$/.test(tid)) return { ok: false, error: 'Telegram ID ঠিক নয় (শুধু সংখ্যা)' };

  var uid = '';
  uid = dbGetScalar_('telegram_links/' + tid);
  if (!uid) {
    var users = dbGet_('users') || {};
    Object.keys(users).forEach(function (k) {
      if (!uid && String((users[k] || {}).telegramId || '') === tid) uid = k;
    });
  }
  if (!uid) {
    // নতুন অ্যাকাউন্ট বানাই (বটের অ্যাকাউন্টের মতো)
    var created = authenticateTelegramUser_({ id: parseInt(tid, 10), first_name: String(body.name || 'Admin'), username: '', language_code: 'bn' });
    uid = (created && created.uid) || '';
  }
  if (!uid) return { ok: false, error: 'এই Telegram ID-র অ্যাকাউন্ট পাওয়া/বানানো যায়নি' };

  var u = getUserRecord_(uid) || {};
  dbPatch_('users/' + uid, { telegramId: tid, telegramName: u.firstName || body.name || 'Admin', telegramLinkedAt: Date.now() });
  try { dbPut_('telegram_links/' + tid, uid); } catch (e) {}
  try { dbPut_('uid_to_telegram/' + uid, tid); } catch (e) {}
  adminAudit_(adminUid, 'auto_link_tg', tid + ' → ' + uid);
  return { ok: true, uid: uid, telegramId: tid, name: u.firstName || body.name || '' };
}

/** ACTION: myTelegram — আমার অ্যাকাউন্টে কোন telegramId বসানো আছে */
function myTelegram_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  var u = getUserRecord_(uid) || {};
  return { ok: true, uid: uid, telegramId: String(u.telegramId || ''), name: u.firstName || u.username || '', email: u.email || '' };
}

/* ============================ MAIN ROUTER ============================ */
/* ══════════════════════════════════════════════════════════════════
   🎁 SUGGESTION ENGINE — অ্যাডমিনের জন্য রেডি অফার / নোটিশ / প্রোমো
   + 🚀 PUSH STUDIO — সাইটে লাইভ কী দেখাবে (ticker, banner, popup, offer strip)
   + 🛒 PROOF TICKER — আসল অর্ডার/ডিপোজিট/স্পিন থেকে লাইভ প্রুফ
   ══════════════════════════════════════════════════════════════════ */

/** ACTIVITY: হয়রানি নয় — ফোন নম্বর/ইমেইল মাস্ক */
function maskName_(n) {
  n = String(n || '').trim();
  if (!n) return 'একজন ইউজার';
  var parts = n.split(/\s+/);
  return parts[0] + (parts.length > 1 ? ' ' + parts[1].charAt(0) + '.' : '');
}
function firstWord_(botName) {
  var t = String(botName || '').split('|')[0].trim();
  var w = t.split(/\s+/)[0] || 'এই প্রোডাক্ট';
  return w.slice(0, 22);
}

/** ACTIVITY: গত ৭ দিনের আসল সংখ্যা — সাজেশন ব্যক্তিগত করতে */
function activityStats_() {
  var now = Date.now(), day = 86400000;
  var orders = dbGet_('orders') || {};
  var users = dbGet_('users') || {};
  var txns = dbGet_('transactions') || {};
  var prods = dbGet_('products') || {};
  var cfg = dbGet_('config') || {};
  var st = {
    orders7: 0, revenue7: 0, spends7: 0, spends30: 0,
    deposits7: 0, depositCount: 0, newUsers7: 0, totalUsers: 0,
    productCount: 0, flashActive: false, deposits14: 0, depositCount14: 0,
    topSellerNode: null, topSellerCount: 0
  };
  Object.keys(users).forEach(function (k) {
    var u = users[k] || {};
    st.totalUsers++;
    if (parseFloat(u.joinDate || 0) > now - 7 * day) st.newUsers7++;
  });
  Object.keys(prods).forEach(function (k) {
    var pr = prods[k] || {};
    if (pr.hidden !== true) st.productCount++;
  });
  Object.keys(orders).forEach(function (k) {
    var o = orders[k] || {};
    var t = parseFloat(o.createdAt || o.timestamp || o.date || 0);
    var price = parseFloat(o.exactPriceNum || o.price || 0);
    if (t > now - 7 * day) { st.orders7++; st.revenue7 += price; }
    if (t > now - 7 * day && o.status !== 'rejected') st.spends7 += price;
    if (t > now - 30 * day && o.status !== 'rejected') st.spends30 += price;
    if (o.status !== 'rejected') {
      var b = String(o.botName || '').split('|')[0].trim();
      if (b && b.length <= 22) {
        st.byProduct = st.byProduct || {};
        st.byProduct[b] = (st.byProduct[b] || 0) + 1;
        if (st.byProduct[b] > st.topSellerCount) { st.topSellerCount = st.byProduct[b]; st.topSellerNode = b; }
      }
    }
  });
  Object.keys(txns).forEach(function (k) {
    var t2 = txns[k] || {};
    if (String(t2.type || '') !== 'deposit' && String(t2.kind || '') !== 'deposit') return;
    var ts = parseFloat(t2.timestamp || t2.time || 0);
    if (!(ts > now - 14 * day)) return;
    st.deposits14 += parseFloat(t2.amount || 0); st.depositCount14++;
    if (ts > now - 7 * day) { st.deposits7 += parseFloat(t2.amount || 0); st.depositCount++; }
  });
  try {
    var f = cfg.flashSale || {};
    st.flashActive = f.active === true && parseFloat(f.endsAt || 0) > now;
  } catch (e) {}
  st.productCount = st.productCount || 0;
  return st;
}

/** CATALOG: রেডি অফার + নোটিশ + প্রোমো — গত ৭ দিনের আসল ডেটা দিয়ে স্কোর */
function suggestCatalog_(st, cfg) {
  var cur = cfg.currencySymbol || '৳';
  var L = [];
  function add(o) { o.id = 'sg_' + (L.length + 1); L.push(o); }
  function sc(v) { return Math.max(1, Math.min(99, Math.round(v))); }
  var newUsers = st.newUsers7 || 0, orders = st.orders7 || 0, rev = Math.round(st.revenue7 || 0);

  add({
    cat: 'offer', pri: 'high', when: 'আজ সারাদিন', risk: 'খুব কম', cost: 'বোনাস খরচ',
    title: '🎁 ডিপোজিটে ৫% বোনাস',
    score: sc(86 + (newUsers > 0 ? 6 : 0)),
    why: 'ডিপোজিট → ব্যালেন্স → অর্ডার — এই লুপটাই দোকানের আসল আয়। প্রথম ডিপোজিটে বোনাস থাকলে মানুষ আরও টাকা ঢালে।',
    match: newUsers + ' জন নতুন ইউজার গত ৭ দিনে · এখন ' + (featureNum_('depositBonusPercent') || 0) + '% বোনাস চালু',
    apply: { kind: 'features', patch: { depositBonus: true, depositBonusPercent: 5 } },
    notice: { title: '🎁 ডিপোজিটে ৫% বোনাস', body: '{{name}}, আজ ডিপোজিট করলে ৫% বোনাস পাবেন — সাথে সাথে ওয়ালেটে যোগ হবে।', level: 'success', target: 'buyers' },
    ab: { titleB: '🎁 আজ ডিপোজিটে ৫% বোনাস', bodyB: '⚡ {{name}}, ৫% বোনাস চলছে — এখনই ডিপোজিট করুন, সুযোগ হাতছাড়া করবেন না!' }
  });
  add({
    cat: 'offer', pri: 'high', when: '৪৮ ঘণ্টা', risk: 'কম', cost: '১০% মার্জিন',
    title: '⚡ ৪৮ ঘণ্টার ফ্ল্যাশ সেল — ১০%',
    score: sc(st.flashActive ? 74 : 88),
    why: 'সময়সীমা থাকলে মানুষ দ্রুত সিদ্ধান্ত নেয়। ২৪–৪৮ ঘণ্টার ফ্ল্যাশ সেলে সাধারণত ২০–৩৫% বেশি অর্ডার আসে।',
    match: st.productCount + ' প্রোডাক্ট · গত ৭ দিনে ' + orders + ' অর্ডার' + (st.flashActive ? ' · ⚠️ এখনই একটি ফ্ল্যাশ সেল চলছে' : ''),
    apply: { kind: 'flashSale', patch: { active: true, percent: 10, hours: 48 } },
    notice: { title: '⚡ ৪৮ ঘণ্টার ফ্ল্যাশ সেল — ১০% ছাড়', body: '{{name}}, সব প্রোডাক্টে ১০% ছাড়। স্টক ও সময় সীমিত!', level: 'warning', target: 'all' },
    ab: { titleB: '⚡ ১০% ছাড় — মাত্র ৪৮ ঘণ্টা', bodyB: '🔥 {{name}}, দাম কমেছে ১০%! সময় শেষ হওয়ার আগেই অর্ডার করুন।' }
  });
  add({
    cat: 'promo', pri: 'high', when: '৩ দিন', risk: 'নিম্ন', cost: '১০' + cur + '/রেফার',
    title: '👥 রেফার বোনাস — দুইজনই পাবে',
    score: sc(83),
    why: 'রেফার সবচেয়ে সস্তা ইউজার অর্জন। দুইজনেই বোনাস পেলে শেয়ার করার ইচ্ছা বাড়ে।',
    match: 'মোট ' + st.totalUsers + ' ইউজার · রেফার বাটন ' + (featureOn_('refShareBtn') ? 'চালু' : 'বন্ধ'),
    apply: { kind: 'features', patch: { refShareBtn: true }, notice: { title: '👥 বন্ধু আনুন, ১০' + cur + ' নিন', body: '{{name}}, আপনার রেফার লিঙ্ক শেয়ার করুন — বন্ধু প্রথম অর্ডার করলে আপনি ১০' + cur + ' পাবেন।', level: 'success', target: 'all' } },
    ab: { titleB: '👥 ১০' + cur + ' রেফার বোনাস', bodyB: '💸 {{name}}, একজন বন্ধু = ১০' + cur + '। লিঙ্ক পাবেন: প্রোফাইল → রেফার।' }
  });
  add({
    cat: 'notice', pri: 'high', when: 'এখনই', risk: '০', cost: 'খরচ নেই',
    title: '📦 ডেলিভারি আপডেট নোটিশ',
    score: sc(79),
    why: 'কাস্টমার টাকা দিয়ে অপেক্ষা করে। ডেলিভারি হলে সাথে সাথে নোটিশ পেলে বিশ্বাস বাড়ে, রিভিউও বেশি আসে।',
    match: orders + ' জন গত ৭ দিনে অর্ডার করেছে · আয় ' + cur + rev,
    apply: { kind: 'features', patch: { notifyRetry: true }, notice: { title: '📦 আপনার অর্ডার আপডেট', body: '{{name}}, আপনার অর্ডারের সর্বশেষ অবস্থা অ্যাপে দেখুন। কোনো সমস্যা হলে সাপোর্টে লিখুন।', level: 'info', target: 'buyers' } }
  });
  add({
    cat: 'offer', pri: 'mid', when: '৩ দিন', risk: 'মাঝারি', cost: 'ডেলিভারি খরচ',
    title: '🚚 ৩ দিন ফ্রি ডেলিভারি',
    score: sc(72),
    why: 'ফ্রি ডেলিভারি "কত খরচ হবে" ভয়টা কমায়। যারা কার্টে রেখে গেছে তাদের কাছেই সবচেয়ে বেশি কাজ করে।',
    match: 'কার্ট ফেলে রাখা: ' + (st.cartUsers || 0) + ' জন',
    apply: { kind: 'notice', notice: { title: '🚚 ফ্রি ডেলিভারি — ৩ দিন', body: '{{name}}, ৩ দিনের জন্য ডেলিভারি চার্জ একদম ফ্রি। কার্টে রাখা প্রোডাক্ট এখনই নিন।', level: 'info', target: 'all' } }
  });
  add({
    cat: 'notice', pri: 'mid', when: '২ দিনে একবার', risk: 'কম', cost: 'খরচ নেই',
    title: '🌙 কার্ট রিমাইন্ডার চালু করুন',
    score: sc(69),
    why: 'অনেকেই না কিনে, শুধু ভুলে যায়। সঠিক সময়ে রিমাইন্ডার গেলে ১০–১৮% বেশি অর্ডার আসে।',
    match: 'বর্তমানে ' + (featureOn_('cartReminder') ? 'চালু ✅' : 'বন্ধ ❌'),
    apply: { kind: 'features', patch: { cartReminder: true } }
  });
  add({
    cat: 'offer', pri: 'mid', when: '৫ দিন', risk: 'কম', cost: '১০% ছাড়',
    title: '🎟️ কুপন কোড — ১০%',
    score: sc(65),
    why: 'কুপন ব্যবহার করা সহজে ট্র্যাক করা যায় — কত জন নিল সেটাই ক্যাম্পেইনের পরিমাপ।',
    match: 'চেকআউটে কুপন সাপোর্ট আছে',
    apply: { kind: 'notice', notice: { title: '🎟️ আপনার জন্য কুপন', body: '{{name}}, চেকআউটে আমাদের কুপন কোড দিন এবং ১০% ছাড় নিন।', level: 'info', target: 'all' } }
  });
  add({
    cat: 'notice', pri: 'mid', when: 'সাপ্তাহিক', risk: '০', cost: 'খরচ নেই',
    title: '🏆 লিডারবোর্ড চালু',
    score: sc(61),
    why: 'লিডারবোর্ড দেখলে মানুষ বারবার ফিরে আসে — দৈনিক সক্রিয়তা ১৫% পর্যন্ত বাড়তে পারে।',
    match: 'বর্তমানে ' + (featureOn_('leaderboard') ? 'চালু ✅' : 'বন্ধ ❌'),
    apply: { kind: 'features', patch: { leaderboard: true } }
  });
  add({
    cat: 'promo', pri: 'mid', when: '৪ দিন', risk: 'মাঝারি', cost: 'খরচ নেই',
    title: '⭐ ছবিসহ রিভিউ চাওয়া',
    score: sc(58),
    why: 'আসল ছবি দেখলে নতুন কাস্টমারের ভয় কমে — ছবি রিভিউ থাকলে কনভারেশন বেশি হয়।',
    match: 'reviewPhotos ফিচার ' + (featureOn_('reviewPhotos') ? 'চালু' : 'বন্ধ'),
    apply: { kind: 'features', patch: { reviewPhotos: true }, notice: { title: '⭐ রিভিউ দিন — ছবি সহ', body: '{{name}}, ডেলিভারি পাওয়ার পর ছবি সহ রিভিউ দিন — অন্যরা ভালোভাবে বুঝতে পারবে।', level: 'info', target: 'buyers' } }
  });
  add({
    cat: 'notice', pri: 'low', when: '১ সপ্তাহ', risk: '০', cost: 'খরচ নেই',
    title: '🆕 নতুনদের জন্য গাইড',
    score: sc(54),
    why: 'নতুন ইউজার প্রথম ২৪ ঘণ্টায় কিছু না করলে সে আর ফিরে না। গাইড নোটিশ মানুষ ধরে রাখে।',
    match: newUsers + ' জন নতুন ইউজার (৭ দিনে)',
    apply: { kind: 'notice', notice: { title: '🆕 কীভাবে শুরু করবেন', body: 'আসসালামু আলাইকুম {{name}}, ৩ ধাপে শুরু করুন: ১) ডিপোজিট ২) প্রোডাক্ট বাছাই ৩) অর্ডার। প্রশ্ন থাকলে সাপোর্ট করুন।', level: 'info', target: 'new' } }
  });
  add({
    cat: 'promo', pri: 'low', when: '২ সপ্তাহ', risk: '০', cost: 'খরচ নেই',
    title: '🎡 লাকি স্পিন চালু',
    score: sc(49),
    why: 'স্পিন মানুষকে প্রতিদিন ফিরিয়ে আনে। তবে পুরস্কারের খরচ হিসাব করে অল্প দিয়ে শুরু করুন।',
    match: 'spinWheel ' + (featureOn_('spinWheel') ? 'চালু ✅' : 'বন্ধ ❌'),
    apply: { kind: 'features', patch: { spinWheel: true }, notice: { title: '🎡 লাকি স্পিন — আজ একবার', body: '{{name}}, আজকের ফ্রি স্পিন খেলুন এবং টাকা জিতে নিন!', level: 'success', target: 'all' } }
  });

  L.forEach(function (x) { x.budgetNote = x.cost || ''; });
  return L.sort(function (a, b) { return b.score - a.score; });
}

/** ACTION: suggestOffers — সব সাজেশন + লাইভ সংখ্যা */
function suggestOffers_(body) {
  var uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var st = activityStats_();
  var cfg = dbGet_('config') || {};
  var carts = dbGet_('carts') || {};
  var cartUsers = Object.keys(carts).length;
  st.cartUsers = cartUsers;
  var list = suggestCatalog_(st, cfg);
  return { ok: true, stats: st, cartUsers: cartUsers, items: list, features: features_() };
}

/** ACTION: suggestApply — বাছাই করা সাজেশন সাইটে লাইভ করে */
function suggestApply_(body) {
  var uid = verifyIdToken_(body.idToken || body.adminToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  var item = body.item || null;
  if (!item || !item.apply) return { ok: false, error: 'শুধু খালি item' };
  var done = [];
  var ap = item.apply;

  if (ap.kind === 'features' && ap.patch) {
    var cur = dbGet_('config/features') || {};
    var next = Object.assign({}, cur);
    Object.keys(ap.patch).forEach(function (k) {
      if (FEATURE_DEFAULTS_[k] !== undefined) next[k] = ap.patch[k];
    });
    dbPut_('config/features', next);
    done.push('feature: ' + Object.keys(ap.patch).join(','));
  }
  if (ap.patch && ap.kind !== 'features') {
    var cur2 = dbGet_('config/features') || {};
    var safe = {}, safeKeys = [];
    Object.keys(ap.patch).forEach(function (k) {
      if (FEATURE_DEFAULTS_[k] !== undefined) { safe[k] = ap.patch[k]; safeKeys.push(k); }
    });
    if (safeKeys.length) {
      dbPut_('config/features', Object.assign({}, cur2, safe));
      done.push('feature: ' + safeKeys.join(','));
    }
  }
  if (ap.kind === 'flashSale' && ap.patch) {
    var hours = parseFloat(ap.patch.hours || 48);
    var fs = {
      active: ap.patch.active !== false,
      percent: Math.min(90, Math.max(1, parseFloat(ap.patch.percent || 10))),
      endsAt: Date.now() + hours * 3600000,
      productIds: ap.patch.productIds || [],
      updatedAt: Date.now()
    };
    dbPut_('config/flashSale', fs);
    done.push('ফ্ল্যাশ সেল ' + fs.percent + '% · ' + hours + ' ঘণ্টা');
  }

  var noticeRes = null;
  var n = ap.notice || item.notice || null;
  if (n && n.title) {
    var res = broadcastV2_({
      idToken: body.idToken, title: n.title, body: n.body || '',
      image: n.image || '', link: n.link || '',
      target: n.target || 'all', channels: n.channels || { tg: true, app: true },
      level: n.level || 'info', type: 'promo', offset: 0, chunk: Math.min(parseInt(body.chunk || 20, 10), 20)
    });
    noticeRes = res;
    done.push('নোটিশ শুরু হয়েছে');
  }
  adminAudit_(uid, 'suggest_apply', (item.title || '') + ' | ' + done.join(' · '));
  return { ok: true, done: done, notice: noticeRes, flashSale: dbGet_('config/flashSale') || null, features: features_() };
}



/** POST বডি পার্স — text/plain, application/json, ফর্ম-এনকোডেড — সবই চলে (ফ্রি হোস্টিংয়ে redirect হলে body হারায়, তাই ব্যাকআপ) */
function parseBody_(e) {
  var raw = (e && e.postData && e.postData.contents) || '';
  var body = {};
  if (raw) {
    try { body = JSON.parse(raw) || {}; } catch (err) {
      try {
        // ফর্ম-এনকোডেড হলে (কিছু প্রক্সি/রিডাইরেক্টে হয়)
        raw.split('&').forEach(function (kv) {
          var i = kv.indexOf('=');
          if (i > 0) body[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1).replace(/\+/g, ' '));
        });
      } catch (e2) { body = {}; }
    }
  }
  // redirect/proxy-তে বডি হারালে URL প্যারামিটার থেকে
  if (e && e.parameter) {
    Object.keys(e.parameter).forEach(function (k) { if (body[k] === undefined) body[k] = e.parameter[k]; });
  }
  return body;
}

function doPost(e) {
  let body = parseBody_(e);
  // 🛒 লাইভ টিকার পাবলিক — লগইন ছাড়াই পড়া যাবে (শুধু মাস্ক করা নাম, কোনো ব্যক্তিগত ডেটা নেই)
  try {
    if (body.action === 'getLiveFeed' || (e && e.parameter && e.parameter.action === 'getLiveFeed')) {
      return jsonOut_(getLiveFeed_({}));
    }
  } catch (err) {}

  // Telegram webhook: {update_id, message|inline_query} অথবা URL-এ ?tg=1
  // ⚠️ action থাকলে সেটা Telegram webhook নয় (আগে body.message মিলিয়ে ভুল ডিটেকশন হচ্ছিল)
  const isTg = (e && e.parameter && e.parameter.tg) ||
    (!body.action && body && (body.update_id !== undefined || body.inline_query ||
      (body.message && body.message.chat)));
  if (isTg) return doPostTelegram_(e);

  const action = body.action || '';

  try {
    switch (action) {
      case 'ping': return jsonOut_({ ok: true, now: Date.now(), version: GAS_VERSION });
      case 'telegramAuth': return jsonOut_(telegramAuth_(body));
      case 'telegramWidgetAuth': return jsonOut_(telegramWidgetAuth_(body));
      case 'botInfo': return jsonOut_(botInfo_(body));
      case 'createOrder': return jsonOut_(createOrder_(body));
      case 'claimCoupon': return jsonOut_(claimCoupon_(body));
      case 'adminDeliverOrder': return jsonOut_(adminDeliverOrder_(body));
      case 'adminOrderStatus': return jsonOut_(adminOrderStatus_(body));
      case 'adminSendNotice': return jsonOut_(adminSendNotice_(body));
      case 'scheduledPosts': return jsonOut_(scheduledPosts_(body));
      case 'dailyReport': return jsonOut_(dailyReport_(body));
      case 'boostSales': return jsonOut_(boostSales_(body));
      case 'sendBotNotify': return jsonOut_(sendBotNotify_(body));
      case 'resendLink': return jsonOut_(resendLink_(body));
      case 'requestWithdraw': return jsonOut_(requestWithdraw_(body));
      case 'claimReferral': return jsonOut_(claimReferral_(body));
      case 'notifyDeposit': return jsonOut_(notifyDeposit_(body));
      case 'submitExtraInfo': return jsonOut_(submitExtraInfo_(body));
      case 'getTgCredentials': return jsonOut_(getTgCredentials_(body));
      case 'startAccountLink': return jsonOut_(startAccountLink_(body));
      case 'linkAccount': return jsonOut_(linkAccount_(body));
      case 'unlinkAccount': return jsonOut_(unlinkAccount_(body));
      case 'swapSession': return jsonOut_(swapSession_(body));
      case 'broadcast': return jsonOut_(broadcast_(body));
      case 'broadcastStats': return jsonOut_(broadcastStats_(body));
      case 'createTicket': return jsonOut_(createTicket_(body));
      case 'syncUser': return jsonOut_(syncUser_(body));
      case 'adminSetFeatures': return jsonOut_(adminSetFeatures_(body));
      case 'adminRunTask': return jsonOut_(adminRunTask_(body));
      case 'userCart': return jsonOut_(userCart_(body));
      case 'depositInstruction': return jsonOut_(getDepositInstruction_(body));
      case 'sellerPayoutRequest': return jsonOut_(sellerPayoutRequest_(body));
      case 'storeMeta': return jsonOut_(storeMeta_(body));
      case 'checkSubGate': return jsonOut_(checkSubGate_(body));
      case 'spinPlay': return jsonOut_(spinPlay_(body));
      case 'broadcastV2': return jsonOut_(broadcastV2_(body));
      case 'broadcastStatsV2': return jsonOut_(broadcastStatsV2_(body));
      case 'segmentPreview': return jsonOut_(segmentPreview_(body));
      case 'broadcastAbStats': return jsonOut_(broadcastAbStats_(body));
      case 'broadcastAbFinish': return jsonOut_(broadcastAbFinish_(body));
      case 'trackNoticeOpen': return jsonOut_(trackNoticeOpen_(body));
      case 'scheduleBroadcast': return jsonOut_(scheduleBroadcast_(body));
      case 'listBroadcastQueue': return jsonOut_(listBroadcastQueue_(body));
      case 'registerPwa': return jsonOut_(registerPwa_(body));
      case 'setNotifyPrefs': return jsonOut_(setNotifyPrefs_(body));
      case 'adminRoles': return jsonOut_(adminRoles_(body));
      case 'adminFlashSale': return jsonOut_(adminFlashSale_(body));
      case 'adminBulkOrders': return jsonOut_(adminBulkOrders_(body));
      case 'leaderboard': return jsonOut_(function () {
        var lb = dbGet_('leaderboard') || { rows: [] };
        return { ok: true, rows: lb.rows || [], updatedAt: lb.updatedAt || 0, enabled: featureOn_('leaderboard') };
      }());
      case 'replyTicket': return jsonOut_(replyTicket_(body));
      case 'ticketStatus': return jsonOut_(ticketStatus_(body));
      case 'notifySellerSubmission': return jsonOut_(notifySellerSubmission_(body));
      case 'adminDepositStatus': return jsonOut_(adminDepositStatus_(body));
      case 'adminWithdrawStatus': return jsonOut_(adminWithdrawStatus_(body));
      case 'adminUserStatus': return jsonOut_(adminUserStatus_(body));
      case 'adminWalletAdjust': return jsonOut_(adminWalletAdjust_(body));
      case 'adminReviewSellerSubmission': return jsonOut_(adminReviewSellerSubmission_(body));
      case 'adminReleaseSellerEarnings': return jsonOut_(adminReleaseSellerEarnings_(body));
      case 'uploadImage': return jsonOut_(uploadImage_(body));
      case 'suggestOffers': return jsonOut_(suggestOffers_(body));
      case 'suggestApply': return jsonOut_(suggestApply_(body));
      case 'getLiveFeed': return jsonOut_(getLiveFeed_(body));
      case 'saveFeedCfg': return jsonOut_(saveFeedCfg_(body));
      case 'getLinkStyle': return jsonOut_(getLinkStyle_(body));
      case 'saveLinkStyle': return jsonOut_(saveLinkStyle_(body));
      case 'previewPromo': return jsonOut_(previewPromo_(body));
      case 'autoPromo': return jsonOut_(autoPromo_(body));
      case 'sendToChat': return jsonOut_(sendToChat_(body));
      case 'listChats': return jsonOut_(listChats_(body));
      case 'diag': return jsonOut_(diag_(body));
      case 'linkMyTelegram': return jsonOut_(linkMyTelegram_(body));
      case 'myTelegram': return jsonOut_(myTelegram_(body));
      case 'autoLinkByTelegram': return jsonOut_(autoLinkByTelegram_(body));
      default: return jsonOut_({ ok: false, error: 'Unknown action: ' + action });
    }
  } catch (err) {
    return jsonOut_({ ok: false, error: String(err && err.message || err) });
  }
}

function doGet(e) {
  // 🩺 ?diag=1 — ব্রাউজারে খুলেই বোঝা যাবে নতুন কোড ডেপ্লয় হয়েছে কি না (টোকেন ছাপে না)
  try {
    if (e && e.parameter && (e.parameter.diag === '1' || e.parameter.diag === 'true')) {
      return jsonOut_({
        ok: true, service: 'adbox-gas', time: Date.now(),
        version: GAS_VERSION,
        webAppUrl: getProp_('WEBAPP_URL', ''),
        hasBotToken: !!getProp_('BOT_TOKEN', ''),
        hasBackendPassword: !!getProp_('BACKEND_PASSWORD', ''),
        hmacArgs: (function () {
          // চালু কোড কোন ধরনের HMAC কল করছে (৩ = পুরনো কোড)
          try { Utilities.computeHmacSha256Signature('a', 'b', Utilities.Charset.UTF_8); return 3; }
          catch (err) { return 2; }
        })(),
        /* ⭐ আসল পরীক্ষা — এই ডেপ্লয়ে কি Telegram-এর পথ সত্যিই কাজ করে?
           sha256Bytes_ ফল (number[]) key বানিয়ে hmacSha256_ চালাই: ভাঙলে এখানেই ধরা পড়বে */
        hmacKey: (function () {
          try {
            var mac = hmacSha256_('diag-probe', sha256Bytes_('diag-key'));
            return { ok: mac && mac.length === 32, bytes: mac ? mac.length : 0 };
          } catch (err) {
            return { ok: false, error: String((err && err.message) || err).slice(0, 120) };
          }
        })(),
        publishSite: L_publishSite(),
        siteUrl: (linkStyle_().siteUrl || '(বন্ধ)')
      });
    }
  } catch (err) {}
  // 🩺 ?selftest=1 — বাইরের কোনো কিছু ছাড়াই Telegram পথ যাচাই (টোকেন ছাপে না)
  try {
    if (e && e.parameter && (e.parameter.selftest === '1' || e.parameter.selftest === 'true')) return selftest_();
  } catch (err2) {}

  /* ⭐ ?admin=1 → অ্যাডমিন প্যানেল, বাকি সব → দোকান (মিনি অ্যাপ / ব্রাউজার)
     এখন সাইট GAS নিজেই হোস্ট করে — কোনো Vercel/বাইরের হোস্টিং লাগে না। */
  try { return servePage_(e); } catch (err3) { /* না পারলে নিচের JSON-ই যাবে */ }

  return jsonOut_({ ok: true, service: 'adbox-gas', time: Date.now() });
}

/* ============================ WEB APP HOSTING ============================ */

/**
 * সাইটের HTML ফাইল কোথায় থাকে: গ্লোবাল ভেরিয়েবল (Code.gs-এর শেষে, বিল্ডের সময় বসানো)
 * অথবা Properties-এ রাখা gzip+base64। দুটোই না থাকলে পরিষ্কার গাইড দেখানো হয়।
 */
function pageHtml_(name) {
  // নাম: 'app' (দোকান) বা 'admin' (প্যানেল)
  try {
    var isAdmin = name === 'admin';
    var blob = null;
    if (isAdmin && typeof ADMIN_HTML_GZ !== 'undefined' && ADMIN_HTML_GZ) blob = ADMIN_HTML_GZ;
    if (!isAdmin && typeof SITE_HTML_GZ !== 'undefined' && SITE_HTML_GZ) blob = SITE_HTML_GZ;
    if (!blob) blob = getProp_(isAdmin ? 'ADMIN_HTML_GZ' : 'APP_HTML_GZ', '');
    if (!blob) return null;
    var html = Utilities.ungzip(Utilities.base64Decode(blob)).getDataAsString('UTF-8');
    return html || null;
  } catch (e) { return null; }
}

function servePage_(e) {
  var params = (e && e.parameter) || {};
  var isAdmin = String(params.admin || '') === '1';
  var html = pageHtml_(isAdmin ? 'admin' : 'app');

  if (!html) {
    return HtmlService.createHtmlOutput(
      '<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<div style="font-family:system-ui,sans-serif;background:#0B0F19;color:#E2E8F0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px">' +
      '<div style="max-width:520px;background:#1E293B;border:1px solid #334155;border-radius:16px;padding:26px">' +
      '<h2 style="margin:0 0 10px">⚙️ সাইটের HTML বসানো হয়নি</h2>' +
      '<p style="color:#94A3B8;font-size:14px;line-height:1.8;margin:0 0 12px">GAS প্রজেক্টে সাইটের HTML ফাইল নেই। দুটো উপায়:</p>' +
      '<ol style="color:#CBD5E1;font-size:13px;line-height:1.9;margin:0;padding-left:20px">' +
      '<li>নতুন <code>Code.gs</code>-এ HTML বিল্ট-ইন থাকে — পুরোটা পেস্ট করেছেন তো?</li>' +
      '<li>নাহলে <code>?diag=1</code> খুলে দেখুন <code>version</code> নতুন কি না</li>' +
      '</ol></div></div>'
    ).setTitle('ADBOX Tele Shop').setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
  }

  return HtmlService.createHtmlOutput(html)
    .setTitle(isAdmin ? 'ADBOX Tele Shop — Admin' : 'ADBOX Tele Shop')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1.0, user-scalable=no')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

/**
 * 🩺 selftest_ — Telegram-ভিত্তিক পুরো পথ একবারে যাচাই করে (কোনো গোপন তথ্য ছাপে না):
 *   ১) HMAC (বাইট key + স্ট্রিং key)  ২) বট টোকেনের আকৃতি
 *   ৩) getMe কল (বট সত্যিই জীবিত?)    ৪) অ্যাকাউন্ট তৈরির পাসওয়ার্ড derivation
 *   ৫) Firebase লগইন (service account থাকলে)
 * ?selftest=1 দিয়ে ব্রাউজারে খুললেই পুরো রিপোর্ট।
 */
function selftest_() {
  var out = { ok: true, service: 'adbox-gas', version: GAS_VERSION, checks: [] };
  function add(name, ok, detail) { out.checks.push({ name: name, ok: !!ok, detail: String(detail == null ? '' : detail).slice(0, 160) }); }

  // ১. HMAC — বাইট-অ্যারে key
  try {
    var mac = hmacSha256_('probe', sha256Bytes_('probe-key'));
    add('HMAC (বাইট key)', mac && mac.length === 32, mac ? mac.length + ' বাইট' : 'ফল নেই');
  } catch (err) { add('HMAC (বাইট key)', false, (err && err.message) || err); out.ok = false; }

  // ২. HMAC — স্ট্রিং key (Bot API নিয়ম)
  try {
    var mac2 = hmacSha256_('probe', 'WebAppData');
    add('HMAC (স্ট্রিং key)', mac2 && mac2.length === 32, mac2 ? mac2.length + ' বাইট' : 'ফল নেই');
  } catch (err) { add('HMAC (স্ট্রিং key)', false, (err && err.message) || err); out.ok = false; }

  // ৩. বট টোকেনের আকৃতি
  var token = getProp_('BOT_TOKEN', '');
  var shapeOk = /^\d{6,}:[A-Za-z0-9_-]{30,}$/.test(token);
  add('BOT_TOKEN আকৃতি', shapeOk, token ? (shapeOk ? 'ঠিক আছে' : 'আকৃতি মিলছে না') : 'সেট করা নেই');
  if (!shapeOk) out.ok = false;

  // ৪. getMe — বট জীবিত ও টোকেন সত্যি?
  if (shapeOk) {
    try {
      var me = httpPost_('https://api.telegram.org/bot' + token + '/getMe', {});
      var u = (me && me.result) || {};
      add('getMe (বট জীবিত)', !!u.username, u.username ? '@' + u.username + ' (id ' + u.id + ')' : 'সাড়া দেয়নি');
      if (!u.username) out.ok = false;
      out.bot = { username: u.username || '', id: u.id || 0 };
    } catch (err2) { add('getMe (বট জীবিত)', false, (err2 && err2.message) || err2); out.ok = false; }
  }

  // ৫. অ্যাকাউন্ট তৈরির পাসওয়ার্ড derivation
  try {
    var c = telegramCredentials_(111222333);
    add('Telegram অ্যাকাউন্ট derivation', !!(c.email && c.password && c.password.length > 20), c.email);
    if (!c.email || !c.password) out.ok = false;
  } catch (err3) { add('Telegram অ্যাকাউন্ট derivation', false, (err3 && err3.message) || err3); out.ok = false; }

  // ৬. Firebase প্রজেক্টের কনফিগ (service account লাগে না — এই সাইটের পথ আলাদা)
  var apiKey = getProp_('FIREBASE_API_KEY', '');
  add('FIREBASE_API_KEY', !!apiKey, apiKey ? 'আছে' : 'নেই');
  if (!apiKey) out.ok = false;

  // ৬ক. ব্যাকএন্ড অ্যাকাউন্ট দিয়ে আসল লগইন (ডেটাবেস লেখার অনুমতির চাবি)
  var beEmail = getProp_('BACKEND_EMAIL', ''), bePass = getProp_('BACKEND_PASSWORD', '');
  if (apiKey && beEmail && bePass) {
    try {
      var be = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + apiKey,
                         { email: beEmail, password: bePass, returnSecureToken: true });
      add('ব্যাকএন্ড লগইন', !be.error, be.error ? String(be.error.message || be.error).slice(0, 90) : beEmail);
      if (be.error) out.ok = false;
    } catch (err6) { add('ব্যাকএন্ড লগইন', false, (err6 && err6.message) || err6); out.ok = false; }
  } else {
    add('ব্যাকএন্ড লগইন', false, 'BACKEND_EMAIL / BACKEND_PASSWORD সেট করা নেই');
    out.ok = false;
  }

  // ৬খ. ⭐ আসল ব্যবহারকারীর পথ — একটি টেস্ট অ্যাকাউন্ট দিয়ে signIn/signUp
  if (apiKey && out.checks.every(function (c) { return c.ok; })) {
    try {
      var tc = telegramCredentials_(777000111);
      var pre = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + apiKey,
                          { email: tc.email, password: tc.password, returnSecureToken: true });
      if (pre.error) ensureFirebaseUser_(tc.email, tc.password);
      var post = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + apiKey,
                           { email: tc.email, password: tc.password, returnSecureToken: true });
      add('Telegram ইউজার লগইন (আসল)', !post.error && !!post.idToken,
          post.error ? String(post.error.message || post.error).slice(0, 90) : 'uid ' + String(post.localId || '').slice(0, 8) + '…');
      if (post.error) out.ok = false;
    } catch (err7) { add('Telegram ইউজার লগইন (আসল)', false, (err7 && err7.message) || err7); out.ok = false; }
  } else {
    add('Telegram ইউজার লগইন (আসল)', false, 'আগের ধাপ ব্যর্থ — এটা চালানো হয়নি');
  }

  // ৭. ডেটাবেস পড়া/লেখা
  try {
    var stamp = 'hc-' + Date.now();
    dbPut_('healthcheck', stamp);
    var back = dbScalar_(dbGet_('healthcheck'));
    add('ডেটাবেস পড়া/লেখা', back === stamp, back === stamp ? 'ঠিক আছে' : ('ফিরে এসেছে: ' + (back || 'ফাঁকা')));
    if (back !== stamp) out.ok = false;
  } catch (err4) { add('ডেটাবেস পড়া/লেখা', false, (err4 && err4.message) || err4); out.ok = false; }

  // ৮. অ্যাডমিন নির্ধারিত কি না
  try {
    var admins = dbGet_('admins') || {};
    var list = Object.keys(admins);
    add('অ্যাডমিন তালিকা', list.length > 0, list.length + ' জন');
  } catch (err5) { add('অ্যাডমিন তালিকা', false, (err5 && err5.message) || err5); }

  var bad = out.checks.filter(function (c) { return !c.ok; });
  out.summary = out.ok ? '✅ সব ঠিক — Telegram-ভিত্তিক সাইট চলার মতো অবস্থায় আছে'
                       : '❌ ' + bad.length + 'টি ধাপ ব্যর্থ: ' + bad.map(function (c) { return c.name; }).join(', ');
  return jsonOut_(out);
}

/* ---------- ACTION: telegramAuth ---------- */
/**
 * Shared Telegram → Firebase login core.
 * Used by BOTH entry points so the account logic can never diverge:
 *   • telegramAuth_      – Mini App (initData HMAC)
 *   • telegramWidgetAuth_– browser "Login with Telegram" widget (OAuth hash)
 */
function authenticateTelegramUser_(tg) {
  const apiKey = getProp_('FIREBASE_API_KEY', '');
  // ইতিমধ্যে কোনো ওয়েব অ্যাকাউন্টের সাথে এই Telegram যুক্ত থাকলে সেটাই ব্যবহার করি
  // (নাহলে একই মানুষের দুটো অ্যাকাউন্ট হয়ে যায়)
  const linkedUid = dbGetScalar_('telegram_links/' + tg.id);

  /* 🎯 কৌশল: আগে অ্যাকাউন্টের সাথে **সংরক্ষিত** ক্রেডেনশিয়াল দিয়ে ঢুকি।
     না পারলে (নতুন ইউজার / পাসওয়ার্ড বদলেছে) তৈরি-বা-মেরামত করি —
     তাহলে লিংক করা অ্যাকাউন্টও কখনো "corrupted" হয়ে আটকে যায় না। */
  const stored = dbGet_('tg_auth/' + tg.id) || {};
  let creds = (stored.email && stored.password)
    ? { email: String(stored.email), password: String(stored.password) }
    : (linkedUid ? telegramLinkedCredentials_(linkedUid) : telegramCredentials_(tg.id));

  const AUTH = 'https://identitytoolkit.googleapis.com/v1/accounts:';
  const signIn = (c) => httpPost_(AUTH + 'signInWithPassword?key=' + apiKey, { email: c.email, password: c.password, returnSecureToken: true });

  /* 🚀 ধাপ ১: আগের সেশনের idToken এখনো বৈধ হলে সেটাই ব্যবহার করি —
     এতে বারবার পাসওয়ার্ড-লগইন হয় না, ফলে IP-ভিত্তিক
     TOO_MANY_ATTEMPTS_TRY_LATER (Google-এর রেট লিমিট) আর লাগে না। */
  var cachedTok = '';
  try { cachedTok = CacheService.getScriptCache().get('tg_tok_' + tg.id) || ''; } catch (e) {}
  var sign = {};
  var mode = 'existing';
  if (cachedTok) {
    var chk = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + apiKey, { idToken: cachedTok });
    if (!chk.error && chk.users && chk.users.length) {
      sign = { idToken: cachedTok, localId: chk.users[0].localId, email: chk.users[0].email, _cached: true };
      mode = 'cached';
    }
  }
  if (!sign.idToken) sign = signIn(creds);

  if (sign.error && /TOO_MANY_ATTEMPTS/i.test(String(sign.error.message || ''))) {
    /* 🔴 এই মুহূর্তে Google পাসওয়ার্ড-লগইন বন্ধ রেখেছে (অনেক গুলো চেষ্টার পর)।
       কিন্তু প্যানেলের Firebase ক্রেডেনশিয়াল দিয়ে signInWithCustomToken করা যায় —
       সেটা এই সীমার আওতায় পড়ে না। তাই সেটাই ব্যবহার করি। */
    try {
      var custom = createEmailCustomToken_(creds.email);
      if (custom) {
        var e2e = httpPost_(AUTH + 'signInWithCustomToken?key=' + apiKey, { token: custom, returnSecureToken: true });
        if (!e2e.error && e2e.idToken) { sign = e2e; mode = 'custom'; }
      }
    } catch (e) {}
  }

  if (sign.error) {
    // ক) নতুন অ্যাকাউন্ট হলে তৈরি করি
    let made = false;
    try { made = ensureFirebaseUser_(creds.email, creds.password); } catch (e) { made = false; }
    if (made) {
      sign = signIn(creds);
      if (!sign.error) mode = 'created';
    }

    // খ) তাতেও না হলে: লিংক করা অ্যাকাউন্টের পাসওয়ার্ড আমাদের নিয়মে রিসেট করি
    if (sign.error && linkedUid) {
      const lc = telegramLinkedCredentials_(linkedUid);
      const repaired = repairLinkedPassword_(linkedUid, lc);
      if (repaired) { creds = lc; sign = signIn(creds); mode = 'repaired'; }
    }

    // গ) শেষ চেষ্টা: ফোনের নতুন অ্যাকাউন্ট (link ভাঙা থাকলে)
    if (sign.error) {
      const fresh = telegramCredentials_(tg.id);
      try { ensureFirebaseUser_(fresh.email, fresh.password); } catch (e) {}
      const s2 = signIn(fresh);
      if (!s2.error) { creds = fresh; sign = s2; mode = 'created'; }
    }

    if (sign.error) {
      return { ok: false, error: 'Telegram লগইন করা গেল না: ' + String(sign.error.message || sign.error) };
    }
  }

  // অ্যাকাউন্টের ক্রেডেনশিয়াল সংরক্ষণ — পরের বার সরাসরিই ঢুকবে
  try { dbPut_('tg_auth/' + tg.id, { email: creds.email, password: creds.password, at: Date.now() }); } catch (e) {}

  const uid = sign.localId;
  try {
    if (sign.idToken) CacheService.getScriptCache().put('tg_tok_' + tg.id, sign.idToken, 2400);   // ৪০ মিনিট
  } catch (e) {}
  return finishTelegramAuth_(sign, creds, uid, tg, !!linkedUid);
}

/**
 * 🔑 প্যানেলের (E2E) অ্যাকাউন্টের হয়ে যেকোনো ইমেইলের একটি কাস্টম টোকেন তৈরি করে।
 * এতে কাস্টমার-অ্যাকাউন্টে ঢোকার জন্য কোনো পাসওয়ার্ড-লগইন লাগে না,
 * অর্থাৎ Google-এর "TOO_MANY_ATTEMPTS_TRY_LATER" রেট-লিমিট আর বাধা দেয় না।
 * ⚠️ কাজ করে শুধু যদি E2E-অ্যাকাউন্ট ফায়ারবেস প্রজেক্টে "Owner/Editor" হয়।
 */
function createEmailCustomToken_(email) {
  try {
    var sa = backendServiceAccount_();      // E2E অ্যাকাউন্ট = সার্ভিস অ্যাকাউন্ট?
    if (!sa || !sa.refreshToken || !sa.email || !sa.projectId) return '';
    var at = backendAccessToken_(sa.refreshToken);
    if (!at) return '';

    /* ১) ইমেইল → uid */
    var look = UrlFetchApp.fetch('https://identitytoolkit.googleapis.com/v1/projects/' + sa.projectId + '/accounts:lookup', {
      method: 'post', contentType: 'application/json',
      headers: { Authorization: 'Bearer ' + at },
      payload: JSON.stringify({ email: [String(email)] }), muteHttpExceptions: true
    });
    var lj = safeParse_(look.getContentText() || '{}') || {};
    if (!lj.users || !lj.users.length) return '';
    var uid = lj.users[0].localId;
    if (!uid) return '';

    /* ২) E2E-এর হয়েই ওই uid-র কাস্টম টোকেন সাইন করাই */
    var now = Math.floor(Date.now() / 1000);
    var jwt = {
      iss: sa.email, sub: sa.email,
      aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
      iat: now, exp: now + 3600, uid: uid, claims: {}
    };
    var sr = UrlFetchApp.fetch('https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/' + encodeURIComponent(sa.email) + ':signJwt', {
      method: 'post', contentType: 'application/json',
      headers: { Authorization: 'Bearer ' + at },
      payload: JSON.stringify({ payload: JSON.stringify(jwt) }), muteHttpExceptions: true
    });
    var sj = safeParse_(sr.getContentText() || '{}') || {};
    if (!sj.signedJwt) return '';
    return sj.signedJwt;
  } catch (e) { return ''; }
}

/** E2E (প্যানেল) অ্যাকাউন্টের refresh token — রিফ্রেশ টোকেনের মেয়াদ নেই, তাই একবার পেলেই যথেষ্ট */
function backendServiceAccount_() {
  try {
    var cache = CacheService.getScriptCache();
    var hit = cache.get('backend_sa');
    if (hit) return JSON.parse(hit);
    var key = getProp_('FIREBASE_API_KEY', '');
    var email = getProp_('BACKEND_EMAIL', '');
    var password = getProp_('BACKEND_PASSWORD', '');
    if (!key || !email || !password) return null;
    var res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + key, {
      email: email, password: password, returnSecureToken: true
    });
    if (res.error || !res.refreshToken) {
      /* রেট-লিমিটে পড়লে আগেরবার সংরক্ষিত refresh token দিয়েই কাজ চালাই */
      var saved = getProp_('BACKEND_REFRESH_TOKEN', '');
      if (!saved) return null;
      res = { refreshToken: saved, email: email, localId: '' };
    }
    var projectId = '';
    try {
      var payload = JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(
        String(res.idToken || '').split('.')[1] || '')).getDataAsString());
      projectId = String(payload.aud || '');
    } catch (e) {}
    var out = { refreshToken: res.refreshToken, email: email, projectId: projectId };
    try {
      cache.put('backend_sa', JSON.stringify(out), 20000);                       // ~৫.৫ ঘণ্টা
      setProp_('BACKEND_REFRESH_TOKEN', res.refreshToken);                       // স্থায়ী ব্যাকআপ
    } catch (e) {}
    return out;
  } catch (e) { return null; }
}

/** refresh token → Google access token (service-account API কলের জন্য) */
function backendAccessToken_(refreshToken) {
  try {
    var cache = CacheService.getScriptCache();
    var hit = cache.get('backend_at');
    if (hit) return hit;
    var res = UrlFetchApp.fetch('https://securetoken.googleapis.com/v1/token?key=' + getProp_('FIREBASE_API_KEY', ''), {
      method: 'post', contentType: 'application/x-www-form-urlencoded',
      payload: 'grant_type=refresh_token&refresh_token=' + encodeURIComponent(refreshToken),
      muteHttpExceptions: true
    });
    var j = safeParse_(res.getContentText() || '{}') || {};
    if (!j.access_token) return '';
    try { cache.put('backend_at', j.access_token, 2400); } catch (e) {}
    return j.access_token;
  } catch (e) { return ''; }
}

/** অ্যাকাউন্ট নিশ্চিত করার পরের ধাপ (প্রোফাইল সেভ + লিংক + ফলাফল) */
function finishTelegramAuth_(sign, creds, uid, tg, linked) {
  const existing = getUserRecord_(uid);
  const profile = {
    id: tg.id,
    telegramId: String(tg.id),
    telegramUsername: String(tg.username || ''),
    telegramName: [tg.first_name, tg.last_name].filter(Boolean).join(' ').slice(0, 128),
    firstName: String(tg.first_name || 'User').slice(0, 64),
    photoUrl: String(tg.photo_url || (existing && existing.photoUrl) || '').slice(0, 512),
    languageCode: String(tg.language_code || ''),
    isPremium: tg.is_premium === true,
    allowsPM: tg.allows_write_to_pm === true,
    lastActive: Date.now()
  };
  if (!existing || !existing.id) {
    dbPut_('users/' + uid, Object.assign(profile, {
      username: String(tg.username || ''),
      status: 'active', joinDate: Date.now(),
      totalRefers: 0, spentRefers: 0, walletBalance: 0, wishlist: []
    }));
  } else {
    dbPatch_('users/' + uid, profile);
  }
  dbPut_('telegram_links/' + tg.id, uid);

  dbPut_('uid_to_telegram/' + uid, String(tg.id));

  return {
    ok: true, mode: 'existing', linked: !!linked,
    email: creds.email, password: creds.password, tgUser: tg, uid: uid,
    isAdmin: isAdminTelegramId_(tg.id)
  };
}

/* ---------- Telegram Login Widget verification ---------- */

/**
 * The browser widget posts (or redirects with) a query-string payload:
 *   id, first_name, last_name?, username?, photo_url?, auth_date, hash
 * Verification (official scheme):
 *   secret      = SHA256(bot_token)
 *   check_string= <every field except hash, sorted by key, "k=v" joined with \n>
 *   valid       = HMAC_SHA256(secret, check_string) === hash
 * BotFather → /setdomain must list the site domain, otherwise Telegram refuses.
 */
function verifyTelegramWidget_(payload) {
  if (!payload) return { ok: false, error: 'No payload' };
  const hash = String(payload.hash || '');
  if (!hash) return { ok: false, error: 'Missing hash' };

  const authDate = parseInt(payload.auth_date || '0', 10);
  if (!authDate) return { ok: false, error: 'Missing auth_date' };
  // ওয়েব লগইনের জন্য ১ দিনের বেশি পুরনো নয় (replay আটকাতে)
  if (Math.floor(Date.now() / 1000) - authDate > 86400) {
    return { ok: false, error: 'Login expired — আবার চেষ্টা করুন' };
  }

  const botToken = getProp_('BOT_TOKEN', '');
  if (!botToken) return { ok: false, error: 'BOT_TOKEN not configured' };

  // Telegram widget: hash-এর হিসাবে hash + signature বাদে বাকি সব ফিল্ড, কিন্তু
  // আমাদের নিজের যোগ করা action/idToken (payload.body.payload হলে) বাদ যাবে
  const fields = Object.keys(payload)
    .filter(function (k) {
      return k !== 'hash' && k !== 'signature' && payload[k] !== undefined && payload[k] !== null && payload[k] !== '';
    })
    .sort()
    .map(function (k) { return k + '=' + payload[k]; })
    .join('\n');

  const secret = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, botToken, Utilities.Charset.UTF_8);
  const mac = hmacSha256_(fields, secret);   // ⚠️ secret বাইট-অ্যারে — সরাসরি Utilities-এ দিলে "String,number[]" এরর
  const hex = mac.map(function (b) {
    const v = (b < 0 ? b + 256 : b).toString(16);
    return v.length === 1 ? '0' + v : v;
  }).join('');

  if (hex !== hash) return { ok: false, error: 'Widget signature invalid (BotFather-এ /setdomain করা আছে?)' };

  return {
    ok: true,
    user: {
      id: parseInt(payload.id, 10),
      first_name: payload.first_name || 'User',
      last_name: payload.last_name || '',
      username: payload.username || '',
      photo_url: payload.photo_url || '',
      language_code: ''
    }
  };
}

/* ---------- ACTION: botInfo (check BOT_TOKEN + widget domain hint) ---------- */
function botInfo_(body) {
  const token = getProp_('BOT_TOKEN', '');
  if (!token) return { ok: false, error: 'BOT_TOKEN সেট করা নেই' };
  const res = httpGet_('https://api.telegram.org/bot' + token + '/getMe');
  if (!res || !res.ok) return { ok: false, error: 'BOT_TOKEN ভুল বা নিষ্ক্রিয়' };
  return {
    ok: true,
    username: res.result.username,
    name: res.result.first_name,
    hint: 'BotFather → /setdomain → ' + res.result.username + ' → আপনার সাইটের ডোমেইন (যেমন adbox-shop.vercel.app)'
  };
}

/* ---------- ACTION: telegramWidgetAuth (browser Login Widget) ---------- */
function telegramWidgetAuth_(body) {
  const check = verifyTelegramWidget_(body.payload || body);
  if (!check.ok) return { ok: false, error: check.error };
  const res = authenticateTelegramUser_(check.user);
  if (res.ok) res.via = 'widget';
  return res;
}

/* ---------- ACTION: telegramAuth (Mini App) ---------- */
function telegramAuth_(body) {
  const check = verifyTelegramInitData_(String(body.initData || ''));
  if (!check.ok) {
    // 🩺 কোথায় আটকাচ্ছে বোঝার জন্য ছোট ডায়াগনস্টিক (কোনো গোপন তথ্য নেই)
    var diag = {
      initDataLen: String(body.initData || '').length,
      hasBotToken: !!getProp_('BOT_TOKEN', ''),
      botTokenShape: (/^\d{6,}:[A-Za-z0-9_-]{30,}$/.test(getProp_('BOT_TOKEN', '')) ? 'ok' : 'ভুল ফরম্যাট / নতুন টোকেন / ফাঁকা'),
      gasVersion: GAS_VERSION
    };
    if (!diag.hasBotToken) check.error += ' — Script Properties-এ BOT_TOKEN দেওয়া নেই';
    else if (diag.botTokenShape !== 'ok') check.error += ' — BOT_TOKEN-এর ফরম্যাট ঠিক নয় (BotFather থেকে পুরো টোকেন কপি করুন)';
    else if (diag.initDataLen < 20) check.error += ' — initData খালি এসেছে (বটে /start দিয়ে আবার খুলুন)';
    else if (/Invalid Telegram signature/.test(check.error))
      check.error += ' — BOT_TOKEN আর এই মিনি-অ্যাপের বট এক নয়, অথবা GAS পুরনো version চলছে';
    return { ok: false, error: check.error, diag: diag };
  }
  return authenticateTelegramUser_(check.user);
}

/* ---------- ACTION: createOrder ---------- */
function createOrder_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — please sign in again' };

  const productId = String(body.productId || '');
  const product = dbGet_('products/' + productId);
  if (!product) return { ok: false, error: 'Product not found' };

  const basePrice = computePrice_(product);
  const usdtRate = parseFloat(getProp_('USDT_RATE', '125')) || 125;

  // ⚡ ফ্ল্যাশ সেল: config/flashSale = { active, percent, endsAt, productIds[] }
  var flashInfo = null;
  try {
    var flash = (dbGet_('config') || {}).flashSale || {};
    var endsAt = parseFloat(flash.endsAt || 0);
    var inScope = !flash.productIds || !flash.productIds.length ||
      (Array.isArray(flash.productIds) ? flash.productIds : Object.values(flash.productIds)).map(String).indexOf(String(productId)) !== -1;
    if (flash.active === true && endsAt > Date.now() && inScope && parseFloat(flash.percent || 0) > 0) {
      flashInfo = { percent: parseFloat(flash.percent), endsAt: endsAt };
    } else if (flash.active === true && endsAt && endsAt <= Date.now()) {
      dbPatch_('config/flashSale', { active: false, endedAt: Date.now() });
    }
  } catch (e) {}
  var saleBasePrice = flashInfo ? parseFloat((basePrice * (100 - flashInfo.percent) / 100).toFixed(2)) : basePrice;

  const couponRes = applyCoupon_(String(body.couponCode || '').trim().toUpperCase(), uid, saleBasePrice, productId);
  if (couponRes.ok === false) return { ok: false, error: couponRes.error };
  const finalPrice = parseFloat(couponRes.finalPrice.toFixed(2));

  const paymentType = body.paymentType === 'wallet' ? 'wallet' : 'manual';
  const user = getUserRecord_(uid);
  const buyerName = user.firstName || user.username || 'User';
  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';

  // wallet path → instant check & debit
  if (paymentType === 'wallet') {
    const bal = parseFloat(user.walletBalance || 0);
    if (bal < finalPrice) {
      return { ok: false, error: 'Insufficient wallet balance', needed: parseFloat((finalPrice - bal).toFixed(2)) };
    }
    dbPatch_('users/' + uid, { walletBalance: parseFloat((bal - finalPrice).toFixed(2)) });
  }

  const extraRequired = !!(product.extraInfoRequired);
  const deliveryLink = deliveryLinkFor_(productId);
  const walletInstant = paymentType === 'wallet' && deliveryLink && !extraRequired;

  const orderId = dbPush_('orders', {
    userId: uid,
    userName: buyerName,
    productId: productId,
    productTitle: product.title || '',
    productLogo: product.thumbnail || '',
    amount: paymentType === 'wallet' ? (finalPrice + ' BDT') : String(body.amount || (finalPrice + ' BDT')),
    exactPriceNum: finalPrice,
    paymentMethod: paymentType === 'wallet' ? 'Wallet Balance' : String(body.paymentMethod || ''),
    senderNumber: paymentType === 'wallet' ? ('Wallet (ID: ' + uid + ')') : String(body.senderNumber || ''),
    trxId: paymentType === 'wallet' ? ('WALLET_' + Date.now().toString(36).toUpperCase()) : String(body.trxId || ''),
    message: String(body.message || '').slice(0, 500),
    couponUsed: couponRes.code || '',
    flashSalePercent: flashInfo ? flashInfo.percent : 0,
    basePriceBeforeFlash: basePrice,
    directReferrerId: String(body.directReferrerId || ''),
    sellerId: product.sellerId || '',
    status: walletInstant ? 'completed' : 'pending',
    timestamp: Date.now()
  });

  const orderKey = (orderId && orderId.name) ? orderId.name : null;

  // sold count
  const sold = parseInt(product.soldCount || 0, 10) + 1;
  dbPatch_('products/' + productId, { soldCount: sold });

  // coupon used
  if (couponRes.code) {
    dbPut_('coupons/' + couponRes.code + '/usedBy/' + uid, true);
    feedPush_({ kind: 'order', name: buyerName, text: buyerName + ' কিনেছেন ' + firstWord_(product.botName || product.name) });
  }

  // commission / seller logs
  const fullOrder = {
    orderId: orderKey, userId: uid, sellerId: product.sellerId || '',
    directReferrerId: String(body.directReferrerId || '')
  };
  mirrorCommissionLogs_(fullOrder, finalPrice, buyerName, product.title || '');
  if (product.sellerId && String(product.sellerId) !== String(uid)) {
    notifySellerOfSale_(product.sellerId, product.title || '', sellerEarn_(finalPrice, parseFloat(config.sellerPlatformFee || 20)), currency);
  }

  // wallet payment → in-app notice + balance UX
  if (paymentType === 'wallet') {
    pushUserNotice_(uid, 'wallet', 'info', '🛒 Wallet Payment',
      '<b>"' + esc_(product.title || '') + '"</b> কিনতে ' + currency + finalPrice.toFixed(2) + ' ওয়ালেট থেকে কাটা হয়েছে।',
      walletInstant ? 'orders-completed' : 'orders-pending');
  }

  // delivery
  let delivered = false;
  if (walletInstant) {
    const expiry = Date.now() + 30 * 86400000;
    dbPut_('users/' + uid + '/purchased_links/' + orderKey, {
      link: deliveryLink, productTitle: product.title || '', expiryTime: expiry
    });
    delivered = true;
    if (user.telegramId) {
      sendBotMessage_(user.telegramId,
        '✅ *Payment Successful — Here is your download link:*\n\n*Product:* ' + (product.title || '') +
        '\n\n📥 *Download:*\n' + deliveryLink + '\n\n_Valid for 30 days. You can re-request from Orders → Completed._');
    }
  } else {
    if (user.telegramId) {
      sendBotMessage_(user.telegramId,
        (paymentType === 'wallet' ? '🛍 *Wallet Order Placed!*' : '🛍 *Order Placed!*') +
        '\n\n*Product:* ' + (product.title || '') + '\n*Status:* 🟡 Pending Review\n\n_You will receive the file/code here once approved by admin._');
    }
    sendAdminNotification_(
      (paymentType === 'wallet' ? '⚡ *Wallet Order (Pending)!*' : '🚨 *New Order Alert!*') +
      '\n\n*User:* ' + esc_(buyerName) + ' (ID: `' + uid + '`)' +
      '\n*Product:* ' + (product.title || '') +
      '\n*Amount:* ' + currency + finalPrice.toFixed(2) +
      (paymentType === 'manual' ? ('\n*Method:* ' + String(body.paymentMethod || '') + (body.trxId ? '\n*TrxID:* `' + String(body.trxId) + '`' : '')) : '\n*Payment:* Wallet') +
      '\n\n_Open Admin Panel → Orders to approve & deliver._');
  }

  return {
    ok: true,
    orderId: orderKey,
    status: walletInstant ? 'completed' : 'pending',
    finalPrice: finalPrice,
    deliveryLink: delivered ? deliveryLink : undefined,
    usdtRate: usdtRate
  };
}

/* ---------- ACTION: claimCoupon ---------- */
function claimCoupon_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };

  const campaignId = String(body.campaignId || '');
  const config = dbGet_('config') || {};
  let list = config.referralCoupons || [];
  if (!Array.isArray(list)) list = Object.values(list || {});
  const coupon = list.find(function (c) { return c && String(c.id) === campaignId; });
  if (!coupon) return { ok: false, error: 'Campaign not found' };

  const target = parseInt(coupon.target || 0, 10);
  const createdAt = parseInt(coupon.createdAt || 0, 10);
  const fixedCode = String(coupon.code || '');

  const user = getUserRecord_(uid);
  if (user.claimedCampaigns && user.claimedCampaigns[campaignId]) {
    return { ok: false, error: 'Already claimed' };
  }

  // count VALID (unused, after campaign creation) referral timestamps
  const tsObj = user.referralTimestamps || {};
  let stamps = Object.keys(tsObj).map(function (k) { return { key: k, val: tsObj[k] }; })
    .filter(function (x) { return x.val && x.val >= createdAt; })
    .sort(function (a, b) { return a.val - b.val; });

  if (stamps.length < target) {
    return { ok: false, error: 'Not enough valid referrals yet (' + stamps.length + '/' + target + ')' };
  }

  const updates = {};
  for (let i = 0; i < target; i++) updates[stamps[i].key] = 0;

  dbPatch_('users/' + uid + '/referralTimestamps', updates);
  dbPatch_('users/' + uid, {
    spentRefers: parseInt(user.spentRefers || 0, 10) + target
  });
  dbPut_('users/' + uid + '/claimedCampaigns/' + campaignId, fixedCode);
  dbPut_('users/' + uid + '/claimedCoupons/' + fixedCode, true);

  return { ok: true, code: fixedCode };
}

/* ---------- ACTION: adminDeliverOrder (admin only) ---------- */
function adminDeliverOrder_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  { const __rb = canDoOrFail_(uid, 'deliver'); if (__rb) return __rb; }

  const orderId = String(body.orderId || '');
  const order = dbGet_('orders/' + orderId);
  if (!order) return { ok: false, error: 'Order not found' };

  const deliveryLink = String(body.deliveryLink || '').slice(0, 2000);
  if (!deliveryLink) return { ok: false, error: 'Delivery link/code required' };

  dbPatch_('orders/' + orderId, {
    status: 'completed',
    deliveryLink: deliveryLink,
    deliveredAt: Date.now(),
    deliveredBy: uid
  });

  const expiry = Date.now() + 30 * 86400000;
  dbPut_('users/' + order.userId + '/purchased_links/' + orderId, {
    link: deliveryLink, productTitle: order.productTitle || '', expiryTime: expiry
  });

  pushUserNotice_(order.userId, 'order', 'success', '📦 Order Delivered!',
    '<b>"' + esc_(order.productTitle || '') + '"</b> এর download link/code ready হয়েছে। Orders → Completed থেকে দেখুন।',
    'orders-completed');

  // সেলার স্ট্যাট + এই অর্ডারের pending earning ছাড়াই রিলিজ (ডেলিভারি = নিশ্চিত সেল)
  const sellerId = String(order.sellerId || '');
  if (sellerId && sellerId !== String(order.userId)) {
    const price = parseFloat(order.exactPriceNum || order.price || 0);
    const earn = sellerEarn_(price, parseFloat((dbGet_('config') || {}).sellerPlatformFee || 20));
    try { bumpSellerActivity_(sellerId, 'sale', earn); } catch (e) {}
    const logKey = orderId;
    const log = dbGet_('users/' + sellerId + '/seller_logs/' + logKey);
    if (log && log.status === 'pending') {
      const su = getUserRecord_(sellerId);
      const nBal = parseFloat((parseFloat(su.walletBalance || 0) + parseFloat(log.amount || 0)).toFixed(2));
      dbPatch_('users/' + sellerId, { walletBalance: nBal });
      dbPatch_('users/' + sellerId + '/seller_logs/' + logKey, { status: 'paid', paidAt: Date.now(), paidBy: uid });
      ledger_(sellerId, 'seller_payout', parseFloat(log.amount || 0), 'seller_' + orderId, 'Auto release on delivery', nBal);
      pushUserNotice_(sellerId, 'seller', 'success', '💰 Sale Confirmed & Paid',
        '<b>"' + esc_(order.productTitle || '') + '"</b> ডেলিভারি হয়েছে — ' + parseFloat(log.amount || 0).toFixed(2) + ' ওয়ালেটে যোগ হয়েছে।', 'wallet');
      if (su.telegramId) sendBotMessage_(su.telegramId, '💰 *Sale Confirmed*\n\n' + (order.productTitle || '') + '\n+ ' + parseFloat(log.amount || 0).toFixed(2) + ' wallet-এ যোগ হয়েছে।');
    }
  }

  const buyer = getUserRecord_(order.userId);
  if (buyer && buyer.telegramId) {
    sendBotMessage_(buyer.telegramId,
      '✅ *Your order is approved!*\n\n*Product:* ' + (order.productTitle || '') +
      '\n\n📥 *Download / Code:*\n' + deliveryLink +
      '\n\n_Valid for 30 days. Request again from Orders → Completed._');
  }

  return { ok: true };
}

/* ---------- ACTION: adminOrderStatus (admin only) ---------- */
function adminOrderStatus_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  { const __rb = canDoOrFail_(uid, 'deliver'); if (__rb) return __rb; }

  const orderId = String(body.orderId || '');
  const status = String(body.status || '');
  const adminNote = String(body.adminNote || '').slice(0, 500);
  if (['pending', 'completed', 'rejected'].indexOf(status) === -1) {
    return { ok: false, error: 'Invalid status' };
  }

  const order = dbGet_('orders/' + orderId);
  if (!order) return { ok: false, error: 'Order not found' };

  const patch = { status: status, adminNote: adminNote, updatedAt: Date.now() };
  dbPatch_('orders/' + orderId, patch);

  const orderSellerId = String(order.sellerId || '');
  if (status === 'rejected' && orderSellerId && orderSellerId !== String(order.userId)) {
    try { bumpSellerActivity_(orderSellerId, 'cancel', 0); } catch (e) {}
    const sl = dbGet_('users/' + orderSellerId + '/seller_logs/' + orderId);
    if (sl && sl.status === 'pending') {
      dbPatch_('users/' + orderSellerId + '/seller_logs/' + orderId, { status: 'cancelled', cancelledAt: Date.now() });
    }
  }

  const buyer = getUserRecord_(order.userId);
  if (status === 'rejected') {
    // refund wallet if the order was paid with wallet
    if (String(order.paymentMethod || '').toLowerCase().indexOf('wallet') !== -1) {
      const bal = parseFloat(buyer.walletBalance || 0);
      const refund = parseFloat(order.exactPriceNum || 0);
      dbPatch_('users/' + order.userId, { walletBalance: parseFloat((bal + refund).toFixed(2)) });
      pushUserNotice_(order.userId, 'wallet', 'warning', '💸 Refund সম্পন্ন',
        'Order reject হওয়ায় ' + refund.toFixed(2) + ' আপনার wallet-এ ফেরত এসেছে।' + (adminNote ? ' Note: ' + esc_(adminNote) : ''),
        'wallet-deposit');
    } else {
      pushUserNotice_(order.userId, 'order', 'error', '❌ Order Rejected',
        '<b>"' + esc_(order.productTitle || '') + '"</b> order টি reject হয়েছে।' + (adminNote ? ' কারণ: ' + esc_(adminNote) : ''),
        'orders-rejected');
    }
    if (buyer && buyer.telegramId) {
      sendBotMessage_(buyer.telegramId, '❌ *Order Update*\n\nYour order for *' + (order.productTitle || '') + '* was rejected.' + (adminNote ? '\nReason: ' + adminNote : ''));
    }
  } else if (status === 'pending') {
    pushUserNotice_(order.userId, 'order', 'info', '🔄 Order পুনরায় Pending',
      '<b>"' + esc_(order.productTitle || '') + '"</b> order টি আবার pending করা হয়েছে।',
      'orders-pending');
  }

  return { ok: true };
}

/* ---------- ACTION: adminSendNotice (admin only) ---------- */
function adminSendNotice_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  { const __rb = canDoOrFail_(uid, 'broadcast'); if (__rb) return __rb; }

  const target = String(body.target || 'global'); // 'global' | userId
  const notice = {
    id: 'admin_' + Date.now(),
    title: String(body.title || 'Notice').slice(0, 120),
    message: String(body.message || '').slice(0, 1000),
    type: String(body.type || 'admin'),
    level: String(body.level || 'info'),
    link: String(body.link || ''),
    targetType: target === 'global' ? 'global' : 'personal',
    method: 'app',
    createdAt: Date.now(),
    expiryTime: Date.now() + 30 * 86400000
  };

  if (target === 'global') {
    dbPut_('notices_global/' + notice.id, notice);
    // চাইলে সাথে সাথে Telegram-এও পাঠানো যাবে (body.pushTelegram === true)
    if (body.pushTelegram === true) {
      const tgText = (notice.title ? '*📢 ' + notice.title + '*\n\n' : '') + String(notice.message).replace(/<[^>]+>/g, '');
      const all = allTelegramUsers_();
      let pushed = 0;
      all.ids.slice(0, 150).forEach(function (cid, i) {
        if (sendBotMessage_(cid, tgText)) pushed++;
        if (i < 20) Utilities.sleep(40);
      });
      notice.pushed = pushed;
    }
  } else {
    dbPut_('users/' + target + '/notices/' + notice.id, notice);
    const p = getUserRecord_(target);
    if (p && p.telegramId) {
      sendBotMessage_(p.telegramId, '📢 *' + notice.title + '*\n\n' + String(notice.message).replace(/<[^>]+>/g, ''));
    }
  }
  return { ok: true, notice: notice };
}

/* ---------- ACTION: scheduledPosts (admin only) ---------- */
function scheduledPosts_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };

  const now = Date.now();
  const snap = dbGet_('scheduled_posts');
  if (!snap) return { ok: true, sent: 0 };

  const config = dbGet_('config') || {};
  const botUsername = config.botUsername || 'adboxshopbot';
  const currency = config.currencySymbol || '৳';

  let sent = 0;
  Object.keys(snap).forEach(function (key) {
    const post = snap[key];
    if (!post || post.status !== 'pending') return;
    if (!post.scheduledTime || post.scheduledTime > now) return;

    const product = dbGet_('products/' + post.productId);
    if (!product) return;

    let tmp = String(product.description || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    const plainDesc = tmp.length > 300 ? tmp.substring(0, 300) + '...' : tmp;
    const priceText = product.discountPrice
      ? '<s>' + product.regularPrice + '</s> <b>' + product.discountPrice + '</b>'
      : '<b>' + product.regularPrice + '</b>';
    const caption = '🚀 <b>New Arrival: ' + esc_(product.title || '') + '</b>\n\n📝 <b>Details:</b>\n' + esc_(plainDesc) +
      '\n\n💰 <b>Price:</b> ' + currency + priceText;

    const ok = sendBotPhoto_(post.channelId, product.thumbnail || 'https://via.placeholder.com/600x400', caption, {
      inline_keyboard: [[{ text: '🛍 Order Now', url: 'https://t.me/' + botUsername + '/app?startapp=' + post.productId }]]
    });

    if (ok) {
      if (post.isDaily) {
        let next = post.scheduledTime;
        while (next <= now) next += 86400000;
        dbPatch_('scheduled_posts/' + key, { scheduledTime: next });
      } else {
        dbPatch_('scheduled_posts/' + key, { status: 'sent', sentAt: now });
      }
      sent++;
    }
  });

  return { ok: true, sent: sent };
}

/* ---------- ACTION: dailyReport (admin only) ---------- */
function dailyReport_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };

  const today = new Date();
  const yesterday = new Date(today); yesterday.setDate(yesterday.getDate() - 1);
  var tz = 'Asia/Dhaka';
  try { if (typeof Session !== 'undefined' && Session.getScriptTimeZone) tz = Session.getScriptTimeZone() || tz; } catch (e) {}
  var yStr = '';
  try { yStr = Utilities.formatDate(yesterday, tz, 'yyyy-MM-dd'); } catch (e) {
    yStr = yesterday.getFullYear() + '-' + ('0' + (yesterday.getMonth() + 1)).slice(-2) + '-' + ('0' + yesterday.getDate()).slice(-2);
  }
  const start = new Date(yesterday.getFullYear(), yesterday.getMonth(), yesterday.getDate()).getTime();
  const end = start + 86400000 - 1;

  let visitors = 0;
  const vSnap = dbGet_('analytics/visitors/' + yStr);
  if (vSnap) visitors = Object.keys(vSnap).length;

  let ordersCount = 0, revenue = 0;
  const orders = dbGet_('orders');
  if (orders) {
    Object.keys(orders).forEach(function (k) {
      const o = orders[k];
      if (o && o.timestamp >= start && o.timestamp <= end) {
        ordersCount++;
        if (o.status === 'completed') {
          let n = parseFloat(o.exactPriceNum || o.amount || 0) || 0;
          if (String(o.amount || '').toUpperCase().indexOf('USDT') !== -1) n = n * (parseFloat(getProp_('USDT_RATE', '125')) || 125);
          revenue += n;
        }
      }
    });
  }

  let newUsers = 0;
  const users = dbGet_('users');
  if (users) {
    Object.keys(users).forEach(function (k) {
      const u = users[k];
      if (u && u.joinDate >= start && u.joinDate <= end) newUsers++;
    });
  }

  const msg = '📊 *Daily Store Report (' + yStr + ')*\n\n' +
    '👥 *Visitors:* ' + visitors + '\n' +
    '🆕 *New Users:* ' + newUsers + '\n' +
    '🛍 *Orders:* ' + ordersCount + '\n' +
    '💰 *Sales:* ৳' + revenue.toFixed(2);
  sendAdminNotification_(msg);
  return { ok: true, report: msg };
}

/* ---------- ACTION: boostSales (admin only, optional promo counter boost) ---------- */
function boostSales_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  // 🎁 এখন সত্যিকারের প্রোডাক্ট কার্ড (ছবি + দাম + সাইট/বট বাটন) যায় চ্যানেলে/অ্যাডমিনকে
  var kind = String((body && body.kind) || 'featured');
  var chatId = (body && body.chatId) || '';
  // ম্যানুয়াল প্রোমো (প্যানেলে 'এখনই প্রোমো পোস্ট') সবসময়ই যাবে — সুইচ শুধু অটো ট্রিগারের জন্য
  var r = autoPromo_({ kind: kind, chatId: chatId, force: true });
  // পুরনো soldCount বুস্টও (মার্কেটিং সোশ্যাল প্রুফ) — চাইলে বন্ধ করা যায়
  try {
    var cfg = dbGet_('config') || {};
    if (cfg.linkStyle && cfg.linkStyle.theme && cfg.linkStyle.theme.fakeSold === false) return r;
    var min = parseInt((body && body.min) || 1, 10), max = parseInt((body && body.max) || 2, 10);
    var products = dbGet_('products') || {};
    Object.keys(products).forEach(function (k) {
      var step = min + Math.floor(Math.random() * (max - min + 1));
      dbPatch_('products/' + k, { soldCount: parseInt(products[k].soldCount || 0, 10) + step });
    });
  } catch (e) {}
  return r;
}

/* ---------- ACTION: sendBotNotify (admin only, generic direct DM) ---------- */
function sendBotNotify_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  const text = String(body.text || '').slice(0, 4000);
  var chatId = String(body.chatId || '');
  // অ্যাডমিন যে-কোনো চ্যাটে; সাধারণ ইউজার শুধু নিজের Telegram-এ
  if (!isAdminUid_(uid)) {
    const me = getUserRecord_(uid);
    const myTg = String(me.telegramId || '');
    if (!myTg) return { ok: false, error: 'Telegram লিংক করা নেই' };
    if (chatId && chatId !== myTg) return { ok: false, error: 'Admin access required' };
    chatId = myTg;
  }
  if (!chatId || !text) return { ok: false, error: 'chatId and text required' };
  return { ok: sendBotMessage_(chatId, text) };
}


/* ---------- ACTION: resendLink (buyer-only) ---------- */
function resendLink_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };

  const orderId = String(body.orderId || '');
  const order = dbGet_('orders/' + orderId);
  if (!order || String(order.userId) !== String(uid)) return { ok: false, error: 'Order not found' };

  const link = dbGet_('users/' + uid + '/purchased_links/' + orderId);
  if (!link || !link.link) return { ok: false, error: 'No active link for this order' };
  if (link.expiryTime && Date.now() > link.expiryTime) {
    dbDelete_('users/' + uid + '/purchased_links/' + orderId);
    return { ok: false, error: 'Validity (30 days) expired' };
  }

  const user = getUserRecord_(uid);
  const daysLeft = link.expiryTime ? Math.max(1, Math.ceil((link.expiryTime - Date.now()) / 86400000)) : 30;
  const msg = '✅ *Here is your requested product link*\n\n*Product:* ' + (link.productTitle || order.productTitle || '') +
    '\n\n📥 *Download:*\n' + link.link + '\n\n_⏳ ' + daysLeft + ' দিন ভ্যালিড আছে।_';

  let sent = false;
  if (user && user.telegramId) sent = sendBotMessage_(user.telegramId, msg);
  return { ok: true, sent: sent, link: link.link };
}

/* ---------- ACTION: requestWithdraw (server-side debit) ---------- */
function requestWithdraw_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };

  const config = dbGet_('config') || {};
  if (config.withdrawSystemEnabled === false) {
    return { ok: false, error: 'Withdraw system is temporarily disabled' };
  }

  const method = String(body.method || '').trim();
  const account = String(body.account || '').trim().slice(0, 200);
  const amount = parseFloat(body.amount);

  if (!method) return { ok: false, error: 'Choose a method' };
  if (!account || account.length < 4) return { ok: false, error: 'Enter a valid account / ID' };
  const lower = method.toLowerCase();
  if (lower.indexOf('bkash') !== -1 || lower.indexOf('nagad') !== -1 || lower.indexOf('rocket') !== -1) {
    if (!/^01[3-9]\d{8}$/.test(account)) return { ok: false, error: 'Enter a valid 11-digit mobile number' };
  } else if (lower.indexOf('binance') !== -1 && !/^\d{8,12}$/.test(account)) {
    return { ok: false, error: 'Enter a valid Binance Pay ID' };
  }

  const minW = parseFloat(config.minWithdraw || 0);
  if (isNaN(amount) || amount <= 0) return { ok: false, error: 'Enter a valid amount' };
  if (amount < minW) return { ok: false, error: 'Minimum withdraw is ' + minW };

  const user = getUserRecord_(uid);
  const bal = parseFloat(user.walletBalance || 0);
  if (amount > bal) return { ok: false, error: 'Insufficient balance' };

  dbPatch_('users/' + uid, { walletBalance: parseFloat((bal - amount).toFixed(2)) });

  const currency = config.currencySymbol || '৳';
  const reqRef = dbPush_('users/' + uid + '/withdraw_requests', {
    userId: uid,
    userName: user.firstName || 'User',
    method: method, account: account, amount: amount,
    status: 'pending', timestamp: Date.now()
  });

  pushUserNotice_(uid, 'wallet', 'info', '💸 Withdraw Request',
    method + '-এ ' + currency + amount.toFixed(2) + ' withdraw request টি জমা হয়েছে।', 'wallet-withdraw');

  sendAdminNotification_(
    '🚨 *New Withdraw Request!*\n\n*User:* ' + esc_(user.firstName || 'User') + ' (ID: `' + uid + '`)' +
    '\n*Method:* ' + method + '\n*Account:* `' + account + '`\n*Amount:* ' + currency + amount.toFixed(2) +
    '\n\n_Admin Panel → Withdraws approve/reject করুন।_');

  return { ok: true, newBalance: parseFloat((bal - amount).toFixed(2)), id: reqRef && reqRef.name };
}

/* ---------- ACTION: claimReferral (call right after signup) ---------- */
function claimReferral_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };

  const referrerId = String(body.referrerId || '').trim();
  if (!referrerId || referrerId === uid) return { ok: false, error: 'Invalid referrer' };

  const me = getUserRecord_(uid);
  if (me.referredBy) return { ok: true, already: true };

  const ref = getUserRecord_(referrerId);
  if (!ref || (!ref.id && !ref.joinDate)) return { ok: false, error: 'Referrer not found' };

  dbPatch_('users/' + uid, { referredBy: referrerId });
  dbPatch_('users/' + referrerId, {
    totalRefers: parseInt(ref.totalRefers || 0, 10) + 1
  });
  dbPush_('users/' + referrerId + '/referralTimestamps', Date.now());
  pushUserNotice_(referrerId, 'referral', 'success', '👥 নতুন রেফার!',
    '<b>' + esc_(me.firstName || 'কেউ') + '</b> আপনার রেফার লিংকে জয়েন করেছেন।', 'profile');

  return { ok: true };
}


/* ---------- ACTION: notifyDeposit (pings admin after client-created deposit request) ---------- */
function notifyDeposit_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  const user = getUserRecord_(uid);
  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  sendAdminNotification_(
    '📥 *New Deposit Request!*\n\n*User:* ' + esc_(user.firstName || 'User') + ' (ID: `' + uid + '`)' +
    '\n*Amount:* ' + currency + parseFloat(body.amount || 0).toFixed(2) +
    '\n*Method:* ' + esc_(String(body.method || '')) +
    '\n*Sender:* `' + esc_(String(body.sender || '')) + '`' +
    (body.trx ? '\n*TrxID:* `' + esc_(String(body.trx)) + '`' : '') +
    '\n\n_Admin Panel → Deposits approve করুন।_');
  return { ok: true };
}

/* ---------- ACTION: submitExtraInfo (buyer-only) ---------- */
function submitExtraInfo_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };

  const orderId = String(body.orderId || '');
  const order = dbGet_('orders/' + orderId);
  if (!order || String(order.userId) !== String(uid)) return { ok: false, error: 'Order not found' };

  const text = String(body.text || '').slice(0, 2000);
  const images = Array.isArray(body.images) ? body.images.slice(0, 4).map(function (u) { return String(u).slice(0, 512); }) : [];
  if (!text && !images.length) return { ok: false, error: 'Provide text or at least one image' };

  dbPatch_('orders/' + orderId, { userExtraText: text, userExtraImages: images, extraSubmittedAt: Date.now() });

  const user = getUserRecord_(uid);
  sendAdminNotification_(
    '💡 *Extra Info Submitted!*\n\n*Order:* #' + orderId.slice(-6).toUpperCase() +
    '\n*User:* ' + esc_(user.firstName || 'User') + ' (ID: `' + uid + '`)' +
    '\n\n_Admin Panel → Orders থেকে দেখুন।_');

  return { ok: true };
}


/* ---------- ACTION: linkAccount (link the signed-in account to THIS Telegram id) ---------- */

/**
 * Security: the signed-in Firebase user (uid from idToken) is linked to the
 * Telegram id proven by initData HMAC. GAS then sets that account's password to
 * a deterministic derived value so the in-app auto sign-in always works, and
 * writes the user record so the two entry points share one account.
 *
 * Refuses when either side is already linked to someone else.
 */
function linkAccount_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };

  const check = verifyTelegramInitData_(body.initData);
  if (!check.ok) return { ok: false, error: check.error };
  const tg = check.user;

  const existingLink = dbGetScalar_('telegram_links/' + tg.id);
  if (existingLink && String(existingLink) !== String(uid)) {
    return { ok: false, error: 'এই Telegram অ্যাকাউন্টটি অন্য একটি সাইট-অ্যাকাউন্টের সাথে যুক্ত।' };
  }
  const uidToTg = dbGet_('uid_to_telegram/' + uid);
  if (uidToTg && String(uidToTg) !== String(tg.id)) {
    return { ok: false, error: 'এই সাইট-অ্যাকাউন্টটি আগেই অন্য একটি Telegram-এর সাথে যুক্ত।' };
  }
  const user = getUserRecord_(uid);
  if (user.telegramId && String(user.telegramId) !== String(tg.id)) {
    return { ok: false, error: 'এই অ্যাকাউন্টে অন্য Telegram ID আছে।' };
  }

  // 1) auth password → deterministic value so GAS can always sign in
  const email = getAuthEmailByUid_(uid);
  if (!email) return { ok: false, error: 'অ্যাকাউন্টের email পাওয়া যায়নি' };
  const pass = telegramLinkedPassword_(uid);
  const r = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:update?key=' + getProp_('FIREBASE_API_KEY', ''), {
    idToken: backendIdToken_(), localId: uid, password: pass, returnSecureToken: false
  });
  if (r.error) return { ok: false, error: 'Password set failed: ' + r.error.message };

  // 2) links + profile
  dbPut_('telegram_links/' + tg.id, uid);
  dbPut_('uid_to_telegram/' + uid, String(tg.id));
  dbPatch_('users/' + uid, {
    telegramId: String(tg.id),
    telegramUsername: String(tg.username || ''),
    telegramName: [tg.first_name, tg.last_name].filter(Boolean).join(' ').slice(0, 128),
    lastActive: Date.now()
  });

  return { ok: true, uid: uid, telegramId: String(tg.id), email: email };
}

/* ---------- ACTION: startAccountLink (unified: link OR merge, decided server-side) ---------- */

/**
 * Modes
 *  - link  : no other account carries this Telegram id → the signed-in account
 *            is simply adopted as the Telegram account (password becomes
 *            deterministic, links written).
 *  - same  : this account IS the Telegram account (or the twin point at each
 *            other) → nothing to merge, just repair the links.
 *  - merge : a *different* account owns this Telegram id → merge the signed-in
 *            account INTO it (wallet, orders, links, coupons, reviews) and the
 *            client switches session with a one-time token.
 *
 * Wallet balance is recomputed from the wallet_ledger (Σcredits − Σdebits)
 * instead of being summed, so the total never inflates if the two ledgers
 * already share entries.
 */
function startAccountLink_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };

  const check = verifyTelegramInitData_(body.initData);
  if (!check.ok) return { ok: false, error: check.error };
  const tg = check.user;
  const tgId = String(tg.id);

  // who currently owns this Telegram id? (reverse index first, then a live scan)
  let targetUid = dbGetScalar_('telegram_links/' + tgId);
  if (!targetUid) {
    const cand = telegramCredentials_(tgId);
    const signed = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + getProp_('FIREBASE_API_KEY', ''), {
      email: cand.email, password: cand.password, returnSecureToken: true
    });
    if (!signed.error) targetUid = signed.localId;
  }
  if (targetUid && String(targetUid) === String(uid)) {
    // already one account — make sure the links + profile exist
    dbPut_('telegram_links/' + tgId, uid);
    dbPut_('uid_to_telegram/' + uid, tgId);
    return { ok: true, mode: 'same', targetUid: uid };
  }

  const srcUser = getUserRecord_(uid);
  const destUser = targetUid ? getUserRecord_(targetUid) : null;

  // If the destination side already points at a *different* Telegram, refuse.
  if (targetUid) {
    const destTg = dbGet_('uid_to_telegram/' + targetUid);
    if (destTg && String(destTg) !== tgId) {
      return { ok: false, error: 'এই Telegram অ্যাকাউন্টটি ইতিমধ্যে অন্য একটি ভিন্ন অ্যাকাউন্টের সাথে যুক্ত।' };
    }
  }

  const mode = targetUid ? 'merge' : 'link';
  const keepUid = targetUid || uid;
  const dropUid = mode === 'merge' ? uid : null;

  // ── 1) merge data into the kept account ──────────────────────────────
  if (mode === 'merge') {
    const srcLedger = dbGetOpen_('users/' + dropUid + '/wallet_ledger') || {};
    const destLedger = dbGetOpen_('users/' + keepUid + '/wallet_ledger') || {};
    const mergedLedger = Object.assign({}, srcLedger, destLedger);
    let balance = 0;
    Object.keys(mergedLedger).forEach(function (k) {
      const e = mergedLedger[k] || {};
      const amt = parseFloat(e.amount || 0) || 0;
      if (String(e.type || '').toLowerCase() === 'debit') balance -= amt; else balance += amt;
    });
    balance = Math.round(balance * 100) / 100;
    if (balance < 0) balance = 0;

    // orders → move ownership (keeps history for both)
    const movedOrders = dbOrdersOf_(dropUid) || {};
    Object.keys(movedOrders).forEach(function (oid) {
      const o = movedOrders[oid] || {};
      if (String(o.userId) !== String(keepUid)) dbPatchOpen_('orders/' + oid, { userId: keepUid, mergedFrom: dropUid });
    });

    // purchased links / notices / saved data
    const srcLinks = dbGetOpen_('users/' + dropUid + '/purchased_links') || {};
    Object.keys(srcLinks).forEach(function (oid) {
      dbPutOpen_('users/' + keepUid + '/purchased_links/' + oid, srcLinks[oid]);
    });
    const srcNotices = dbGetOpen_('users/' + dropUid + '/notices') || {};
    Object.keys(srcNotices).forEach(function (nid) {
      dbPutOpen_('users/' + keepUid + '/notices/' + nid, srcNotices[nid]);
    });
    ['wishlist', 'savedMethods', 'claimedCoupons', 'claimedCampaigns', 'referralTimestamps'].forEach(function (k) {
      const a = dbGetOpen_('users/' + dropUid + '/' + k) || {};
      if (a && typeof a === 'object') {
        Object.keys(a).forEach(function (sub) { dbPutOpen_('users/' + keepUid + '/' + k + '/' + sub, a[sub]); });
      }
    });

    // reviews authored by the merged account
    const reviews = dbGetOpen_('reviews') || {};
    Object.keys(reviews).forEach(function (pid) {
      const node = reviews[pid];
      if (node && typeof node === 'object') {
        Object.keys(node).forEach(function (rid) {
          const rv = node[rid];
          if (rv && String(rv.userId) === String(dropUid)) dbPatchOpen_('reviews/' + pid + '/' + rid, { userId: keepUid });
        });
      }
    });

    // ── 2) destination user record ─────────────────────────────────────
    const keep = destUser || {};
    dbPutOpen_('users/' + keepUid, Object.assign({}, keep, {
      walletBalance: balance,
      wallet_ledger: mergedLedger,
      telegramId: tgId,
      telegramUsername: String(tg.username || ''),
      telegramName: [tg.first_name, tg.last_name].filter(Boolean).join(' ').slice(0, 128),
      photoUrl: keep.photoUrl || String(tg.photo_url || ''),
      status: keep.status === 'banned' ? 'banned' : 'active',
      lastActive: Date.now(),
      mergedFrom: Object.assign({}, keep.mergedFrom || {}, makeObj_(dropUid, Date.now()))
    }));

    // ── 3) retire the old account (kept for audit, cannot log in as it) ─
    dbPatchOpen_('users/' + dropUid, {
      status: 'merged', mergedInto: keepUid, telegramId: null, mergedAt: Date.now()
    });
    try {
      httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:update?key=' + getProp_('FIREBASE_API_KEY', ''), {
        idToken: backendIdToken_(), localId: dropUid, disableUser: true, returnSecureToken: false
      });
    } catch (e) {}
    dbDelete_('uid_to_telegram/' + dropUid);
    pushUserNotice_(keepUid, 'account', 'success', '🔗 অ্যাকাউন্ট যুক্ত হয়েছে',
      'আপনার দুটি অ্যাকাউন্ট (ওয়েব + Telegram) একত্র করা হয়েছে। ব্যালেন্স ও অর্ডার ইতিহাস এখন এক জায়গায়।', 'profile');
  }

  // ── 4) make the Telegram password deterministic for the kept account ──
  dbPut_('telegram_links/' + tgId, keepUid);
  dbPut_('uid_to_telegram/' + keepUid, tgId);
  const email = getAuthEmailByUid_(keepUid);
  const pass = telegramLinkedPassword_(keepUid);
  const upd = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:update?key=' + getProp_('FIREBASE_API_KEY', ''), {
    idToken: backendIdToken_(), localId: keepUid, password: pass, returnSecureToken: false
  });
  if (upd.error) return { ok: false, error: 'Password set failed: ' + upd.error.message };

  if (mode === 'link') {
    dbPatch_('users/' + keepUid, {
      telegramId: tgId,
      telegramUsername: String(tg.username || ''),
      telegramName: [tg.first_name, tg.last_name].filter(Boolean).join(' ').slice(0, 128),
      lastActive: Date.now()
    });
  }

  let swapToken = '';
  if (String(keepUid) !== String(uid)) {
    swapToken = Utilities.getUuid().replace(/-/g, '');
    try { CacheService.getScriptCache().put('swap_' + swapToken, String(keepUid), 120); } catch (e) {}
  }

  return {
    ok: true, mode: mode, targetUid: keepUid, email: email,
    switchRequired: !!swapToken, swapToken: swapToken
  };
}

function makeObj_(k, v) { const o = {}; o[String(k)] = v; return o; }

/* ---------- ACTION: unlinkAccount ---------- */
function unlinkAccount_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };
  const tgId = dbGet_('uid_to_telegram/' + uid);
  if (!tgId) return { ok: false, error: 'কোনো Telegram যুক্ত নেই' };

  // নতুন সাধারণ password দিয়ে override (derived pass আর কাজ করবে না)
  const newPass = 'W' + b64url_(sha256Bytes_(Utilities.getUuid() + uid + Date.now()));
  const r = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:update?key=' + getProp_('FIREBASE_API_KEY', ''), {
    idToken: backendIdToken_(), localId: uid, password: newPass, returnSecureToken: false
  });
  if (r.error) return { ok: false, error: 'Password reset failed: ' + r.error.message };

  dbDelete_('telegram_links/' + tgId);
  dbDelete_('uid_to_telegram/' + uid);
  dbPatch_('users/' + uid, { telegramId: null, telegramUsername: null, telegramName: null });

  return { ok: true, newPassword: newPass };
}

/* ---------- ACTION: getTgCredentials (returns this user's web-login credentials) ---------- */
function getTgCredentials_(body) {
  const check = verifyTelegramInitData_(body.initData);
  if (!check.ok) return { ok: false, error: check.error };
  const tg = check.user;
  // linked → the *web* account is the single source of truth
  const linkedUid = dbGetScalar_('telegram_links/' + tg.id);
  if (linkedUid) {
    const email = getAuthEmailByUid_(linkedUid);
    if (email) return { ok: true, email: email, password: telegramLinkedPassword_(linkedUid), linked: true };
  }
  const creds = telegramCredentials_(tg.id);
  ensureFirebaseUser_(creds.email, creds.password);
  return { ok: true, email: creds.email, password: creds.password, linked: false };
}


/* ---------- ACTION: notifySellerSubmission (pings admin) ---------- */
function notifySellerSubmission_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  const user = getUserRecord_(uid);
  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  sendAdminNotification_(
    '📦 *New Seller Product Submitted!*\n\n*Seller:* ' + esc_(user.firstName || 'User') + ' (ID: `' + uid + '`)' +
    '\n*Title:* ' + esc_(String(body.title || '')) +
    '\n*Price:* ' + currency + parseFloat(body.price || 0).toFixed(2) +
    '\n\n_Admin Panel → Sellers থেকে review করুন।_');
  return { ok: true };
}


/* ============================ ADMIN ACTIONS ============================ */

function ledger_(uid, type, amount, refId, note, balanceAfter) {
  dbPush_('users/' + uid + '/wallet_ledger', {
    type: type, amount: parseFloat(Number(amount || 0).toFixed(2)),
    refId: String(refId || ''), note: String(note || '').slice(0, 200),
    balanceAfter: parseFloat(Number(balanceAfter || 0).toFixed(2)),
    timestamp: Date.now()
  });
}
function adminAudit_(adminUid, action, detail) {
  dbPush_('audit_logs', {
    uid: adminUid, email: '', action: String(action).slice(0, 120),
    detail: String(detail || '').slice(0, 500), time: Date.now()
  });
}
function adminNote_(body) { return String((body && body.adminNote) || '').slice(0, 300); }

/* ---------- ACTION: adminDepositStatus (approve → credit / reject) ---------- */
function adminDepositStatus_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  { const __rb = canDoOrFail_(adminUid, 'money'); if (__rb) return __rb; }
  const uid = String(body.uid || ''); const reqId = String(body.reqId || '');
  var action = resolveActionOp_(body, 'adminDepositStatus');
  if (!uid || !reqId) return { ok: false, error: 'uid and reqId required' };
  if (['approve', 'reject'].indexOf(action) === -1) return { ok: false, error: 'Invalid action' };

  const req = dbGet_('users/' + uid + '/deposit_requests/' + reqId);
  if (!dbExists_(req)) return { ok: false, error: 'Deposit request not found' };
  if (req.status !== 'pending') return { ok: false, error: 'Already processed (' + req.status + ')' };

  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  const amount = parseFloat(req.amount || 0);
  const note = adminNote_(body);

  if (action === 'approve') {
    const user = getUserRecord_(uid);
    const bal = parseFloat(user.walletBalance || 0);
    const bonus = depositBonusFor_(amount);              // 🎁 ফিচার-ফ্ল্যাগ: depositBonus
    const credited = parseFloat((amount + bonus).toFixed(2));
    const newBal = parseFloat((bal + credited).toFixed(2));
    const patch = { walletBalance: newBal };
    // pendingBalance (সেলার আয়) থেকে ডিপোজিট হলে সেটা সমন্বয়
    if (featureOn_('pendingBalance') && req.fromPending) {
      patch.pendingBalance = Math.max(0, parseFloat((parseFloat(user.pendingBalance || 0) - amount).toFixed(2)));
    }
    dbPatch_('users/' + uid, patch);
    dbPatch_('users/' + uid + '/deposit_requests/' + reqId, {
      status: 'approved', adminNote: note, processedAt: Date.now(), processedBy: adminUid,
      bonus: bonus, creditedAmount: credited
    });
    ledger_(uid, 'deposit', credited, reqId, (note || ('Deposit via ' + (req.method || ''))) + (bonus ? ' (+bonus ' + bonus + ')' : ''), newBal);
    pushUserNotice_(uid, 'wallet', 'success', '✅ Deposit Approved',
      'Deposit ' + currency + amount.toFixed(2) + ' approve হয়েছে' + (bonus ? ' + 🎁 বোনাস ' + currency + bonus.toFixed(2) : '') + ' — ওয়ালেটে যোগ হয়েছে।', 'wallet-deposits');
    if (user.telegramId) sendBotMessage_(user.telegramId,
      '✅ *Deposit Approved!*\n\n*Amount:* ' + currency + amount.toFixed(2)
      + (bonus ? '\n*🎁 Bonus:* ' + currency + bonus.toFixed(2) : '')
      + '\n*New Balance:* ' + currency + newBal.toFixed(2));
    adminAudit_(adminUid, 'deposit_approve', uid + ' +' + credited + ' (req ' + reqId + (bonus ? ', bonus ' + bonus : '') + ')');
    feedPush_({ kind: 'deposit', name: user.firstName || user.username || 'একজন', text: (user.firstName || user.username || 'একজন') + ' — ' + currency + credited.toFixed(0) + ' ডিপোজিট সফল হয়েছে' });
    return { ok: true, newBalance: newBal, bonus: bonus };
  }
  // reject
  dbPatch_('users/' + uid + '/deposit_requests/' + reqId, { status: 'rejected', adminNote: note, processedAt: Date.now(), processedBy: adminUid });
  pushUserNotice_(uid, 'wallet', 'error', '❌ Deposit Rejected',
    'Deposit request (' + currency + amount.toFixed(2) + ') reject হয়েছে।' + (note ? ' Note: ' + note : ''), 'wallet-deposits');
  const user = getUserRecord_(uid);
  if (user.telegramId) sendBotMessage_(user.telegramId,
    '❌ *Deposit Rejected*\n\n*Amount:* ' + currency + amount.toFixed(2) + (note ? '\n*Reason:* ' + note : ''));
  adminAudit_(adminUid, 'deposit_reject', uid + ' req ' + reqId + (note ? ' — ' + note : ''));
  return { ok: true };
}

/* ---------- ACTION: adminWithdrawStatus (approve=paid / reject=auto-refund) ---------- */
function adminWithdrawStatus_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  const uid = String(body.uid || ''); const reqId = String(body.reqId || '');
  var action = resolveActionOp_(body, 'adminWithdrawStatus');
  if (!uid || !reqId) return { ok: false, error: 'uid and reqId required' };
  if (['approve', 'reject'].indexOf(action) === -1) return { ok: false, error: 'Invalid action' };

  const req = dbGet_('users/' + uid + '/withdraw_requests/' + reqId);
  if (!dbExists_(req)) return { ok: false, error: 'Withdraw request not found' };
  if (req.status !== 'pending') return { ok: false, error: 'Already processed (' + req.status + ')' };

  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  const amount = parseFloat(req.amount || 0);
  const note = adminNote_(body);
  const user = getUserRecord_(uid);

  if (action === 'approve') {
    dbPatch_('users/' + uid + '/withdraw_requests/' + reqId, { status: 'paid', adminNote: note, processedAt: Date.now(), processedBy: adminUid });
    pushUserNotice_(uid, 'wallet', 'success', '✅ Withdraw Paid',
      currency + amount.toFixed(2) + ' আপনার ' + (req.method || '') + ' অ্যাকাউন্টে পাঠানো হয়েছে।' + (note ? ' Note: ' + note : ''), 'wallet-withdraws');
    if (user.telegramId) sendBotMessage_(user.telegramId,
      '✅ *Withdraw Paid!*\n\n*Amount:* ' + currency + amount.toFixed(2) + '\n*Method:* ' + (req.method || ''));
    adminAudit_(adminUid, 'withdraw_paid', uid + ' ' + amount + ' req ' + reqId);
    return { ok: true };
  }
  // reject → auto-refund
  const bal = parseFloat(user.walletBalance || 0);
  const newBal = parseFloat((bal + amount).toFixed(2));
  dbPatch_('users/' + uid, { walletBalance: newBal });
  dbPatch_('users/' + uid + '/withdraw_requests/' + reqId, { status: 'rejected', adminNote: note, processedAt: Date.now(), processedBy: adminUid });
  ledger_(uid, 'refund', amount, reqId, 'Withdraw rejected — refunded', newBal);
  pushUserNotice_(uid, 'wallet', 'info', '↩ Withdraw Rejected — Refunded',
    'Withdraw request reject হয়েছে; ' + currency + amount.toFixed(2) + ' ওয়ালেটে ফেরত এসেছে।' + (note ? ' Note: ' + note : ''), 'wallet-withdraws');
  if (user.telegramId) sendBotMessage_(user.telegramId,
    '↩ *Withdraw Rejected — Refunded*\n\n*Amount:* ' + currency + amount.toFixed(2) + ' ওয়ালেটে ফেরত।' + (note ? '\n*Reason:* ' + note : ''));
  adminAudit_(adminUid, 'withdraw_reject_refund', uid + ' ' + amount + ' req ' + reqId);
  return { ok: true, newBalance: newBal };
}

/* ---------- ACTION: adminUserStatus (ban / unban) ---------- */
function adminUserStatus_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  const uid = String(body.uid || '');
  const status = String(body.status || '');
  if (!uid) return { ok: false, error: 'uid required' };
  if (['active', 'banned'].indexOf(status) === -1) return { ok: false, error: 'Invalid status' };
  const note = adminNote_(body);
  dbPatch_('users/' + uid, { status: status, statusNote: note, statusUpdatedAt: Date.now() });
  if (status === 'banned') {
    pushUserNotice_(uid, 'account', 'error', '🚫 Account Banned',
      'আপনার account টি suspend/ban করা হয়েছে।' + (note ? ' কারণ: ' + note : ''), 'profile');
  } else {
    pushUserNotice_(uid, 'account', 'success', '✅ Account Active',
      'আপনার account টি পুনরায় active করা হয়েছে।', 'profile');
  }
  adminAudit_(adminUid, 'user_' + status, uid + (note ? ' — ' + note : ''));
  return { ok: true };
}

/* ---------- ACTION: adminWalletAdjust (manual credit/debit with reason) ---------- */
function adminWalletAdjust_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  const uid = String(body.uid || '');
  const amount = parseFloat(body.amount);
  const reason = String(body.reason || '').slice(0, 200);
  if (!uid) return { ok: false, error: 'uid required' };
  if (isNaN(amount) || amount === 0) return { ok: false, error: 'Amount must be a non-zero number' };
  if (!reason) return { ok: false, error: 'Reason is required' };
  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  const user = getUserRecord_(uid);
  const bal = parseFloat(user.walletBalance || 0);
  const newBal = parseFloat(Math.max(0, bal + amount).toFixed(2));
  dbPatch_('users/' + uid, { walletBalance: newBal });
  ledger_(uid, amount >= 0 ? 'admin_credit' : 'admin_debit', Math.abs(amount), 'admin_' + Date.now(), reason, newBal);
  pushUserNotice_(uid, 'wallet', amount >= 0 ? 'success' : 'info',
    amount >= 0 ? '💰 Wallet Credited by Admin' : '➖ Wallet Debited by Admin',
    'Admin আপনার ওয়ালেট ' + (amount >= 0 ? 'এ ' : 'থেকে ') + currency + Math.abs(amount).toFixed(2) + ' ' + (amount >= 0 ? 'যোগ' : 'কেটে') + ' করেছেন। কারণ: ' + reason,
    'wallet');
  adminAudit_(adminUid, 'wallet_adjust', uid + ' ' + (amount >= 0 ? '+' : '') + amount + ' — ' + reason);
  return { ok: true, newBalance: newBal };
}

/* ---------- ACTION: adminReviewSellerSubmission (approve → publish / reject) ---------- */
function adminReviewSellerSubmission_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  const uid = String(body.uid || ''); const subId = String(body.subId || '');
  var action = resolveActionOp_(body, 'adminReviewSellerSubmission');
  if (!uid || !subId) return { ok: false, error: 'uid and subId required' };
  if (['approve', 'reject'].indexOf(action) === -1) return { ok: false, error: 'Invalid action' };

  const sub = dbGet_('users/' + uid + '/submitted_products/' + subId);
  if (!dbExists_(sub)) return { ok: false, error: 'Submission not found' };
  if (sub.status !== 'pending') return { ok: false, error: 'Already processed (' + sub.status + ')' };

  const note = adminNote_(body);
  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  const user = getUserRecord_(uid);

  if (action === 'approve') {
    // publish as a catalog product owned by the seller
    const prodRef = dbPush_('products', {
      title: sub.title || '', category: sub.category || 'Script',
      thumbnail: sub.thumbnail || '', price: parseFloat(sub.regularPrice || 0),
      regularPrice: parseFloat(sub.regularPrice || 0),
      discountPrice: parseFloat(sub.discountPrice || 0),
      description: sub.description || '', demoLink: sub.demoLink || '',
      sellerId: uid, sellerName: sub.sellerName || user.firstName || 'Seller',
      soldCount: 0, viewsCount: 0, status: 'approved', createdAt: Date.now()
    });
    const newProdId = prodRef && prodRef.name;
    if (newProdId && sub.driveLink) {
      // vault entries are admin-only; clients buy via GAS which reads product_vault
      dbPut_('product_vault/' + newProdId, { link: sub.driveLink, uploadedAt: Date.now(), fromSeller: uid });
    }
    dbPatch_('users/' + uid + '/submitted_products/' + subId, { status: 'approved', adminNote: note, processedAt: Date.now(), processedBy: adminUid, publishedProductId: newProdId || '' });
    pushUserNotice_(uid, 'seller', 'success', '✅ Product Approved!',
      '<b>"' + esc_(sub.title || '') + '"</b> approve হয়েছে এবং shop-এ live হয়েছে!', 'seller-dashboard');
    if (user.telegramId) sendBotMessage_(user.telegramId,
      '✅ *Your product is live!*\n\n*Product:* ' + (sub.title || ''));
    adminAudit_(adminUid, 'seller_approve', uid + ' sub ' + subId + ' → product ' + newProdId);
    return { ok: true, productId: newProdId || '' };
  }
  dbPatch_('users/' + uid + '/submitted_products/' + subId, { status: 'rejected', adminNote: note, processedAt: Date.now(), processedBy: adminUid });
  pushUserNotice_(uid, 'seller', 'error', '❌ Product Rejected',
    '<b>"' + esc_(sub.title || '') + '"</b> reject হয়েছে।' + (note ? ' কারণ: ' + note : ''), 'seller-dashboard');
  if (user.telegramId) sendBotMessage_(user.telegramId,
    '❌ *Product Rejected*\n\n*Product:* ' + (sub.title || '') + (note ? '\n*Reason:* ' + note : ''));
  adminAudit_(adminUid, 'seller_reject', uid + ' sub ' + subId + (note ? ' — ' + note : ''));
  return { ok: true };
}

/* ---------- ACTION: adminReleaseSellerEarnings (pay pending seller logs to wallet) ---------- */
function adminReleaseSellerEarnings_(body) {
  const adminUid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(adminUid)) return { ok: false, error: 'Admin access required' };
  const uid = String(body.uid || '');
  if (!uid) return { ok: false, error: 'uid required' };

  const logs = dbGet_('users/' + uid + '/seller_logs') || {};
  let total = 0, count = 0;
  const ids = [];
  for (const key in logs) {
    const l = logs[key];
    if (l && l.status === 'pending') { total += parseFloat(l.amount || 0); count++; ids.push(key); }
  }
  if (count === 0 || total <= 0) return { ok: false, error: 'No pending earnings to release' };

  const config = dbGet_('config') || {};
  const currency = config.currencySymbol || '৳';
  const user = getUserRecord_(uid);
  const bal = parseFloat(user.walletBalance || 0);
  const newBal = parseFloat((bal + total).toFixed(2));
  dbPatch_('users/' + uid, { walletBalance: newBal });
  ids.forEach(function (k) { dbPatch_('users/' + uid + '/seller_logs/' + k, { status: 'paid', paidAt: Date.now(), paidBy: adminUid }); });
  ledger_(uid, 'seller_payout', total, 'seller_' + Date.now(), 'Seller earnings released (' + count + ' sales)', newBal);
  pushUserNotice_(uid, 'seller', 'success', '💸 Seller Earnings Released',
    'আপনার ' + count + 'টা sale-এর মোট ' + currency + total.toFixed(2) + ' ওয়ালেটে যোগ হয়েছে।', 'wallet');
  if (user.telegramId) sendBotMessage_(user.telegramId,
    '💸 *Seller Earnings Released!*\n\n*Sales:* ' + count + '\n*Total:* ' + currency + total.toFixed(2));
  adminAudit_(adminUid, 'seller_release', uid + ' ' + total + ' (' + count + ' logs)');
  return { ok: true, total: total, count: count, newBalance: newBal };
}


/* ============================ FIRST-TIME SETUP ============================
 * GAS editor-এ একবার Run করলেই config-এ দরকারি ডিফল্ট বসে (যা নেই শুধু তাই)।
 * স্টোরফ্রন্ট 'config' থেকে সেটিংস পড়ে — খালি থাকলে টাকা/সাপোর্ট ভুল দেখায়।
 */
function setupConfigDefaults() {
  var cur = dbGet_('config') || {};
  var def = {
    storeName: 'ADBOX Tele Shop',
    currencySymbol: '৳',
    usdtRate: 125,
    minWithdraw: 100,
    withdrawSystemEnabled: true,
    supportLink: 'https://t.me/adboxshopbot',
    supportHandle: '@adboxshopbot',
    botUsername: getProp_('BOT_USERNAME', 'adboxshopbot'),
    depositBonus: true,
    depositBonusPercent: 5,
    depositBonusMin: 1000,
    referralBonus: 10,
    policies: { terms: '', refund: '', privacy: '' }
  };
  var patch = {}, added = [];
  Object.keys(def).forEach(function (k) {
    if (cur[k] === undefined || cur[k] === null || cur[k] === '') { patch[k] = def[k]; added.push(k); }
  });
  if (added.length) dbPatch_('config', patch);
  try {
    var f = dbGet_('config/features') || {}, fpatch = {};
    Object.keys(FEATURE_DEFAULTS_).forEach(function (k) { if (f[k] === undefined) fpatch[k] = FEATURE_DEFAULTS_[k]; });
    if (Object.keys(fpatch).length) dbPatch_('config/features', fpatch);
  } catch (e) {}
  Logger.log('config defaults added: ' + added.join(', '));
  return { ok: true, added: added };
}


/* ============================ TIME-DRIVEN TRIGGER ENTRYPOINTS ============================
 * Attach time-driven triggers in Apps Script Editor → Triggers:
 *   triggerScheduledPosts  → every 15 minutes (publishes due scheduled_posts to the channel)
 *   triggerDailyReport     → day timer, e.g. 18:00 (pings admin chat with daily sales report)
 *   triggerBoostSales      → day timer, e.g. 12:00 (optional marketing blast)
 * They authenticate as the backend admin (BACKEND_EMAIL) so they stay inside the auth model.
 */
function triggerScheduledPosts() { return scheduledPosts_({ idToken: backendIdToken_() }); }
function triggerDailyReport() { return dailyReport_({ idToken: backendIdToken_() }); }
function triggerBoostSales() { return autoBroadcastTick_(); }

/**
 * 🔁 অটো ব্রডকাস্ট (দিনে ১টি) — ট্রিগার থেকে চলে, body.force দিয়ে প্যানেল থেকে যেকোনো সময়
 *   • featureOn_('autoBroadcast') বন্ধ থাকলে কিছুই করে না
 *   • একই দিনে আগেই পাঠানো হলে আর পাঠায় না (lastPromoAt দেখে)
 *   • kind লাইন ধরে ঘোরে: featured → best → newarrival → offer (একই প্রোডাক্ট বারবার নয়)
 */
function autoBroadcastTick_() {
  if (!featureOn_('autoBroadcast')) return { ok: false, error: 'autoBroadcast বন্ধ', skipped: true };
  var ls = linkCfgRaw_();
  var gapH = Math.max(6, parseFloat(ls.promoGapHours || 24));      // ডিফল্ট: দিনে একবার
  var last = parseFloat(ls.lastPromoAt || 0);
  if (last && (Date.now() - last) < gapH * 3600000) {
    return { ok: false, error: 'এখনো সময় হয়নি', skipped: true, nextInMin: Math.round((gapH * 3600000 - (Date.now() - last)) / 60000) };
  }
  var kinds = ['featured', 'best', 'newarrival', 'offer'];
  var lastKind = String(ls.lastPromoKind || '');
  var idx = (kinds.indexOf(lastKind) + 1) % kinds.length;         // পরের ধরন
  var kind = kinds[idx] || 'featured';
  try {
    var r = autoPromo_(Object.assign({}, ls, { kind: kind, force: true }));   // autoPromo_ নিজেই lastPromoAt লেখে
    if (r && r.ok) return { ok: true, kind: kind, productId: r.productId, chat: r.chat, sent: true };
    // Telegram ব্যর্থ হলে পরের ধরনে আরেকবার চেষ্টা (একবার)
    if (r && /কার্ড|প্রোডাক্ট/.test(String(r.error || ''))) return r;
    var r2 = autoPromo_(Object.assign({}, ls, { kind: kinds[(idx + 1) % kinds.length], force: true }));
    return r2 && r2.ok ? { ok: true, kind: kinds[(idx + 1) % kinds.length], productId: r2.productId, sent: true, retried: true } : (r2 || r);
  } catch (e) {
    logErr_('autoBroadcastTick', e);
    return { ok: false, error: String(e.message || e) };
  }
}
function triggerCartReminder() { return cartReminder_(); }
function triggerWeeklyBackup() { return backupDb_(); }
function triggerLeaderboard() { return refreshLeaderboard_(); }
function triggerWarmup() { return warmup_(); }
function triggerRetryNotifies() { return retryFailedNotifies_(); }

/* ─────────── 🕐 ট্রিগার এক ক্লিকে বসানোর ফাংশন ───────────
 * GAS editor-এ একবার Run করলেই ৯টা ট্রিগার বসে যায় (পুরনো ডুপ্লিকেট আগে মুছে)।
 */
function installAllTriggers() {
  var removed = 0;
  ScriptApp.getProjectTriggers().forEach(function (t) { ScriptApp.deleteTrigger(t); removed++; });
  var mins  = function (fn, n) { ScriptApp.newTrigger(fn).timeBased().everyMinutes(n).create(); };
  var hrs   = function (fn, n) { ScriptApp.newTrigger(fn).timeBased().everyHours(n).create(); };
  var daily = function (fn, h) { ScriptApp.newTrigger(fn).timeBased().atHour(h).everyDays(1).create(); };

  mins('triggerBroadcastQueue', 5);    // শিডিউল ব্রডকাস্ট পাঠায়
  mins('triggerScheduledPosts', 15);   // শিডিউল পোস্ট
  mins('triggerWarmup', 5);            // সার্ভার জাগিয়ে রাখে
  hrs('triggerRetryNotifies', 1);      // ফেল নোটিফাই রিট্রাই
  hrs('triggerCartReminder', 2);       // কার্ট রিমাইন্ডার
  daily('triggerDailyReport', 18);     // সন্ধ্যা ৬টা — ডেইলি রিপোর্ট
  daily('triggerBoostSales', 12);      // দুপুর ১২টা — মার্কেটিং
  daily('triggerLeaderboard', 0);      // রাত ১২টা — লিডারবোর্ড
  ScriptApp.newTrigger('triggerWeeklyBackup').timeBased().onWeekDay(ScriptApp.WeekDay.SUNDAY).atHour(1).create();

  var n = ScriptApp.getProjectTriggers().length;
  var schedule = [
    '⏱ প্রতি ৫ মিনিটে  → শিডিউল ব্রডকাস্ট পাঠানো',
    '⏱ প্রতি ১৫ মিনিটে → শিডিউল পোস্ট',
    '⏱ প্রতি ৫ মিনিটে  → সার্ভার জাগিয়ে রাখা (warm-up)',
    '⏱ প্রতি ১ ঘণ্টায়  → ব্যর্থ নোটিফিকেশন রিট্রাই',
    '⏱ প্রতি ২ ঘণ্টায়  → কার্ট রিমাইন্ডার',
    '🕕 প্রতিদিন ১৮:০০  → ডেইলি রিপোর্ট',
    '🕛 প্রতিদিন ১২:০০  → অটো ব্রডকাস্ট / প্রোমো (দিনে ১ বার)',
    '🕛 প্রতিদিন ০০:০০  → লিডারবোর্ড রিফ্রেশ',
    '📦 প্রতি রবি ০১:০০ → সাপ্তাহিক ব্যাকআপ'
  ];
  Logger.log('✅ ' + n + 'টি ট্রিগার বসানো হয়েছে (পুরনো ' + removed + 'টি মুছে)\n' + schedule.join('\n'));
  return { ok: true, installed: n, removed: removed, schedule: schedule };
}

/** কোন কোন ট্রিগার বসানো আছে দেখতে */
function listTriggers() {
  var out = ScriptApp.getProjectTriggers().map(function (t) { return t.getHandlerFunction(); });
  Logger.log(out.join('\n'));
  return out;
}

function triggerBroadcastQueue() { return runBroadcastQueue_(); }


/* ---------- ACTION: uploadImage (authenticated ImgBB proxy — key stays server-side) ---------- */
function uploadImage_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — please sign in again' };

  // lightweight hourly quota via script cache
  try {
    const cache = CacheService.getScriptCache();
    const ck = 'upl_' + uid;
    const n = parseInt(cache.get(ck) || '0', 10);
    if (n >= 30) return { ok: false, error: 'Upload limit reached (30/hour). Try again later.' };
    cache.put(ck, String(n + 1), 3600);
  } catch (e) { /* cache unavailable — proceed without quota */ }

  const key = getProp_('IMGBB_API_KEY', '');
  if (!key) return { ok: false, error: 'IMGBB_API_KEY not set in Script Properties' };

  let img = String(body.image || '').replace(/\s/g, '');
  if (!img || img.length < 100) return { ok: false, error: 'Image data missing' };
  if (img.length > 5600000) return { ok: false, error: 'Image too large (max ~4 MB)' };
  if (!/^[A-Za-z0-9+/=]+$/.test(img.slice(0, 4000))) return { ok: false, error: 'Invalid base64 image data' };

  const name = String(body.name || 'upload').slice(0, 80).replace(/[^A-Za-z0-9_.-]/g, '_');
  const res = UrlFetchApp.fetch('https://api.imgbb.com/1/upload?key=' + key, {
    method: 'post',
    payload: { image: img, name: name },
    muteHttpExceptions: true
  });
  const data = safeParse_(res.getContentText() || '{}');
  if (!data || !data.success || !data.data || !data.data.url) {
    const msg = data && data.error && data.error.message ? data.error.message : 'ImgBB rejected the upload';
    return { ok: false, error: msg };
  }
  return { ok: true, url: String(data.data.url).slice(0, 512), displayUrl: (data.data.display_url || data.data.url) };
}

/* ---------- ACTION: broadcast (admin → every Telegram user who has the bot) ---------- */

/**
 * Telegram limits ~30 messages/second per bot; we send sequentially with a tiny
 * pause and hand control back to the client every CHUNK messages, so a big list
 * never hits the Apps Script 6-minute execution limit.
 *
 * body: { idToken, message, title?, dryRun?, offset?, chunk?, link? }
 * returns: { ok, total, sent, failed, nextOffset, done }
 */
function broadcast_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };

  const text = String(body.message || '').slice(0, 3500);
  if (!text) return { ok: false, error: 'Message খালি' };
  const title = String(body.title || '').slice(0, 120);
  const full = (title ? '*' + title + '*\n\n' : '') + text;

  // test mode → only the configured admin chat
  if (body.onlyAdmin === true) {
    const adminChat = getProp_('ADMIN_CHAT_ID', '');
    if (!adminChat) return { ok: false, error: 'ADMIN_CHAT_ID সেট করা নেই' };
    const okTest = sendBotMessage_(adminChat, full);
    return { ok: okTest, total: 1, sent: okTest ? 1 : 0, failed: okTest ? 0 : 1, nextOffset: 1, done: true };
  }

  const all = allTelegramUsers_();
  const total = all.ids.length;
  if (body.dryRun === true) return { ok: true, dryRun: true, total: total, sample: all.users.slice(0, 5) };

  const chunk = Math.min(Math.max(parseInt(body.chunk || 25, 10), 1), 60);
  const offset = Math.max(parseInt(body.offset || 0, 10), 0);
  const slice = all.ids.slice(offset, offset + chunk);

  let sent = 0, failed = 0;
  const failures = [];
  slice.forEach(function (chatId, i) {
    try {
      const ok = sendBotMessage_(chatId, full);
      if (ok) sent++; else { failed++; failures.push(chatId); }
    } catch (e) { failed++; failures.push(chatId); }
    if (i < slice.length - 1) Utilities.sleep(40); // ~25 msg/s, under Telegram's 30/s cap
  });

  const nextOffset = offset + slice.length;
  return {
    ok: true, total: total, sent: sent, failed: failed,
    nextOffset: nextOffset, done: nextOffset >= total,
    failures: failures.slice(0, 10)
  };
}

/* ---------- ACTION: syncUser (প্রোফাইল repair + ডিফল্ট ফিল্ড) ---------- */
/**
 * ক্লায়েন্ট rules-এর বাইরের ফিল্ড (walletBalance, totalRefers, spentRefers, joinDate…)
 * লিখতে পারে না — তাই প্রথম লগইনে এখান থেকে নিরাপদে বসানো হয়।
 * ইতিমধ্যে থাকা মান কখনো মুছে ফেলে না, শুধু অনুপস্থিতগুলো যোগ করে।
 */
function syncUser_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };

  const users = dbGet_('users') || {};
  const me = users[uid] || {};
  const patch = {};
  if (me.walletBalance === undefined) patch.walletBalance = 0;
  if (me.totalRefers === undefined) patch.totalRefers = 0;
  if (me.spentRefers === undefined) patch.spentRefers = 0;
  if (!me.status) patch.status = 'active';
  if (!me.joinDate) patch.joinDate = Date.now();
  if (!me.username) {
    const guess = String(body.username || '').trim().toLowerCase().slice(0, 20);
    if (guess) patch.username = guess;
  }
  if (!me.firstName) patch.firstName = patch.username || 'User';
  if (!me.wishlist) patch.wishlist = [];
  if (me.banned === true && me.status !== 'banned') patch.status = 'banned';

  if (Object.keys(patch).length) dbPatch_('users/' + uid, patch);
  // 🛒 নতুন ইউজার হলে টিকারে "জয়েন" লাইন
  if (patch.joinDate) {
    try { feedPush_({ kind: 'join', name: patch.firstName || 'একজন', text: (patch.firstName || 'একজন') + ' নতুন হিসেবে যোগ দিয়েছেন 🎉' }); } catch (e) {}
  }

  // রেফারেল কোড দিয়ে এসেছে কিন্তু referredBy বসেনি → একবার বসাও
  const ref = String(body.ref || '').trim();
  if (ref && ref !== uid && !me.referredBy) {
    const owner = users[ref] ? ref : Object.keys(users).filter(function (k) {
      return String((users[k] || {}).username || '').toLowerCase() === ref.toLowerCase();
    })[0];
    if (owner) {
      dbPatch_('users/' + uid, { referredBy: owner, referredAt: Date.now() });
      const ou = users[owner] || {};
      dbPatch_('users/' + owner, { totalRefers: parseInt(ou.totalRefers || 0, 10) + 1 });
    }
  }

  const fresh = getUserRecord_(uid);
  return {
    ok: true, uid: uid,
    walletBalance: parseFloat(fresh.walletBalance || 0),
    status: fresh.status || 'active',
    referredBy: fresh.referredBy || '',
    isAdmin: isAdminUid_(uid),
    profile: {
      username: fresh.username || '', firstName: fresh.firstName || '',
      joinDate: fresh.joinDate || null, telegramId: fresh.telegramId || ''
    }
  };
}

/* ═══════════════════ UNIQUE SUPPORT SYSTEM ═══════════════════ */

/** ছোট, পড়তে-বলার-সহজ টিকিট কোড — BUG (3) + timestamp base36 শেষ 4 + র‌্যান্ডম (2) */
function ticketCode_() {
  const t = Date.now().toString(36).toUpperCase().slice(-4);
  const r = Math.random().toString(36).toUpperCase().slice(2, 4);
  return 'TKT-' + t + r;
}

/** ইউজারের নাম / অ্যাডমিনকে পাঠানোর জন্য সংক্ষিপ্ত লাইন */
function userLabel_(u) {
  const n = (u.firstName || u.username || 'User');
  return esc_(String(n)) + ' (ID: ' + String(u.id || '').slice(0, 8) + ')';
}

/* ---------- ACTION: createTicket (user → admin) ---------- */
function createTicket_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session — আবার লগইন করুন' };

  const subject = String(body.subject || '').slice(0, 120);
  const message = String(body.message || '').slice(0, 1500);
  if (!message) return { ok: false, error: 'সমস্যাটা লিখুন' };

  // স্প্যাম আটকাতে: প্রতি ইউজার সর্বোচ্চ ৫টি খোলা টিকিট
  const mine = dbGet_('support_tickets') || {};
  const open = Object.keys(mine).filter(function (k) {
    const t = mine[k] || {};
    return String(t.uid) === String(uid) && t.status !== 'closed';
  });
  if (open.length >= 5) return { ok: false, error: 'আপনার কাছে ইতিমধ্যে ৫টি খোলা টিকিট আছে — আগেরগুলো বন্ধ হওয়ার অপেক্ষা করুন।' };

  const code = ticketCode_();
  const user = getUserRecord_(uid);
  const ticket = {
    code: code, uid: uid, userLabel: userLabel_(user),
    telegramId: String(user.telegramId || ''),
    subject: subject || 'সাহায্য দরকার',
    status: 'open', priority: String(body.priority || 'normal'),
    createdAt: Date.now(), updatedAt: Date.now(), unreadForAdmin: true, unreadForUser: false
  };
  dbPut_('support_tickets/' + code, ticket);
  dbPush_('support_tickets/' + code + '/messages', {
    from: 'user', uid: uid, text: message, at: Date.now()
  });
  dbPatch_('users/' + uid, { lastTicketCode: code });

  sendAdminNotification_(
    '🎫 *নতুন সাপোর্ট টিকিট* `' + code + '`\n\n'
    + '*ইউজার:* ' + ticket.userLabel + '\n'
    + '*বিষয়:* ' + esc_(ticket.subject) + '\n\n'
    + esc_(message).slice(0, 600)
  );

  return { ok: true, code: code };
}

/* ---------- ACTION: replyTicket (user বা admin, একই থ্রেডে) ---------- */
function replyTicket_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!uid) return { ok: false, error: 'Invalid session' };
  const code = String(body.code || '').trim().toUpperCase();
  const text = String(body.message || '').slice(0, 1500);
  if (!code || !text) return { ok: false, error: 'টিকিট কোড ও মেসেজ দিন' };

  const t = dbGet_('support_tickets/' + code);
  if (!t) return { ok: false, error: 'টিকিট পাওয়া যায়নি' };
  const admin = isAdminUid_(uid);
  if (!admin && String(t.uid) !== String(uid)) return { ok: false, error: 'এই টিকিট আপনার নয়' };
  if (t.status === 'closed' && !admin) return { ok: false, error: 'টিকিটটি বন্ধ — নতুন টিকিট খুলুন' };

  dbPush_('support_tickets/' + code + '/messages', {
    from: admin ? 'admin' : 'user', uid: uid, text: text, at: Date.now()
  });
  const patch = { updatedAt: Date.now() };
  if (t.status === 'closed') patch.status = 'open';
  if (admin) { patch.unreadForUser = true; patch.unreadForAdmin = false; patch.lastAdminReply = Date.now(); }
  else { patch.unreadForAdmin = true; patch.unreadForUser = false; }
  dbPatch_('support_tickets/' + code, patch);

  if (admin) {
    // ইউজারকে Telegram-এ জানানো (থাকলে)
    const u = getUserRecord_(t.uid) || {};
    if (u.telegramId) {
      sendBotMessage_(u.telegramId,
        '💬 *সাপোর্ট উত্তর এসেছে* (`' + code + '`)\n\n' + text.slice(0, 900)
        + '\n\n_অ্যাপে খুলে পুরো কথোপকথন দেখুন: Profile → Support_');
    }
    pushUserNotice_(t.uid, 'support', 'info', '💬 সাপোর্ট উত্তর', esc_(text).slice(0, 300), 'support');
  } else {
    sendAdminNotification_('💬 *ইউজারের উত্তর* `' + code + '`\n\n' + esc_(text).slice(0, 600));
  }
  return { ok: true, code: code };
}

/* ---------- ACTION: ticketStatus (admin: open/closed) ---------- */
function ticketStatus_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  const code = String(body.code || '').toUpperCase();
  const status = body.status === 'closed' ? 'closed' : 'open';
  const t = dbGet_('support_tickets/' + code);
  if (!t) return { ok: false, error: 'টিকিট পাওয়া যায়নি' };
  dbPatch_('support_tickets/' + code, {
    status: status, updatedAt: Date.now(),
    unreadForAdmin: false,
    closedAt: status === 'closed' ? Date.now() : null
  });
  if (status === 'closed') {
    pushUserNotice_(t.uid, 'support', 'success', '🎫 টিকিট বন্ধ', '`' + code + '` টিকিটটি সমাধান হিসেবে বন্ধ করা হয়েছে।', 'support');
    const u = getUserRecord_(t.uid) || {};
    if (u.telegramId) sendBotMessage_(u.telegramId, '✅ *টিকিট বন্ধ* `' + code + '`\nধন্যবাদ! আবার সমস্যা হলে নতুন টিকিট খুলুন।');
  }
  return { ok: true, code: code, status: status };
}

/* ---------- ACTION: broadcastStats (how many reachable users?) ---------- */
function broadcastStats_(body) {
  const uid = verifyIdToken_(body.idToken);
  if (!isAdminUid_(uid)) return { ok: false, error: 'Admin access required' };
  const all = allTelegramUsers_();
  const users = dbGet_('users') || {};
  const totalUsers = Object.keys(users).length;
  return {
    ok: true,
    totalUsers: totalUsers,
    reachable: all.ids.length,
    unreachable: Math.max(0, totalUsers - all.ids.length),
    sample: all.users.slice(0, 8)
  };
}

/* ---------- ACTION: swapSession (one-time, 60s, uid-bound credential hand-off) ---------- */

/**
 * After a merge the browser session belongs to the retired account. The client
 * cannot sign in as the surviving account by itself, so GAS issues a one-time
 * token bound to (uid, request fingerprint). The token is deleted before the
 * credentials are returned — replaying it is useless.
 */
function swapSession_(body) {
  const cache = CacheService.getScriptCache();
  const token = String(body.swapToken || '');
  if (!token) return { ok: false, error: 'Missing swap token' };
  const key = 'swap_' + token;
  const uid = cache.get(key);
  if (!uid) return { ok: false, error: 'Swap token expired — আবার Telegram থেকে খুলুন' };
  cache.remove(key); // single use

  const check = verifyTelegramInitData_(body.initData);
  if (!check.ok) return { ok: false, error: check.error };
  const linkedUid = dbGetScalar_('telegram_links/' + check.user.id);
  if (!linkedUid || String(linkedUid) !== String(uid)) {
    return { ok: false, error: 'Link mismatch — আবার Telegram থেকে খুলুন' };
  }
  const email = getAuthEmailByUid_(uid);
  if (!email) return { ok: false, error: 'Account email not found' };
  return { ok: true, email: email, password: telegramLinkedPassword_(uid), uid: uid };
}

/* ================= EMBEDDED HTML (বিল্ডের সময় স্বয়ংক্রিয়ভাবে বসানো) =================
   দোকান ও অ্যাডমিন প্যানেলের HTML gzip+base64 আকারে এখানেই আছে — আলাদা হোস্টিং লাগে না।
   ফাঁকা হলে Properties-এর APP_HTML_GZ / ADMIN_HTML_GZ ব্যবহার হয়। */
var SITE_HTML_GZ = '' +
  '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' +
  '+F/YqQJk8DsEAA==';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
