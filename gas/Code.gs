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

  const res = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + key, {
    email: email, password: password, returnSecureToken: true
  });
  if (res.error) throw new Error('backend sign-in failed: ' + res.error.message);
  _backendToken = res.idToken;
  _backendTokenAt = Date.now();
  try { cache.put('backend_id_token', _backendToken, 3000); } catch (e) {}
  return _backendToken;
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
var GAS_VERSION = 'v2026-12-01-tg8';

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

  let sign = signIn(creds);
  let mode = 'existing';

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
  return finishTelegramAuth_(sign, creds, uid, tg, !!linkedUid);
  return finishTelegramAuth_(sign, creds, uid, tg, false);
}

/**
 * 🔧 লিংক করা অ্যাকাউন্টের পাসওয়ার্ড আমাদের নিয়মে (telegramLinkedPassword_) রিসেট করে।
 * এটা নিরাপদ: প্যানেল/সাইট থেকে পাসওয়ার্ড বদলালে ব্যবহারকারী আবার এক ট্যাপে ঢুকতে পারবে,
 * আর "corrupted" অবস্থায় আটকে থাকবে না। ব্যাকএন্ড অ্যাকাউন্ট দিয়েই কল হয়।
 */
function repairLinkedPassword_(uid, creds) {
  try {
    const token = backendIdToken_();
    if (!token) return false;
    const r = httpPost_('https://identitytoolkit.googleapis.com/v1/accounts:update?key=' + getProp_('FIREBASE_API_KEY', ''),
                        { idToken: token, localId: uid, password: creds.password });
    return !r.error;
  } catch (e) { return false; }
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
  'oxv/CzbZqTfqOgQA';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
