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
var GAS_VERSION = 'v2026-12-01-tg7';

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
  'H4sIABI+GWsC/9y9a5Mbx3Uw/J2/ogXGBiAvsLjsfcm19yptzFu4S8t+XX6YATALwAQwMGbA5XrDKslvWUzKcZTXNq1EVopRTJGMxEh8mIpNV6WkqvwSlv5A' +
  '/BOec05fprunB5fdlZXnlWkSGPT05fTpcz+nL7yydXVz/3vXtlkr6nbWzl3Af1jH6zUvZvxeBh/4XgP+6fqRx+otbxD60cXMjf2dwlJGPu55Xf9i5nbbP+wH' +
  'gyjD6kEv8nvQ7LDdiFoXG/7tdt0v0JcZ1u61o7bXKYR1r+NfLBdLM2wY+gP67tXgUS/AjqN21PHX1rc2rn6X7fsdn+21gj4rsGsDv9sedtlWu9mOvA7bqw/a' +
  '/ShkX2eXoWe23u+HF2b5y8bsGn5ILdtBT5ug3f8Xb/6KbQyP6Elz4HXjTmcYfx8+1AIYz+s1WF/MpSHm0h8EjWE9Cotsz68PBz7re0ddGAcXHUZeL2INv9O+' +
  '7Q+OirjETrt3iw38zsVMu46zag38A5ioF3kr7a7X9GfD281v3Ol2Zr5W3YSPDD72wovZVhT1V2ZnDw8Pi4fVYjBozlZKpRI2zjLcg43gzsVsiZXYwhz8yX6t' +
  'ug3vD/x6xPh2ZOEha/ntZivinwfQvgz/HrQ7nYvZr1Wq1Y2lys5Cdpa/2veiFmtczF4uz7FKpVVd6BTgw4K3wBYYDlMuLLD51ytz+oPC/CVq/WPZ62GrHflZ' +
  'FvS9ejs6gvkVl+cTA1Qq8IpXhh5KvCNWgX+yLIwGwS1fdcK/FsRq1MR7Qc+XXSI04BNCOYyOEBdWBkEQHZ9j8F+hcAD7v5LdBSQYZGfCozDyu4Vhe6bg9fsd' +
  'v8AfzIReLywAZrYPVsVrtebK+dJGaae8vArfwuHgwKv7K+fL25Xl6ob2qLJyvrJYnZ/b0p5V4dWd8mJlXXYW+XeilfM7SzvrO5vYrjuM/MbK+eXN9er6Dj6o' +
  'BYOGP1g5X63Olefn5Wv9AeDG4Age0yatxo8KzU5wuDJo1rzc/PJMuVqaqcwtzBQr83n5bjis1/0whBmXNpaXyvhuA046DrK9Mwf/4ZNDb9Br92ClO/PL2yVa' +
  'Vn84ALisnF/amN+EIc/dPffqMYzYbPdWSqt9r9HA9qXVWnCnELZ/jF/43GEJd+6eQ4oyUwsaR8cc6VbKpdLXVnELCgdet905WrntDXJ8U/Iz2dfbcLL22p12' +
  'czhoZ2eyV4IoYHuwF2zD7zW9Dj7b8DpBwLY8VtG3T9uwmle/1RwEw15DdF5r5lfrQScYiO8I/fxq4dCv3WpHNHQh7AKGtHD2cFKBQrW90G+sBnBcDwCwhTsr' +
  'rXaj4ffunjsPaALrv8MxcGW+VOrfWZXwYN4wCiRQAABRFHRXlqHF3XPFPhzq40Y77He8oxVEVwW88jx04fVgH5FArRx4Df9GnxWrIfNhFoVgGLGDYABb0whF' +
  'P0WvHgEpUd3VOkH91t1z37rlHx0A4fJDxjs5PhgE3WNx7mCTogFACfrqrtCnjhf538vh8Pm7UaDald3tSvm7d8+dm32VXQqg8wF7dRaA0ei2e4WaNziWi46C' +
  '/goQ83puuX+HfYMJgDcLoXfg448zAI18nr3S7iK7AGBzkBY61OlxPwjbHArtO7ABQDr9CCb+4wIghn9nZRn/W5XLPuj4d1Z/OAyj9sFRQZD1lbqPJ3sVtrDZ' +
  'KwDJ6IbykYYXA6+BbKiJ/8KPuXp7UAc24EVsvvQ1Nlf62ow42Aw/8mPPEHXzsAN8qojfx4hJBRpKDmLMDf8qNNpIf3FNgIPDbs8xtbhTZAbHHLWW5gAtxKmh' +
  'z9r8gXv43iCef7k63/CbM4IuzIjDml8VRxGbDcOVCvZiTNABpRR4chSXOF1ewvngkW95DSA8SLVhv6swAEsQoTkgQhp6w0qja8NO6LNKCLzxAGUCn6M6DADY' +
  'biKyan4MW4FbcJyCnYyEilw5f3c+rVEBZ6kaFksEIX0RCzD/ObWIcnV5ZrnCF7GA2K/vEgMuI3ZqTtsp+ow8aeX8wcFB/ApJJcec1rR/7K9UimUQIDglPBSb' +
  'XCqtdvwoQnkIjyKQhkJxfvTGA3kc4Msz5xdK6/M76zPn1xeXNnbWY/IWv1yod9r9FUTZVedD+QYhNS6hwIkmAbDvDXw6rHI90EhbTnG5gsvRqSzxtLykjYAw' +
  'wNQrFYPU9XFf91m5OB9jgrH7vIHaeUmhigu0x4pgaVsDtKhwOPD6YmvKS6V4bxZMWNIeV+bnZ+T/i2X7xCC+KC6geIA2lsQAYGo6g3P0MmITl0t4eDUw2wdZ' +
  '/00/S2Gn3fBfg6kBCOe0w8QHMCCpmh67D8d38XAgfUs7Yt/NVefxd84D1ocgtr0GjzkbgG+FJnybhH4vrRpc0E0jJ6bVblK9CDONuffRCvJl2DeaJ2FHzMHn' +
  'Krg7Altw7wTC6qx8pYLoi8gLvIG4OfVUA9g0HDzApJX4mnyjEzQDgTKLlRgx6bMhRLBy5UwofunkFN9B3ktO8p7XV6eRxepSvEL6rJPFGICsVdYISbm4MCld' +
  'NHvpHzuIj0agluaxX7E1KKXMxT3UQbY6ToiNQniXMF0pw+rDAM6RkGr44wTJwJUqvCkl+KREIg7I0gz+D1mknEvk1cJjY8uaXt8mXcYEq4kpVLQpzCvUUsx7' +
  'IV45jHaMg4DQp8TRMs2ZlkwnVBtXo0OraeAWu7ZYKlnTAolwFTTjEN7qB23CMZ2BqG1PKgbabKXomwCGUISkpI9oZkIe2TpB32hPihMOgNSugD32jy1wVQlc' +
  '8e+s49X8jil8G5hmI/ACgCKVM8ph+KYAZfPgePb6w+hYo0lqb6q4iDm1QcaOj0PTdPRJKkcpG2FsGB0okNeQNHFMIfTg9L9YCc3lrBwE9WF4LOatjyh3Tu6y' +
  'PxgEA1NVSnBtkMwWlvBPsVxxHFC70ZxCi53N9fn1eWO7SHJREC4JNHHxcAsxsBUuviBZP5xjuYheANxQozbUWBt1UZOXzi/MLc4tbawmOYnZ+wJ0Xot6CjTt' +
  'Hv0+JV1HcqLTKB13OLCTqGUf7DT0sI63iQ/6ybTxiK9sRRzuWPzgonpxeSEvWsDa0VDYiGXB+Xk5LMAcwAfn2W/w1hK1RlCLJImYSyUR2KMwo7i4Bf2Q1iNX' +
  'KBZmykvzM+XK8kyxqnr0YYMazllOyoES51cun2w3jtXT89FT1XSfOdkfkTqNLsHjRvt2GxX3cUIGYp12hogJsZJ1APTzMW9TUcC7eLyVlZoPCOLPxA+8Axjn' +
  'WCJ7JrMq+JpAZzqEMGbDC1u+pBCG8I88GGXb131p3yiGEYxRaNGD45FmB5RM/ELNjw5936Xix8eN4DzvUEXK5ZkyzmUGZBVOrhuDoI+aGLwPbGY4yJH+uqqE' +
  'bJhC/dbRKi4tlrHLMeOVhMqii/qqS/PIiEaYswDmfP2Fjn8QTbbPKEGgYYh3WjK7YO1uquJskp55pUmtVCzMV+c3qP0QNAcAEtA3FPh1qArFAIYnJwOoR4El' +
  'bDpwbJy4rHpr6OrvYor2O1LdRNgrSREWuJCAAJdR0dxQQMJ/dgRiVeqt2gaU3GKFhEdz0G6swidAc2PHU0W6Mpk4EF4dIOiFQyDNfgSydj8cdvxJmVjikADs' +
  'qjNzlZnichrf16ks2p5spNLlc9RqULWD/y/FDB7RFGFvr82gl0KWTwwJ8ojF9wAt4aCCDst5e7fdaHT8FLiks0CiwsYrNa9znBApbM1JUFhh9RcLHEh7iOqy' +
  '4RNVKfRBRzueQO/k/Un9M5/C2xdcVFxBvyqgntwgTogve4MfDX0yMcC3Pz74zS/Ypd3vbLNr169e3WH7u5vf3r5OZBr9aoUDH6SCScjTkk7i+C6qKS0icZ7I' +
  'XJPY93Ipn3xYquYnQdPK0iSWp9W7YqmNQGoHi5oRwU0/dXLIccDCYvxfYkKLupkJx+QW23JxKTYzcQaLr5OtxDA3qVfQ3DTJgCDgLbqaLjqOWElYqSbot8TN' +
  'thI/EmbY4sLCiEOzsL29uLFoGx+KpQV4hYT1+JQO+31/UPfCJFT00QewG1Lf1hhk6kbTW4Pg0GERIFMqOUVpYqiBoWULCDsablvo2ltR07M2c68+CDodNlcJ' +
  'hakw3lN95JUWzovZU1F9FXBGhTDyIn+l7w3RY5ZAAj4Ud0Q5rYol8j25LZLC4KhNAA+zQfPmNDVqq7w1v7WxOiFnQSCiGJbon9WOpbK4vLO+s5GgX8k3ip2D' +
  'QtuYFxkBoGGX0zCSEz2YzkBX6xPSwRxg7fzSDEiCsS06Ib5pjaoTkQ1Dty3ZWmySz2nTJjO/A8uUNr1VndtKmtls64e1JdxkotmxCUn2YSw2V0rgpGnHVk1T' +
  'Ddnj7NiFsmbI3oRHzWDQhq6Rk9T5V8BqtJcPtG3TfMGGaXiOHBvERPjcyANBe4za9N0Rfa6sSJeLetMwe/B3Oc47ISjngNZpVKhM9r40zt2B8qdLZk2akMdu' +
  'cEJQis0JSezR1jWNOY9v2B6gRr3FtTP6qO2RUowGPmw19Ou2fIr3yNeqXvFqcMYAAKsk/JGChnoV8lC3LxGRyAG+u+fOi1CgAh8n3Y43j39VhT3YPshzjt2r' +
  'lmbmyjPzxC6nF/lH2u4S0x5vr0u1KAo9+jVQGNjXGRrXQ7Ff5OM5G33aYYsTwt3deCSb3ZeLJ1H5pAUeoy8EjFAZOjY0I/wLAN3tI3oUuBsrBETs+16Uq8yU' +
  'D2BPSDmuGB3Zrgdrn+en9T4sOOj/aKvc+IgFa7rpKspiXmsKaj7FSCQPpTRo2oK2bZY+YZyHzu70+YD6f2wYPYUgNkHIxkjs1MZIiJdLS5rXSeDqkqZUKy99' +
  'cEf534nA1zteF4S8Va1BAdkUDC7VycQ+m9biqk2kaZ4YjAlU+NhUC23512Ge5a8GnYbLz0bCcMOvBwMpZMJMohZsa7OVtHrrWjb349W8RtM/1llqUi9csOzQ' +
  'fEW1psskm1TOLFYnrbW8Bx4IdzzKy2C9z98Qr4uoueOR4pzVgXhHHJgCrLyASGSbedLUbxEX4FK/U6RGy9SpTsnCCH9HQqC1CadFWaaQvBdsx6hyzyXMz1Xu' +
  'HBUQktQ3QTkToJqbj/V0rbtyRejpuhO7tKTp6ehcNuzEZiCQi+Sa1t2E130yqpJO0pKeIQvyqEzKky8CDhVKkfmQR01Iu+uCZvZbGGc3OAEOjrMZ6hy5Mp8k' +
  'kWVlA9qgB6zn3SYRgv9egK92qIl4s8Tlt9Iql4FLo43bq5Oz8HnOwtON9suVNKM9BljabohUe/xS3tLXGIVT0udvML93O0ehlN7A9woUXiNgBvireQCQNAKQ' +
  'uO6Q4sDXhfQThS3SQSb1MckRXFZhp2NfzpK1DTmtwrmO+hUm3TPsNi4vu/aCVCxSHM18ATCjGivCXwC4WDWf0+JW5pbGnY706IPpD0FK0KLAH5tYzqc5KvHc' +
  'XPOaQqXFgGEhcqfErCbjlVb1cN4lFb8suyHNKZ5+dSnhG0++A0OzVsXY4zmH6c3x1tjInkWOKxHsI5JSUKUte1m630SPkpk+pELgvxgbWbcdS1M6k1iahUQs' +
  'zVJKLI3ziInJTadrF0WCy3g+u0T2cBOwibjpE6gxCohJ9CpzsZECS4C6YxCYFhehbKRLjlaMB9fYG5UiAWmzFgJBug6cFCpMpmiEyqTvFpD0CKYUgh4QWv5W' +
  'N2GWrnX9XcNmNNJXq3s/bLf0qeLgbMagGSE0tJ4wkiQRaawZVTSChrwfY7UQTkI7O52ZAU8Pdk+H0kGH7vKfpQriVDF4E6FjuJQI3kBqEU4tgTeR4SwpTO0Q' +
  'Q3j18Ixit1YoW+FseHLweeXYIXLhD9XjpIEYfojiN0iGKYmnVeMpte1j71YWjEBQIzDhOBmmkB6dkY/fhpGOJ47qIA3rqDCntEsK4y0JiPJdTvJE4YAMGl5H' +
  'cNGgP+wXUOMGXEoLc7aJgYjuXEgL5yDGrkttJTM2egIFgVDd72HAE5+iaHvszILiuLE89zVNLJ6b08RiM+o5aZaslMZzRexaiE/LldstOw7bEViciIc1MkbI' +
  'urTbY8XKUsjqw1q7Dgf2x21/kCuWFzFaBpT8YrUyA1LUIqqKhreAXrXdT9JelV9VuVGmE0qmkqwaKQZC+QBM80fCV4SRm3pHMhWHVbjvoOTWDUygTsAHdLhX' +
  'NbhL85CVN2DlmCWzBWT+mDtrjJwsbs+dyBUrdvH44KoKumfjlOFTFenrmCLGCfgwgSxsDdq9WxSQxOfWGHjNQsvrNWLVWAtJmh/nQEm437hYwvuudwKALMol' +
  'IhxeC/ivVsapFekGKJmuOTbo1bagTh4imnQH0oq4l6pA6Zz2oTblKcMsL02Y6hXeD+5mFAzrLdV/yx8EhTg6TB0jAbRKlZybesAXOX4mMSGLDEkxkEfnJuRW' +
  '/ARmsfKSHfbktgyUDwYM/h/HNk6h41v4eJ5PTBq4MGFdmmi3K9tLO6VEqLwVGjw/wlk0l5/EKFhazBtmLJc8dwiPKIFmpTbwvVsF/O7Mkk0uh72qJd3g1sYp' +
  'oGnJw65eED3EqhHvjE5sBUlPPaNgdDyQdwwVlNRuS9Z0+fSKWBXBNs6O0eDGsEnDADufbu7WkgpcQvF4WVqb/ZTZE6NC9cWPZ+y+mrNsqQ43H4w98LHWQcK4' +
  '5cDp6rQTMNQhlQvgNG5gpJzTLT/STDU+AK6iyWOULSQCFBGHo8ADpdBt+iyTnMG9Km6vtQipYRqnrlBEcTJoNg1sLkTRM4dYecltSkmEEBhybzmWxFYFehf8' +
  '23CwwmRmSTXUhKtlUwF05a4tGalrSsKU0CyGreBwdPK7A24lsl0GETrFnIfAxMO5SfFQhp66gT4KWZN4SjwpwcsxXosMgWc047STs+pQqtTgrNipGcGrPFI0' +
  'zbXojLNL5AbEnd82ImPLxdK8K8pPU1x5jlc0AHmIhNURIoVMyXdS7DEgS6QSf6vrN9oey8UIXcWM5fzxCJcyWjvT0srL/Oe75y7MitonWqWZ/gBTTXogPsl6' +
  'M1hOJlyZncUOwmIzCJod3+u3w2I96GamexeB367TiwzkuxCQrg3QlZ2MH2+2HoaVb3L2dZHKs6wcAqC/NQc7BSrUKnI4JJ6wc18XZPdieOj1M3yCtFxSzcyJ' +
  'a8+tSdQbvR+GKBUMGwcd4OI0Ce+H3p3ZTrsW0hwL3qEfBl1/dqE4X6zgDGe9TqfYbfeK8NkcqAv61YEfqmHk9+IPw6BnlUuKWn7X55xVK0gkDKaqLaAAIHt0' +
  'dDETgKiMOz2metHLRx+9fPzzl4+evXz0+ctHn9Dfn7589J8vH30GX+HnD+jR+/T3A3r6HJ6+oJfua6/ybh7Ab79ksqMn8Dd8+Sn99Cm9/JF7qu5ySyecnHzp' +
  '8c+oxWdyog9ePr4Hz6HFI/rtPv32hP3X7+HRQ/zy+O9k29+/fPRb6vY+DYMvPqfv/0Yv4Yz4e7/UpvSc2kkYPKNvH4v21AM8fZu3T9mxo76+YaAFAQfz3W2p' +
  '5pPWOGgWKJ2lGN5u2rhz2MZw5BXkOtob4bCLPOImYHLTv8n7wwpItBMsHNRjxI9EgSuqH/XDUH1HRQ3LIAHGZtaAgNCrKX1gBSrtzM8etAd+DcgydLdULJeK' +
  'ZfXky+hxGLXOuEusvIUf7G5nRQk0VHrXzp278EqhwL64//ej/7BLV9e3tq9P0LBQgL4b7dus3biYievgwM4xRs/rHS8ML2bimjP0k/NHKiTGf4XfsWiYrAiW' +
  'URXBYG2i4lbmRCW9MqqKV6a4PJ+Z1bpzF/DKyAJeGRQVM2b9rsxchtfvyqCQh71h7S6xwFlYYepaOTW0S8Tp7/QJpFq1kszaJmdgIKCwKGCU21csFi/M9lOH' +
  'kdVEAGzOHxFVcEg1sPgg/pkUXdZv7L/OXlvf32a5SwEwTTbL9kBsYjf6+alxSJbiSKCQKn7hwKC4jkKMQPbPWN0B1vsl4dVUmCT45Ehk0hB1fl6hloYhsMRW' +
  'OYlB8Ez+3F9LLTjodfuretHBvoG0bvhygq02ib4a0MafoiZSt4BOOiPZ5WLG8AmwpLbD9DhwXsVoVfUs+hZdJQptsEQVAnj1QltOHAMkDryC5BBqSkL7q1SW' +
  't7eW8Y3ZtglbOoGJQUU8JBOvb25szW+X7TmQJpFZU2UYMd0SeO2vXz5+6+Wjt1BCeHyPBAPkxTHHhkfvEmP+Dfz9itoSmkptCD33JIAHfjQ4QnNIRi4T/cJa' +
  'vjhTyc5qwbqGLFY9Inu6OkeBf5XyIlnfRkGUQMeANAFdGvoM3dSqAuWFWT5xay9FTyLzObOGQtmjD18+eopQmGVXr5tYruEkfEOKhE2FKAYg/BsSuoRcsxKX' +
  'v+Sk6I12o+lHLCeRvfDy0Ttc7npKL93j7+WJDGlj/PHBr36h+kp5ieG0ccvu8y/vcKmLS31vcamPkdT1jOb7iZL5nqLYJxvDa/jPfbmIn5OkyEXIe1xAvIf4' +
  'g98RWfSpxucu6HWOOOWc+twtCAtNZZKDR+42w3rrUtsza3988Mv/bR+pVtV1kEsVd5CxaUBGPBGQeiEl6J9xaD7QROJ3Ncz4ZKTwz4H/Ht8GIJzVcWdfz9Va' +
  'nluvbixZVuwlV26SBlBmI5BEBhcy28j1QjZ5ISR+Iik/o3Uj8fg0xg9a72dCpZJo9ei3XOD/iP+KI6ijQk+5YvMe70Obcw6zmLZAvswzJE746geKZD2hl54J' +
  'iD56xGg+79IKn/BZf0LLA1XlKW9P9O7DhzGwDVLn6egMcEzQuLF0zWXZ0xPBuZHTDvl2lQ4pOUqHGNs5jiyOQE2+qZwpPKe/n2gQ8dKIP4EFFK8k7Vd1OBxQ' +
  '0ixFRumUso2f+oKwCmdhEEQkjInlvM0P1JiF8VP6NmHL5wIN35ao/4wOHTb6vTjGjz7TVp7gGK6jaKRNiuIbdrEa82gu2udwzMY85aqz2p97sA9rs6CLDSKY' +
  '4xr74u1f4JM/PvjNz6HZ7wD57d2kZnSePpP84EkK2lssTpOlDol7nUyaEpl9JYuok0j/3j//94t3RvHRFDZK+xjTrE8JUH9Q+/oH2tqfcxlGkqHcRhDtgGwM' +
  'UtBs6EeNoOtBhxYp0fYG/svAK0w0bPduw/pA8qSxXyCvBjBytvlrTmRos3BHRpF7RQ6RZj7hnPkD+iJQVhIsMptwUsmp2WdcMhPrwcFjBjySV4yRE3Fn2Eg0' +
  'JfQCNEtI+bW1s2F7sJgLtUGCQz1IIjwJLNLkxX8diff8sD8gUN+Lz4Hq57miE/9C7wkuxyf5lH58Mo5LNFHPiJyS8FfIJdDQm9HxmdtTz2dYhLat6GLmZq3j' +
  '9W4Jw28vQHIubCaTMxa5S8RstX1xb0oKaxkrjd8A3QXNdiCWX4Nm6C+3MWGUsG6rkFgcMJNkbVYTxr28XNfE4N8QyFsb9jjo1Tvt+q2LmRDUjHoLi3jue7Vc' +
  'lv+ezZt6CvGvkGJGekAiIwE6skzs9hycxj0bcxrD/uhpDPvOaVDJnX5nGEp9aeBj8dH1eh2QMrLnMgaKVGBO08T59zWHoiTWivW3u7rWQN/xfaoKKMGLins9' +
  '6PY7fgRnRjPGmXOIKwmaKEtlBd1LF6uW2HRhlrc1EB7DmhnanAHYaO6i+fGpUR/4ojrmWmG+DKPchFbQAfS9mDkKhoObcXtak9dH6wcQZlgVGvHMhcaNB/6P' +
  'hu2B39DWbSkwJwcD0SMOBnmSxoGhL9oZoIgfjgXFF2/+i/OPDYD6cIAxIFrX4wEhzgqfaDisddvmjk1nnTBCJk55ivvGWcE6hkjTPpKqk+4iEbo2Q+1EyXnS' +
  'DPNcsfzPpcD6jO0N+xivg/YA1vXD0Gv6XMV6xuksCRmRD2JT1+sNvQ5AMiSx6b6yGHDi+VQwX10IRIxynN8b/QnOL9Il6/xyc3VSZvzSjjW7gFlOsp0WNZ5Z' +
  'e/XCLP62Nt3JH/anOfnVQqXEb3lZYV7hx6xUWGY3WXEiGkCP/sTH/wzAlaQQALIpKATh5Sd0OqSnEXH08VMmH3yqeQzvK30NnvzJIVhv+fVbhUYwrHX82Op4' +
  '0IaT8GVDtM7HmQighp7LZXMuiT35k0Os2T6Q5PK6fwBSAtCjzaDhs1xAzm2vk5/6PIIoOwEYdjDTvyGtpgM5+O6WCwYnZDIwGReTEWkrJ2AyA2jsRxMJaCls' +
  'RrOnGaY7qeFwnuLxPgkShTofh1RnYRhDhewNv6baCeOcUI9Et7oOG0cCwG8v7MHfE9EAFF7AX9GULCcLSriCHIt1mJZMx43Q0eiNULBNjDbJxPqQ6YzhN0AI' +
  'k4atc7GEhpXcQHR1h/EOYnR1PZIsGxUfTdXllCKpuPOAR9OylDEUTzV7pQag/nYtgM9HlHCTy0b+oBtm86sDPxoOQPr2OiGwXWu5woLsXG2G69ZcPnkodgux' +
  '501cBvuv3085IZC8bnv1o9NO6SPNyHCPhKZ7JFN9frJZQQvQyE87KW62/ljiNwp0mpIryb6984iajbbXpGolCTnJCIfVMNwKal7Qi2DPLc7PLywniu1xn0py' +
  'GhtHjM4+evNhPvKwg/rCvObA99HFD6oM20dcEg5bQOkGBZGGxXOaTeRkTvuN9StXtrfY3ub17e0r07rpa16v5zcwE8LXTNFGkpkCqhEoW1plpgHTkdWRcP0b' +
  'mWGxUUeP71aXgCUNojJewKmTGxxCc3LNaf4n3rPTyYuUhvfeqlh4636NW2MFW2EbOLwPimCrYoR9CPACfmDsndWxKAGfWeOHid1uBx06E1ooiGnKSFXAGCZA' +
  'akeUApOQuV4dRrl8MWr5vVwuf3EN2vIRBj4Gj+TyqaaWYBjZWhr0pfPPE2HrBDEo166dRTd2QFOqCoUr4Un+Egx6sW1HjIpWQjrmke1uk0bi9qFWEAUZHgJ2' +
  'djcpwrHD/zvuUsSn6jJF+hLfokj39skbCfFMMehuHpocXcwuLGWZOioXs3MLWXHqevVWMLiY5QWCtd74vYA4gxt4vyE2Nq86BCqAF3OGmhVUB50qf61z4lY5' +
  'hhxpiGt4sRuQU4qJisNgTD/2uIwyymuiDCGqEykrhJih1pbPTFc6RG3tzNru1orGauhx1KRfvnjzkVJG6B+9L33VjvLKFjvd4lWPOT/NZxiFlV3MbGILZCDi' +
  'd2O69oStiszouP/FM23qspKF14H9BSiXiqVS6vydneu1mR10QzOLivk64GJpBg6bsyvoTkr+iRJuMZqZlFKWKrfgfIUSJRSYvUEbNHpUnC5m8KeDNiePhm3b' +
  'Xia07mgMwxRFRCYG1RFzk5xkoUdExgImXvFSQQUr3VMyoJTK1satIe7q7SPq12OysJ2OAKhhbpypNWkxhhylOA1FH59ogJzg9auXt5WlSxHiVtD1C30eYixE' +
  'ArS8CT+Bi2Qk6tZaO0pildxQt7at15DFU/HO79FnuisT9lbIsRbH63ymh3S8LVyGbumNq3Tk+eRWw1l2rYOJzKAqew1d7NNf4jdGMNoQ2LRX0g6BCmBy1htX' +
  '3vgXPATcXsKs1Cg/IiVThLPPyqCbj7hf0RWCpGoKq03SnkxhiIxrEyOepJNaWUpcSdeOn+Oi2agqPFeai01hRhhdrPLXIpTWWDDVlU6umj+2Q2yTu6UNllpr' +
  'F7oZdmhU1QTrqyjA4pcCfU6rWmsmU+O0hp211InYtWmF3cV+6pACeX1brUatiK50m5XMoq2WGUnUylWXV3cxhg+EshBYfCZ97rxEBUKfj1GPOoUQzQ/0xCUI' +
  'yIp+6j5gkUitV6OWhZPT/ZcyS1X5L1GIo5Hxt4hya2LfoR/twS+5LP8FvYZ/fPD2fe5xeKhc6aN9lHJEYyjUljrewDWW+IkP9qsPGZ3vJ2ZmC1qhTjgwlti8' +
  'hDB2jCx+w6FfPv537hH55Iu3fyGd/b8jM8KJh30d2FDquPhjPHA8Hg2P85hiYIOLbHoDJXw5LNbwayFsBf0+4JRy3Othng9SPL8WZUUEPoCuZQy2i5iquoDl' +
  'uCLm2BqIdsmFiqwtaZT+XMhPckXZ/Ohk6Ioro9I4TBgN32s6bHLLmpVFKb9fvPcBhdYiGJ9rrorfqRie5zLMhUcjIeOLBS4OTszFRJOCkly+ZsQlvYJZiDip' +
  'cTGxoryoWVXeshtxmx7FvXFz71MKV75Q0+YTtbtIVAuFFfqDoTRj+IZEjw6JVLUA8MNEktF4Yee7ny7h3RU/LI+EVtLKth0bsfsGt0/DCB5eRULZ26nJbdz5' +
  'IiUzBPfPlKyT3NgRqoAYn+e3VrTqivRZIwloG7kUb4STKIiAShcOVfiieC5CgiA5JBQSQrSNJ4nASPWJi385R1zgI9IJ+hn3hBshfKSqJqSXVPtSsxWE0fjw' +
  '0+QMTKoqnVVEWdnXv84SD3OTxNiQzZxbhB8DP2U8xE9zlTww/PJ/o/tZ4Ms/u3lw+hEMgcxPc/ZG0WSj4O+SJMrVhZnFCtDlKlUBTr2Yx7j67ssiyvER/LsP' +
  'VJjkfR5vaKgKKTSUxEmE2MAPh50o40wMmB9xuY1BZVf4dXyIyo9E5KNMrbivO2T/QeRlkLNgMqROj1qxy5sY1QN0YQSW+UbL9zujCILEWVPN0mNLxmOikt31' +
  'ewoyZv6F1UboRpdICGXXuDQeshTvu7i7Wq8Z6ITGvE7JjMSKNFOclMAz01PkqlYNmj5b5GTP73T8wRbwV6KStrHs8lG8bK6o73kdP3TsVC2444dMr2SYRqwT' +
  'U7drpDunuN5oiJmkEzmkb2IbBMrAW3IBY7hGKsLodclNtSyFo3BCwWLuwrBEodoXXt+cqkytkMRVWVXWWSa6DslMa/EWw+mMRoz9q9fY3valS7tXXktahbAy' +
  'W+hTJa6kcchpFbJK8zrgiwnVzK4VnHG7dsTutypr+0Gf7fGZkC/nQn/t6nDAusgOhc4ltViGl33Hiiy6bKbYF33JZ783E23JG7t7r1/a3dtP7sdhO2yRHeKs' +
  'NgN+HETjd2Nzbml5WdsNONFviKnI3djzbgMgDoIBQ3V7MC3Y1crOEObfQzOf7Ji1Q+Z3+9HRBBtw9frW9vW9JPiJz4dnBny6sQNo01j48zr6Jvyv0lwk9PfR' +
  'cMb6w0G95YW+JLON4LCHEvOYQ6CXxWZY3zXdACMKRZv2F3gIy/V7DVLCr/EPYxV+0ZXeh4xaamAmvvh4kn4GPlYAxG6ui0+TyZhif6dDQUV2+dsTnfBr16/u' +
  '7F5ymOHhYBy0O/5JUUzzjQi3p+yQin4Y/k/hErzGG1gcf0m79nWpNMpvUVWisbjmweWPn+AOXkMmblWMyTucjxVXoNhoXUzKTH8egFrQ0H2Hcpwfwi9Y58M3' +
  'XYh9FTJsileTahr6LTOuq0VGaRr6feDanSyuGmoLpheVl2N0lZutavV8eTkxMrsaV8PZhtj0eK5FrS7X+fXFnepWKZHSmVqiy0EVuaNUiF5v0Be2wV2jDq8l' +
  'yNv6DsZeVnKlJqerxxMZN97K0ghzVq4R97u9fPzv3Curi9puYXt8OVBVEnTJFsfHqUjJSMsSL/+XvIhntB97ErFXuYqTsnfqPG2VZep5vtGOWo2Bdzhiol6f' +
  'rBBeT05UvjPdTGUy7+nn+nobA1OO0qfc4g3EdEVzp07jdMKbmaV/fPC3f88wenWdh+GiPYTlQj+a5Xe6MhlgnTeTKA3xK764QQQoCRhYlfLNCp8JwjVn1LPO' +
  '2AfTYWdeEmprIpC6E9R8h+JHC+X5sXy5iRM4KfGPCyBwS4ZM23VE/NbQq0gVRezaE/cxn1IEElKGihZ5/BBbyWQK9g21DXHGq2FrMOOCTSkfi2zRaunq3GE4' +
  'ZkF6RYeMbUgcfwB0u4s1vG4KMGwvSbZqHQ2/xvcr/VDc8uUe7wGFn2WbHHvj1K0UTds+Db/5AIMG1hug8cHLPb8jHPC/IzgLu6Sen/uByt3VKn/A3k1xWnSW' +
  '4+HII9xG44/UMhypEpoTy9zJ477/d5SIsbg8swhnkiSMhXzSwEmXl2XSwqB0zwHK/xWbJ404yzL/enGrsrPtTCxrtf1Oo9DyOrdRIBcGFbVZ9nm2IhDMcB3b' +
  'raIDrhKXPxeTScScYzWwy7tXxsY+TU5VFpfdN5OtiiRfI+5jhjkDP2b0IgEfSO+lKMAyo+fLQ+ufYPoBx+8XvNzHO7xm4fuqNgmlK38W5zpYRGZaE6xRySIh' +
  'GJmnnvZ1M+iBAOsbQT/OcK2mN0T1Bd3KCbSws6tZLpljD7Q4b2ziWBvhJIU8DDKX7lZZqjioHi2A5j9+9Zjpg3As4A0KhfBHQ28Qm6hheT+R2PNbVeLyUxmB' +
  'L9xvcRgDL1Xwcz3vZBxkRpmJl5JLz5xQqLJuUVoeI1YRMf2LIXxeJ+t5LospBO6888iPWkFYB8Brpn08JC+08p+fqFoo908pHp56JVFThqFMWtTmhSqy+on8' +
  'Dn+/P4HkqEkTnD/9CGeCseOZVBXO2nEzOSQhVzi5Mbeys01uKfkyxE/L9ZYqfo5mb5NwtLmN+Z0tJ0ejKHSvE7nkVQMCxNym4Gf64ip5ayYOdrbtDXrsMggZ' +
  'R8pWcUJGtpTKx3BBmDOjzOuzaFUnHuTj8HB0/Ns+kNLQ6/ivuETaNCpj180ZxZ6Gg75mo3LdoTeONk/nAJrE83Ma6jHFlBNutRS3mZjy5SPuXZtcvRxXEUM/' +
  'rqar050Qy/TLyvTsWGGVJqzdDIZ9EBQSReEmw9ZqUpvjkTE8LTbEkkbtSBUO4FmhgIA8J6hOY7NhjxJ0VKSQVRFSg4B5P2Bmglxe7wB0gzbafnhCJkYdY2Ex' +
  'dtvrDKHla1iPhlLTKNDSIbJQzEPQPyrEXY2o+OCKjYOXpwl1cVJLIM6cZKaRLPNKgPm862JL/caVMSZFI/10P8CKqoQ64YpDaheRE9xrB00LlAYdhwkb5NkV' +
  '/VAWFuGSI4LCrqs4p4LWEzBJVC91XFIAusdtr93xah1f4j4sqTXniNng6EleCCMOeKw/InZF8C6cvggbx+ieFCDpnbaPHjR6z532nRSaTeZtRp7HpKwR1Idd' +
  'mGux6UfbHR8/bhztNnJZe1S6zCebL1J/RVnBP4sYmR1rVfsOrAOrj2KPMXWZtOqPcaVmSoCdcXVm7KLjt2c0/ANv2InG1PqrB+1e6KCP5kHgrCKztsUhwDap' +
  'ekz9yHUEQHCsR3ECVF00BbRPKyNg+HmM2/xUQHaC1I647II2mkw3MA79K6d7DaaQi2CXikT0EhoRL5EgKeLG1n5mDf4CTe/xv+cvzPJfR75yYw/fwb9Z7s+c' +
  'rwDECEBjCyC4t5h8gsCICyE6twtdVDga/HSk+S1cwSvOzeX+8mveEZ4Hdpl3LcU4R2zQbaBPXGM0TnwKfR+7rP4hXQ4OVLNjRcuIp9feWMcQHtfZTkrlmv0J' +
  'DVijD0E3qKHdjGc2Twwvu9agjDWUyh5pxHoolxuS0iXuGHdUicyxZGD8jejAYfyo3lq1CIbTDzRNPqUmSjsz4iYkN0n2y63h0vL0Mb8eQ0b2P0nVOChrzzn5' +
  'qa90TAjIZrVHV9Llml5QWtUAf6rQQZPWKOCO6n5yc65/gHU3cIJRE0gn/gonNKZuSAQoF5EoW6idDqGFanHL5eSWOurAfMWgcpatPBHAKI37S4fY1LS7zguU' +
  'qOIobsItipqYMZcjKFGi7Mmfimbj/QrDyHDKJEmxnjCSXx1TRIAZFZzSlmwnhlyieZzNul2pxRdmecoqfux5ivCKy3XhScZZgwF+IGCZwUkYI6Ontzr2P+j6' +
  '2uLXXg+6vqJuRn6tezxjoETEpDsAUh9PhjZOMybjx75wgNUzteH1CDVDY4CGwO/dCYUyDk2/pGH6lZuxiSmhhvq64wjCE8LaCJZKyVbQIxr4sCLgyTHqhVkY' +
  'RtXNMPQtvAZQxod6FB02XSmYN7Y32Prm5vbeXoqr/vLVrfVL09aI0Ty1pDuNKRNjloXRi8ZUSicpE5OswGGbWqvMuIOZ9XXnotOAdMs/mjYMwDCwiitcJ1E/' +
  'beglNU8EFGieX8eksXBVV7/sMgjWboh6n+lRaCZ3Til847zeSKtQx0f1VAVHq3CdKFqXUhI2xXCldXfWBSFH3trkWJYsmiqejsxvF2vlqmeUVv91RB3CeLyJ' +
  'ahDK20d4wIjqatIlmtOWE+j5h7zmRWbtin94skVAH19yVcqTrXHNriQ53dacTXnIkVO3Cz/DsGbZ5+nc56ILXlPRUrH5QxUjo8nFynpadSt0JGNLVxNI1zH7' +
  'ioOLv/jVm/Anvl5AFj6jiyjFj0bgcUqdQXlTuwomtS4vb3hhy5dxqnNLM+WF6kx5aY4Hqprxyg4T72LJuLF8aUEji+I+mrO7eEq/h+VTWQwfC/9ZNgNXUDiC' +
  'bUQclpGXLJylybAsuhadbkTX70V3VVhQQ4or6DMjA8nFdvLIiT5FToQtUErqcJZyRgyUBoGxwVDkDsk7cSX2KAOpHByNypSPEcfApMqJMcl99lLvIUgJmDq/' +
  'UF1Y2CnPnF8qL23uLOVT7ylI3Etj3qChJyWL2m1UkTE72z3iQWG0H8VW1O1kR5UtGhMhlXLRQEKR6qcmPDuRU0+aV3cWfT4KO/4ggyvucQThyf+f4w/4Bi/j' +
  '/ZDfHGLcUCQv+NBu47rPL6a4p10N8nx2bA1xkXjKcnH4qzDz6Bd4IUvO65FPp7x7cefS1fV9TI/bXL++P6mIrnvxog4vVDG6usXomlT8Hncem1/mhaQ4ccHP' +
  'UpRfxluQU0yESxOlRp+f25lb2J6fESlHxuEQGQquCzoWrCuPWHleHiB+XfNKu9fyB+0oEUGWsFsZd+ZRKHZFXZpnmZnNi8uFtjJBiZBzel0w+p27D3kZKgz1' +
  'j0V9q2Fq/AZBSNYpJRhaMFpe1mEEK1q0AohiVyQNrXH2CfGU0PNEeiQtbWoNUlcgq068+wr0R2O7XZpkojzM6RXJGHynVSGpJ5F+liJgp1f5IK7FSia3LU3D' +
  'bXVmm5Lt45B2MmvWIUEcKJDMCfjM/QfcsPxbzlqctQ11b358JhMVrLe3FzcWtXNTFvU1+KHVnPgnFtppcJKzlbFVoYB8jHR7Cqm9Fqh6rSpu144OHlGIwMna' +
  'XWW0rQg+V92JtBvMH1lXHDmmJ8Jk+D3oTzUp4bm4SwqfvODFzz/Ur5+T15RRF8/l7W/ifT7Kh3H/pyq5fO3qpd3N752MCvap2O9XQAfjY3ynoHIub7fiumhH' +
  'RjreaQimvlBRmILXOD4LOqgD8LSUUPSFl6o7rWgkK9g3u9k+r9MKflevb24X9m5s7G1e393Y5vdvT4lUoOrjjbGnw6q502DVROW63aq0ljZZ1O+DFLq1M15U' +
  'q9dddVehWoq1jnelGpEIb+c/vK9IUrJUi8RX9+2AlXFaubijQl3m5r5ukYcPPuSz4Vdzfia1jWfqttcPFBmdbiVEE5V2ZN8WIa53kBhk3exg33Q3fUKHKk2U' +
  'rPk/PkD9RFvmjeTHE9a2yjgUb1k0fXzxH/f07hkXqYp8gVSOfDJqQrlH7C9u7G5+m22syzKx8RWbmq1GuKhIt81ZlzHLinzPJMd9oN8tzDnufe1+Y140isw5' +
  'U5ZmJytPDctcTqCZKmFTqKglXS0t8dtEpoPX3o1r166CRjPL6+ru752Mq0vf/ykdZPP/UxxkRrSClXsgAxJOz8oNqJ2Al5vMXPbGPe2jDFYT0G2rBKK4AFsc' +
  'kk8VTf1cZHXK+KX7PNsukVimjuF9oanQtav3qEAdN2ndV3fafiBuXv1Iv0I1TtG7Fze0JWr+Y6pp7W+Ix/CbaJ4pc5Ywsv1SKA3qtvoHggDEnd23WdVHWk3G' +
  'e/Elr/pNRONuvRJ+GxqYKIuoW2sH5XDHDbnG23i9E7o8sNqH21kDMm7H7zWj1sVMuVJKOG94LjYA5skKk1l+n2jqxYMEyZY7+0TAj9J9n8tkyfsKFjxa8PPM' +
  '2FJdo4GRQLYTXIh2AZt5A9/ToSbuOnRDDRPSL2bmTPDNl5Lwe6olwD2UOPA5d3QYvjCeUJnQ8d4mQGGW6uz+4M7ulsZCJIMXRljktbNyIWOBajvXxKKTDrZp' +
  'tXXREb/ky52vnqKUJ+tIjCEVCYu7qpIm5hA0/PR7xO3L0xO5X3qVGKMcjLDXyHIllum1Ml21yQmK64oaLpm1L97/qQMmcMT+mqOVdqcaP46iBrBOBV/QMXwW' +
  '+5kpnzXF55YCUwr3diZwVF3VK637oSpxLqOwHmlbwZUAmPTo2MK4OLUxt/6RgXGWoGqE1VdS/LkqSYdtwscJEhYMfur1GlhI0eXBdRYwMRmrqT5rOZ4O163e' +
  '9dKpnMP5kfh4Uu+wVCptbB3BK1Pxb1RatCv5S8MJyhZApJ0gVGH/2/uF78J/do7giGJJ56bJPLSn5SKOvHCuCzM9IM2HPIhzoiyyUV7qqEW3biQcyRKP+e/j' +
  'Qnymq3VtZ5deSMuP5oOLTXMkBc9PQGPKWr50dVPkDc+OGXFETEHFaWUfkb05jmLxEZHnONFgFIniiMAv1SJCtQG9TFZPTwwrRJvQZeisVowbIISl0zh67tQK' +
  'eSDlEtBJWEkWwJmmzkGiurp2vPlKxDGeIArJlugN4euLNx9lEmHl5yYtAaajEN4Bm3KulyYUeyaLyD6RMf761a0bm/tsa3t/fffSHtu4ur9/9TLbe317e39q' +
  '47yoGDq1Gp9Q0UUYObAn36Wh0wCIDmT6GOsOS1CHRVU/28r/TOwEXrdm1Hs2tXmRd862/Mhrd0LLW5aYcWPgNYVAYB8BXUPhjbklwPJt4bOxyfGk8UvESTfh' +
  'G6OF9UGAaWZoy0/cy8ebyO2Fp4nylPhDxuyx5Q8Caus65koaJqq2JIq5ZSZJd9azelVelW73oeZAuAd2pqeoWGmuhntYnJnHDv9Fdd5ReFBVH9ArXpoZvHxM' +
  'FX6v5+4m6nnz+bcG7d6tlZKjqGei4K+2/wM7iv/kaeVjDF8ufq2HYgiMF/n8BbqBxq0fjCpvL/QpO+IjfcCB38Q603K89FIFtlWd9hlIdjBstlbta1f0Opwi' +
  'IMs5H7c8kXTykMiWSPiSdFSshEoPiJt59XXINME0zz/oSv/wtv4nMSsEW9frdCYsoDWfUhBQhnBQQIegiPZ+hMBtVZyBvKFsDx7CZ5zCpKUveHr/6FB9g5in' +
  'Suj21cTzsYBh1uhLCFlEYxAHXKxgy+e1VzD3mdfQ2PFBdhxglQ9nCQGTDDXg9cya1omqC5D2ZkiVR1xXbcQKX1Ig/dKByEl6iaUAEemyu/gIFjkIHeeZih+E' +
  'w25KhQjtwhhhyRsBbd5bmAzfGXl/psHWRMgvL4tu28M0wud3g9ElGkZUb9PrVDhgCNDD7I9Ogccgq7iVS+3bPuBhN0iIi4nphS1v4H9Z8+Oda/cf43etsMz4' +
  '6dWGR+7JWaVrHSXlDZNi8hqVUWSs5kls3BgesSvBYerVnSeRtDdf39789tUbU0vVKszpVOEJ5WkCXHjm79y8pp6frYPM4BwuaropFj2Fn4yeyPeUcDyp+0tB' +
  'OYz8fqHsFFpH19Wp5k0br2UDLiXYTEKVTePJa7sg164kGKYRjSenT3F9RmZYQ5jiYzHVeRORa29je+EY+6lWglDmy2JZoGveERbTkXWBnBPmYb0OcS39Zp1y' +
  'seKIKBxXKYsnhjabHV8UszGE7oRwNsZSpeuaNl4YdePzBl8VWJ5PGp6TZZhsuc6u/mCFVruL0+tzkZVgxviVE0BK8S2vpgfb8ld5SS5y0yW7IKTMuuhxpMgw' +
  'lgo6EoWC7EuVnfubHDilOsrIk1zRTvJc8iTHu6Vb0c37AcecdJ5SOJn0LcviqtJUdVWayvZZqrAQ2VaVbdJusHUZ2hz3vcc3Fciq+xWnQGnUxxhpdVmQynI3' +
  'gD1t+O75n7icm6IoAgnSLfzWvXTJykl4r7dlLfSLzSJb39q4+l3gpqnF4LBa1pFBXia8I0DZ+Anlx2vtnFVoKK9c09b20jGz84mSu2IxF+t40YVHvHQSVR7q' +
  '4XVER67br8XdDvCrqZj8ia/hmBt/gsec0IlLb4+2Oo6+cmNMhSqjzsn4azZc3DW+a8OO0leWFX6LypjSeo795a4RnpDjoluLKTqlk7GS3IbZIOJWEHXlZsLi' +
  'zo89/8IPPnc7FLSpjVAdxgVbagwSVHN8g8N9l+M93eiEWQVwvpDANkYmEoD8w5CEib2bwHOcGg+sQvkGfsfD0imrZkKJUfRzYJaeMdLBXM5fg/2VzeJgaZJO' +
  'TCk1GlbS/Pg83SGhqNtnILkwnGFB4MXV6+za+vfY5fUrN9YvXfreWCFggvigPV6Oz6zqdqIQIa2wnzpwfd6tqEPn5D9rVok8vOkYFJ4A1Bc5G7z0WFTKs8vj' +
  'pUg+PBJUjo5ui8kkn4lDWkbR0xTdZnSUS1+bN3KVwVDcxZlCUIywQ0FQzUHnRTFkvFoQCy6zKFgx68VqJJIPzCO0C71ht6bJRkmzgUk0E5nicLxXnRxXsyia' +
  'joS5VMpr15aVe8rnOKXNRqkXCYlyIpOnFfrCrtAcUmrvJdGQjJpjEtTEBbYJiVy/en1sxdqRl3lkRqqG6fXdnM4lgciW7jVGWUwv0IbWhrIsnSEqR0xefy1V' +
  '9qimVrjdZS3vts9CJH1RC6sbcTIo2OPBsNPB2xdNMmtWAdEQtEdiClpMRgi7o1iuGQHFEwUVb41ZcTPYD/ZgmAqadK7AoAy/sWkDYiaw/FSmiXBJ5zJ8c4ES' +
  'AZ6KcjF00+W6qPPBDxKbZbtbJ2I9Y1QgMbIka2NjIcR0joIhxwxOPvHWi6licbmNZXBnFFDwZwGRfXQscHv6lwQHGKzdmGD9pN0t//n64neXNq5UThd/fJlr' +
  'Yix3lRi418mPCS6ODbzjw4sr1sTXe0esF0Q+XeqK55kI8DfHx/1OSfY0n/po0leZmPRp+rqL+mkqazW+JHEsMSSF4Kjnddt11fEkEoVBJpOsepeJzgDIXsRs' +
  'KurfwWKTXhfPdpHteB0Q5WAT290Q5H9Q1DsYWhcFoN30xhDXaS5jmPZig0ySoJaRoLqCxUw6LyokCSv/BI4ZNaLSk2RtKdKgThrPxAsyS54laj1buURGGehT' +
  '+UxKpyiYEN8xzy0GZinpXZDPjezIhCmQ3/GbytuFxgzHh2ei/FwGyz40s0wQGoynMRppBcbFa+/wlBV+79W/yUwMzJcxS7RIEMvzZYA6WQ1hJBqnhvRNj9RE' +
  'TMgd5CgBvonWhE6ax3GMdc4YAjs3+8Y9FVs5sZ9QVr8Xhlkrnc9VbP+rwN6pnX3o5UsU9rcv1pkit23CawecOW6uVHW7PwoAcIS6Lrhz+k/p+n1jd//1revr' +
  'b0xdO1RcXnpKRJg/ge+3cirfr5ZXbpsbHaXmQdYs1IBNFg7hQFn3xcb2zvHYRE8Sl9OORo60W540s0hpyWUXGWlzrkxkc57TNNeTVRQ31JK1qYK6SPYxbRaa' +
  'k0n6A3SLiYmNifubzY12XeEywl07Okzu9Au73O4VtTuIxy4OhGh7YcJQkb6MCcptChVBIffUxkfd5hhPmXop8J/c2kNc752HH6tTQq/ya10pljjdNOmySTpL' +
  '7FrT0mx7EzpjTdOPOEcUe6ldZL8zv7xd2hhnGHJoJ6PtUEnRf+JtNVcvbyAWuu7pFP+0QsD2YJPmPmzTrUR0Y5x4daJ1mtVi10ndmV5tH+HmdacJzY3QKaWJ' +
  'wwRHdxw0bBewrVZ3OUzGeJ8mNsNK965WXtaPLnt35DHk4+EBvLz+3dF5O7HnVy2XMnQL3bCZcW2D88zZHuBkDLHhEXYU6tLUQjWRifxueCFVxW0JTJbfFT1f' +
  '93809MPIme1AZgOjhjzbo5eZeOv0ZUHeWL90aXufvb67t3/1+vdOLMWJy7C+AmlunqtccemqeRBzz1C6Wyitz++sr469AEz4sF/nD0+lIbihekIVQR4br0ZQ' +
  'HASdkCvgKQojNkQEl7dYkGETnuFc1HHQsRme1Vt89WLx+14tXgReOPvHB798qEQUrxOO0VnFFKyxGz75UycYWrQUI3/Itvj3MEWX1Rg83dmQAH+aRjU/79ao' +
  'xt6Ux/pHhTl1XZ4KCBhfMzD9Erwzx6pNxNfT05et7WtX93anjgwWW/gV0JPqGWuH1Y2lys7CaspFryZxx/te7ViYU9ARA4inIx/popI4XOzEIlOayCNnP17i' +
  'Sfo7qDZJ0KPf4VT3G17ki4kKY+0+TE27JX2kVW8hJY1mQhFq5J3LRgTYvCp4LLjORIGvltcimVRtiGYCDEIsg2MCQPgG/JNuJf+/b1XzfFXz//9aFZI0sVml' +
  'SbwMY3X1E8cJ6aq6IjLTa+pieV+Coq5ohwjB+fJChipnETIkAobkrNGskB58uDQuVmhudKyQbhqSI54sVmhUWNCC69YJjCVyxgadUgedd4UCzVtXmmPAj8C4' +
  'fVquW+UaUxEnIaBwtE8LB1o8eTzQUgKzFkzn0nTRQYmZjzVepdRXTe+xFvRAoql5vd5I3VxAZmFqyKRYqvVWc3mHpUyHqGNRo8E2MTXdo8CU2AomzWJnYQ2T' +
  'EBbBL5PKQnbsC496mfAKLEUb4qAXsVIruCVHpdryZ7dKHHEqcU8Lb9EXF9uTZM9fgjnJGWxoGJiSViV1YE4eWZawJwnSdjJzkhTiz8ystLd96dL2dXbtxsal' +
  '3U2sxLKze2n64tU8DVzes3i6JNGT6IILlm1puXS2tqXNuQ1RrCmZSx4M1B4RGJi6OPIUGqELoqdwPVvd8Qor05o/VDWAU3qir29/Z3d7aj+0SMI/FW5VTlt1' +
  '/0tyTCu3nrNUgaxOAKoxi8u8nBy3dEieAKd0ltBqNxq+sP8NbovYLFWTQEjL8MOIQjdaGkZS8E6RbOxgIBgBARU6C9JTQG+ya6t6BPKD0VGFc3FeifD7TeGX' +
  'W6NysLzSKn7A+Ke/l9XRf8NrEfICwaIG4VOqjMl/f4+9fPyvLx8/gj/8xg1VI/OZius0wzkBIPWg2029pZIHclaNOrFVR5nYj2RU189k8Vd1x+MDWVRXFuK1' +
  'LvD6mRkAmuK9wZ3Tbj6cPl+q6mKxvJCHk7Umq7kqRw2+c2YMdX/7+uW9E/JRQL7uKQOvyqUTkLU520OzdLZcVJC5iQpiEJ8iPwjIryZ/3UfwTByLw1+id6YL' +
  'x3FWAbSjY9x0alQwoSy4aPhtQr7liOd+L+E40ZZwCd7OZf0euky2e81OO2yN8dGYBR61gWoTDFSjgWRN8Z/wEz7eO2PgsY1wY+44tu9qsVXNamlmrjwzv6yp' +
  'kLYpz8ykX5wkDzd2FY0Jvpu87rTt73FjI2j2fh5ju2+gwoj5nQ1QSYn+v/Xy0T+p+uVnRpjWt7ZUwcWTkScAZuHEZRYNt8/CSUX9P4loDxs2bBSGfbwyRK8k' +
  'BFBglEhzFsJYGkxPKOynhRJWl2eWK6oaSEo4E7/L8QzCmdCd+4sPxOWkQtykEO9n4g4S1mlTTLi8KoxXA5fSBspJn7PQEzeb6HZQAS6f1+3C+nS+aYC1Qz2X' +
  'Sl9TNkym3WCKdexfmcICL4ps7qMAe3oDSqyPNaRMPJkBRd3Ou80hwC63e20M6J5GFt0EqDUDoFUncyTok6+LrlKSjNNM/2OdlfutYbfW89qdE4Z2TVDJ17gu' +
  '2h3YhUKIsWERTqvAH3sgm/ajixkg+01/9tWRMV7ySC3HBU1Kq+kVfZP1BcT4ghhNWdXDMkPxTgQnknB2Csu85djyv4YFz4CUVbra9EPoNuZq0kK3kLTQpSbb' +
  'GecJR57gPF0dsL4H8hDjtRsY7SO7cf1SsVhMuQF+sqSoNFutXchZoPp1Xi0UuEm7fmLSovvjdWAM/KZV1yodIOiLX5soxTJlJVui0CpfylTzBJBOPE+Z03hC' +
  '87+qUMgu4UX3yRTJCXAMKytOMNNWFPXDldnZqNj1ZwGtWDBgh34tbEf+NPRaL+s5q0p6ToMqhnHAXAi6w0aaCIwVycFnWOhHwz5r8KLTdGRStP1xa0NRAHjR' +
  'DhBVWN3WALeHduZMuWwD+xV34028b/RSsRkETRDE6kF3lq9zmkwAKQ796hd4Km6jDY8LO1r2W214BGptfziot7zQjy/90+SlBgdTLDJRUpxIIRingaXeNTNK' +
  'TByVcaI1m5864yRJKxMTPmiDJlTAnOIpHJ4njJMeZVwqWbJt1fJU43UZLvvCaGtGeulZw8KBJsL46ku6PRIv0MHsybwjWibJgQmUuLCkH83E1/F1upLIzKcY' +
  'z8vAVnW9iroGynndGMjhMRZ/uRniE1bCMOwWkxTC0IClooJE6AwPZuM7ym2Me3jDpBbLNub2bFcGuNcc+D5mcWPGt44tRbIa8JtHP5e/0KWlz7RLvp6SafZN' +
  'tR90Sxn+TMbpDx/iXaL85tAferc9znVWbgftRq6UH4/3lg62vri0sbPuKDj2HTK0emsjstBHB/vrhP2EdmOna5avSeh605mPsfbBGZuQt9b3Xt+4un5964R2' +
  'GiTZtcAbNL4qK82XaEoeYbVp4b3s/bbcn8tH8jRsSXichcHGAu6XZ6750viwaaROLaGZfm+J3IRx0WUuxRLD9/1GO4o36dqwBpBnG+3A1ucN4bV7JE9/rR2M' +
  'qVJiXoKYcG7xWzvfV3c0K2L4kSSa9zmV/A35v7QrJV2XJKZ67kDE+9jlucuMuvXaUTplihvHpistoBsnEpY8jUR6t/3LR7A/TsIYxmnTWJIgPZx30poKE84q' +
  'ZkUi7CK3Fw3gvRwIAAM4tDcA04rDdiPvmrR/JOf8HYtwjwnVtfYBS8CvUh14EEPgSeSLgvBw8g4GDP6fKDrhPoWjCn2nhtjpng+tUXVkxTI7oE7FQkyj3Sws' +
  'ufKcr/k9HFWaKENXqrM4w2gfKvR5+8zk3sLJkrgnjxlOqeD6lUFwvQ+iDdZqmRSEnnhhgkT4cTD8stLSNJktTHM8Yk6Y8IKEIinsEfEG8WzadDQJIo8uv0wf' +
  'kxrwAX/xDOgXfGOXgmY4saczlgZcMpGQgeaWziQLLRmG9aVkoU0p55xRFtr2d/evr7PdKztXpxV6uUhxBzRsfmHaV5Tg+idJSIO96/NNkZfIYE4aj/PFyND2' +
  'wD+dkOsE5tnKuCersDA3qUtSu/vDeduQI9zflZzBXZi7cQQ+lryPL/cxsY/8nDyTZeD/KD3gwVTsF9Lj2NNC7bSdsUPuRltbyW193Q+x/pB/YgOyhh3c2Dry' +
  'KnJL6jY8sHRN9KMP+a27tlR9cqPyDfJbsV306IQsd9m7w+bc5v3Yw6ejfJffQupaVsLr1x12ona/4zuNh5m10YYMbSPPMv4Nhd5t7BoLg01nx8A3Bl26js7i' +
  'fn0N9YQfUrr3HNzLKLCQqHfoKELPgzpPxjVOFGx3BlF2pdKXWMvsjIPnuMGWX4C1CVIBFTyfPIzuf3AAnSXXmXFyM1GrHZ4gWC6901rc6cjAuBN13mrHnT/8' +
  'w8uHn798+JOXDx+9/PDN8bIoR2i/p53HKeLvRhQfJQ7VN2tJCk1krVzk1TSRL8ZhNveFeV8SeenHEMI9a2gezZePfsnQn8pk3cfnZED5N2GwJmvLe9SfeSO7' +
  'KAuZNrFKUVa6NKem+d1U9VeMMqISlveQ+eC4T2AOLDg4aNfbXofRUj4R1h2yAPFqlQ9ESPSjz5Rv45/VtPkUaVU44qfcS8IoB4uRxZ2PA1CBfQJC3IuwNuuY' +
  'ZVWLTLpMjWV9IIxZdJ89ByMbEb/Na/QyoTeOdzni7IXj8r5Yi9yRT2hMbkxDG9mH/Be+cXbjf3j56LcygvwzPWLcchAJB2c6HOaKIMccoDQZQ2Gr3WzjlV+N' +
  '4LCH/IluKpIoJ50f9xhSR15x9L48wM+Ir4chXyy1GlDvjG8RFiOV81FTmC8C06SL6bU5bHhhuy6c4zDtNkZ01n12MPD9VQD6bfzWYHWggkG3/WNPnIC3JSQe' +
  'cbC8J8Hwc9xTMXLqka+NO/JpqZ1ncP5fPn5cnOTkI/49poquAgWfEcJ8RC6qJ0QEZJNP8OxJWfAnHG9SKYM8tPTliUDF0ajz8vGT4gQUAec/ggIwytu+THnb' +
  'FllKOfMXycaMXXxIK+AH480JDv3Lx/+qzXh97NGVkHyuVdNFeIsTTIZufqRPcQJfPv7IAOPHsmjvczJ1k0ivkZwXfPtjcsKHe1dMdKIT9/Lxx8aQTyVKCV8z' +
  'H+OBUDKkh/MzGpIALvUMDrLPV/nHz+S+wJufqEfvjz2XMYhSj2ar/RUezQ+No/nw1y8fPgNBAsWJh4CmAJ2HL/g/H5Gs8Zx/+Q+SOv4DGz/8LXz/FXyCfz6A' +
  'X18+/OTlh3A2H77/8uFnJJm8x/h7+GUMunxonLqH9+ktGAbQ5eF79OX+y4dvv3z4Ny8fPuBzwmEf0Wx+TeMBk374Lv8H2j2mX+7TL8/4Z4YLw2k95S+LPv4A' +
  'q6ZvH/61WvK/0YjvTzj1fzWm/g5CA0CBYz4RS4F/fkpgfYsDiUM5/vEpzfMRARLfe5/+fsCXD0t++PLDn9OEjVbPab/+Qy3jZ9TwHv/y15PM3DijDz9++fA/' +
  'aYh7fOCHHGi0/zjzt/iOfiIGl2iSWAOH98cE6w841P9AU/2J49B+aBxa6AVh/kLt2Av6/oDg9xF9R2SEgT6l+X1G88HJfUwgerhKE8LXfk6vfcIkFnzCNwHm' +
  '/S58+h299Jya3Xcc1NOkcZjakJ68cXoT6JWr+7ub22xz+wqotdMqtb0gatf9L1urNYNilue/FhvoFiazgVbGXNdrKr+cAIqIqbxL4635nY5QdK8ACIBre7F+' +
  'O86D6sgJJnddxXW5g0IEQJNb653OFYJ4eN33GloITKIYsFmCyIpOmuBOPl4SoBEMa6okwGWYAENP0wDGtu/im0Sn51MfdU3xSCeohm+RVwszI8tyKb/HHe73' +
  'kAgzx+/1LE2j8De8yCv0YMyLGVh+Qp3myyLHDvyMbh3Ypol1c61zfpvfqP55C+U5Srlib4Kh6DCEo4biLfhQv/m5ULpPMhTmzowaCH/nwzz8p5FXpY8axOv4' +
  'gygcvTXYQnj5/oWt09fxRg6BcHRYHTfK6mX0K6dzt10J8FabmJScpdfNdfzGeNAucIvJ2jl0zsByB+16lF09N/vqeBbxP/APwo9usqWMJrbXCvqknGx28D5W' +
  'TGiiFkNgL2ynPfBrGBiNX1nO73rtzmwfQI5lq/JFbCjTolbYa+t7Bdhz2DbYyHavHW0BUrIv3v4FhqoD14ZHIYA97rQ+8BswJCh5IXW15wNxbkdHK4wf7ll+' +
  '8GYxn74NCj1emOENfHYIjYAZsqtXLn2P1Y4wIBNff42CxXEBIdujHWPo+UJdMRf6Pmt64SxePFxshvki22/hHT205J4P08YesGM/lJeQhjOMTwBzB+I5sE7Q' +
  '5PP9v3H32auz587BIQkjdiD2gao9NkFHPoZFef32t33Ygcz67o+9vaPNcDto/zC62V6+sr5U++5ir19t1+5sL3673vdKw4Wty5kZfAmwYysA5OjBi16jFtwp' +
  'hIBWhSW/Wq8W5TigNmMkP72B9Aqf3bh+CV6RQf/2q4WGf+ANO1FhEDVqqp92oLoBPfyHfj3abTjGpQZYI8Zr+htDwIPINTmYVNgPItUjv4QL2CMvVUU9V+eW' +
  'yuXq4tJSubTE19vv0w/lFf2nlUO/tlKbq9eX5qrLC3MH5bnqgT+/XFtYWM6cu7sqoA6n5CasGsCtls3Ji57s0PXqgyCcDWfXv31wVK/dub7z55v1re3q+rWo' +
  'vrvwF5U3bm4Pj9rh1aPy0Y3SrQO/9+O5w1v929t+c/36//PjxZ2lO2/UXivsXe2tLx9Gc3eCy7P+Hb+ekXNYv7H/+s3ty+u7l25uXYV/ruBsYtAgUDJE3y4F' +
  'AAr2RruBle9UGun7ZCcQ+vxT1N15HB/68Xpe12e5b1HoHirsIkIdbxIiAoH23o2r+zf3r357+wqT9pj73A7BTbufSkPm77llACHOjYa/jg231h1GL2TQoGbe' +
  '4tZWsq78tTDCWBYbYyGP6Jf7wsxApqSn9PS5NIAlRhU3Jz2X5pcn0gB8z3pZM0rD+eObgFC4sbd9/cr65W0FfwQ/yOUAfWIvv3oT/iDBDOEMDHusOfQGgHia' +
  'X5dfTNa0IckOBkDaGp0jYQ8FFEPx37K0ywFgTrmDYY9HMdALr+FAuTyRBFAB8KDVfJjln+9dvVIMKcyvfXCUM0lInn2DZf8qC38LJF8VbxPl7CGJmb22vre/' +
  'ffOvvnf1xvWb165f/fPtzf3ZdjHCclw0Rh7faR+w3CvipTzI2NFw0MPn389yFz9amP1BdoZlxacfFA+CwbZXb8XLyLUbMH0a3u/AyGkBF9BslQb0O3loacZZ' +
  'wHs80mKV3c3L1TT03gCuXuSLDnNZkBey1LAhOqqHIZbRxY7UVccH7Tt+Y7XdA0ivlJT+t0z/6YlB50s75cXKulRgtivbSzul1XH6U4qbT0r9lTlNJeCSGelA' +
  'B1633TlaCY9C6KwwbM9gZFvHL/AHM6HXC0G8Au6+muXra2MJw9f3LyMpy+oKXhyXM09lTUT+Rqn0NWNx5e3KcnUjGQt4vlqdK8/P2yF/epFCrD/NKgvOIEBO' +
  'xLwGLK7EsFoUw4B4HmFYmsH/FemG6yzJkd8wpx7rjnNzKQWNv3jvH//7xTtcMoz7aJVdBUG11FqYTIlxDV3JP/xoWpQH1Oay1nHf8kUvz61XN5ZWxwS2LOqj' +
  '8oSLNUWuPiIS8L5yBHHCSm43ObVZQapVdPZnnCYTdUYCyCntQ82kzD0AHz68UBusSXfAeyrA+zF18REZnd/i3gROTJHMG0Z8KsMarz/oOC4GohKUZu2SRK6Y' +
  'CZDlBEAELvGwpwq3N8TDdtrxNmnVEd6XDjbBWp4KhoSLlYb1677XQXWebQkZhw2GGNXYxyj7sGUsluUu1EEiXZPiUJGaFn8YYggI/YKxM21zYmojY7M/jst7' +
  'Mimy6ERuJW8yoWQn3mU0wkPNqfCIc1Izhp8KEYccJBxfniRnronmvLwEjaDJ5fGYHwn/goS0DP+/UFu74h8yoF8hj5NZUy4XvkvPlXuFp78BjAGZrfnG7ol7' +
  'vPs/kHsrMZwD+t/xB3W/M7sBWkATyBP3X78dezMbfr8TmH4pq5PZoDPigC/MLc4tbawmrFjxXTU89uFzOd2HysfED+S7cl0frADr7AcF2nlhBL6+vb51ebvY' +
  'bWjxx/px42SNCLzkcFixECVCECc2W+1OI9cgBhe1BsEhqE6HbBsLhuaye9v7N67dvL79Fzd2r29vrRi0RJdYQtTtcWb4qIHc8m4+B39LzC2i6gg6Iawd8MUW' +
  'MaQIiyoHMB71En7HXkBsevUce5X98cGv/r+Ep5mw410uqpFi+vLRL6WwJk44tPsbIo6fqXwTw6v+qfIfstzOvMIyLr3+Uo3wNnXzQKuzwj2z+RmOLc9wjt0j' +
  'HrLY93ogeLSibsfh9xLUOnaP82H4wu4pz5tw5X6kTa8T1L3OHleA2C3ylXKC+6nKGqVVf4DCOc4nOXkuLRN5ISEFcIQmywXJt0j0/xn3Xzom8wk1+U0CcNwV' +
  '+lBIyhljV2I59vG9zIxa0QvaKXviHKj0lFYwey4aHIHQh8hQBO56DakEiC+gzOcMTCmiPaOo/Vy8dHVz/RJIgndZ3YvqaOsA6fGuQLZGTUc1SaxzChkjFG1z' +
  'hwCi4LCo6sR8/evMelR8w68BTufZN1N+YSusN+x0SPeiXN/YPYpwfmYrIA80X/O7Ggp/YgSHWE7hjxRX/jf69FD5nBVHuydDbZ6NORu/Fuxcqkf/IqQD6dLm' +
  '6ka8dVpICz8QQrmTatej3yok0pQ9CSXJx0IQAnQbk440ol+BZD+VuEINHv+dQQI4ynK+8EwKKI+sKAeVmgZPn1oIxzD7TAftBwrsSmr4VC2Du+fN842znOUB' +
  'QcmsOB6QcY+z+NmxR8E4RerKX9zXfKx1tnsSmIhuF9krr+QAewFVo2ZRwlPh9f5rN1FLvbR75dso5Bs1NVDNE/leGM8bHFgK7UV4gSuKWUB347cVltWV3Wy+' +
  'KLhBbvZ/fWsWtLqsmkE83ZS5Wl+LPOuQrYHonxdK9AQxrJe2X7u+fpld3r2yy9avXWOvr1/f2r6ye+U1NpE5Fb1AR6At/9fvmX8HCGSDfyax4p4M/3o2K4+S' +
  'jM0wjuzfSFvEB3z3foI9RC3QKws8rV3F5bww4nz+6/dkru01BkG7IcQRW/p+QdRDoQzKSvyo8xEf41Chd+AXKM5cEoGPlSmEn9EXeACAwM4ShRRDfSID3P4z' +
  'PnQfERF4JnQKtYFxOAwPShGH4pfqh380WKUwlsQaPe6x7GwTpI+uLwwUZC6IDEsB5wP4g0BOwBHaJY6Yss9sXv2QSxJ/dzd8h139yL2fsCNgUK/7aL7YRMnP' +
  '1aHZIpc9X9oo7ZSXs1OMsKE07lGjWK2mH8nvYcQf+lHgwIvrg3iEnTkgHtf4TOdHvuoE5OyshesfS4T6hONRbN0zYq0mOBIc9QxOaZ4SK36KtzF429ukVN/X' +
  'hLDF4uI38ilAa7RDXDpoFFEbRbXDdh9UKMcOORumgSfJ0bi4+DyOmM1Rm/dmNelCrZkbMF8oKvAsz71De3tKYHim67s8uJPDRhEncYyfygixGGhcXL4HU1Xn' +
  'Gu1MR3tAftbhIIojLQAm3J5CygqQYQELKArTlnxnFy1pghG4firCm3n2V3/FSqtGhyIAgvcZOjoznhV5c7MjpSXJD8ISKKx/KIMOgj7s21EuWyhEzQKRWZhP' +
  'dobWAzpX/w63GJ68Oz4x6FEsyOg0gSJ3uQNDB/kqxxziNi6zd07xMG5mn9Vs3g/yXHz7nCT9t5TSIATAPyjR0LDfn9M32DwVQW/7Nnrl7HMgkSFuksvSjPmt' +
  'SA1Yv7EsBVT9BcwTw7Dh0e8QmEy4cR31HF47p6W3A+5weR2fo/uD6sygK+0ufwa9x+415QO6sbe1f/P6+j7a/QHhL66BVjUI/Z1O4EU59UpxGDYiKj0PGFeu' +
  'zOfFv6LnTkfm5kIv3//Bqj63Par96Ddk7Ux9mqRMi2BbXvjuIivNqPjbnXbP62jPET5tH/jCsB/00EyTWPO1gX+wSePW0WCuq51obN+N/C7mFvsHN+uiVZaW' +
  'kt3Y2s8a096icoDX/QMfvprAFZnq8JvxmKfKbuCVZJseLEEDfdTcHPiNUDZHBD8mB/aMdGDfNdWprt/FKx856s6A8MuUN1vhseh5N+SRwKAVep3Qp865lemp' +
  'VNJ/o7D+ni4CpWoL95VVjejzU0mMnzjSI+j8CUVLPLIdWnnp5f0zxDH0hQCWjfKBiOZ+WH8dDRHwUkjvCBkf+RIBEoT5bBZE+FCT2r//9QtrmewPZpuARvhO' +
  '7jj79exKljKesjPZC/i5E+HHNfzYpI8Z/PijYYBfMtkMfDlfXV7N3v1+/Qd5NZ2DbgSohbPp0Wy00yGRae+oWws6hFAvH/97Nk82CnWaekSu88ACdtDrkquo' +
  'rlteH6MRLnLaQ70fCzattIzXqc2O7zfQc+F8WNQjVa7WaVYN3qXNn5kiAKD5HO4HXognM9cNAW5dRNRqpVQSExEsDx7+GZA5bIqyGLAy/w5ezxgRhYS3mviQ' +
  'omAutcOo6DUwfxx6x9bALvbbXR8OdY5TGb3lALD9ti8b4wRwvmqCfnSJXGtigsasyJ8G0+LON0pEzZpONMcsoWvF8YEWDPywtdX2msjvBdTxMj98IkwjN2/C' +
  'XKPtwcABR4ncrXbDj+fJJ3lOsncxS8AY6TBUzsUOjip9fRFe1dTmwirLBngrRXTEipX5MLuqGsnH0KKUdYA27s7hOpxhlfkSLkMMH6+Q5vUGrq0RNHFSmPE6' +
  'kF2ntVtlKb8oYncXAw5muUkvzkB6xuPoP9f8Tc81qVVYO3U3ck5qaQ9mLeMel65fKHKW5/V2Hin7jUxHkTqtSI9wmOGfyXwETVTkKudPpfX1iUwS+Fx2LKbB' +
  'kxgeWERSq2ytVO6nMhdB8/I/flO5Ud5S2WT3VcIL0woSPYqF+jSIJZXX9G1KItAkePsK0Tmg3ptBt48Bc3uIcoDOMdZdlHiXVIex+wAwFKN5c9nvUxDYDxgf' +
  'gx3KuaGds0HAQ9KAbnuytTdBEHGqg2OOUTX9FGF8zpTnqFoqcWlV2UcN/e+JZmHWjYa2dewP8f0vscXQSAyUsSpJRF8dj1QKNVRWTBwTgjYcRA2+oYY5Tsq4' +
  'CHc0UL+GNQuPGV3ItsKyX7zz7/Y6Ygeq7YZlwsQpE/6kPYaOMhdVHtNMn/GXEylI4vjYenMsl8j0UKkoP1IZYFkRLBHrWXcEH2sWMOAAq6JKhgEf89gguekU' +
  'vUlIchdYSugL4PAum1zMxmMCgCoI5FTaBH5Haor/JnvGyIksp8ZAJ2cYRd6jdO+FR716rJg2vTDHr/CbAZHiCA9KXjun7cZ+cMtHbNc1gm8y79BrG1oCScG8' +
  'MSC5NPETEn/xzv8Gugmw/DiVbsZmDGrxJkdT2h7HPgplK934Pwn14vjJV1mPOlJGAv1svYbKEy9GhIX9bCXtm+QRtFoZixaCDRx65NnY+zddVEBQrKhT9LCz' +
  'nEMIIK6KAlPcOUrnIFmsGuolFmy+KHblwIceciI8aUbplPyGUjhj167u7WdnxNMW2d7CFZhIVkgzhX2AQxYaooQzCwjV7q1i2UNYwcVhdFBYAtyXr6PjdMWO' +
  'mLpaw4DFIuanNntwuCV+SWS6q1ANKf3x3XxedocveJ0VATKEDH8Cyx/2Gv5Bu+c3uPaaX7X111jNRrjnTSmDP1sVsEKWAQsObq1w3WZG0R9FP1wOiPsOSilx' +
  'VBDSj14+/lvis7+J87xVFqJSfdCvkMv5KGv7RYwm5LoiTYKE+2w+i8IkU9LU6DUJfKMQLI4DgA8koObyRQKRwLksJyCIQujhU2qm5J7iIe0nKRg56NTFEIlR' +
  'Y2sJeDzn7/3zf794J2Eb5wfYEb4gPT9PVERCiiGFYQTWrMUWYp/x25yqqOxTnicr5JlnlqtLXnzjtNhxmjAaQ/hyXuiBn4zy8klqc2UPxzyL5V7f37/GcPtx' +
  'g3h9E9puPXVWOuJ4qIMJzEkAiZxRDxDHIIDLXg895Dxwg6oW0OMv3n8Htww/ahEnNqOTiCjAgtu+eu7uhI6ncpFd397Zvn59/RK7to4eKPh7b/s6aAh+jX0T' +
  'qwFjWAaaIqi08k3AO7SaTxTlrdgYIet1/+AavhwKA2tMHvkBGQ461xDlYaVAGffgKNVb4gU06GBHxZCe0nGUzJYTXLTJYAfI6PCSwwNu4JHnhzejFVCX2tGy' +
  'paDYzGc0z2kuvhs9NHpafj/+sGhAyZiBIUNYvcdTp8cgeNvzv6umGr+Yt8zTbZTq1a9Fipe4epDL3ozNu7RW9grwzEKZlL0Us5fWTTisceaRKwGT0DQ/fh25' +
  'MPDtNtLeagP+lIXqif8RFPiOxe3JftUfDugXmITX0Sb8inuWAH8NiOjW0RYG2B/XG/H7DIv/OwXKGigN9ZYiGp9IwzJJ8a/Oimnzv2GO4r6QEDiuv8Lkbl28' +
  'MGw31m5e6EtgrNGpHcipwq+oyN6XYtHvJCezTGYzatIkpWJ9U7Xv0FneNELCkxiDX9F+Alg4QWa972yzKlf6xwe/+QX7JixNX5RQaEkZfy8ZXSDWlJH2+Cec' +
  '3GdssV3WKaAweaPcg0YQ+u2GcTTEmdAe8InpYncf7YzpCCpMif12I6/W2fNuX+TZPmxWptvwyCxbav01GTKe2+UWXihLgoxr1Z1z2oJgJGNB8F2fO3y1536F' +
  '3hCzxt8TcpWlUuO5ImqbBZ5Ih+7uOVhjHcTE7nVxsuwQnieke1EwqMdvQ0dxacaOXbN1E6PP3YMrvt/wG7o/XMM12LZXNHVENwxgU+W3KIoT09g4wrUlTe7y' +
  'RXbXwUEGSsBCvSlrTBDgcazOI6bOSFRQQ+SVzkinrRjcwikoO2ku+8cHf/cWk2FJHyssuM/NW8kQp58rH5Xht+Uq/yuofoppx8pBo4YQ4CUYQwpwsSoZozgy' +
  'GwMpmy8GGFqWpeBX7NIFSiQVYfE2ZhquJj1LSQziWELgA/mq3SEvlS/edbhBJhU2KkXK+5lSeODJo2iNwNTRyKtxFENlHqu8ggbSBr1PsytHQbPZAZjwjGF0' +
  'c3o1EQ0kGq+a7w/7U7yPjcX7VHxQTcBW8u1R0W3BLQoYfsQNSlY/NJGR/UCL9H7IECHUlDQTFmxWDFlh5eHhs2Rjj20L0sSud6qMgGhkj4+wy9zOZTTxqz0X' +
  '/N21irvSXGnsOQoK+nceYpsIybOCCfX46icFpZjExrpZM+rgKUu6tJK39ZBBGEMhC4bC8w0mYxIeaAFV9ww8Rk/BNeH3u7ErCCUZyFVwP5CS/5frFW/z+Gno' +
  'clZG+z8XYRG5RLUdwWY/1QsL5VeYhp4zTMOxGTKnUto+V6m+n1UPMKNJR2v96xBDBtCCdsiz8dCGBg/oXa8TibbNICoMgsPsD4iUpmZFaUh2NnlRqpcfDf3B' +
  'EXc/B4P1TieXLarlzbDzBlTOG2A5H4MhnzZ7nxw3Y2YDBDFxyMiUGvSjUG28uErndFjs8M2qHMbPTJPapMiMAXEZI6NASsu/V8bczBgDso3snLHi8gFU9A/Z' +
  'ls7SRitIE3ZeJHqVZ/FnbGqXn03xid83gyEfqLDinyn/jGG8/+LNR1lLB7+pb/put9/hG28iRkojAmDsVcxJZkM6YSpVZ5YhOs3krGxJhgPUYUIauSc8WGf/' +
  'NWwVtXtDn1nhAhqSjUFwjqy25+wcc+62hmtc+6b4inwKRxR+ZF6lT2Nm4gndBxfztNitL37Ha+jy8vVii2uszlayC8JrmJeOgiaP1X4RYtOrPO3BHZQxSycy' +
  'jnhX1P6ebu4UHkFpiiI7lBG4rddW5llbquxajiK/v0XB0EXQp4q1RpyLYec7674kYbsXljWVeB2H/34mVxHb8d5Wbi6zqOSTOIVMFs97HmdA4VySszS+uOMi' +
  'Y0/pM9trpbxnIjRf60Ckcahj2sOKyJgKdEMsMTfwDvkpRZVR08/gubBMFeFBN4chH5eCQ3+wKVI1JEo2KORPvJXMhJd92C8jiuGrgGG3iyCFh2+0o1Yu+y1U' +
  'E+B5Pk+TuV0MO21QCUozrIDNZTw6GmFUN7dj49C3QKuWZhPxfr/TjuiH75d+QCnH9DiOtflfXuHHpcLyzSLF2whLnCB92vAU/851A8nFnomLcXINvwaKZt3P' +
  'qyyJlKCkj4Wxht4uEO6SLBQ3fxckYzILZplmahWeQUIqI4a7BivnxsWcS9yV93CLLtNEXgrC0qyIIBB4jQaF+F2ihB6g3FmqGg5iUexeF30d+F50tZeT887r' +
  'PaNHGp9ilTEYADom3U6glGCYhqNBPIycPn1B7inGcNOLvE7QxOtuUrxZFe7bvqtS4s4l1JzkMnnZcQxkJANBzlfL9eF8+th4i1fR0A8BnhaCOO+5ICkIDEEL' +
  'jlsOEc7OUxi36Rt9yfC6ZF9YpkdvCd+1PZ79X99XqH1cnamU7v7ZLK8MMFR7ZFH0rJzQCqsWKiVGrrgZkwVCnww6ZTdZEaV3mzbHhFslRD8x6KNtreGk9YFM' +
  'g34rn2W0BliMDNRGY1c0gJXTQzNRPnF7U59+lx9lSXgCUJO1e8ViMWv6M7mxgue4QbPdHlKibYxsXO81pNiXG6KxgqhTgsbNsL5lyhoM8oYtp87jPOF5kT4q' +
  'dVI2QB0SJAL8EdZX7wwbfpjLHmJGqbb/+J7VpN0DnGg3CnHtn5HNOliARGsc4nEFgeOLf/pbJvdexgmREMTk6DEzI0fNiirPJv+zRqRLCHqgPh1gGkRWjSJC' +
  'OC0Wy81OpKUKq51RPHWC8aIgKHS93hHeVzEEJA/1IWM5Y5Qa4DBsxYWiRTy2du/Zb2Oj6dtjujVq6roWQ/NEJGWUuWZz9BXy4yFeFXlBHV/usSCXSeMHf24d' +
  'IhFdO8EpojIYPdSEtRPEdntCObgrksEskW52BO+zCcUDPXcqTozlCUw8IYvTkgeOKLd/VoVyHaLS0wSbVAR3F5lYaPBKZKFaTK9+bAUbVaq7xTZTGGWtMxxY' +
  'fFLRAbx/w8kAJGc0fFu8Ofo/6AMKNhYHNeWqvPoZ/SH4zqoewUBUFVbr4FKr2g/Dvv6Di3WSZe+sWKebIf6ZYy4ahBJ8Ehqm88m60a7Oc6KSzUApIvwwWpP3' +
  'NSG1OPgvtP1T8994sL4UjC+whbS+r8WUnLvuPoqJGZ6ex0+ZfPBpXDlbVudQ5O0Pei6KuL9bmwhhaX2COcQJ7yq+6rkRQKj6PVNJYBMLDPG7xyw5QLglCQWS' +
  'vkl6vGoLDLxcEe7aSYUGMj4gjqPNjwU9BBa5PERKDTFIKsWDCcbO6lvCxnBq8cPiqJTcARyA0jkLnFwIU6L5H7JZGY9jMPe4aD6n2sbcHbXTf6PS5pVt63NO' +
  '1UWNlLgEfyqTvWdkr1NhCoef/EJt7Yv3PpBMTZQ9MQzojhhqfCuuFKEt8pdKShI9PbJsBTKNX2NSJAk4gDlW0Dn0vVu6TCiEHO1k8SICT9UZk5e5popu1MG6' +
  'kruMbfrKRZFBgLUG9dPry7lawsgUmemXrr62e4W9sbv12vY+y9Xwhi84gUGvczRhNJCwdSXtgT+VWr6WqSkTA2RVPfzhkxUWyZe5C6L4w5Bj8XOzUoi8C/0z' +
  'aVl8Rgmfr7K/DJQBkZcURLCT+zn/l0xmw/N8hadqDh/La35+p/Kknms2rBzG412TVrMhz8k7bjdmMI49jG4ixs8o3Aci1gqi4OZw0OF+mJt4UfwMa3lh6y52' +
  'gKEHGMX2l1Fion9JrdR5eE85l+U51gpGyUKEPPtfpOv/LglgLQhOWL6EC84FKTSAmkEAuajJHfpaFjwFIaPHn38s4qR1IdBicJxjxUwFiLuijfY2kmM/n5Bu' +
  'j60Y1ru8StjP0DgUQ0dFIN4zioDh9GJklDnEmiVa5DQbFEm7uUJzI7wQZVCE6vSekgC4yfsfVf0ysn8T2X6oNnGkzfxjWeMnTmVR9w3dE/URZKBp85oI372o' +
  'PCwi5veWfxTKHXP4tm7FAWW4ld/PthvZmWyMxfAFE6LkZyVmzmQVTsNnhdTwGWGb/YEyNsIAa2hoVORUzfX7t36AcgpNDT7rQnhKdEfyeFCIhwhdXtHAoId1' +
  'vMLjOtyiFtJ0bTdHWowFUR8I9xLKB8PerV5wCPKsNMip9M9jRpLBCoPmlP+puB8+UvaCu/K9OLlzUGzLzxeFHBfnppuJrqFMdI2anDre1Aqk6NVP8jN2SPgx' +
  'Fg0B2hGuYMk4vwjLyGGgc7UEBGkBcxNmpJFhRWwSQNXlNprUNqQAES8/JWb8FHskTvx0poa84JCCQWqU6F1X8LOTIz1XIUFc9OeBBBtBtONFLVWy7QNqpTT8' +
  'J7GHJc4HMnLhEB4Z6AWt/V4bDR9kospYDjSiLIqEIId2347zS11HMWvPirJENLMVngg3PotN1OFlsxQV6ZDpRqaEqDpOTyn32VGDSSu2ZBs3RJC5s2ALAGy7' +
  'B+fFNGEEUeyCMUoDCe+Lox6Qyo7DUFJSYpvoEI0sJbZDfkMzwA2H+/rX2StG8VlZdRZ+zEtsx5elrzFZ7Qi7AfXomyrs9NCvCa2EXjSjcLL6T6kSYw0lRonF' +
  'Qmb8ljaYFvPpEvBJqND3jw5SMmnKWNh5fWZJqwjVyUd7kMyJdhhDEnSBiqKaVZ708ySqLsdoTesixkR17+IyisYFta7a0nqFSU4xpLlIs/xEzQKgwOCII8eI' +
  'RQrLjzL8OEoJWaYTs+szV/e/gyUHjpz6/khGrFiwPKcrRpUsV3DlCTjkOO54Gv4jorw51toIppiOMPROLROcQp1D44bYneu48zEHRHW8gDZmR1yntYArfgTL' +
  'vPV/qHv35siO607w//4Ut0FLVSVWFarwanRVPwygARLrfk0DLY4W6um5QF0A110v1gNoiO4IWTsSrdDIXJui5JXs6KXN11AUxeFGWNTGhBjhT+LQFxh9hM3z' +
  'yMyTefNWFdDU2Ouw2Kh78+Y7T57n71CozAWvxj/6GJ7x8Qk4asxCKPDw5HhyhMkIZiIpFjiXI9F2B5AYsHgk+fDDXCkiWfe73TuCDILnPfTEzkkuXbJ2ebw6' +
  'DveJNeVrfMhGoYQHolZyOUQCXEAm8QkRrSwD5x2fe2PWPJsQnEECTHUR1dyzKhFcTzfmSHTc/IzKgxdHhhQC1twE4Er3YxO/8I6DdWgCwia75ll7nONTkkCe' +
  '7YNEz8g9NSHCcd5zqGNZhY6aZUI05oQfp0/oEvirxKUmeI0xlC3TU6hLwttzbfisRKWm1hWOixYx0ZMioq39IR60RC3wU9cCf5ewwNS+CPc12HROZ2ZxKfT5' +
  'Pa4GESMNkAcRlwyTI5ErHZ4NEoIkL8aa5fGt0zAtBT93nu1v3Bt5txzFadeZEIhTEp508L5ExSYRbaR+GbpSEvGuOY7B5AsJDHVxcpGcDRKie3zKSMJ+dunS' +
  'jJRtsYponev37u3ORshMh7MTc+veHWbe0fWzFbgn8r2GHdrI8UsOKfqFFxP7FVLDsvWyc4Rjks3eN76A1meYY/kDdDCA1hiklpI/9sNL2R0W/Sk0RlOlL8yS' +
  'EIXlwYapq8wNk/6+OxEf6hBiGHaDslG1eekYmTSQ9vgznejgS5Fl1loF2RZI6jD7HSdU+c94F/9nn/sw+oQHu7fWLfiCwXb9HMu/6wRsI8Y4Xe349qcmYNnB' +
  '73iPnhlU5MgMsWLQQ76gAAXyKMdt5uP7ZDPhWH88H/gnH+kmKhoGUUm5gJrHItpbEs7k7/DHL0g7WuJ7ltJBVbOWwSKfp7HnkDcWobAMqjfWkoQ2JBZ9+cDx' +
  '0Xbd/HWYVYl21bxNkUN623/WwJj095dCZWQYC22Cgsc/Z7fJf/3w41yQju/r8EPjbfO7stUjvWW2AgVd/lIrk58H9DRv4T78kVGA+wLgweGREQHvD3qdFNJG' +
  'wEWzp0EkOYyNhu0HqVVHx0kX4NxuRByVxkATGmcCQsC53iJCZ9zIOjaq50VwviyVoyWA4CCd8iMhZKpelhz0Q/WgaRcwDEXEC4V64xE1iEvCacCGk2ZLhwR8' +
  '8GUhR5eJUbXP341sOibNPzZcWHDN3noUAfeMJeG8tj8Tsbdv+2klfm50alGxDynwMIPc41bSJVRBJxvKz/HHxwZTp2QWPXemJLVzOieikUjlRzs7MMiPDcf+' +
  'g+m+ZjQSB6IDLalZiA5WyXCsgqYlaXeozq2xsiG+4tmlPBAAA0JXLBi1iKkL9COlZg5U7IspSRw1ibCWXMygMKtRwRoWBph6Dsusx4NiWNOvgUV+9X9Ow/qX' +
  'sPyfC/WbjD2ez4JpQAUVHT6L4TcEq/WKEyDnH0mTBuJHJA+6m07fthHfubPiaAl3Sy+I8GM88wxpEgjHyiQcMLcUA0GYPTaodtDtBDggcpNpYbTn5PikgJeI' +
  'G5wUNbKxTzOGPNGSAUmDikreNhEz+WJWH3fzGaB0Atgw2OgW+ZxeTAA7p//LEmCe8TC6mWdNskyXCxDEWj5NfdilAwlQUhInOIpsT6QHpH2O18F/+38Zg8fd' +
  '/Rbs5edWh1HUxuNPDcqOPDAf/rcKMeK4ikTZXRCfV++sbRhh4WelMMP+oRm4IejGEm5CWJCMtNL4SAby6bfHKRogWlVF+77JA1H7ONqDkWK4inyjqPUj3KT0' +
  '3o78+1qh81Eesv8sgDuPCrpzOetu7ga6DGZT7OItg+N8FoK5ntwiCxnnA6aaAqknKA/S03IkEjN9zKgcU2I6zcUvPK+fSURq0vlxCs/79x+vP9y+fQvk6pOF' +
  '2sJKpb5QqdUro6Mrhab2mngHO/8FI2do3KX/AwUPmuNPdSbI4Po6oc55O9MFl0yVvGj5lP1x2gZR2nQ3Sy90hFJWbAHu/LkECnXRxTR//g/hfJ6/oJCOSAtH' +
  'xvHmZ3pSLKKok8QzKmKvMazcCmhvYb8+K7mwnoRQy+Y+mUITQztNUH/gA9YimWD9kg3duloT9s6JQdoFoAGgoU+sAigIwVugIaFnp9k5L0cZrF0kFP/yGyyY' +
  'edcgS6zBCcgqUYgFLAsPpeSkJKB91U+k2ycO4S5QAtxI4xzgrs9tY9xV4mSrnbQGCSjsQU+RaZAzdcI8mxbVTTbsdRl0lHqDKEZF62RqXARL1K8+iUGRbUkr' +
  '3j1HLCumWitiDuKKvbsFewv/AnOrGjxM1SGyvC3eUj/5L5N5dykNfCIBcuiUfglXlxUUnHvWVUyh8hUlEy8v79vWLGP0Bn/vOPSWcljxgyy+SlgwdS+xAwh7' +
  'PNC4KTLG4MSTK08CF8BkqanY7w1HFFqEEZBow/KkmcQoHMwxSLuUMsmy7BwQgEhJHlSM4zuFKuksuszYACFxsHQ37guUwsPQ/Ah4Qiiu58e6WOFLNQD6q2rs' +
  '5uAAgU/Qo+wuACvam5JrpJYBSW1byUT3aTMWx+BNWZTjQz7SkC0ZsGquK9MhbJPR/JC37iQDyLxgG/fD7eH/Zgi5n3DDqxPzM5ueeSKvjTeAibjiq4Ncpp9n' +
  'xakAqx5IkfqWzoD2Y41R5JsvpfO48KdyMg06Wl9mGynG9nsaemSaDJHlqLOcRb7R0Wedn+Wv6X7c7c60ppMwEpyVnXEDqGLUdoUyXE/EXnC6rz57gDdCSVRC' +
  'dwQoyZzb0/0gf25kBhBCghROeTmIXVxG0fmTdAjr0I3bZ6P0YJibBaeFwwI13S1Ud2JM1UHcTuAnsxWFpFvZWCt4a6xJkGljHtvsMT2iqgHjSlMncGssAr3L' +
  'SyYDPYwPngBVWAPApnR0ZoZEbYIyb8fL0iFHTSC7l3gxKQqToqekZY7TUgisMkPGkA5BB1Ao2IdGtnoDolr1Ze64rnp0VElbmfW1tWpN0TbC76o6LFe2ChP9' +
  'sN+XoAC2YvTBhd03OHAqxOcPB0gtA2XtPCDN0rRgIr6fBOzzicZbWkEN1OVmVPQQBJmKWHPotbR1o8SWBEdpo1GRrHHBZj02lMlN6OTuVuC/Xu9fAFKUk6wn' +
  'Sf8+Xqyv9x0AQv3Theo0hTQooYwZ4lPPNcJFOExQEZvJUgNl0HGXC5ek6sL7aJj3UTkq1KW2RmjPLZtq016A+ZZREu+oA9jWHQ1iBCwz/r2lOYEjqfYZnarK' +
  'ftyOFQ+R2fCUVkWcJoJgXKfilDLFbs34UPEBKZA1sJg7oEEjE4Qt0Vnk84xl3JwbU612MdLWQasJvqQDtopBd0zTCNAs1bzd15qAcQWNyG653iBVjJ96b570' +
  '49GxrgZBdy1zphn1cf9ufJIe6bx09jFMX3rwKkokg6EhbNn77xy3X/7dJ/GWUMD3ATrYracxCdTDCM8isd072lrK8YzvadWthWR7W7i+I6DFVqIYgEECvBcm' +
  'oyO19YZagfXxaJSTv09mwrtc5JsRUk9tgZV5Z7wPsuA+xAaXLNpkthJxpnDN7/bUKiRaSCRkeJ54hHzXqbLE2oWhOvC6Ah+RO8koDuN0rNbk4cjg3N40bFIO' +
  'EqpQUGV7YQOFRYIvddl1W8WnUOJpNaXck3mVk39Nv5SlK/0qEZVydMVMjkHWvWmBWP+CYFj/goVRczuwLf4Lo+vOQK9y4qrngWwR1nQcVvuLnOs583c3Ppk0' +
  'c7nKcY4YRdHqjYiG2EDZHkZX6StaXihryTv7giZDPac/+HEgEJIZ3x4EQxfgH13DaTo8Bku+eqz/1K9GvT7kEuj1K5DILEXwjInVy7KF0KfS6mRYRpw/QH6M' +
  '+3vMIGbn9hGQ6ty3slbhQ6ILdok6Jru9TEqIbJEiVSt19SETwjPQhNWCKfncgGEQ9BNys9WKmAKC0vO3WWKcIzfiwXciSGaLJsX+GC90gTIXYI7D6OvTVAjd' +
  'HuD12PAgR//Qh3gvMkyCqg7bUpsQvnEw/pDZ/7MEbxIMJcMHj/m2kyXblJoMXXu2u6NiMKefro54rVoBEqk4HUuHAJwPudtUTypYKYSg1Vchpqkm4N+hXEmP' +
  'o4r1bmBsbyDrenUnGZwkg28iwEHaVVIfaEOL9VIITj6IEh+Gjh+bQEoxsxgVFyopGctxVXFNR2M1NY9JfaQHoh9z1kQ+W35xXZX+Kh3eV2NKx4hMr3497uuf' +
  'nrlYHMNxVZG13unw8ekgHSWPR73H/Q5L5r0e4GoUbK+o5P07WH32M3kvhFVWVaqpyBWyR0lROIHzggYD5PSuKRtg7d5pyQZxeFk3Z3QEXKpGd9e+uf3K2u72' +
  'vbvnRTj2uTsRqCTJWqTJlr1uJqGeIjW2vuN9zPIZyL/HOMc6bHFSlao3FbVOHVFtF6rtTq+W2QqgV+A6qgkw8Qqoh4f/+okEdSXNDIx6uJuij3twXvFKuj6H' +
  'ugW6gxSHPfdIOwEj5Lr6z+RmcZvzDQY72rmfS8x1al1lzjfy7taf3MNngGpdYOyMvBbdW1t//xo/1W1q8OQDSHqkLrlaOapZHJtzriuGG93A0I5pPrziXsX4' +
  'EDXvkK0YV5WWP3RJi888xNyQVKMxvw96/bOKldumBVpI1ozb6w3UaqdKEAQPciQ7u5CKJ1cc9KgLJe0E6J6DA3X/Ftj3jzHif//3348Mzj46jqsOp0nrsogS' +
  '0/6pAJ4aA9Qgh7mcZywTEEvfyPgyQfphtcHgdc5HTfKJ06H/qnC4YDkqPN5Xl8eTgusNKWbghSJp5PRALyrD+CRpVSg51nDqDMEnO/DFHfoApQ4z3e3eMDln' +
  'hTTlAFfkfNaBeie4l1OD8M3MLUFh2fVpmNYvCYISVQHJnlo43/FN2JfSpUZJlWgP8FlrI3VH7o/VZVtAeqpaUiS9VJod9X+5Gt1/cO/Ww43dndnuRc+yGVbf' +
  'irCpgOlKsw2UnPkxGAqG2VwJgdTN1qLFfi1ZfsB0TOdmxgp2vvlKcZh+Jymr7rR7zMfBA6gU/oHM2StNeovIQW32JHmpXlu/ulovCBDVwrXhyVEEPs/rvafX' +
  '52pRLVpYUv8/p05oa3RM9xnWCrdZdJykR8cj/yluzutzqpeKXsUAS5QedRudtKUoarOjFhjifJLDUWOp/7QJForK8FixQ08atebcjWugkVKsb7tN1VJ3sd7W' +
  '9bk7CwvVheWovnBQq9SrS4uV6upqZaG6ckX9p361slhdXKourahXi1erC+rZVVWgrh5frQ/Vr+UF9WbhCv6GFweV6goWrqv/qEemDvxriBVDA+rRYgSPDqDR' +
  'CrSwgFUsQFULqqYhVLwSYRPV1QgaOMCKqWsLEde/EEH1w+rq1Qgqj/STA6g0gm6rSuvq8VWuZQhVRlg5/IROw3dQNdaJ3cIq8C9VfGUVJiUywzjAyVhaxkoX' +
  'Ij32Ic4E1K5n6AAngnql5sHUjjPynU6lXq9eqSt2c+H2iupcfUH1uK2mA+ZuaQFGskL/WaquVparC4uqf0vY05XKimp4pXrlynfm5m9cm1db7IabDyJVJwmi' +
  'K3BDF4fCk2BowtAKIjAKypPQtz7odb+ToN3z/R8qwrKTttW+o99/pX6/0mu36NebrB/QNYCyFf7eU8JKcpK0wZ6CeoAiPyAGaNSjxBd/eP6T99FX7A/Pf/CO' +
  'Azyszkw/VvJuOmozw6ctNqJmPHBKMuBQKCIr5qhkDoW6oCtwoBrV1eWko44FVKv6rL5V86ea8ybQmH6Ismy3ynge5UTyi+B8DlORo8iU1F41Q1a7FXqKTTkg' +
  '2FINuhyiRERx1I390tby1c3auoQwGCJWsEv99lQDj5p5K64RU6omI/3NSc1CSkx/OzlTBQIdrAi9tBhJ206C02A/tRRLpR+J3ukVp6SNL6s5A8X95D7Xl0J9' +
  'LVlXI/8+8rS5njZlsskxx9NCX1esyR2GHVOEOlZ9uccgOXhj6Vv/4Bh8rIQaF31Y4KFO/4Po3wQhng5fVZdBQiiZaGJ1NL798fA4kyw0VceY6nuSnIF+7MRK' +
  'zk4PqxBpPbBWSq2aHyVHvUGaDN3nZjpFDeXIgHGDkOPKgIoewBxUq1XxxaPqEBK1FuNytI+MTXFfPWm3SJODJqWoovhm/6FwfDP6I69fqr2yq+uUfSKJhUHF' +
  'm7PpCZ1t5CgLBQo5NeJFiLbSEx0jCja1ygGqHCP8uwVxToNIyUhLhqwdDQDtuNced7oNpJELipIhKADuU/b6wn6QclEfI6FjLBHNU03fKGSVjOSszoPZUHJV' +
  'kSuUZ/k4Ht5KhwesVeMCwDzjo/sDtQKwL1Hjt6U6NioGy4D+riaw9NU7VZ2s/KY2LuZ833CI7iA5suZI/YV6OG7HA+oU2yKNCgMe8mKIZi8xriNdQ7w+WLbS' +
  '7Z3S1YGdtZdHoKjamFQUuiWumUtkQ5xYu/eJhqlXO3E3PjJ4MK7keGAOJM49D5+fngWfAbUoqFNXcBEzY/QpXVOC7xmEl8C/wXYAfjHYfkPjHyDRG4Y/ljQA' +
  '1l21Kk1T0GFjn/J7LmPDECJYiTlHJTE/NLl8avo9SiXfiPfVsVUCUBNMJauKLUD+AP7Yjw+eHA0ArLsxONqPi8tXy/XFWnlhaaVcvVrC162BIhmKjVYHtAEo' +
  'x0XFV5SayE03Xjo8PJQ8xsrCQDEZ+OAUOfrGlVqt2VfimzqiwJBE2CgKfpWBOrjjYWNFPVHcug+3ATprc/65ta2NW4tLtzTnP8AGFunz+fSGPPc8Md5eeiZ5' +
  'LUGDNK2CiPy5SN1bIFxen8sY/75dgDb0olAqu28XSnO8uV8O15p2jiDpDO1wWipTXL2LhoMDl9vTDYyOx539rvYS1Lb7kzSuYlD8sTppCfjdduYXa7Wn9eUa' +
  '8YRz6hIb5dQIrKV1/i8IvvFpBQWzRr1W+1oTfpJIRr97uK3VmowaqPJJu805TXmvz7Xj75zZOSi6hGzWLUmr6e3Jlza3ltT/XWi3qY0RXcnZbTtxO9Ebg9gk' +
  'syJ4QQSXsXvYUxvteMl/gZM6d2PyfD/UKDrUyPGSnS9dWLPLOGnQAZ4zOeJVGDHNxkk8KFYqHTWHisHmI7HfG416HRxkT/Euh+3eaeMYOaQm3q3mIXAA/WE6' +
  'bJ4ep6OkombiIGmoDg7ivpqe/bMoNBrqoBFCiDt0Hcb8sSh2ZFFevN5ki2lG8X0/GZ0mSddsSxT4Ua07bGABxdLAaae6XhYXmW3CqTw7hVcWcqbQJ4ULy8tl' +
  '/b9qbbnkkLGVWckYOOz0gdlStEXj2RacVfe4u8BAnJ9FnXkFKiQk4Gv76CpiCRciBFWH6mgp8tWPjccNpYUE55IcUlYuZA/wNG6G+90IFcwyITjAMrWu85cG' +
  'iJMF/ihwgh6mtc2Ag4wv/WqSIgiav7hXrpavqGtu4Wq5qiQ9XspGXa2sWg81G36hJXPjrS2vL21teIt/VbWmt8cVV+y+EiRS+Psw7qTts0baPVYS3ah5MB4o' +
  '5r/R76XADIc2U789HvIecvErwFnk2jxtgxyKphlfyfR6EkLfiC1M5H1Z1jxG+5csxKkSzKMs9puanQ1CxBHfGWOUFRUMEypog/q2oguRKJC9qIkarbVazo1d' +
  'mrsRqqgCwnLlIB0cAOXOzPNBuzduVcZ9uOFsNgyeSHUBZKnKVX+RV9Uiu0R5iW4e1c3oW73xINrBeB28Cq71Q4Qqh05BoJK5nKuLy14z9Rq28xA7H51BS630' +
  'KB3FbeNl9fW4029GStbrRp1eVwnBEHyjboazaKjuxcvX5vsuX4/U3Rwy/yjVV8r11eVyHc/SsjknpBLOOVnym8VSM3PD6bO0rD7DAbnHbaEWJrbifKiNEPFO' +
  '0KKKIKMNIUlc1tuesylw5AttUUdu1VsYSNREERZXagYJ9m7PiK0RZsyp6mPqJIkO98Z0uxP3ixnxtVT9c0VHikQ4ueOhwy/VGeKkw1EkfCQtemhtgUYIBTcU' +
  'N5kYYFCiDNI266I+xts7Imv0HDr0q9M7gqu9PXdjTR0GTX6uzbfTGxPlu387aQ1lNK2gsi4aLIORrg6H/3J4/HLgrpgCCWiAEfekF63+K/CsGMcowrNxNgI0' +
  '3NQvApZx3QlhWlM9BOCqdKrdkOS+9TPeJmfqy5BJTTVRKJVVhWxWs5pG/3tVErjChOIvaUUnmfUDnQeF+g2IzpzisEFxnNwO/zHJS8K7DbGndEGBqgB2kdBe' +
  'NjzXUhim8U/Regb4GKspBTSBWX+BbEq/1GamyWT1o4OYUuISgdULDyZl8ksyGY9eh9gQbTDlpDcyw5CTuA9bfd2o1s+t/Mz/wJnFYp/5QdDf0J9ep0xyjNcp' +
  '0FR9oX7hpQpTit+JBxO+LgW7+uwcBuKVavTa9s6rt7d3di9kICbG3DjD9F0vZyCu2n3GiYsxD9Xw94zhQz+1Y7T1weUmqjJFeepT1Lyr/162yifk7oR3xAM8' +
  'a63ocNDrmAq0MwUDS5l6UQMvK5rse6JubVXzqGf7+Pt/eO9/fvGWrj4wdDsIi7rnmiSs453nG4oRD3YEGKelf/pO646HDGEfgK+D4jrSdtJipbNRNXNv0bdP' +
  'ryoypCyziBkxhEe6Qkkr0wyVSFRwDbGMDh4V43VFQMt0etXfWf68B98V8/ZWKbSZNG6zvIwIJiPDmR0ngKcu9PtaZddwCw9MYS7gzIU/UZJSIqjQpKMxI+FR' +
  'FYmxwv0M5MHMo6DeM1GGK8Z1JLpz79YaKCoebH5ze/O1nXN6WGYjEULLr1n8QOQDX06uZtmKbsbcITYGHRe6kBMtWFnWk52EaKcJbaeJ4Du/InOpVnu6UKsV' +
  'glXjLZAJwwqoD5p/NIsNTJWoU3Okpqv6qwpqpvJCxsJtNN2qWHcyW01ha8+E2jJ+X2kXETAyqPcXHNqLd8jEcj2TewHUZRXKA5W3EVyNWnAnAV/gGSXNmgge' +
  'Al0tepF8FJ+obQzY4VWxy1rqSlx3CS88crMq2AY6Pe3myB/mrUaFoq5NMVZ4AKGWjuI5fpKZBgMukn4Z1ztS3Om5PeVlctboOB5ov9ZMl6UDAZQDz1WoZwPi' +
  '1yIAK5xz9KNZk4VaBYSiwEDfaOe417/s5LV7gYDKMISeXeakf5uQlC8QSRlgPh67Olgdk8CLqLuBi+k2iDM3Px60b6r/Ye1JF+IgHj7Y3uh1+mpJuqOi7i5O' +
  '29fhrOSVNAtRMiHqggJ4INLnjQENjPvrF5wY9ndnF2jsdSnyHhTfIAeqRuBi8LYNxI6pQTfsRixHaj4bNNJnpSryf9pt2mI94NxMdsVGSG3pdS3YRwxS34Em' +
  'PfdqGaXlkK398VnecYrQJ9jVeTaRWcADpc6Twy3gqZ6FNa0yrEoOJ5npSFiC0bVgCBd3EnO3e+9BV8mvd3rgGGb7e8nxJsl1W2Z8CgOr5LNLwJp6jwTWVGAS' +
  '1dTO0i6Rv8i0m6kJk/J6z5pecFtgZjRb5we5XQS5gr58QjFr4JKbtB7PcPC2W5YoBmPXnkDYGgZUQafcJMm+P9i8UzFSSOjJcIOvcpC9Zg9Tc45WMELqCQRH' +
  'Ub+C5zjfJxpoE57hLuwBuNTvKLJW7cRPwbuK/k67xWX+GzXhqmyp1DS+Bb//u+8XwIKVxFjLy/DkB+bJclSJuigimjb7abtNfnsjpEKoQy9H+4B85nmHauOz' +
  '+iKkkserCJ1oWBHvuD6z/yc04vhGyL4IZ8Uh8EbaixYdGS1UImp8HZcc6aSqeGr5Ex1uyGlVbuYNx/N2r/DSratXrtRWFF0ukAm2fqVcr18tr6BlofDIeuWq' +
  'shvrt5Y367ZsbbG8UFf/W1g2pclnV5XdWl/fWliyZZfr5frVenlRV+yGeILospHx5lXVXN1YW1zbMtXUl1fK9ZXFcv2KbpJDZUENbJdUT8z2AbOU7Lqb4+Cr' +
  'xM2Dvdoj+G/9kdH60gSPBuMhGIH8JtSd8tYPol16W0CH2ckjFs5gt3ERFD2BmQKf5AgCTtm4D1VNHXWZ1ftUwfN/jCh4VtbBAQKmDmkzWsAqMIp7D72jo91e' +
  'X37Mzr9mLEvqy+VVtTOc1WMmBdxFb+vFw4W7XVWDEy62x0CJzNS1T3Cy1T91+mfhEYr3IZfZBwnSrPUzRaqSdqscUXSV9PYN+cQO6DO4NcGKtX62Ae6nVEep' +
  'mrw+jiHUjSO1Ml6zjkGGVBmuw6x0lsW4DOkoi+h8g+qx7yZrtXO+fyz2cRucZLWD7MA6yOJnWRdVwBlXdLPTly6q3kPp6U7qOkF0FAU/WDs5KpJd6Q1ZTic5' +
  'v0m/Bom6QhJsfoDNxygtWAF+UB1gru8SNQsBhNG8U1NDSYWRo1aC9YFrA+mdIrzArd3P+n8SZKwd1017DYvHuTfyK+sF67oZ8kOjjpDF6MZU55ijmNwcVNHh' +
  'SNHQo4AReRW9D4jqu/7qg6riKoU3D4I/AawxPt5uaec5rPmG48SlvfHwWLohBtCauhlGyQB9isCGW8cuYmCPvlntEglPUtfLRawA7WDmHXaRmc/3kBJW85dW' +
  'amvLW2tN4RWyYPqiCa9bca6rEuJbdoD7mNC2cM7i20m2vQx+l47tfrkJ8NEVcLpq7A8gwzf8znSQG57Njcran+dC/mO4QKJTS2ZCWmFfEY8MkhKVaHOelzSC' +
  'rVplAJZ10h9dBnRVN7vkZd9xTDMKSTvgOp7jiSAvhtpqnlePLLW4XPJcC+oLwpUHXA8ifCJXeRHmkEUA9EprSjc18gNowuEklzB1NX8S7ShOJNo/i/ikOiss' +
  'wlQBOsOcSF9adU8k1JCNBLkig2WQy5h2cn2nJD5Gi0Q37nGgjntItSVPryBpiab4+OduylVqasbcjhrllTZKtVoVffKFJScaKbPDJMu3199Rd6oi/PDPo0xq' +
  'kLjdLu55EZkcQk+SzRAgHZyruxyM4MwpLJN+XM5Ru6stEX5Tde116FIgRTGLhoSDlLGhZeLq/ccuVAGq0fpVrTeb7A3azD+1AXctjThA/oBD61Gtt8ksx4wc' +
  'hHyvpMWr5asL5MieTwtkqZlpQcZPr8B6oXyHbgfBcLIBZMnzzCYnxiVomC8O/Nvt6bLvo60ogx7yghnyS6vryxtbK16P5V2mZrmhLi11OVCzNXa2PYd72twN' +
  'pnXyQg875ApXOd+Vbtq6u3ekDZabHCe3Eo6T83xsTWexDbfOkHDc0BKdc3vKPeG7Fx4nJ4qGUwCD8BiTboaFjJIic6go2+ilULB5WJcm7mjivzadm5qeMRB6' +
  'GTlmrwDJMWwDVbRj3AkVqKjnisU4Y68abskjCFKXIWfgbo/Z8WF0loxk8Aa2FswPTT296PVz5UL3j3vx5LJFweTDPD59yXiiZcFoyQhRTepJ/0g3BFbK3RJe' +
  'kC82r1r0cAA0vCw0lKTgV/jfHzrJRoOOkMb17wRBy1lm5I5r/6LQfjOSh/rSKl/UDyWqbaVPk1axLrmlwL4sUnianCLM0SR3qN6jgZ0e5L+IiAV6MR8tc73R' +
  '77/7j1G4af3I5OHMLJb+xoSGLtRK6C06IMgMX+rF/Kwl6zmaJUGhHaHJ0EzuEKvVaOPVzY0/u/dw9wL+D2GTxh8xQBOU0LpR+tqP05xe1YyBEajq4aa20m7c' +
  '1u1l+qDBYPgZXowa7nkm1wj58ag3Qrv4BJN+tlclvxY13j441PdaiYCgta3Ra/aOyrRD5QAOVV2yG1iW0d4gPZ5bB7oxVoDTm4xrDpld0SSl+0ZmqwlgsEe9' +
  '3d7OKOnXTfbNIfyqYL6DQaeCg1VV4L8ydbgq2QVKAcW5GT+TvTddQ7wuKt1xZx8CqOSEuYszeIpA23nv7YRmp9wuzfTuD8f7nXRUIZZy0ggotXI/PgOFBEbE' +
  'TVuE1pnamemB6QasfHYDbEf8Phodx6NoWx2yk0QxW+rt6DiJkqexut7iDpyqarQVY/JDQIIfRu0kRofB/bhbJTcEJXMNkuGxPjKvEShz7ykt6/x81AbAvVHE' +
  'sM6XolkdBSW6c05CSNT+aieHPGDo65IguGg9wkvmhcCnja/tpKkIGbhphoyTS0SHZxj16bZQ3DBa5FTNFdXplDAz1Yrh1sF0kyUnWogTYOv6+DAOKyakwei4' +
  'R/612VG9Dd3EM/JpOGhQFHCTyLBhpRxXrvi4Nd0vIjrGt5ECoMx08H6PGAjLKvu1psscNn0yqCSNbZgRhnvkSoRb5/rc3I1KRfW211ObmpCzokrl2jwVor4K' +
  'FRG3wBBb2jlT2wI6vosNuC7tAFzn9ajYQd+mTIDdHAbYff31cW/UtGgQss8vZzstpa+OjVbgOAcibJlS+NRx5cHS0Csqa3qbiYjoyIgIOTW8aR2qeB4fAYel' +
  'YCcB55nvJeDyIOwmML3toJ+A33j2oWhd308LmUbx4qlPaDVTeGHCVWj7aFpUb83fgR7Vwz1aOE+P6ufqUV30qN50gpryKJ70kY7bm/7JJfIJ5BYlW0zLogvx' +
  'O3X0KvSCb7Gy9bZupQNQvoiSju/fZWwy63S9j8suroMpyQQi6nv4LthnoEBoECq+cT3AUJq0sDxClzQB9iNCGr4vE+tJCOff6RQaBHv/BeXLAsD7y1q57RBt' +
  '9vOn05zPUDqq7UinhuYMPCQVvm2yz8k0uhoe/R1AUxdtwARUopyWSiwzIdSnZXSYIYKnOIS7pPoswCqr/+mx4N8yiYDvA5/V+Oz3dBBpdD8+i6bPRXSaKimP' +
  'tm9U3FZ7JVYXkmjP+l+pOwt6RWW5JAIhZlx5WaGb4GADskYFdldz0vbQmeUnbQe1Ep9ejjiL5wdvB3cFZBRTd7OzK6BfmX3wgZPM9v33LrZwSrwBhdQFFg4i' +
  'Sm2cMKzfrQQxLKJQz6O7vdPgGjnOet4NQt56XK15BjSFHlWI7yXJR7D66H10kKRtar/JPn1c0Qbx06j00E5/edrCKWyQiUHCOOAhShllEIPNzDtKLsUwHYIy' +
  'A6VB2J2dnmEjiyRAcGZgzBvH+eSqB+PhqNfhHtAJ/1JnR/iE6IBJp/eeSdZNEfBvSucdrMdx/HWrNgEh5ou1QCQpfQOxo1yhHy3KBTg9Rm8QFbXzUO8Qq7Te' +
  'w6SzK+Fspl2LPQ5zSnErXttVowLE6FX5G7KwiN/q7Z74+Ui93nvkpPqDeBZWGkHSHje8xeoDs71j9PZh0toJObXwkpK4RMkfQUqC8utnISEqJ1Mhgr9zI9Xk' +
  'aToERLpsb2i7SeR2BzzrwGhdds/6nH+6nwzAWoAJHW6KEtDPr4EJXZNg82ato8MG7DPTUd79L/va668oOr4VD48VMdNvPCOTtkKt6ID4rALb2tfyEp1+O6iw' +
  '+bamKdfJCmeDkAmIHy1yTUxWY3UzgLqRlcRGqnnF/hjEhCinvqhYkW/YQAszTtYYT6tq8qugzK8maaDhqXkTXhIbidknLsqH3p5FeVJhz6rDyuf6SXI2zK9A' +
  '5rBiqAtKd8rJA/AnujkOcTSF7Bae6CPmHCeYp/BpMTSr5eau5D61Qq3mkpmWT2daPqFpeZSmlUtqXpDYnI/cXJjYzExuQgTHJzmtqTSnKMoI2mIfljK0aMoH' +
  'Ukl0caIkUd4EUVpcX13YWgkRJX7z74AonZckHaWHQWJ0QVJkEsZdmpwsl4aC3BUAY5YskIcL3RADvCsvYmOC1itkt1wW9rU3ta6/Qkm2/Tzewuo27sL+Z9Lp' +
  '2dyMfizLKGZm28EFaiXbFqogbBZoOsWBKTafMU/LmilCG8jmieQcVENjtvbNCkbaptV9g8r6umY9Ge+aHJA/tRldm/yNI0aIsGXPIMlIJb7dAmAfJncBl4yX' +
  'IG4rdrh1pg0glyd0guUmrxfBNrT+E9Jg51eIu6uQYeDVmU1wo6nR3Kd45UinudcpeYF3PwThMWJNMAUPgHqYPjRS+qWv4u6zrvkyZbNkr3Mme7uL/ePZvnze' +
  'JWa0zSrdNQT4Qn/veXfOoxnX26QRh2eqKielcaRfoUrlop1NhzqDB25IuItzWRt4m/duD5bjUSl3YL//h/9qc4WM4uETSmP3PZTa/8mmo1NEB8RuJ4HyBQd3' +
  'OTS6g2rvlADF1A+m4eZZCfky/dTjEyYOTWa05nR8F95Ff2Rhbxr3lesYUpq2a8XFkpO1Hi+RD353zkmRVooTVws6WSKTPBBmclfP1zojvFEms2Qwv8WsTf8b' +
  'qgMQI1Cv1dSUtk44gs1Ua2K++FE5a5PXRCpkwJfhY9nGK7oha/r7CozzOZfCDmkwLxME5XShWS2Mx6DqzhLzpL8vyDazq6/BXhhMK2DoBzozi80yCgDIZKbN' +
  't8KhSQFYNYREKkLMBv2lPoF9yZG3Lj8XnD+CHD9wTYvVWfb9M2t28jgpUlXJJ81LlyYOJwDaReMoR05uZIvt0ofej47TYZVsZ8M9/DFkarDdbSVPHwkei8yQ' +
  'YA1j3qysWNlTxH2kdy6akv2yixn34LMASpj2dyijoS+/HKEziBQb3cOe2gFsSw64IFCFOUWotrKqZThisAFTBp4NxjhjbNMRCSbQSSPE1nruG2XFOz19BTxS' +
  'qJz6pR1U8FWoCvbs8Fu7He9rmzI30oYnXJF4C22YV+w7sQPy3/V8pws0lGII/RhzOsI/qLFQcmGiODnFCAo8E5ogAgWznirueVCP+fahFZqca1lMqFFiq8pF' +
  'yqgibS4n7zhlHcfVdTWquIfUMOBflhkIUgPLTtHrQ4ddvb62PzdNDRPMkQIHILe0yEWtczbTLsmvWG8Wz53HXHNQXt8qWcJfBiUIfLR+axegDZCmq37Q2slY' +
  '7lOEkmTOoLD/REn5lOzdf9WNj+JW+NWgB7q+glCM6QOWw0fABDNhgauDeAYQKoC9+sSo8qMdtU2iO4hLKtnFhpHAxVFxVxkZ6491xZ85Ar/eWblNB1w/NVLV' +
  'N3wdgNzJwoGf+vBryxH5TWi76jvSfvF/43/ZIdYKAiQBmCb18XdHvDuIu8OYKP72rai4qzbQrdJ5hqJ3Sae3D2mqnc3CxsPgnlG7Dt2Spi8/rifhzI56eAlF' +
  '6/Q12kK3b82wsgiY6371Fa1XUj2qRlev1K4srC4sL8vpzjmr7MDAR+3hjjprTf9sBrgyxV5C2ccP1nY3i4BfwB6/C6WmWQN3gNMXYTxsjcKH82Bw1h/1Lrg6' +
  '0M+ouL55f6FWAuhYxY4NZ12j0Ldf0UrVnqIq499ygXB0PKpCECnnHNNMR21+9v2/dkDiz13yo5o/5yGYiYLMA3Dy+RZN6B0sH1KSTInbYsbXE9080cWzfTbd' +
  'h8RZSe3JD4vteA6oSQ6FWqo591wM0K8f1xeUvZ5z6e9/8LfasdRb6VyGh3dfiNeRHE3uVP2xHGNpnXDbo9PUN0EnhrnUm/bpgnh6CTzrdLZazUvTnj1Hmlcp' +
  'FczCVEJHJyMrwRLmACuB99KGAFPiEYTduCcIUdlZKkkvwMAcirEa2WmiCId7QmjEjVP2NLdzdque4HB+mXkd1IvRRwhosZcnwJQjXy55ZBxKCRD2T4pgUcvH' +
  'FM5uoBJvnjwv9Flmf2Hi7C9Mnv3i9Ok39oawKHs++W8mIc9Z5mke+kL+HSq+jhPd+RKmT4GuS8lDDgTTEHpEicUmHAAaO59mX2qsH/r43hPt9IMf4U9tI0WI' +
  'GiyltZCAynxZ9l5tSfWVDjEriUzQrFYISiWZd0IsybzLyiWi5/P/qVbfW6xcffTt1hurz/5kvgqRANxpxyNF9rpkRjr/n/bWKv97XPlOTVXxxmq5XjN1qCKl' +
  'DMOWHZRlm51eQXfK9YVwj/Krswxg5pXlAJ2Girs8gjqMYHHx2V/Unu7FlcO1yhaOaan2rJTfiTdkZe5S37geLTcnTJ1ddi4q4/kUO9Gh7n27Vfp2/eU/mbc3' +
  'Jbxz+lPKbEVhBvI2m/0Y1sf2xnz27JLLc9JpIgv4Buc5dgd6U29yVdHNqECxz8yhlBCYgx4Rt1QixBd6RNWWbOYJZ6bsWRBHxJ7JUM9oOLP0wlnEiXX6ffXm' +
  'jCzfHB81MWzosp0nOvb0h7ySgCMA1acbo5XPV3h6UrpjQmFe+VU4ClJSiU7yUZ8p6MzohUqkuQ3My4QxoZnd55iMY3m2Lo267UdozeDNGo6UuU8OxNpWfBFO' +
  'Zlb1sLmKpkbDidvH2P2977zot8wXL3ht0p0oK7kJaMCj6EHy+jgdJC04ZrnRet7t2Y/T1s5oEPa7BikGdHaaLuQqW0KiPt0BJdHCuYRbbJyE5FCourHVH8V4' +
  'qYDfLjqXq52r71djkGzkh5+XjdOmPryNgB0IGTJdlHcamKYUOevE3XHc9l+S2rjBu67M+4sE5Ab/IvZMFVL/lCPeNA3YT7oykp8aegrLEUVzkJGZsdBoYLec' +
  'F9RfuvSlL8Kg2nuiKPfxoHeKAGFoNSoOKG0ufoRTyLkDCpMNW0GXca2kD1AahwKwF3hESzbps0C8Z6SRoh+zRJbs9ooF/Gio6MBR4qb0wDaGu/F+sdBXD9AH' +
  'khX/rohGg0ftTutytAYiIWF1GIWv1pZ+TP+8i+rQzzVWwO8INwCjA/ICQ8CXx3EcgU0Kpy+4Qe3aYTFOGVtVMtYg3laSvj7xwHqMdtNOopaCxU8GlT1JwZXp' +
  'sEcLNKgyiB4BOICVvRyt1GpZM2Nmfv7hv5Jt1uSSCOyX0rQgiCl74BlKxr6DV24cSTGYX2JCxNMf+Xb690ukaDLMy6+EjLwR3B75xKTUzNkYEwzrnqvKuSnR' +
  '/LyOptatsMHrzIMQD7p/vUDYtRbZXiDU+isLtvYQhc9BPxGns0ohV8SKHPQ6fdUAWWSz9FW8brrI4n/9Q7AeYLQyr97huH05utU77WI+QAQcp5pQu7mha2L3' +
  'Ho7li4oafJ78Sd+ezVpVIrLL24iljQm3g38zhLpO90MraacQd+64HYEHIkX+YfN/iYa1H0PYIvqefR990d4UT3/nWBSdzqJSNgyrA0JLmGR8FRdEvmPWi10Z' +
  'd5PRaW/wJEI6MeXOmIITYF1Xcu+IyXGIs2HDXK1G9x7c2nwwY2YcfbjoQG3EiusFJONnzTBmpd2AdNCmpp57SZzUqDqK95lT0qpRvAlv2KBDTCpHwqjJK4cR' +
  'wiEXF1VdgbDTuTce1K92ceY+2KxkM2Ey5eSiPC/EIjU+BWIxRNHpQx/vGAn9NkhIGvJ4lqANkJ6oPgN/7AMgQ+0SBLmHYpZ6KINjepLA6i3AI5yCg4xVMRZy' +
  'z2IhR/rzASRP1YIuX9786pxgWnkLd7cXMYAujABENp6SCVlD7fWTPSGi83oWezSDgW/2eppaATBmzw6fBfOzBwbQLHyHQepE4s+S0R1d+k7cL4JuDLpjFlqn' +
  'EC2Eu0iU5oafloVQlqFvUCCMz+y9shjN7BdsgZnF3sbRGDVg3tgMnwTuurLUIPlzpOlYiD0BI2QTyYu/FGoOUeIntYbSPfsuTW4SRytKFg5QUVXiCacpJ9vv' +
  '+qhr8byEHjyXKTERSJnvdTbytHV9DgKu1c2iCDBG2dAi8GYiBBAdr+RFap9WwBm3M6osmNAXCcSZBZ0WkUbUIF+kmDyHYogyrQPQaJYmDnr7PR0yBPc6YAVh' +
  '1p9RL1rvjaLt7n7vqU22bSYCYaKpDeZWzvAzkaDdG+wwUWvdetHh0pVzi5vE2JxzjVcRNh4t5B+JUMaZxxGbQSKdgvVstfPW0cNrBV1a00vHPjE0tjQhFtaZ' +
  'Cg+i1Z8dmBxE1UZAbYbVViyJSd9+ZWvxVs3DD82uWg7Ytl7ngSIplC8HsfPw+7KlhOZgC1uQPEmGAxbnyFFTTEneR/11EzHaMztZh4GhAVQB3Meb8B5TP4m+' +
  'TDjVYgufe9OKDaAhEHlVDg8Pm14+9wzPnLupy/KNk2ImvOGTp+p3Jyan30Gq6LJxAl0jjlHPVSPiXkS3kpGSr4f22NspF2s8feYvMPE5PALMe+S4x+Rim/o4' +
  '36GM9+JSMUAXOORoB5WFiuw74N/W80dvOxoaenjc7Y2UpOIO5WUPvN0jDpnARg2VuXFrcelWcxLUu6Idet+tZgjEKmOwv/0PLEl2Vd8aUfb0i47boz/lHNvb' +
  '1iytqGbSHXmRiVhbXlvOTsTi1fLKKvz/zPPwIImHve7550ByDSB/cmyOTf1oVS1UHXonof3h7rgDQim30qHQZ0cJw8CunRFxcsyVyQ+su4YXF6o3IH0sTCNo' +
  '1qDc0EwcpNUg6P5R7SAi3jxYVf6C7S7zYHKW4y38CSaz8odru1nLs7BoMAuTKl4cblouyJOQn/sj6uyrU88rq9gUACbpq0dzgg952cOczdlQHmg3SfEvZUgs' +
  'g8dWVr2Jl+mjsk3LKPRo/6hihZcNnYoqmJ4iD4rZfo/sMcLDGa99epHbPRePO4NE7iCNI5w8wKuHIcedOoJI784ldLt31JsK+L5cCwK+LwvA9+WFMN+TQXyf' +
  'yx+mh+l+vBSY/qsiOQhtLpEfJDjCXS8557X54yWnD1xc51yYLXGLszXd/ixif/YJQgu311Zv4DVSjuqLE/g33KRTnEzFcXey4AQA3sPQ9gECvrJ0ZWl13WeK' +
  '527cR0MYkWMtymYQ6aEV7z71CLQWygN6BiA3YTWiBi1AJaHR2yBgQV5lk5UWJOWy1mILTRIgN6HumaV5iW9vNYuekg7Rq50nMmdiVuIBRPM3vPwzLKykOsU1' +
  'ZJ1J2hn3jewj4wwA25WcO2AP+RCO2W6AsSvzsBlIouMLqExsg4a2kAxt03aHc7kPUnCWcExuoWTthXNiqRKWQMi8N90sR0OA0YJVTg/DsXiRwcuqtuFIU8Il' +
  'MA6gMO2H+BiBnO0XMxgpLuNiihrf+9cP/8qYlLUBBGwLbCfxonbI6PxTaUOw5o5ptjpukrrpGK4JTI9+q9F9GQxK9ar3dPyk9/MXGTZDjk1QHj9vS+IB9J5l' +
  'd3JWoffGrDrinKR4BU4/dk4tMasihXozlCOvs4c57R7JJHnPSjKbUdTJTjq/eeMZRfHaYzxFCSDTbYBnlNGTKmHB/NhzuK1H2gVoUAomiPMFwHyZb3Kmp0n5' +
  '2OQZ+zKQo+ED/Ms5Uqos7/Rj4ykVSjzl8ZxFdn3UfKSfScXNk/cCOrSroQxeroDpaR9odaYoHkLKBZhTrTxU+4NCfZhbktqDZ5dAjKJD8AAnX22RWlOmYR1R' +
  'J3ZUjUNKRusV7zZlFlaCNkOYCfWgru6H6Bo55b78MicMZe7cjNRrA29LjIOh/VHEGnA1IaMtks2/+0Gh5KaOVVfU4ATHPfTcj47FZek2hV618kHTTfQgpz9w' +
  'N4KBpxiybmD2qtKeOU1si8nekE5msJ7lT4mVNd7sKSpthqx2y4UQ4T0qqDOdHgBhItgQNEX/GE3PAD3EQJaIrku3SvaUZVyb7A1hADd0pgK1ACQeOOkCeBps' +
  'GQ3lgfkgMl4OvQBXb7/lLIReNgJvB9VMhygT0LmguMWiMxC3eJKx6pIPG5VwwQ74iF7PmZjm+beRQK6iHJDXw5OioatMwpVFNuB7LB2cF3LBc1Gie5m0iPLE' +
  'h/aZQeRlSKEIIVNxW2knui9wT30uPCGeezg8pdnORY9zAf4RnLxYxxh08gqyDfOSFcbk4Vrb5njescdXz6qFy64/GG71hh1wQK61q1lfqJXKJqiEZqYBU1aO' +
  'mGtp+C5MurjJtWrass5Eh+lgOHLzsIpGV2ybdEk3nGugrPdkOaK7t2HCc7Sts4EW0Gq3p86JIyrmQ6lMO74C28Bz4ZlOyQLodB9alCWOlf/gcq5zqXR+mkGo' +
  'TQJOqAjtdC6Ky/T8/fcAcfyf8eB8qP5r/ado37EUcq6qORn3s0sze3RmUarjvmpbLU43cQ5URORRElpJNuEWFj9n9dOp16rR/Qf3trZvb54zhxOtpU76SOv1' +
  'J5jwDB5U2hAXWsFUibDpBgARY4+Jk0IRnGgaaSc+SuaHJ0cvP+20y19b3FB/RurP7vD61xaugNKtMT9/enpaPV1UjNvR/EKtVoPi6mUEA17vPYWCtaiG0E/q' +
  'f+rX1xY3VU3gnxmhvgxK0JuI1HHigep1G35+bWFxcXGpvrys/p6nCuBqjbD6ZSx6Bn+urOJXmhOFR0sr8Aj5+rh7cNwbwMOOOsntxGuB0rBTDx+qFubhI2oM' +
  'B7W4qW9rPZ+cE0ruHa3Fm0x9pG7NJ2iQRMxrB/KFVUB1lQWI0e4Xtj0oDI+gOUuXgjmz/XZsjoYLeGlacwPtwjV1m7VTVUyDnot3ryX7a0gSd1C1jNHQJnEH' +
  'xqlu4KwcnN1XlxI0baKKFB+A3j4wlp1Rb6B2KFxPkGYNBpIcPj7gTwuYPl5JoFAWPlYXHOjJGK4dz+J3fwJ6CNWdiPoTgXlAP1YnK+jplul9IDfzabJfibEQ' +
  'p7SYkJs57Wpn0NykzBmsAKNNncXSqKt3NS2qw120rrGf51vItLwZxQyDAEMgcvtzzkPA6JQSGp6CAVBPI1ELnFj+FxnNUbu3r4cBy9TuHaXdiLz/GkEIAudA' +
  'JZ04bRs+o99O1e30p4XSXu2Rl35d9l3qIIBLNuttUtLY5R4MbBKTilET4ePJebtUcThITEK8BGTqJY8i+E6d+vA3FImQSVcW3mTuLrXtufAVwa0zRONNN6D8' +
  'o60QafHs5yye6YWa21FcAi6kugEUMzVS7O5wzktI8aUE63TFvFOzBQJ6QsNdibmdIZNd5M74Ob5Q66BBwjLosBwUgmlG9CT6H0/O3+Ms6PTOSIFnCjuTnBk2' +
  'JrAc2QM80065r1oAx6CICLgjAhFwPCa4ZrdxZuE+wSI/BrICP9/7Co906Y++HyT22tQNcVfd1HqKZtkHOuZ16kbI9uIcOwEvC2OEwHVzOvnMXNmgn7a3tb8n' +
  'zqWHcOkpqyLch3w9/+S7k//f3mz60sL4i/mokyhOd4bv1RU//41vXIq+Ed1Ju2m01u9bfO9fIX15j1HTRP/VDZDBaTWQZDayI8KVGUb9Xn/cH0LoBrSDNaov' +
  '32zYzquJVC1j3WitKmHoCNb3Hh8gABD/4KMKnB6bGehjkymIQvp+iGIf3MtNkG3a4MtiuZ9jxRxRJ8yg//D8F++SeuNTPH+skXbaMAo2Zz6AUbBQxFD8n7wP' +
  '3zWVGuXcr7XZCKINmev4gWYsPiC57bko+cm8FeooTQ0oW36HcwE6ll/ohv4HP6UpVis5Ulxu7AJB60qJmXkzcHeV7eLkdBkr/ESGT/4Ou+QI3/jdu4ZtEvpE' +
  'sTeyF90/6gAbWO+SXiiHEUEHqw2Svos2bdBxbwgkJi8BAIMCsdQutGHwnWYG/DooyI+rgWDEExNGq0qin2TkVSxeExk4GA4ZD7SAKZPUMBqYuaiZdhXL3qg1' +
  'v6OYiFbytHEV/s9xX6yt17bqV9009eioQzF/UNVBrz3udJsFaaDajxFiYVp2e3RDAQ8P6U8ZoWOK7ES9Xl9duNJ03IHQf1aNNwX32a2Fq4tXmnLkgtyyUsnx' +
  'XSCvioHJv2i8DxyvbmdeKxgWaFNNkBcv+v86faW+sNFlc3nzyua6dFfj0TlOLsZsIyxXgQTjv//7d5DQsA7pQ2tmcQfgJeHmPvj+L+AkR1Rn7dad7btIBtZu' +
  'rd/7j0gPgSPpqwZE3cbNxD5IDwfAS2TnCp9bo51a/ka9SW45oFJo5s0eb7c5cAzunaohaGCsCgJj4Q2JdWtvEHNQ9nutM0AcVpckGVjxVHmFJp5IWuBZ8L7k' +
  '4QqkvjRqrnAxvoot6C+YsYqjI0QPOapqqgkY3uKnCduYcTA4S1q7hLNQ6JxVsIySsJQoCM4yN5POftK6Xv/66AjauY7MXhcwqh8+2AaVnxqRIjvqXcnoqs/b' +
  'gUNVfIiyvhs36rAikqIyIyIfycyX5t19GIYjBY4HbdbFPHxwu1iYzw64ULb3MPgLpN0S3sdZ6YxWg9dEcwSaStNEiBdF1bQML/ZDZOF/PFyHDwDF36DdDEwG' +
  'jk5OBT6YVXVJR/o/PNze+LNofe2BvfD8m3wSs/BbsqaULqT8xD6vxzqofl4yOdNaFMYdsCJ+ZlifH7LIgkV+gS+fR3PY1FykOYLnUJdVpRgG4GP67DxMlc94' +
  'IDcA/zdhDB8ZfAYeiozblX41yFlJhlVzVR9qnc4/Ebtp2UnJSX1G3OJ7OAsYkQyr4F7ABolQ/SyInKkmZ5/6M0OgRkfbQ3Ihv8nEyjqFmY9ccYbvTMezwGWS' +
  '5oJuqDkswRVzQ9INoZ0D1W0tLgslYiTxQImF6hIFKlVfXG4lR+WXlraWVjaXyy+tri9vbK2UZOiFvGRXvUsW7kTRkHCpiOqLYb9UcMcaHsfq3DZqESaHggse' +
  '3dWvXC1fqZUXIORncbkkL1ucWTzMbpDFM2t8Bd3ndakQZsqqnttVhF8lLDt5BX2/Pkh5pE4jGyccfRLtzy90Qko22qttFmkN0jtKptNPvzA21k/17zdBEsuq' +
  'a7H7/2GstgbFnRSfKGLnmLLHDlr961C00huPpMl4PJL6WvXzQgZYJAafk5zx++9+4JlgoSXoG7lGttJYhi4Fvf2wTJlyygtUPQ1pke1m1llIRzwoBo896bS+' +
  'RTrU+d4obgRsYELASPnK2o5XIQTwwpLYKqN/+Y0ize/9VPvwKfb6oVYSqe3zp+734i1GkpKJ8RPaB5xhy/VBpvr/5n1dP6JgkJGCvbDAREql3v7vUkeuNuJv' +
  'na9eS0fH5r2IqvCwiYMLBS5+u72N43iEbpmnx8kA4ZYgdn1ExvECdsDb3hDarljLRhZ13e3p9xAQXZHin0Xol/klXT3GzfLvv1+I7CbxVwv2C/qMB7bHyubm' +
  'lfUryP9/P3PYZvIExdvQEXmFxjYT3ND46nZpTgo5GH0gC1EW3IHyydmEIh4dgRX2Hrk50n2FmXQ71kk0QFNlbENlMGmI5+SKPpQJztV3qmeX1RtJj+YtXST8' +
  'pp8JfdCnF+C6iAf6EV39OdyIZgME3+OyF29HRabzbEFi5uRnrmvj2yUzLTifm10giYIgJ/DAToItVBIfnPMaijKMooCkO0K/JmPhdFN3jXgnb0vo2C6kYtsF' +
  'b8EcHl4LUiY7CDRi+KBMIo3pB/HXAonlPXvUefMDQTP92L7ViK7t3wgkYMRO8KHZv2H5j2J2uJIqR0WHLucX5jTw5HHKaYkORmH2zfM4xRXLTa0p4/EWSn7w' +
  'ng1xJhWN/wnwREbnU4fwEJlA82EXDp+evWLI/ZROrXp0nLWtfqJNXj9G1eSXWmHykWMLyUS2wxr0Q37GC8KL9urS2uL6qgxuWcHglhla1cf6LWKzJAF4R6uN' +
  'P7KuklalPh71KtrYZrU/FgOO6lRvvufrqsmU/FxTkIlaUic6wKLLXZvva0Juqd0zIy7TqTvXMdKOyDeMT99bSK/48vKP1W+lY5I+XCTe+UWdafYJ7g+8O1ub' +
  '2SevhJjlolby/5rN8GRlhSdflMmexrNJM1smxuCTkrWJznr0NDrExGP4kpIuNm9dnXCObk84RfuYx5pfGuYY96aYpOAMe8cntDlm2gh8luZuiAanSed+kAox' +
  'MbjkWqIBm431JOGL72fmyjT7jS/S3H30uymXqzkgltnJrG+h6Ud+WXbEhH7ZR+pu4sLu4gGj44pUzMsQunJXMsWX1Y1H/whVohNR40KezTi/sOYFD0GPWYZ8' +
  'jim738PxgzKSY2P91vJmvTkziFPu8tHR1QT5wzcn4zv54sIoHow4EYmJ5dLz2XAUs0Esw8BOmC1mSsAbZnOCDqrD01Tx0RJpAZ7F/d3eE4utrX2JqfAOoEoq' +
  'oVsW1HKIPbWR00xHp/ctoAVXSMEZN9gp1NNfnLcNzilfS0SHdbLdQGaoks0a40HOZRzKytHVWo5Q6PV7Ao3L78CMtnahKput01dsp4OOviGyEnD1daLkrFnX' +
  '2klJh/Mb4zfvEHTtnftMEiGXE5tMhtg3olg4Dyum/dZuvgibczHOplDKhsv8m9Oy6RP2YnRtjAvKhE0qrl6YetFWmUa/usmpdmzxNWuUKtNqFWRRfZomLsL/' +
  'CtylK4zckBsV78Iv+VbdEOjAH57/5G/OtaOLWuH0mQcEag9zKRS7j+noNfhCCDrKACCQPArlb3jgKBnyP2nDBvVQU4/rtLEVvnJaKUnf/De+Ee2kR90I3FuH' +
  'mHxqOB6cpCcQiqi9m+JDCEyN2b2pqOh9BaJQUN86wgu2GlCDu9exd2tPpT+oeAGl0/8aQjTlWv8EHWc+97SOF2W21FTwtCCfZaamYf8sn4f7mkaruDFeEUmz' +
  'Zrmu6wtwX3vkjYajLrHjKnjl3lMVaH2L+2a7C2rsTfCeXOu2NIUrskNlOQL0HofqZY7cB3gOnmd9xALrNCt3dR7eaipKb3B6swxJ2Kc5K3PM3EFaGHYdD8dR' +
  'GvfG6e7jZRvH6DlzijBCNfDNASaj6LBvCPmcu+rtTq4rukmpAnVOc1cPAlLk+pWjSlqEcGHqgVR9ufsKKlMrZsLfMxyi6+WtJlDRv1F6EB1Yt2RPCn4zBwHd' +
  'O+JHavmOpHPzdHnKOdMiIlTNd86x3nLzBszkMC0cp75SVmLhBSAcvyL2YkWzF3+bgRMB/cht5LXFmjRyAH9uILEKu4Qz2fKSTXpqrXbcPYKTM+dBwbWTwxH2' +
  'Us+amrRo1dViTU6SSJAF2hmdwAp00sTrNyxZ+naB8yWq96W5G+rHmQX9nAxzlFH1apKdNyGGfP8bz4nuxx99WqB3rm43oz0Xyl5zSXkwM0alZrxoLpNwThfD' +
  'j5jP2B/0TocmABX1lT5xkv68SqCMUKJ04PAdfKsc1nYjl+RZfudz+MsNlPVARcx3HJRTKoSyKLh0LYh2kxM0m9G9ki0S4nOAxuOl23cjQqyfyXhgrjcvzKkc' +
  'dU/NOxHmVI4ODu03bpgTm0GFdpEsod/DyX93uskDCJPpq2KltX6ylShuu6PuhyFcRa/eWdsIuG37Qj6+QXctvAclv/p5vnnlB3QNekEFjpsWhQQ4CgpSFv9U' +
  'On79iNqGG2yqFdNYT6YssLtLZjMkEZuY1fiSp9n7Af03hY25KnKzKpMm0uPi/hHP7Ds0Kb4+x67br83Bd93+3zIc7sSpdoPeNEiVtk91T3U2w2vRCpyzvLQQ' +
  '7vTet8N9B03zH1thFDr94SeRfvBrLbxa0AnDTP3WRGk6yZpE76LL16+rE3WhnmkpAGnRp4x9QWI23/O2NV/+AooJjaSDZD8eJlUUTkgkUX8xFvCgaglrNvIL' +
  'E3o4Eo4soliZMdw36sCqvQ4Cz4aoa5C0cr8c9yHA2ohF3dOwFCQmIjeILYiJZrEfzqXKDaMvAFAKouEl1QOTMsn2F5YMnguo1lNgBir6PBFoq1ck7Z5Axt+K' +
  'nf1CCaGJ8NB/jMv+Gd9C4mD+iqUmterSMYs3KU3M+42Akw00X5oMzeDDKhgpyiArmCczeij/e/5/WL+tzbXdhw82o63ba6/swBV/vpAqzDjUVZxfO9ogFDOP' +
  'On5kry+mbu9phyHYuuhBh/fr0fxhEisikAznrz1JzrTpmx153tdUny2b7+Lnv8TfqAEAGRHq+v/1goAujY4bL8vjW5tbaw9v7+4ADh6am2EDHvd6Txo4Ysj0' +
  '3QG/2HgwKjiPGPnTecbZzJxnx0m7r5+oBvDZAPOYqeOoS6ag8k52knhwcKyfqUI7x/EgWR919SPIiHU3OQXyNjSoNYe9wUGyM94fHgzS/UQ/xiy9srrDtD3C' +
  'z+jngRqQbQmwPe4DWoh53z+N9Z9tkAp3jxOA4qEnvaPtDqaE1KNqJRgPBjmMBmPSNeqy/Gq91x0Hn91PBuCw3YiW3ed3UjXseq1Wg/oZ/p+BKXQ14GuHUSP6' +
  'wWjw9Na4j9ib+hGEa7cG8elWoj6r2d+qesSTh4eXNDjRK4O4f2x6uT9uP3nYB5WQmZT4rDcecYoL0wv8dDcVk6v+OxytgxSuKF3XTlMbk6ahmGW+7qfd146T' +
  'pG3XE3yRduJ2IpfqQdKBwLqBfga85vpAde0ghp6YNR/sxwey/2vuYnTG7VHKNhtT/fBk82m/Z7dD3NdTyD3CxuKDJ+O+LoIChRL77dBO40EH3vMn3d4oPTx7' +
  'kCh+wc7T4CQ9SF5TAokeB+rJjV4NyFNRUSapTwMZoQgdQgoGfK/5UdXkrEToY1aXdgLXzR7AVmp19wmaoMdqBg/VOUNwLnrUHbcNekeGJuwR8qXz5U3suLoX' +
  'g4UF/OJJU6JOQF/vdf3RYUf1qOW32Cg2BFDso7N+0jvkpwXO+gtzcYJsX61kx1OAjwqZpu+OO37bXTfVn+mG7Ec6vBvfBSDFm7JoeJrID7sRdaFxsH3g7fGl' +
  'jpn5zOe/3Qvn1r07/sX2hb7DLIv/gfZFlUlTSk7MEJDIV1PENy5H3pAZyiVtGTNIDsCxXC3FL7kxDzYYAXJrb9EmfEU162qCO4jgShxegUgxyLmjWG2jgSL8' +
  '/IxTXxYORu3KUB3CyqB3Cm+ZXMvXQAdQbQx5ieA+Eu8EZaHoDlVGPHNa6esIEOiEJj+yBFIgU8TQI9Dg4CnjvF9qeoZFNUyb4M1a8wld2lkMVXIvbT0yALIo' +
  'TX+hGcrn83q/fO4JP6zkt5pyNUsPeqcyttlJRVcsVP3pVpxqlSYUp9eiVVJVJV1n3kYwqxHYDudmUqP7r60BH/hLrYp6k7EABBDh56Xo3HyNnX1QgKtGpEuF' +
  'Hoi61kPeCgeH4O/8RtRFvD1LYodqPhMDdeUF9RbwBh6MHo8H6vYyVpR+PDqGeiApNJ3SCJygukowgjkrc+SXVos/JoVfVOCQXYiiAF4j85z2ni+Atgl5OS/M' +
  'HV6bvHjqb7DxgDjWibvpobrEC+IVh1ESUhpmsaURzevCL//5sNdtHhwDKRxdH48OK6vlnEDX/23n3l01e+CZre7Boprfkh9CDBlUnThj6ETWLPYsE1dUcG7S' +
  'AmgljR4XbgW91m6xku8lMYQjNKe4l8NAnHIK2Sjbiiok129gkeGTtP+aErERZazUzPkMYZwA1sx8d9CGkLohJHwEoM/cLw+TERBD9dkb6aESKwfEZFUpT7m6' +
  '5gqvbO4WSrxxFQWZc/OgUMTuwwe3eQcQjYLoXYjiXW/39ot7w9NHYCwaUephMKzN/3l8EgPj3B9BUI0x91i9uDOJqldH0OMBRulWcZXYiGjcX55lF/BZCSy4' +
  'FyMU23d3dtduQ/KCu/d2t7e+Fd1/sLm1c37qYAJf/InfTxT1Tni9+wO1g8GbB3rOaQOTah/SNXZHt5LDWPGPZI3WILCP+cv7+CUoMALorYrqVLici9+KWPyg' +
  'KMiFmSllYGx1g4bA8eWuvgp3ykTcJEE82P/yWzInhHFXTJzUR6CTB3F8bq2FGRpe7SmyqPZOknDIsIXj/K351nc2gcmEPskYFcXCGhNngvFpG8c9tecMsnmC' +
  'AOjqn6qSPg6gWWT1QOXUl8kFnbzGb38eZbFl/GvGd7aAQMY8M7mmHpybgA7CfXWfwJlSyzZS+6jTiIr27MBQ1o5g54A1Vg0h51VVf42MrC2kH5M2TJ3PnBNX' +
  'jurLwl7Pu8DuEwzl0T+al5DxeFMr9z5Fc8uPyUAUniLrLvd9hqxBFZgEg9GeBsjNXoJV415gdqQ7SSvFCcg8LBY0LwuqQ0WW7E1ZKnBupYSB8bMrInMwg1Kg' +
  'NG1x5EUcmk+Yy8UaziVxNqQdJA26ZtAowPefpdKK1Na/FCpsDmcwGaeR14n0XvOjzyLto89qbgG0E/B+ik+SuyhfApaky3WPjnS8c3JYISG0MjpCvi3wtIpo' +
  'WUqqa5icHOw91e9n61EPQxXh49yaev3RPYxJvkzxY5dV8RBaM4eWjsTAcO1GIGMfoVCOjFmZa2zomp9l1Nr84iaEof7kHY4dmb6SVjpDBld9+5PpH1H06K9y' +
  '/YHyk3FoK66twVcxF9yYTW/ZQWHsPrnIFbux9mAXmHHybnJsWW9pI9iHJgb343/94J+okxfgzwHYCcQ2ADYdctoNgv+QT5FxRGG76CCiHmlEVCj8GIEOSOdf' +
  'eONZQWtAvOn2WgObrjlE8G4D1EBFkbBDCnbm4xJbvuB75/Pd3ojAM6d8Pkha44OkWIyVQI6UJnZzwdmye08eMZK8uiZTjUBbhvBs2Tis+4b6RiZPycGPFbNV' +
  'jnym3HSxFABacdFfSfYGhN+Cozx4A9QHrouWmNlmSLkgZ16dUVL9VgJJk6Ic8o4cAsr/cAMg5IVY6tAt+czPBIWzZxHeI5xtDl8PSI2obShNRNN/R/jePvd1' +
  'PT+QJIEhJ3jFTScewWS2EoAGj0Kvmy5787O/CTTq6I8YFl1bLimGI1g1ir44BQ25L50tyJH9Iwtzr2jySALFK/nU7eIv/tbvojGSc3R/gGZiX+0Gb3JkF/yi' +
  'zDkOtLJdTZNIC35kY9fl96GUWY5+ScSou7myQpx60d0kcMfJHX4DtIJB+Be+sMX5GgFBqcBp0tjKo1I0CmNWCwIk80UETisJGkrMmHBOLz3zcKFgviQ48ITj' +
  'wNiZ2OY01MxILAeIYM5iOu0yYJP5HV5SqiMERoDdgWR00skUKLN6HabTzUC0JRTRjg836Vcn7hcBLPCGo4ZJ9YzS2UopBUjkpmQ6B3APBVBY30nKgzQcDw7j' +
  'g2SxlI0LpwL0uOT7Sy54wICeeyNlFZTR29IPniDnvGyQOY7yC6HkwafHaniVYV/1vKEoxSDuNyH35GG7d9qgDBRNxMw2D5N2O+0P06GXRzJVR0GTn7RVyqY8' +
  'nJBWUbrwM/qAD2FEjfHxUm0h+ROtZNty/RBTtRPID9FLtI6UjHwJU+1D2MycgwCdm8sDDsnEHowGJn7fdztELrSEIPpFQBVpTMnHiLm2sum5dXC+f+X8VCOp' +
  'fynacwhaHuq+T8H0R3AWKhRV5X8pj+PLgCPDjk2WLyWVtCcwoWyixEbBM81ID5DsiVbDiZvy56QQyuWDo9R94gvnq02Okw2hDyk6moy22gMFcq2M0QWUUiyi' +
  'zGBM2lpR7xCnygHtc7SP/VAG+qdAJBmdQ5FVdWJFSizIguV4p/eB/4EuvPxyE2odpV2YgmeTfOFZ1Qm0jgR9m8AHLC5O8ma1718j9wTPL94gTD2BljMcGJBy' +
  'HQLL3Qu4neqOa4jCMAfDRz3I01w8l8t+rz0yC/+FBsXJrL9Qxc10ZRtGxXMYwzxKT5zzF95tLmsH3lK4w24SkhUSW/Y1Fx6KnghMcCvmLMJKoaZc7zQv0YY9' +
  '53Adi58XkY2Fde7n0OOwgQ5fWDPeBeViEnJ2etjxQhusqSDf8PMtNL8hQDHYJNizZTcZdDguz7XJbsSKqvaOvmnznEEbwAx5x5RSRllzoKnWdc17HZPv6Xdu' +
  '+nOb9VcVgn/Y0Fjsi9Pfr45keiw3f7rx13sdxXjziXqEhgkLspb/oeOr6k7a5es8baXpvQQXy6Oeom7QHn0DJMup0Mpwcs2gEWQYboN9lZoAoypK/fsoiQrJ' +
  'KoZzhlfcfS1jxWBbGbfjwX0rdUUV+dF+9qP9wEekZgdqld/JVxXTM72XMzbo9nLGoU3rZa8PH0zq43YXeqiY3xYKMW5f4GXsvxTpegz5gOrLMCuU5lALDBYo' +
  'zTtPcIC8R24GThhD8QS1T86ZPmkGzibJZlkjO8iQUu3xxjMnLSZXyX9djLT9EsnV50Ib/c9GGfn5xYjYY/SUQGWCTmeDdxgYrj3ZbUv7VDjsmIXr9LwwLC9G' +
  'WJ2Z7NVd6atg/DVwIqlXVeqReKD6MVwbKfncajCwwhAMaC8PeI0ANbueKEw975NjX4aJ5fb5tdAEKJEB9AklX7aEQCb7Hfe74vWb+oJFr6FL1BvhoWj12kFb' +
  'EfRtYPshq7ExHGIbYGUZZOJyqTOwvnfi0XFVSWq9ATU4Hy2u1OD/SmVMqOy//5p+r0qucLnhQrDgCher1wySh5lQCAwfZKaTifdxqapkFcgpOiouqBNdIwDF' +
  'BrAZXKQzvchwIVumqd1+Zpgy0MaqZfRMxLYEnVpTB5Qt67Fm5RZwvQSNbqI42DgnU3YGbYeLZxEpEMtIxoDKNOrWlzDrX4iomvpHkxhn7bz0ie/mVgmRlp8Z' +
  'MNz/C5++gy0beqFq12cW1d9Z8mE72u8pniV1O6qfYVX6hzM6cBGGbDBd0FmLEYrn1A/xQCaTFPSKwy2yvm+yvM/aRw6hl45ppRIu8237qBjygTHk39kTwMzI' +
  '3xe7Cii47F2R/+xHFkXi3DdBYA87g8uqE73psJtzyl53/PvsbueyvVPYD8UBITvBT2Qv9x452TUMdqnwH7RaQ4tU6p4ZX00ItVs1If4CNWFR/VWOUsd7gJ0j' +
  'E1Jxpsju1MhW+f6bcLnQozo/+iv7aIEf/RAeFSHrdh3pV7XgYlBdUNkoM2vUcjOEUAz30mq5vrJYrq8ulat1BOV2o1slRB0pDRdWvMwcoHEjtZbOGx4twgA5' +
  '8BWvWca1IzLN+jmaOQGNm9swKy4nqidXjN7PRB2rM9bN5LacobWLKBuxNQyGcHGcHXcCbtqJsf0KFHoLgRh6UPA5EJJk6/6h3yWbI0qDSVpV4wS6JegAUy7x' +
  '5KISOpCpjwXmLyYHAB62qO+cT3WZzy9otUYlG6DWmCgu3yNDexGHyJt1MZ5sQfSHMtmCqPskCZPop+uEoa246PqsLvFxe+RpJoe57sRr7XaxsGdU2mKoc49M' +
  'Xu+hcYHeJ8ec/awy81nJpemKhfjD87/+tUl+nIthZH7/yvjXOMjgrGqCBX+HWQ+ThNm64rDx8ZeMvi+9mn7tp7UqTWCw1PjvK4Kah/glFIvsXO+yqxplA8Vc' +
  'HXz9kfS4YH/vAkYqvvVZNKkQeV4RVHZOHlMTw5gB+cDJ/VRvPJgEgRDob/npq8zlnk2ARESu8fuOBxQfUPaoIWVSQtEZNXlT9weKTMEu3auVIVQKkqvX8J8F' +
  '+me55tzsI4/Vdn34ulqLO2Gl1F371+/irFHbe0JawT8HsaJsHVXxN7iENhI8Qp3mh/9PQbbRVaJmfcnuEF+eGJl5m7h74g4qNG5opuGvf+gDJZAjmZ/DNCIo' +
  'C/6c+0d+Tn/3fQMIaIk7J1oR6Aw6ap8d2tDE4cAQXS64I5Cd9byfsN+BHkUuGfic4S1ncBtAaznFCakLVdG4Y53FGU+aJtWFkve6WLI2hsC2N2/Ov/2faefM' +
  'q3lgT/lbj2KOP9LonlnSyG5t7ullR7gXPLrS5UwTezhM+u+LXdQfaznjC7lL//78FzI6ZVJ07sca1v9Lsru5rqvWm/kddtejrZsbf0zKr+fO1UCk6X26iz7S' +
  'vATEx8/r9EIfe6AmOV6bwO7cyoSJFsm//y4CzGdYh0BY6bkkpOz3aCbrsEHMth3NpCrwZCauHT3bdfVTxaaJ2V5ZOEJCR52zoY0hKOwZcaZqqyGgqUyx5el+' +
  'ExkuH33Xjomvr1eveG4UhFiUl/zgD8/fdvN/dIzkIXeFk9V7fyBTG6gPMBgSrgJve0KaBN2wulAh9As8MGAk1WXy93BbxopM/oSo6L4G0irykpSwI2Sck90Z' +
  'jpL+UPXGfohPwAdSrbeitvPf7s4flcF3Qn1f8iuArDjd8RDzt+QDR/no9+oy+Uu+TPDzKiTKUJ18mZ6RJv3gjGWrAOmA+0V+z6pZ+OBrkVaIEODXFzp1o9vz' +
  'wowSUJYAsCCUfdG8NInUOXSJ7t9fGMQXB73f6X0mq4kTN9eHfnNP1kEHNnDU80MtRuiDT7u0MkRJQSjph0nbEUvU/RbIBIkQSooe+RDINvEaejY4LeL6VOiN' +
  'S2vwUVaz6VFSjKzPhoL1ESxUBwoXAuH5AGII2yqn1J20a3ln6stkSmdKOQQNdzKnN2EvmQ4kVtSnp1Ct1dSMmeRA+wx0/DsHevATzU5/mb/duREYOOxyU5W7' +
  'Vz6WWGIFBw08b5ACsptMym3CtCrlXYC2BHkqNXW4mOOPeB+0umfkkejnPOs7MfJWG0ye1HtQHN2qISmJVJKQYsRXeXxuzoefMiMqUg6eLCZJSab3gPAI7G0F' +
  'jd5ZJyaTFg3AuIYo54FdfRh9HaptpXTPKwpjSyr54iQ+OMOy9+nviKYEKdGDRE1WSz9xOwE5t7ys6X23xLlSnYuFYBdN8aQZdr3achA6QjoSF8NDKEq0HmMK' +
  'o4PNqO9fwdhLVzJnDXDvCf0LQD84qcj0WkoA6pHxPkRsVyhoVsfDDqoYYwsb6KVCM1t6us+r0M0KqeKZdBDV43S9iuRLgmKdKWdpvVZdinbWtjajhzubD6L7' +
  'D+5tbd/ejNbv3dvd2X2wdj+akdHGjOpbDG0VDcbtZGjB0qQvzLuYFuQvjaDooPiF+e35sGpHO6+TrPBTo9X4wAi1DegU4G2AL5eW8f7lNxH6Gj4gXar6OVQ7' +
  'c2R/grYUDKb4ipKGwDcGOc5JZB9NViT5jvZve6N/x5KTYQIOh1ldkwODpwXqz2QsGEJTqRoQjdLc8RSy97mlTNRvjeY/d3/zwZ3tnZ3te3cf39q8u715a44k' +
  '9C8IMy2QscVbKgzzRPbiR1rv9J6/2HlEkhO8Z6LVDpNtCMinpDLFMXjmjYHRfRCfOjmHkfk1Bl1dBA/eGBXx7K+EOp9S1g1JR5PCoW2Bp8ohxYoM5+GqGzPs' +
  'BfMy3bhfMzREFa32QBlQwJtI6kYJ2hGLwzVVlO4/QFDgX4zm1Kw7/D5MB8MRcu+GkKnHTWs5NblnPcBF2gtm83/Ce4SxKFlVjAcRYTurend8ZCp7C0/YR5k1' +
  'QwgKfQrKfAbK7jEqRdlAMA1UYfp07i3Kg3IACd+pmJTC7xiN7gW2ImFDMlROmrRbqCFEwrpX0KtS4P32qMwvzPJk3pymw2M0/5WjvUeP1MNH2kn2dNAbJQHv' +
  '2H6cDsA/llp301rbzXWAAAdQdq/2qAQ+PPSjDnAgWLV2Ho3cCDbK+ls9jQfqltxDAIpHESezpTajOWTkqGpg5uYiZDSTVkONAj1eCFOvZL1TdbVp97CXrXa/' +
  '1xsp/izu86ChfvpL1T6/yEOFQyIwQUnN8mV23zk7LLQFBeH+/Xc/KOXo/D/gkKYvDP285E4zaecV6UGjHag59Po3mLQ8y4a5OfSgPgs9AHAMJgh1IghWRYEs' +
  'DRSwBAEiXvGJJQkSVNzPaO3QVc60JeFSXbRxYzH6jbmY1I/3fSGvTATiuxKA9QeoV+R6DBSRuWzRHqOJD/T2OG0lt3tgrCuKeFvAuASWq/gGIWKBpUGbs0xg' +
  '9I+02ZAH4+DL+hej9VCPig+Y4fhE38XWagMFgOn+dleoWwynAjP1IInbmEkCAuztU0M6nTQhLS5TRdJaBZiT6P54X1GCY8dx2gKrfkZomS4MP2a72M5gJFuH' +
  'c7lfvQQH2QBMVfx40DuNAL9jE2bXZLF+TH7vj/mcW6RWvmtamJzzHNzicrTz8P79ew92o93tjT/b3N2J1PWbvj5OCJUTpqY1Y/J6oJXkvrObqs4puQdhPQFn' +
  'zJfpdsZ9gF0joQ4pFCW4n4/4TXQcd1uKIM0DLGE2ISsmTAUWC0BZhmoHrN/bfQwc7921O5sOk1YSaQbYEkotVKgFkRhkeOxqIagA8CGOkMnfv0od1O7JA4B4' +
  'aWa+Vp/aam5GRfMDKDbKd38Kkp0t0+Bs0eYJacpcLaxwfnMGTp3xyt4D10L4BgjS/P21nd3Nx3/xrXsPHzyeT6vgbF5UL52P+vFghLfpIytKUX+szIRlqv3x' +
  '8LhYuBZHIDBdnzsejfrDxvw8YNfMSy0ifc1MXJ1ytc5Fo3hwlIyuz6ndHHef+CFPK7W15a01ig9rJQe9ASISUTJ73+skNyejVydle+SICd5qmayyeqisZ7k2' +
  'H9+Q6XIYvgUmtuRMA6XwVtVNnQ6Y8HNMwdyNPw19LTs2PHbFfOwW+YlEX+/uD/vNf/kN/Rtx7Ly+Tz8WPl+UqdNBqfixzjT3uZ9jNGQzyVWa7PBRNXk8n12K' +
  '5GGcLknLk9vrJIGySLBush4KTo3VuomPFWVN4taEzwO+vurzEZI0ndZkgvLLloUKK/u9pxOLozyBBBCUZLvYOXrgaV8kyWT1i3ykKKxoGS8Jii8L6V/BnwOC' +
  'uFFcs+ZxL1gtUFlTZntxSokcUExuxxha5xTiZxrsXlBN7RtHgMryG34W+AZ5Ln5doqQxvjE1ayk1Sfu0VMNhUfh1bmYZ6Q79FYfr+Zj72UC9aQowXB+6cinz' +
  'E81yQ/9R1vPaMBMcTPgUmL+JGWKmzBnRSid/5Gxnw1WWe98wV55xjoCXIsGdz4S4BXJ3JKfpy919Ihea27P+GZ829pYy3vyT04xQt0xaEfggk6mKAITeJTr7' +
  'sZubwbpBlHKTyz1n6BptP8roHLiBBhvCmPgEAd3y9oibbWOGjXHRgMd+3FdikKqxm5gT5A/QTX1FQGqCOALlnEoafaLIEPVeLfDUI0zVUe9hvy91U5zXs5VI' +
  'E1WYCaa+QiN4D1TAsj1jVzMVIrxvqRmMLJDXDA4ycGL0eZl+7zp339Rr1r2VeaA8kR5Khe0BF+PTOPSMGrMk7zN5smcmzJ+bc+dT5QlJ+UaGNms1JE/IY9o3' +
  'pJCkQ++oGYgEDJECkHJBkuiRY6w4x2y48AEZh2g2gb1pqQCpAUSuoOz5Yo2jSQFUyPf6s50llU9mjYujKuvkURg6aPeUvFlgAK+/DUFzPf9HOuI/Ih092UN1' +
  'VDFUx3xHVhbqDI9AqhnpvA3gbMDx/7gIw6J9VfIDD4txNbaRhsV98wvkMy0oTV0b6ALGB3QCgQFpF85dp3o46HU4dhX454k+/uTWD8Ci5EyPlTDmTCXptnDS' +
  '8Afh+JM/fSd+yogeq8tfazqilHCmcSpEl5mrV8v12kJ5YalertZXS1h5ICxgqcTtuDX7uCWT61/Kq35xQu1B952rqsWMz/uCoA2bC5urWy5YSX+QVBCuxJU0' +
  'hVeM2sa8x/Kye4nmVhaypEi4tiwZr5wiL/91u/x0GH7xLujWmMLjzEjfT7cT+jSA+ggUrqpS2q02bpBsKAdxO2E9QmG/W1m/hfzjcW8M6ryFSis9SoGlVL0Y' +
  'jxLnUQuxjUURNdZjAFk8xu49y4KnZKMX0C6fpVU8PaEABYcskR/MF+xMmEuWPM+1zPlskm/awaDXbu/2+qgr0b9fRe+usAfnV0WH9djsdeMjIbhsmtCXOk4/' +
  'blq2gsngKUiwogcXlAmZ/fHZBBHBCsdBTnDa7Y9HeUKbzvNzGT7LxvRaCdTveG4Cz6lSEvjRnAkh6QAhR+G/QjzCUQRko2mpcL2cmYy3ljMZLGNQ3zJCf4Dn' +
  'npJ1eVLGIcZehvsWsiJr5arWWz9H11jMxeZf8p/qsMDPm9FN4l2ub9y7tRnIGveF9jCiZDoWFBWZiW/MwxY8oB5UNHv4gkxt0dEm07JuKbr5cNB2w8pZBa0I' +
  '4cMHtynJzP14EHeGRQPaTvAWWpF7lIw0jy8w+5BRzoDQBpl4VwAolaNVCvGdHQg7qter0drW1vbt7bXdzWg+erC5tfngwdrtaOPew/v37u5EF4nGpOjUtcPD' +
  'tJ2qa2CjN+6rKfJmSycNoEh8LIIxkSJ9Q8mBim2nSWtdH1dIpVPhhxX6eujrjfj1bcLjUB/55W0IZoa3Fm4e12USQPEcWDJJ99EXxCktvUNsaYz1GsWdvq/3' +
  'th/qzEWwB6hoyX7i8pETP/I5y1jxk/suo5oOhxzLJYZW4dY0Jqnpoi6OsRZ2ENVqdU01fabflwD4pF2ECHz1iso5cTPxiSJjQEHAyElNkcIep8zp4VG7tx+3' +
  '18QHGBaj+Epw0fB6Lb4GkohIhxT56N2Y8jtgY2aJsiTwO/Tng2BU9F32ewd1mV8lHc+JNmyx9Q/To50uZi5xBTjOIKZXkg9OoZQ1E5urJz59sIECrK7U+o/o' +
  'ewWKsJmfDlaAd8h4LEYywrN/Vln0mCLdR3V9dPoxmCQ1m/A5uVZkeSRxiHMBI0JgEHxccYepovhvNaXfRR7dTZ6Jhnc86LUz/4rsMjALGMoxfDsFnwohJeG8' +
  'qYfIOKh/fVy2wlq7HWl0F19ogvICvnEqdhmAliETDq5DupI+JANiPCOAGWtadrYcGRMRj8taQ/WaFsp6srNPCKvGBL4JLxOaaPAzkVPuhhteplclC57mSJZk' +
  'ZNJJjwAgh8pX6UUJ05UccA8EoA+X0i9Lbq2H6VPoNyuLsKTUsbLPBH97S5hZnEp3IbqAHF3J3Rq0rWqeTY/ARxnkHXaKznQG5lmt7m7v4TARtJsmxt2W3LSB' +
  'ihsq4V18mnmta7JgRV4J5/M9/+0jdypIT99aG4n5Mo/sTWQSZEH+Sr0tDGnW4FUj1BSp/964bisuOVeDDZ/kQJ/rprcWsMA7d0VdAq3OwQMlerfVG0zQvl3J' +
  'IdJeSAcL7vDTj9BZWF4u6/9BxngW6LEsBLK8CLpoAErvKZHXvpJV4sEZ6wG/CQM1WcpdcY6GhTKMF1Sj59wL4dGimbsvID2MOUmWddDPmZQP3czH/lu9+9KW' +
  'cwBE5U78KbldDpNWzpWHlIZ0laJ74AQGH62f0SuZclYRytCNKPgobKuaPFUMnuI7ZXcihwzaAF3xBknmy97NSNkbEdXCmM57EOo0OmtUVzRYrV5n0ILtK+EJ' +
  'spbgmxt6VQOhAZn9gX7mlVZvrE4h74016ppd30kItGLbL9hIppWlK0ur601IGw/y6LVW0nY2krN+pFJRJaRi5drxYqD/bvxUw4e68MgyV328qLeo+m1OuBvi' +
  'xAGurl3PGt1mXqbZgvYqPE312vrV1bp+iFU0iFJcbJGHY8yzm7vMB+ngwCzzwy45W01b5wnLvHZla/FWzS6zS028ID1FBpvo7UfRVQ3FoXjLl90VDoUJbww9' +
  '5j/21rjkbBFMQWmvMnVdMdMhNs8Lbp3lq+X6Yq28sLQS2jqL66sLWxekBfYq8LfJUXqogVd3cTxkPWVOCwQOkmMuRBvmbtziRWhE05dGrLiLSg1qNPU/Mwof' +
  'B2YF9OJLISwYC2ONO41EHsaxNntQ3zclxrWeu0EHxUehnrxhMpTEMC1HA8qNTZKlYrLrNSVbys00b/bSNwBJTdw4L7ijHMajZjDXZyU8UWe/sqBe54iv+dJr' +
  'ZpvBfPI2u5skSvbxNtlAbzKECQrsYPAeV2s9/YhH9w4PfTIiZVBI61vZjwcuALyYuJe2lq9u1tabZFci7AxeQ2DhmzpSulb7GoxUbtsJ/CMOAo1cjQHq4j2r' +
  'iX+Nmt22oYUHtUvcSZttWwojZlhEF1vMGDJmE9jZ4Popqux/+68ffk9r+tEHe4yHqGJAL8gYoMXAXDMH0FlHlmTkjUniPfnWSZWcO0LLeRkY7OnagqCxREcd' +
  'JOTMzPwlBClYxclMapAWRA4PAtPKahlUqAdsKFnDiB+tKAid1p5st8LAi2lrt/ck6Rq2WfLBkKyIXrvuwL7Tlm2OzBGmyZD9IQAdFTJDbEClwWxSmURZBMNC' +
  'HeAtl7QCHkATxJGJsorAbpgks5hRP/J8tLIf8fpez381sU0qs0dtPBJ2oyhXM968gCXGApLbBQZ53/6a2QiwUI121r65eSu6v/atO5t3d6M7m7uv3ru1EznZ' +
  'sWb0zbdJopPRTnyStAgZv9ilsBQOT2A9cLs9SzYuwLlvPSYggOHjkDxocnQZDZqqeg+jrsjc0gwHvdKLZ17IgO31UKansaYLxgs4Uw2kBxXsHuMUoJkXirjU' +
  'pSA9T7EcUT0dTS5zCAwtgiT7neJTo4TM1h4KOQ8QLvKRdtS43DB3CuxOPuqeDDrXPdEoPx0HRFh2ymeFIDFiBa7vvrqQ2/G+kiw50WkAm4S4hLuIFXJtnkpf' +
  'Q8MmZpWlUc7pqgHgqkt2z0ivSL9DD+YwSqUClV6fy2loLkItgvve27tcnMsjTMJxr62O8vW5TZzgvEEQ4MmcmyZF+6/JbTNDfLyTmU3uUWd70pEi6jQBa6/q' +
  'T1XBJhhPSXENJyiFQ7g2Gg1SxWknxYKZzkIJKFvqGt15bOEkcVMPcSZ1XEwW2Cg6jvuj9AAc3FCuJIWP532KE3K5cM7JPV+C8ai+WI1e29599daDtdcAdmJw' +
  'Aqx62kqiVrKvLtyTNI5eWdspXchsCqTntXR03BrEp5LsqNGc8mPyfa90hkcTnSN9LmLPmofK0b5aG/XHI8MlQP7edJhU1XQX91xTlG96KgdCnr1VRM2dE47p' +
  'V/LIohsT+QvYr+QNq4Fa2q7JgMdhy9cyjIQbvn8d6jDGwWMEBVVyhu5jMH2Qem3tiRwYV6FqZ/tUcsxM7PVi7pwN1cHY7LInhQWLyIXv1LsjGuKnJoj1Ux0L' +
  'w1iVIVBPiIbxTL/d19wZtV2Ed7otMbNyJ+KROtf0eZ+Cw1nOZ9C8a7QzqEC2kiwsEIEAuTdjj1J7MImfu1GpRBvHvZ6SLyqVa/P0Vgs21o7mWeZd2052JZkO' +
  'g1ij7ghTxcSC2ryCd2gHNO4dnT7gstkKwslHQA/m1kvWLSKgBagytyRTbKsam97pqqIzqdqLZcyY3C920Vf1jYiCn7tco6IQ6h5skMGRAdaB/4W87+6Q6Zb0' +
  'g90u00cTMmGJZJiGjeHe6x5rdkaKsHqLcP0uC6NNiGAM7mBOGO2kYyDF5hBR7Ouvj3ujJvB47lZ7ObvXctkNvEOhDSqDFDMDlGYtOmaPGnEtcAwcdLyJeEny' +
  '4/gAlTNBpzGnXCevWPhsT4yuu7Cck7kfOTbNeSaSgKCHd+ZCna23Jj2skbH8ulDU8h+K1im08zXnDG0gGlkY7iyPsGEqaoSZbVdpKwz34G96n7S2lUT59JEv' +
  'XuDUsBdEWTFkp+hpRe9cTBM6sFw+wOzBW+lVBTttXbu4TtyGql1g3Tf9Aepdh2+hGO6r3GK867Q4hL1VpA3+tVRMd2tKTA9AUbgWFzyBqqqmqSE/mIgJcV45' +
  'L+cqcqDquS9K4D+AJUujNqeJypOwymPFdbMZqAr7T+LhMbkz+6+68RHEwIReDXrkYgjTxCviTtO3emNPgqE+ogRzX/F5va7a7ySPsadUVlE2d+Mbxt3JjE1I' +
  'StBQrf4f9f8VRL7g4FDTLjEWk3u9TsWi+2oJtm+9UOeS6lE1unqldmVhdWF5eVr/xsPWKDzdB4Oz/qh30emm7IHRWquF+uwXGRBXFVNVBSdB83k6hnty7YCT' +
  'ZQrZPJp/0Tkn4ZlPujqHozhtU08N5c2nowbwIPTSzZd1J36qC611TD72HMEiT34gRniWixGqJOxs9Zcit1vgv1RcYHwFJ8tWpmeEKJ55nM0GMN7vpCNd6EGi' +
  'RHwvS7G5CSbcLjnR0XpFrk9nF7LfdrLuXdPmzI32zlwFQuotW5d9moGKKeW5/wJnsYmh48UOefdR3Z7I0Wny41y6r7UPlifBtHLhj9ykXfpkCy5WdcnwsHc0' +
  'm/qFRjN6U4PCPc/gu9iYBl6H3Gr5rLLySUD7y1rS4d34bpEWA+kYrxvl9cqpGXuqcyLwB9nqv9Kw9fvq+krQq7harRZmCr/Ao6BPhsCiLut9XdZ9Dwan20FP' +
  'DsAIhZ0HNVWTlRKq9m5yqn+D7DdWLN1h2gU0nJuR87bhOD9PplRRhUdZElHks2k9cuqVFZ1PFzKtwhCrnhNlbvQSvM4RxoN86oKC6GD1y4Xc8HJnlWcPdJlh' +
  'Hwf8enaQVEVMpSXaaZCMwx0Qej6zQWepGr22dvv25m706vbO7r0H34rOmyT21RSSvJ3txvswRk1jZRJYKXpx6bCQdUwvp4mG0VB9cXBMXItt3lZE6xIQBmXr' +
  'nkwoX2Wv0HCDo3ifr9HAVKiXOlA83sehVWz/qrgRULtDSdmLBVI3KCI0gs+vy7ks+RUx1vOM9ZjS9sqDgBZ9eaJbV2YNbMgLlZ1iA89keAJL0tLMke2A5UaE' +
  'e0Ic+6HmBrMzBPGo+sdjPu+IWawHbx86kTghR9PJCmvEwsaOBF1LCXDc8yl9sSl09Fe8POGwCTcmAs6oGrUMHsKOaYUWgkACuwOFCC6KQyL+v/autTeO6zx/' +
  '568YKkl3t9pdkZQoS0tTKq82U1oUSMoNIBvCcHdIrrXc3e4sLbKugCBAa/hDk+bSoEg+CE4Cx3Ds1EiLNJ/Sv1L4F+gn9L2d+5nZJWUJLpAAsbgzZ879vOe9' +
  'Pi/0qXvUr4Ks3GklVAyT0WPuEP7BUAA1nWIQPvcj0w+aYxVdZALUU/9hzahTj0GMsDRFVKnqKfwIQ9OR0sILq8q7JrjYeRHEFdvwZdz6QdohMaHiyCj89ODI' +
  'eCyFJNzyhrq/cW99694bJpbHyj0D/bExBdIhXIvvI3cwqekLeYWu3L+/u/P2xrrfBS2c+v0YZe+RbmhyP5SoFnSDpjlUlVTjh3R347sba/sb68lfYQThg3vr' +
  'G5xbTz1309t5cRss9UUJgPayu6slUO3S6ibUgxlQQotJIKG9zExF0Kk9csIorien9yLiRipL/jHZH51trRe46hsoNb/iMXzViXbPnZE+g8DSmNBkfw9/F2er' +
  'uOXmVVwqc1qd1w6GmAq3dV0jJCjnVRfc4KaXjeQ6h5CrmWOHAuxey8xOsCxqCDXbJc4+qkQkrk5ItQIjuDFfX7QzqFgAD+zdyI/LE6zgD5k8lXdyjjERAnCF' +
  'In/LxMlbmQzFBTO2FyR9iO2SKWH4/jRZuhZ/d8AvPrBm/qbpq/Y5xeybt2iMpa7BUT9R1o/yCb3KGVVez0+AZbqjbRfQUXoQ61psUkroiHjfc15OPkeCwGF6' +
  'O9+cWzRTWFBRg6q4Sh+LDEJ78cTK4h6Jl0EkC4Eg9rAk5EoLb3zcvKFZ48KsgXgbMm+wzZ6FsdyBllOOsAd2Jq0oQ4vSRPTF1OLEYjNZ37i/s7e1f0EXMGTF' +
  'JRuH59Ggcq1M59BgfVBsi7JLMQ2fVAoIcoFRy24Q6RdZDkq7OH32mhcxUlfLfcZqBa5ZF7NtRkzpF7Zvsu4pKOVfqpe3htqeVHqyL5JjxN6XIjXaj1wFsrwR' +
  '5XFfRNwJexJ49tMhjC+Tr2nhRicEx1dz1cBO/awCdh4FhkXV1Yl2xYKN+PLNirDWxVZF3giVS1gfDwerfmo4+4RyhUERGT1XB0L06OwNdEZ0CyE5IB9FoyWF' +
  'flooPLogefjrQXg6L3gsUiN3thx2cjLRihsQjaWw1C4qs/ECdlFVwyS7aGE5y/lAzXtQqNj+FzOxsfGtVoDAm5SduhkTLla0Oton0LFARQ6cNkBF3lkHtrg3' +
  'ttvmSWgyKSUv2i3LO5/V4jNvviQc8XhmEzRvb/TC3IsUfGwbIU7GbDVQJoMP5FMftBPFLQTtys6T8SAZH3dzMUxcAxHKU28QxghTk4KtELxVe0Ead/Y5NZ2d' +
  'pe1x77xAWDs8PARO8tvESuJYriUP9tb3H+2u7G8wdJm23aHdE98ZSadK2W2v4hx4BWsw1BZtRu0ycOm+FTZiOsKN6Q1btOEwoqHgle02MxieSwGONySFbjm4' +
  '7HS0sQx8dm0w7JL/rn0xBl0hT1HvWYFlVMrEDKMFFsqy4xY7aZMOWmAZZfrufhmj+cGH3Xx/dPYmwQwU3lg+HVsOmVMojT7bVmVAQEEyJ7tEd5QRhGMZexx0' +
  'zDLWRhj60FarMyx+40y1hebQZL7YHPpWt989ATZHhpXAUZ2fm63UXrL9V/YRdJL/Uhgbryc3prPcSgWaDBeYiGftrYJZqGZxB0Gz8I9pc7E2XaOkM3vZ1mI2' +
  'tI1LrMWo8V/2bQDiGlpgMFBGgsDoUGP9+geWjXer00o4+Rj8uMd5gbTxU6fnoTuYUwgp/9sTNkwrS7WthGzJL+JbsQH4R33Hat8WYtr0UcGFFiKlIW9ZKJyO' +
  'GiPIaNQfjLuHiqySxTzeH+pBLMVRie17GvnMYhG9e0H6NJ21N2GFpKjhOfvXl4kk0RETtZ/j/XPbN35iOGlHT1FmBTrinq9y/ismvEGGvAoxq2hq1vmDhtmI' +
  '4NLgxoLzBZcfgW9y/kNopjc4jwxRZ3P6lKfgF0wywmRALWmNvBU42hJ6qED5YftlNZ3Q5+s3dKtVKzR4u7eztne7j6fWT91sJhvf299dSbbube4k1a2To9VV' +
  'YHUoQBcxJ99Y2ZMGapdQYN2HzdTtZFsgL7ASi7S/W3AoEHtny80SOyLWIED6GuKtNlRIX/LdElNZ/GUjkyrjLWMckmwLu9/PrgofNeF2HKXYL3WBG6EQKqG3' +
  'LNqxvrrbsaRKGYTdIH/AfL6vMrMKdE8EgtYrwm952otAuHXn7PqwhxdLD+utiMoR6z1emtGIb6tw4m7eQAYDvVY4XUL2RIU+VaujDE75+1k9YdNZzY4KGAms' +
  '5yZ8uZtJdrJk1EQo1ZUcM3892N3mevHxoE/7TmVlkJqrWD4/7Y2tMApOzIdfsHvRsrTOnv5RrhbvjA216g5TK+vJ7FbJ0seAdAtWP2D3cIx58IneD/Q6gq0r' +
  'zJ/VKeL/VHK+fdWN6AbSzAh1F7gQakWxH3ia5kqiREjskezV1E/DgFh8mlPlHY+L8sNO/qSC3TmPNcP1/wJ4v88k4Qu1M/tKmBthaUY94w5g+B1C9iPMOkL7' +
  'g39edyYPnly9aiKA9GLIGSQhFHvHFiExlte01c6U9474A1pAhAnlGae7pwv/mWchenBIj5xJh+dqTHbInxxa4VTUMeb1eth914MJPB26noC8k7awE8TTUHda' +
  'Um1dApdUXU2VvdEGOzwdkk+gnyIPHhuHQKpf3TaHKmGNYglhaZhJhG/ghxPvVDiDeyBsm0Uu8HPkU6WJAY1Q30xYYZ0HDMwhbZCIr6M/LtvPEVWO3nAm7BDh' +
  '+2roylU0MorU5W2M0v5SGeMYgCB/cKGLQyOKIuO6gxOTkzuZYpSRia0n8wuC5hOyfhOGyxa78tEqB1KH8zJZjaiZry8/jTBfuBtGJ4Q4rSFIHObLuUQ07+U8' +
  'nZr1eq2Z7G1sb2/sJvvA8+7BYFfW1zEZ+PqDtf3pvQ7zrNfLRpSgfpdQk2xsccsQg6XeTHMqaPnwj53ARasyDQcxO1ul26NaHTdZmsV/taIclgVeHMiLA/2C' +
  '1VGeKneP6ufZJsHOuYj9a49700CGzeg96BDCL5vvE9neHSKOMb5DShKFzWLr3OwYq2FOHf0K8d+sE+gKgxFpVWHwxvMA3TNzHUJlFC6LCe9my7RVyzYcq4JF' +
  'Agkq67Oyv28C/e1xXoiL9LuuUt15j/2IwmDE6K4Ncv1g0NHW7ek65Sig/FqSgjNhwGQEjuT4sWy3yIIv4esIWr/5HBVnb+VHkSoIG4r0eEsSAUUla+oTlzwh' +
  'YeelJXH7Y3JViAnpdoL4T002AFcx5JGt6LyrAMyS9YpvLqCYRxfcpaL5JbfSD5Ks38LQpSPM3AvX7kGfUqRwnoMfSK6gxPpuMD4mtS82zPqBjHOtHPBuzvoW' +
  'M3ec5jtSHmnWQ/r4XToL8rc6D0sOJI1KcvQQW5Hy9KcqPsN+dPJ0RpzhwugtQSXFewsGLNUh36aW10nNaXQpBak5cTl19uSqHh2MHkp+xLoZ2hxfJqpJGfJV' +
  'KmLSR+h8Uf+iUirG9R6hs2FwOni+PJFanqoPuCiiGmb9cpdsZ11r4fcHU3/PdM3z5/H2r3bn8Z4HiY/p9UqnI5qIkDwfZtn99rgIA4Jn7H4vHSM7sZkR77Iw' +
  '59HdjMWCxggTd4rw6OXdmp+bSxrSWI1Btq2tm44Zl8ahQHRZwqvsaDA6F0uBKljqO5P2elfu2GDSSfUNTPeR9mqu74gLySFNdbPczcsMz/MAcj7+2d0k9jwA' +
  'pI9+LAQ5HRvn6DYzvASsXIsOfoJLTlvhZXp4rmXQAshKPHTWgBDoK3X32fHpyYH3bJQdIfhn2y8LV0/8eXYyCB7lbf/RCA5Io9ftP668a9CJOkoWQBxoWwf1' +
  '1OcJsKMNFPBCZZVTpERZZWlL4JxpvxKHnFBy0XrC2n323fWL0LsG+hZiyfI7G5uEW1t4NfvSptThIYPIOn3pX7m3iZtnxLrrVkD0GqLPJ8ysHkihUBXlKsoY' +
  'FidWrqwBZcnzWuBKyqQExc+cTMPKnAAXc+ISEkoCGHIwlgEh5FV+w1fSZ1xObAnCwUjIGY24eG00C1goWbhbOu10GoL6fxlm17sNHI7Xexem82R5hgtLSZfb' +
  'p2wVARlnElKkUlREvoz8B4pLPLSRhoguFTUEFOo+EqLA7B8nY6HdHyb47bQXNmtIXFHTUEI1LZXctfvAz0z0igqLOBlEGkO6WdgOu9IFn6DPW9EnSGG3gcBG' +
  'vjPEt+jrKURdXbafZR0+XsuBHK+97VQZRdRYCVdGr5DRnY3QhVIV7j8T2O2HCe/l4NQTNznrxH5NEKhLNdBYHrjmmKwjjTzVOm48KyWVybGToxZTZc/SKSjr' +
  'D77vp92eUlmKdvzB7na0QnaMUKeHNCX6KL1ernx3zP8iDYhk8Humn9wiIpjFB4N7t6SBdXg96jIL5KVZd2rRmxzz+ehfTcpTmmOoaLVyPB4PK7VpB7Oe9aAS' +
  'oFrXknWsLqHa3SG8etcGOIW72SFSmaliHnOlh300VJlXxKGhZvtDcK3opKwdHeARuiHIm8fZeV2OND71UR3VN1Sg3COCz6P2iaBdXtdXRJ0JP+7dFv9Z15mX' +
  'jk576Yg2ZUtvT5NrSF4oOqw+Q2KKC9eiv9hzWLZTi37UDX3UfbKJT8tQtfrlPDEcqke0bBJ35lg8UmRTTdU6K/0FIl8jrSBPAaudjiPoBTESvAz9sO0aBe4l' +
  'FnNDbg9ksZA1Hror5FCZC7ubXIRXKvY8UbSWj8lkdxOtAkE3rgTpw2UcTLjvifTb8zPxEblds8Ke6mgBKPeLuHoUGhvQyMh37iQ21jNCOHykNkI4T0MWlK8s' +
  'UXwoYuDqNLoeD+oIgWzsm7PiGvjUbvQi3yipsI72sy3CFy7iOfVVw94F4SVieA62iVI3J/v9yS2mOjnJMmsK+oaoH/1nos2yrvF4RB4NMReHmUReRj0dzFvt' +
  '8OAn9LVvKNemu3VyRN4OUnvoF/EChl2o27btxuy6Ytb9QC+s1g6wlXZpwowHls7IjAMF4RknO6fOVcPyYJk9+UHMkuxhl5T2zjdMRjoHBOTBsDh/gZJeHTtR' +
  '5OTRhEWeT209vKWth+sre2+u7qzsrl/CQYtbX0/zY/JLd1BI5LB21MspUUhkQGQv1szREqV8eOt8tTuo+lgksT444rX7qgCLxDSrQUgEIMQiOvmUACFWx4N6' +
  '8rSXTVuPlF0qSt4bTLFWr8snU6XbeBVQIyW+v8oadpTvlaOHuHzTI/winqAVzdrCCu5RKNxcXbEKHf2A5tZDG1adsLBG9KMA5cOlrmQUM2AeNs0DIqDzX6pb' +
  'dy/FWxEJCnaDef+e0pEVIVvYY7jqKFN6Tnz1kgWe6NSlHTDs6Smv6anDNJs9h9U2dH1x7CnTSPxzM7T499Z4bTzvyDHzFgM4mmn3UkwSi2Y4ZB8BrtjBonnR' +
  'Y+ZmhfBZXzsjhB9/7sLTyL4fcYYL2NZqGlzLBhXgDddWwDNL8vSFQGeisDOJ1Ky6MLRPzsWgYpCTus87yocz4dUZvigizPNnz36VbAMNDuvXB2r4gnAvz5/9' +
  '7L+AbefPwnYcGJJhMQiJDSGxYCAkvrW5trK4smgn0Fok+AlCCnEAQoZTwIN8MwBChFNoIZuwhIga9JTyhVGGt7zFR8tBEmEQjC5wu/mo7drnhk2tzSC2DxVQ' +
  'eevatfe7qY2SCszdybXFORUtL2PnzGeL2ANJdkZ/u8NCyI8BGR9B/Bm32pibNtI7ez1hbK35JfQ45xbmypIZ2vAiNxlexA1jnIB6IvmtLwB2EnY4jmGiknjS' +
  '6yc8Qa/NzfkZ3bg76ppoOtoiXJNh01Ys1dyMbi5OiJ/TzfZMjdBlBRoSJCVk+p4az9ivh7Y7LhsWoceWpgEdS4RDeBmkmWtWpDl3SbPBrsjjkGD51IBgRuKn' +
  '2qJUmghcOXlGwW5FyivKCe1U8zhJLq5R0WIUxtYwMglYErvGS9xEtW8WyYzTmgJUpfmL0RP7ulm7sbq4ue5Rl1xlR9+PE5l8XE5h4ulbCeko5i61enqOgXpu' +
  'Dw7woRvvV1MoSgF8kt+JaEi4TdgYDYnp6lWLkuWTYI4uT6wCnCNXe5lJ7rOLEqsY+FFJWsUQ8kjLzb5zFIIceZK2JcOblItlyJEi6QnibT5NPnIVDYbd8XMa' +
  'ofxxcq4E8YPuwHJOGTbhdzRhXSSPJCYMsAciCraumI2jbYgJt5n34EZDDOH5RfboMqLyJQbPWl9tHkJ8SSHBflFlRmH9nBSaYA6yentzTteAHxXUol4ppIvY' +
  '58PjwXjwYNSLfK5eBZ8vzi/o72FOHZk0tEb49gRYKNL44lX7RTFWcWl6FArKCM9GLL6zIlAK5qSo7SK5JujvqTV1t7Wm7v6D1e2tNXTx39za3rhcPCXS5c3R' +
  '4IRXuDrsBq7TCl96UngHuQC7Ho5LF9P7SUVWz7ge7FQYd+j23AQeus+XYrndtG0DB1bN1ZhzUkrJLsypUfH0kmjRyuDwsNvuYu+VZQGr25GnqkLbL2PQCRxq' +
  'aDbxhe85P3GmdeYe/PoboMV7OOREdjn/w1m284J8dsrUW0LO8oB+1+NfIYM36ZPDDA4vG8Ty1XP16VanUqePqNS7Th42vCSGfuY7KI3HtCwhntKxuLHGlGDr' +
  'DJlo2VFnTdWFGu0mtcO0Cfl9yr+X9tor7x9VZTKdEiAVjQioHrOGnebjPfodANU7b1tJ/7TXC2pZE0uFVLm8TMUI+fH22sr1lU1mpentneXktTkPFNK8usGv' +
  'OBM440VubN6A/+kMxAZaZB/7hQPwnZv3MvKnEEd/2Pq6sE7Bhjb5vPCFnolgtCCPkCEyiAS/yNrQJYZcgbrNqlIvtk1/NY1bRc2+M52+jMlNoEo5X+roK0zC' +
  'm3N4SRN6MDhzxf3eQY+ZavrUknatMlCdzoUekYc5xM0jHHJWHNnESr8uihRPorjhSBQlehXn/i5Tq9yKq1Veu2nUKvS3K/oszn0nVKuI8GTh6d5aXVzbvOn1' +
  '+Ph6AX6vo12KKJXeg73XPTxXphVL12QNXXl2w0GFPnUPEVPibqL+XEUJcu/tN6oLlIimC1Xt9Hvn9Lia10RQOL5udRgmU/NSd4sSz1+JiWcslfyNuzCqrkDT' +
  'V5uJanesObqp1TXu4Hj70xhy3FswEDsExBbuaDjIHd+lhMmRTl+3ZcrV9cWNeVtjRCJtD6hdQ/bGfHMx0GhB/dL08E6luCfOMNXaH426nSX8TwNWHp6MM1ju' +
  '3ulJP2+NsmGWjqsL9flDEMUVnu+EA4JnuqpsPXmlLkpwpVdSBfYHYzi5e2TkqyMVx9/0kwVIr77ddMzOTXJVqAhurefwAJCJQEO/vvr3fyIuFe4bjWM270Tq' +
  'EGbJ939WMV2TezRozN4v/hobUh1HzHZna6JyM9AwutUsip6iIIjq+bNffpxwb+helKEWwiJblySCHvPu4lsGo6GuJfNzc74wbx9KbKlxkI5cpGcma05V31EE' +
  'Dir8jo0YHu2FTdOLzu3xjfhE33IhxJUi+Pmzn35iBelgs/b2JBA9oEY3XvWhqTq9uCudwnynZ+bSBM4PZMLHy1fi4sw7FRzOWZOte+9UaldekgIOr57D3uBJ' +
  '65gwupZA2s5hJw0HXbkd7BlzbjTTD+XRMjqEy/F67fI3Ufw6PvPMHN6Ne5KeiamBNiL+tDemc8+SXsnsRmtoNvp9Mcg5oYaHJgHd4kLzJhTw59Sl8GeOzcLv' +
  'R7H14RY0FVw1ZeaIs9AcceaYI2ztXnA6a833YA9UcbZbE+9tOj18aFpEyBaWwqvcMRugdVIbiSPmgxL6fGFC8dUX/yoOhkImvHsnQiiqwdWkHmhVzsIcJzEe' +
  'MUQPvsUs9cRCEMrZaVa70CTGZqzI6kJeov/zv598Qf/9KDqDS1OoWi8oj7+AljVQXziuTfIsqvQItBS2qvLlqCmmE49nLeHL9obknaZ0CSXivKWWsZIfFkrT' +
  'jkRnCaJjuGu1xnNlfXXne8l+BhO8dzwYRrUuM5cVnUKWYApJx7opkPdNR40jfAvNVOevL3ayo7qwePVvrd5YvD5329wg3T5xyxe8SMxBIhNPKFhtrq5uLtwg' +
  'FuJHn9vk5dUJWBGRqm6UEb4kNY1UM+z2eiyJVZ4/+/GPE3Vskj3cHxWqncaNfxLrsLA4X5+/PV+/jlldFmuhnHH1BcQcd9jebl0VE4XuY6d71EUZQjkvJVSs' +
  'ogUhv1cvjY2bUqMh6DR7JcoMnxd17tjpWtld2ae0UbE2ioSkSvT2qhTITpa8FGMCZl4Na/4KGPOrf2HD/8KG/79mw2ccdvgl88DfUA54Gqb36ZT2yIW5pgCO' +
  'vbWzvrI9nRXSYmYdGCHNsKqgganApDA8wsYneqEqxQhpqmQvBhv0xVSJeDGErc7MdGfQPsVMQM2/P81G54wTMhit9HrVStPHu1FuVpgd5k6SFaGi64gB+pwt' +
  'AP2jWhm2REkvvmUNPmliTRwdrntzgJ05sIIRYP8AAdDBCDVtE6VBY7iaKQtExxSEHTStSXthvpnc29nf2txag5t6516ytnEPttT0mHUgWaBfw73BGI6UcuK3' +
  'UujyC8mgC4Ur/LZPj1H+QnRDirwi4xELCNijtY1HW2s79/YIbIoTJsPxO0wl2TKwgHxF0TNgPhq4ozFUMB31+WEbji2rTQ9BXEx7/JSgE4e9U9Lznudw2qU0' +
  'LWI9IVdcqRW6dDwY9QnHinu2vfH2xvajtZ3tnV3umbg6tIyFrs4JlC1jXD0Rf7WW4Y/rlHoFH3DOQWpD726enjWJ+a3KHqc4WSuCQWZCG8TVg6VIWZosqyj9' +
  'zqNFcQYrSNLth2oSrSqoHIfA8YMUGA7KQmuBBR5lY4yl2+owUiH7GckH393budekgAfEVUt7yOanRxmmQEIqjFnM084jnov8Uczphq7xh+9W/OBY1QK63j+1' +
  'sQvhpnnMWxJ7VSX3AwtZ1O7tkgIJ1WlWoDTVzS77aKZMnH7n0/a7zkPPyQAKDEx1RG4q0NGYnxb2F4QMwrLMXd2BOLp/m6OL21mDniiEl1mrWRtj8cIRQQ+P' +
  'eoMDGCe5Ggxh3wz66hdCY4gPgi4xHolvgvzbbuO/0/kmqFnjFisTfBLCKBL5/uIfDk9H7eM0zzqPaEgXr8BJ6n7xz8nitIun7BJt50D7xpf9GG4RoMGdtfRk' +
  'mAKLHdQQcdc4oPvdilWStTduGnNSviDpPXx9kPb8ItYcEFKEV6Vf3Bo1ulNMKu6PE/d8O+5cAgfqmOJyGwd6PaNxUfDa9WMRSB6lqONBm1r4YA4PalCyrEbb' +
  '/2HwJIJvgJco5te0wuZUXGJPkOSq6HVZs13J89LoOd2gFz/HtKRPuCF9AlQzpMQ47Peb2dmwOzrH+xxdM5zfry/jMOIfzvI1U9PXDVwkeAdXgmK97P2sh+Xo' +
  'DyxI6e5MOZwQJs79mu/Y+9TEFhpqZkWPybxZLy10CpvmRb6xX6vFu3YtoQlACHCiKEn1etJJz/MEkw7XKM9FejoeyF1vAh8VQbUjH/WzC4Y+8syRtDvbsxbE' +
  'Xwn5GjqGCJ32yjVw4ZwQSix0J5nDNaa/YW2vJ3+d3Lp5Yw7/VwsDF3DQy8lb6fgYhK2z6nyd/25n3R5Xd818XYutJmdrr0C3+DZVadvhqoEdA2+YkUMUSdwZ' +
  'LeSEiOEi+BGQkVFJ9KMvFUDN70nm+g+FbfYJPPojPfpv9khlNHt0R61g7hfyJkXR7+COo07ohc71V16/dnAn0SlXGIznB2T3+JAfBW2TCzzOECN9CniOxvz8' +
  'Nw40tBBHP0G0tY/p5Uf0+w9kVPk4gAHly7mleD3gh9FZCuMx4EoGFgX+WgGe2ltuey0tr3gTfKp2t+IIE052hkAG7WNJ4OJvbGUX4HB5vRNAAq/Gqb+Oo4lT' +
  'ezuiBinhKH2yu+aYFFTv1ganQ2icM8M6QPLtFU625eJaUk3oycdV+siV/LqmjCgUxtmWjlCNHnalc77GKn0bXZxb/XG13eRnTmirFIPzxRN2Zzkxj2arJRca' +
  'vC9++xDBMN+t2eczOGHtYZ9PWBOZVDlcmvU3x0s5eJvj9fzZDxm1A7ffZ7iDT/soUUUyOH9Oft72ySJgkM84n4/CwJUhX8W3CBmWqOjb31mAhL/9gTLa/boA' +
  'ZVmZ6tCsJwAjH7r9pMbpGEWgdPUZkgvdPTp4NRcekUAyxtmWnZIdjrL8mF+xxUPtIc54xdJxN9fJOottoIpjZpQcslcGYuSoQxqtPgidOco3tgyhcDNsyfah' +
  'XLHv4rGxXzS7BIuvU/LBP/CpLa4/5FucviQZOiOZ3w5i6zf1FNpBbNbjIIitkvUbb6wSzAnQSliOhQbZW3AXAQN1jFsSJHX8fTw4HbkFuv1TirhVj2CJdEyc' +
  'El1ttZ6IUm2Ytiuuep3XRXTq/ZhOnfXieKk1jENTW3sRDYZpuzs+5+zvvBZo2mguLpIv0bzkeb/iWRWmiha75UXiUmlCdwuDyKwc9KYXYgfDntB7P+e8aGJd' +
  '77/rS75fO9ZKG8PVrZOGd0RfSVzbta5rV4xGwipd7qzpp+Nhxwr728aEe9s1KbjzH5p2eZaOR3jKI7GxtltezLoIvWYso7tFrrhSQEwNaW+8fOVKIiBEy1d6' +
  '6T+ce563gfGBopoLnG3VUG4HtqPXsP+JZFVavoIpZ13N5fI7pOZ8h7CRjSNbcXCxFVvMhhpSfdcCd9DQOfAJ9LXxZASb9ACO+OMG/hYTQ1+H60Qst0WBhpHO' +
  '3Vw0sdUdXhik3ASx/tX3f5XE3DJvzq0sbq6Qjv4Tuhx+rtFsiwHWMZdabFdw/KJ2+baocEjTHfLrwMgI7aET3NDvjEJHPbEZeANhtUXOHo4Sa4YZJKqQHUGs' +
  'S0mxMX1iYwKF7bKobEkXGGgk8bX/Dauosa1IlLSh+laUtPfQSrtJtXz98d9/tkH0lTNS31KxTQ4FF61ZH6ccc8lST+2pnJXFMKpDkptr7mpFPy350goc57bJ' +
  'dEVfhRc9hWdYtis1r/SdntWZwijpIncaMvaC9Ie3jTpGN167cWvVvihei1k3hWCRewVUgUFpsDjixrFYV/9vztdUTLXtivHV5x8azFpm/z6l9WM42d/xSaV3' +
  'f8RTWiU+xwnyVeOcNHWe1U+hBpbFBXuRuLbRw1isNJpVxDQyxhjdcvuRkAYomU9nPwrArA5Qs74yBpbqAA5GtdJJx2kDBnVQ4dOMHRRMu5ALtc0TMf7VomnF' +
  'pMg7OSXUqOgIqbRtU+jAdU4Zau0Op2enl57mTZe4fRvvi9u3ryJl56dL8kUhRrtgVxSUEmRNvT/Q/gDLKSPe5Wlw7KRTzKI/bbIB+iZbQtHsafLCSrIm2TBY' +
  'gvm6LBncgNpHETmnaHfZ9srk+bNf/iTZ3np7A0NsdzYTEDD+1jZLovkxYipBn9zNLOt4HpaYr0AfLZjNjV6Gf66eb3WqFQQpbRxmCmZQJn9A/o+TP2pgSTud' +
  '1YCSQ8/i4zKbyyjz/Curb6zsPXqwu40yDucbBubi/s7ePso0pIvOW/CqItu2sQ9SVgWK4Fa+Btut219qH6NeYbx8Oj5s3KpgYjd0m2z5S/RBkrYZ3rcCw1JT' +
  'RmLR01o81x70tvlePuhXnfR5BFDbRBFQxwPS0Js0e+ZP6xY/KMb/99BWHAnzA23sxY1Rqatk4/TgJ1+iKXdIVtvnz374MfxC2s2/PkKJ/TRHThR///TXxvJK' +
  'vxInnBQ6giqhM4kNtCNazIrjpe2Fu/QOG11xXMMePzxrPobzzkIwNePG+JB0gP47mJjTeCK5GFSSCYkvfJlIvLWgj+7llNBuDW4lqJEupySBk5Vn6UkPGG04' +
  'JYMhHh79Ga9G2u9ysrz10xFzQbbC9lY9qVrGnhHq4jK2vl5f4KC5XHodXWDtlewqMso2g+V3bR9sVKNYP5dmrPyI9gud0xApGbIvqA93C9wmffPSjO0Rw0TJ' +
  'IckqQh0m8fmz336WrFxbJRB75DT+xGi1LcNMJujbI97kf1bePlop9alGt/05Ff+DThX1B/YO+g0/+JN8jKW/UH9/yGm//6zUZB/yMvqE5VGfgnxd5RNpP2ux' +
  '2NuuRN3KA8Vr8hF/ROnnHvWb6cHuKbD8hDs7HoF0zRXvsMsFEBR839IlMb521E37Y3okf7NvN5KZJm0Clc/yaajiMkx2P8YlqEGcqVTSXZ1G2sklGBr7lwpV' +
  'b8rEBDIj+w8Ed5QrAqCzE79WgAu6zz3OJMGVqbp7Pta+KOUr5FIgW/BRP32/ewTy0P5AFximbNAPEoH6OT25BcYPbnBe5XqysKiQIw0OJXXP+I80VDp3cdIC' +
  'Dva4M0qfNI676MJ8PiVY7N9RZW/yN4QZq+ud1AHV4tfeA1NxYRcsSFmFX1kCpxtZhhKo3DpGKk5sWpBlX7hdqWdCo0qPXYvuOWW2lk03Y1zxDHUs9O4T9nvS' +
  'YsWOVsTNJXAtfMHWjXOhwQ7C42g6ginShHGM9cehtdOlFbCdUZQ7Rd3BBkdKkqUjtbSeW5w2LYTuct6953S2nizOKf+LAurqX4ve93h5UhVPZ4ApoXwQd+Av' +
  'ZCfxX+Qr7sz8H8bQdcKYKwQA';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
