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
var GAS_VERSION = 'v2026-12-01-tg6';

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
  var u = selfUrl_() || String(getProp_('WEBAPP_URL', '')).trim();
  return u.replace(/[?#].*$/, '').replace(/\/+$/, '');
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
  'spP4L/IVd2b+D9kY2r2YKwQA';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
