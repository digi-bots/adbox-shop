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
var GAS_VERSION = 'v2026-12-01-tg3';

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
   দোকান ও অ্যাডমিন প্যানেলের HTML gzip+base64 আকারে এখানেই আছে — তাই আলাদা হোস্টিং,
   Vercel বা কোনো বাইরের লিংক লাগে না। বদলাতে চাইলে /home/user/adbox-shop এর ফাইল
   এডিট করে `python3 /tmp/embed.py` চালান। ফাইল খালি হলে Properties-এর
   APP_HTML_GZ / ADMIN_HTML_GZ ব্যবহার হয়। */
var SITE_HTML_GZ = '' +
  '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';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
