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
var GAS_VERSION = 'v2026-12-01-tg9';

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
  'H4sIAA5CGWsC/9y9+5Mbx3Uw+jv/ihYYGYC9wOKxu9yHuPY+pY35Cndp2dfljzUAZoGxAAyMGXC5Zlgl+96ISTmOcm3Tzicpl1FMkQxFS/yYLzZdlZKq8pew' +
  '9A/Ef8I95/Rjunt68Nil7HyRaRIY9PTj9OnT531ee2X78tbBd67ssE7c666feQ3/YV2v3z6f8/s5fOB7Lfin58cea3a8YeTH53PXDnZLyzn5uO/1/PO5G4F/' +
  'NAiHcY41w37s96HZUdCKO+db/o2g6ZfoyxwL+kEceN1S1PS6/vlquTLHRpE/pO9eAx71Q+w4DuKuv76xvXn52+zA7/psvxMOWIldGfq9YNRj20E7iL0u228O' +
  'g0Ecsa+wi9Az2xgMotfm+cvG7Fp+RC2DsK9N0O7/i7d/wTZHx/SkPfR6SadzjL8PHxohjOf1W2wg5tIScxkMw9aoGUdltu83R0OfDbzjHoyDi45irx+zlt8N' +
  'bvjD4zIusRv032JDv3s+FzRxVp2hfwgT9WJvNeh5bX8+utH+2s1ed+7V+hZ8ZPCxH53Pd+J4sDo/f3R0VD6ql8Nhe75WqVSwcZ7hHmyGN8/nK6zClhbgT/7V' +
  '+g68P/SbMePbkYeHrOMH7U7MPw+hfRX+PQy63fP5V2v1+uZybXcpP89fHXhxh7XO5y9WF1it1qkvdUvwYclbYksMh6mWltjiG7UF/UFp8QK1/qHs9agTxH6e' +
  'hQOvGcTHML/yymJqgFoNXvGq0EOFd8Rq8E+eRfEwfMtXnfCvJbEaNfF+2PdllwgN+IRQjuJjxIXVYRjGt84w+K9UOoT9X83vARIM83PRcRT7vdIomCt5g0HX' +
  'L/EHc5HXj0qAmcHhmnit0V49W9ms7FZX1uBbNBoeek1/9Wx1p7ZS39Qe1VbP1s7VFxe2tWd1eHW3eq62ITuL/Zvx6tnd5d2N3S1s1xvFfmv17MrWRn1jFx80' +
  'wmHLH66erdcXqouL8rXBEHBjeAyPaZPWkkeldjc8Wh22G15hcWWuWq/M1RaW5sq1xaJ8Nxo1m34UwYwrmyvLVXy3BScdB9nZXYD/8MmRN+wHfVjp7uLKToWW' +
  'NRgNAS6rZ5c3F7dgyDO3z3z1FozYDvqrlbWB12ph+8paI7xZioIf4hc+d1jCzdtnkKLMNcLW8S2OdKvVSuXVNdyC0qHXC7rHqze8YYFvSnEu/0YAJ2s/6Abt' +
  '0TDIz+UvhXHI9mEv2Kbfb3tdfLbpdcOQbXuspm+ftmENr/lWexiO+i3ReaNdXGuG3XAoviP0i2ulI7/xVhDT0KWoBxjSwdnDSQUKFXiR31oL4bgeAmBLN1c7' +
  'Qavl92+fOQtoAuu/yTFwdbFSGdxck/Bg3igOJVAAAHEc9lZXoMXtM+UBHOpbrSAadL3jVURXBbzqInTh9WEfkUCtHnot/9qAlesR82EWpXAUs8NwCFvTikQ/' +
  'Za8ZAylR3TW6YfOt22e+8ZZ/fAiEy48Y7+TW4TDs3RLnDjYpHgKUoK/eKn3qerH/nQIOX7wdh6pd1d2uUrx9+8yZ+a+yCyF0PmRfnQdgtHpBv9TwhrfkouNw' +
  'sArEvFlYGdxkX2MC4O1S5B36+OMcQKNYZK8EPbwuANgcpKUudXprEEYBh0JwEzYASKcfw8R/WALE8G+uruB/a3LZh13/5tr3R1EcHB6XBFlfbfp4stdgC9v9' +
  'EpCMXiQfaXgx9Fp4DbXxX/ix0AyGTbgGvJgtVl5lC5VX58TBZviRH3uGqFuEHeBTRfy+hZhUoqHkIMbc8K9SK0D6i2sCHBz1+o6pJZ3iZXCLo9byAqCFODX0' +
  'WZs/3B6+N0zmX60vtvz2nKALc+KwFtfEUcRmo2i1hr0YE3RAKQOeHMUlTleXcT545DteCwgPUm3Y7zoMwFJEaAGIkIbesNL4yqgb+awWwd14iDyBz1EdBgBs' +
  'NxFZNb8FW4FbcCsDOxkxFYVq8fZiVqMSzlI1LFcIQvoilmD+C2oR1frK3EqNL2IJsV/fJQa3jNipBW2n6DPeSatnDw8Pk1eIK7nFaU3wQ3+1Vq4CA8Ep4ZHY' +
  '5EplrevHMfJDeBSBNJTKi+M3HsjjEF+eO7tU2Vjc3Zg7u3FueXN3IyFvyculZjcYrCLKrjkfyjcIqXEJJU40CYADb+jTYZXrgUbacsorNVyOTmXpTitK2ggI' +
  'A5d6rWaQugHu6wGrlhcTTDB2nzdQOy8pVHmJ9lgRLG1rgBaVjobeQGxNdbmS7M2SCUva49ri4pz8f7lqnxjEF3ULqDtAG0tiAFxq+gXn6GXMJq5U8PBqYLYP' +
  'sv6bfpaibtDyX4epAQgXtMPEBzAgqZrech+Ob+PhQPqWdcS+Xagv4u/8DtgYAdv2Ojzm1wB8K7Xh2zT0e3nNuAXdNHJqWu0m1edgpsntfbyK9zLsG82TsCO5' +
  'wRdquDsCW3DvBMLqV/lqDdEXkRfuBrrNqacGwKbluANMWomvyTe6YTsUKHOuliAmfTaYCFatvRSKXzk5xXeQ94qTvBf11Wlksb6crJA+62QxASDrVDVCUi0v' +
  'TUsXzV4GtxzERyNQy4vYr9ga5FIWkh6awFvdSrGNgnmXMF2twuqjEM6R4Gr44xTJwJUqvKmk7kmJRByQlTn8H16Rci6x14huGVvW9gY26TImWE9NoaZNYVGh' +
  'lrq8l5KVw2i3cBBg+hQ7WqU505LphGrjanRoLQvcYtfOVSrWtIAjXAPJOIK3BmFAOKZfIGrb04KBNlvJ+qaAIQQhyekjmpmQx2udoG+0J8EJB0BqV8IeB7cs' +
  'cNUJXMnvrOs1/K7JfBuYZiPwEoAi82aUw/BNAcrmwfHsD0bxLY0mqb2p4yIW1AYZOz4JTbPRJy0cZWyEsWF0oIBfQ9LEMYXQg9P/ci0yl7N6GDZH0S0xb31E' +
  'uXNyl/3hMByaolLq1gbObGkZ/5SrNccBtRstKLTY3dpY3Fg0tos4FwXhikAT1x1uIQa2wsWX5NUP51guoh/CbahRG2qsjXpO45fOLi2cW1jeXEvfJGbvS9B5' +
  'I+4r0AR9+n1Guo7kRKdROu5wYKdRyz7YWehhHW8TH/STaeMRX9mqONwJ+8FZ9fLKUlG0gLWjorCV8IKLi3JYgDmAD86z3+KtJWqNoRZpErGQSSKwR6FGcd0W' +
  '9ENWj1ygWJqrLi/OVWsrc+W66tGHDWo5ZzntDZQ6v3L5pLtxrJ6ej5+qJvssyP6I1Gl0CR63ghsBCu6TmAzEOu0M0SXEKtYB0M/Hok1FAe+S8VZXGz4giD+X' +
  'PPAOYZxbEtlzuTVxrwl0pkMIY7a8qONLCmEw/3gHI2/7hi/1G+UohjFKHXpwa6zaATkTv9Tw4yPfd4n4yXEjOC86RJFqda6Kc5kDXoWT69YwHKAkBu/DNTMa' +
  'Fkh+XVNMNkyh+dbxGi4t4bGrycUrCZVFF/VVVxbxIhqjzgKY8/WXuv5hPN0+IweBiiHeacXsggW9TMHZJD2LSpJarVmYr85v2Pg+SA4AJKBvyPDrUBWCAQxP' +
  'RgYQj0KL2XTg2CR2WfXW0sXfcxnS71hxE2GvOEVY4FIKApxHRXVDCQn/yyMQa1Ju1Tag4mYrJDzaw6C1Bp8AzY0dz2TpqqTiQHh1gaCXjoA0+zHw2oNo1PWn' +
  'vcRShwRgV59bqM2VV7LufZ3Kou7JRiqdP0epBkU7+P9ycsEjmiLs7bUZ9FLw8qkhgR+x7j1ASzioIMPyu70XtFpdPwMu2VcgUWHjlYbXvZViKWzJSVBYofUX' +
  'CxxKfYjqsuUTVSkNQEa7NYXcyfuT8mcx425fclFxBf26gHp6gzghvugNfzDyScUA3/5w7/2fsQt739phV65evrzLDva2vrlzlcg02tVKhz5wBdOQp2WdxPFd' +
  'VFM6h8R5KnVNat+rlWL6YaVenAZNa8vTaJ7WboultkIpHZzTlAhu+qmTQ44DFhbj/1ITOqermXBMrrGtlpcTNRO/YPF10pUY6ib1CqqbphkQGLxzrqbnHEes' +
  'IrRUU/Rb4WpbiR8pNWx5aWnMoVna2Tm3ec5WPpQrS/AKMevJKR0NBv6w6UVpqOijD2E3pLytXZCZG01vDcMjh0aAVKlkFKWJoQSGmi0g7Ki47aBpb1VNz9rM' +
  '/eYw7HbZQi0SqsJkT/WRVzs4L2ZPRfVVwhmVotiL/dWBN0KLWQoJ+FDcEOXUKlbI9uTWSAqFozYBPMwGzVvQxKjt6vbi9ubalDcLAhHZsFT/rHFLCosruxu7' +
  'myn6lX6j3D0sBca8SAkADXuchhGf6MF0hrpYn+IOFgBrF5fngBNMdNEp9k1rVJ+KbBiybcWWYtP3nDZtUvM7sExJ09v1he20ms3WflhbwlUmmh6bkOQAxmIL' +
  'lRROmnps1TRTkT1Jj12qaorsLXjUDocBdI03SZN/BaxGfflQ2zbNFmyohhfIsEGXCJ8bWSBoj1Gavj2mz9VVaXJRbxpqD/4ux3knBOUcUDuNApV5vS9PMncg' +
  '/+niWdMq5IkbnGKUEnVCGnu0dc2izuMbtg+o0exw6Yw+anukBKOhD1sN/bo1n+I9srWqV7wGnDEAwBoxfySgoVyFd6jblohI5ADf7TNnhStQiY+TrcdbxL/q' +
  'Qh9sH+QFx+7VK3ML1blFui5nZ/nH6u5S056sr8vUKAo5+nUQGNhXGCrXI7FfZON5OfK0QxcnmLvbyUj2dV8tn0Tkkxp49L4QMEJh6JYhGeFfAOjeANGjxM1Y' +
  'ESDiwPfiQm2uegh7QsJxzejINj1Y+7w4q/VhyUH/x2vlJnssWNPNFlHOFbWmIOaTj0T6UEqFps1o22rpE/p56NedPh8Q/28ZSk/BiE3hsjEWO7UxUuzl8rJm' +
  'dRK4uqwJ1cpKH95U9nci8M2u1wMmb01rUMJrCgaX4mRqn01tcd0m0jRPdMYEKnzLFAtt/tehnuWvht2Wy85GzHDLb4ZDyWTCTOIObGu7k9Z661I2t+M1vFbb' +
  'v6VfqWm5cMnSQ/MVNdoulWxaOLOuOqmt5T1wR7hb46wM1vv8DfG68Jq7NZadszoQ74gDU4KVlxCJbDVPlvgt/AJc4ncG12ipOtUpWRpj70gxtDbhtCjLDJz3' +
  'km0YVea5lPq5zo2jAkKS+qYoZwpUC4uJnK51V60JOV03YleWNTkdjcuGnth0BHKRXFO7m7K6T0dVskla2jJkQR6FSXnyhcOhQilSH3KvCal3XdLUfkuT9AYn' +
  'wMFJOkP9Rq4tpklkVemANukB63s3iIXgv5fgq+1qIt6scP6tssZ54Mp45fba9Ff4Ir/Cs5X2K7UspT06WNpmiEx9/HLRktcYuVPS568xv3+jQK6U3tD3SuRe' +
  'I2AG+KtZAJA0ApC47JBhwNeZ9BO5LdJBJvExfSO4tMJOw76cJQsMPq3Gbx31K0y6b+htXFZ27QUpWGQYmvkCYEYNVoa/AHCJaL6g+a0sLE86HdneB7Mfggyn' +
  'RYE/NrFczDJU4rm54rWFSIsOw4LlzvBZTfsrrenuvMvKf1l2Q5JTMv36cso2nn4HhmadmrHHCw7Vm+OtiZ495ziuxLCPSEpBlLb0Zdl2E91LZnaXCoH/Ymy8' +
  'um1fmspL8aVZSvnSLGf40jiPmJjcbLJ2WQS4TL5nl0kfbgI25Td9AjFGATGNXlXONpJjCVB3dALT/CKUjnTZ0Ypx5xp7ozI4IG3WgiHIloHTTIV5KRquMtm7' +
  'BSQ9hilFIAdElr3VTZilaV1/19AZjbXV6tYP2yx9Kj84+2LQlBAaWk/pSZLyNNaUKhpBw7sffbUQTkI6O52aAU8Pdk+H0kGHbvOfpQjiFDF4EyFjuIQI3kBK' +
  'EU4pgTeR7iwZl9oRuvDq7hnlXqNUtdzZ8OTg89otB8uFP9RvpRXE8EOcvEE8TEU8rRtPqe0Ae7eiYASCGo4Jt9JuCtneGcXkbRjp1tReHSRhHZcWlHRJbrwV' +
  'AVG+y+k7URggw5bXFbdoOBgNSihxAy5luTnbxEB4dy5luXPQxa5zbRXTN3oKAYFQ3e+jwxOfomh7yxkFxXFjZeFVjS1eWNDYYtPrOa2WrFUm34rYtWCfVmo3' +
  'OrYftsOxOOUPa0SMkHZpr8/KteWINUeNoAkH9oeBPyyUq+fQWwaE/HK9Ngdc1DkUFQ1rAb1qm5+kvqq4pmKjTCOUDCVZM0IMhPABmOaPha9wIzfljnQoDqtx' +
  '20HFLRuYQJ3iHtDhXtfgLtVDVtyAFWOWjhaQ8WPuqDEysrgtdyJWrNzD44OrKumWjVO6T9WkrWMGHye4hwlkUWcY9N8ihyQ+t9bQa5c6Xr+ViMaaS9LiJANK' +
  'yvzG2RLed7MbAmSRLxHu8JrDf702SazIVkDJcM2JTq+2BnV6F9G0OZBWxK1UJQrntA+1yU8ZanmpwlSv8H5wN+Nw1Oyo/jv+MCwl3mHqGAmg1epk3NQdvsjw' +
  'M40KWURIioE8OjcR1+KnMItVl223J7dmoHo4ZPD/xLdxBhnfwsezfGJSwYUB61JFu1PbWd6tpFzlLdfgxTHGooXiNErByrmiocZy8XNH8IgCaFYbQ997q4Tf' +
  'nVGy6eWwr2pBN7i1SQhoVvCwqxdED7FqxDujE1tA0kPPyBkdD+RNQwQlsdviNV02vTJmRbCVsxMkuAnXpKGAXcxWd2tBBS6meDIvrc1+xuiJca764seXbL5a' +
  'sHSpDjMfjD30MddBSrnlwOn6rBMwxCEVC+BUbqCnnNMsP1ZNNdkBrqbxYxQtJBwUEYfj0AOh0K36rBKfwa0qbqu1cKlh2k1dI4/itNNsFthciKJHDrHqsluV' +
  'knIhMPjeasKJrQn0Lvk34GBF6ciSeqQxVyumAOiKXVs2QtcUhymhWY464dH44HcH3CqkuwxjNIo5D4GJhwvT4qF0PXUDfRyypvGU7qTUXY7+WqQIfEkzzjo5' +
  'aw6hSg3Oyt2G4bzKPUWzTItOP7tUbEDS+Q3DM7Zariy6vPw0wZXHeMVD4IeIWR3DUsiQfCfFngCyVCjxN3p+K/BYIUHoOkYsF2+NMSmjtjMrrLzKf7595rV5' +
  'kftEyzQzGGKoSR/YJ5lvBtPJRKvz89hBVG6HYbvre4MgKjfDXm62dxH4QZNeZMDfRYB0AUBXdjJ5vPlmFNW+zq+v85SeZfUIAP2NBdgpEKHW8IZD4gk79xVB' +
  'ds9HR94gxydIyyXRzJy49tyaRLPV/36EXMGoddiFW5wm4X3fuznfDRoRzbHkHflR2PPnl8qL5RrOcN7rdsu9oF+Gz+ZAPZCvDv1IDSO/l78fhX0rXVLc8Xs+' +
  'v1m1hERCYaraAgoAssfH53MhsMq40xOyF7148PjFw5++ePD0xYPPXzz4hP7+9MWDf3/x4DP4Cj9/SI8+oL/v0dNn8PQ5vXRXe5V3cw9++zmTHT2Cv+HLX9FP' +
  'n9LLj91TdadbOuHk5EsPf0ItPpMTvffi4R14Di0e0G936bdH7D9+B4/u45eHfyfb/u7Fg19Tt3dpGHzxGX3/Db2EM+Lv/Vyb0jNqJ2HwlL59LNpTD/D0Hd4+' +
  'Y8eOB/qGgRQEN5jvbks5n7TGYbtE4Szl6Ebbxp2jAN2RV/HW0d6IRj28I64DJrf967w/zIBEO8GiYTNB/FgkuKL8Ud+P1HcU1DANEmBsbh0ICL2a0QdmoNLO' +
  '/PxhMPQbQJahu+VytVKuqidfRo+juPOSu8TMW/jB7nZepEBDoRf+aQU3WNA6n+v7yGkHKAzfzDGiMedzZnafaTLZOJRIaDap1mqV4gzyepoBUio85KFhQThv' +
  'MUtN87dU4b/Ow8/i7zMSkuuoAP3i7t//N/iDGbD+cO8X/5sBDXqPzv1TSS8S8vdYEjk84DmdlN5PXhHE5DOitrsCd9jW9iVo/4R+Bbpyd172CSTkJ/DL7zkx' +
  'wWkUsB0O8WNq+hlRLyAmv4W/idIiKeMtBIn5K5qaojr3+AemoTWn0NDiH2Un2pdkVvDlI0k/7xRxMpymU4c/xYng598pyv+ceiJySD3dpd/ff/HwRzA3/u5n' +
  'yeIYX62k0U95B08TKk9N3qGnz5gEP/z+a/Y1JhvekyD/jA/BYfNLAY6P7uOk/3ugJNoUCoejPimiWKHIMDsdkAA4pN4Q+F52nm2DnAESxlGBUrgdAdkIj8rX' +
  'rzfCMD4YAisKTb77vdRP8DTptgf9gtByDH+n3y8PRlGnUCgk47CSHL7I5tFsWymCiLSL9KtQLcI+5SOWh396xTV2mzW9uNlhBR/GuM1ur52xZ7IL5NGYzSG6' +
  'L7a6x3OsBbdZ0OWLZnyC9ImDwMfXWmFzhOkTyz8Y+cPjfbihmnE43Oh2C3lJe/MwDQZESh5VfmE/R5RERHxGDyU6AryTEVBG0IZo+/FO18ePm8d7rWQAJO55' +
  'kUCPseCQFeBBUc2VYT9l8hx54+DiBegxr9NZPddTze3iBLT3D/d+/iGnvHnVLUNQv9apJRTbdh9NeTTn1nFjFIjZX/4ly6sTyU/pewSP9/lBxMObpy2FG66W' +
  'GnsghxZS/srCRn1zOZ01wVRCnnOFloiZ8S2neclxB6lhGyN4r8/CfrMbNN86n+uGTTJYlIHBBnmnUFRXraG0rU3IYGC5GZ9dqi8t7VZTIYt2fgNN2Wp723Hl' +
  'zILYwV/8P5y0PVGk7z1CRUFLOZ28S3QWaOej1+b5OlPLNy5pw6a65g41lnHz9jbk7K7V3PRJCsq9yr515RLNWXC9PzJmC5SALqFHnO8n3BEXkc4t8zvkLl5w' +
  '+mPFM98pUkdPNAr/N8Tsi8m8Q9fch4rnTiYAdF8ckDXj4BGkyoLnwsOHKnXV5rZ23LutcaedS9KAlPpB7wIJ7LbSY1Ce0TW97/a4vlV2IaRV1G8b+m2P7dek' +
  'rPCI01ZFR5sdv/lWQZIhnAMS/bFkfE017XjRbgObo3ASHjLJ/7JXzsMs4HT4h4BLLUn1DIJeyB82zuNh5p0AWrGYvsfaLSFexLW+Qu0Sepm6HQp5xUJZtIrj' +
  'D3In+Tm16flM9HmdFAmlFw/elZxHlkBb0PimIke7R8jhEVGUfJZOJIVc/a4USe9wxuaJPOMJb/Ocfn+Y8DU6k4NI3Bhqx5IO5biTNC8F4ndpIvD3c8WUPVcy' +
  '+BydKS4347P/j8vl8EpJ5/3UMXvCiZGbqZRNHByjDaKHyI4ld+PQj0fDPtzkI18gcYIFatujTjjYhK0fixFycfcIHXA+vyUy8JTTJec9pqGIhlB8qglk4dGv' +
  'aJHv6/wsJ2v3ee+PNd3GIyXkj1OPPCe6+czGWgAOM/YaN/819GE1uANhq+mF/ZAM4Ckyr5LcLMt71MHHfR9upUIeFRhAxPCCBZSVdywOuT5xn8TjQ68b0XN8' +
  'CuLqQdDzw1Fs8ql8UwURKmY3Ey2AU5xji8hK0qdqjT6euV1EtjaRs0HsfKVUmszcswuXN7Z3rk7RsFTSxPUkw2xuHdZGz5tdL4qQx5COpvST80dK0b0uYPga' +
  'puOWubZzKtc2iNEil3XuRMmycyo/dq68spib17pzp8bOydTYOWRhcmZm7NxCjmfGzuHNgr1hVmyxQC7oZ6yV6xnt5Ov6OwMCqZYHNLe+xVXDwJGxOGSUNadc' +
  'LiOLlzWMzNMpdBOpHy2thJq10lJMhy4b1w7eYK9vHOywwoUQOCq4EPeDdp9dGxRnxiGZ5DKFQiqtpAODkgyFCQLZP2PeRFjvl4RXM2GS0ECPRSYNURcXFWpp' +
  'GAJL7FTTGATP5M+D9cxU/l5vsKan8x8YSOuGL1eFqk2irwa08ae4jXrDMFtjx9JqNKZHWPP8wGuqZ9F3StwTKSxZKr8fqtoCOXEMPTj0SlL3mrMkrlptZWd7' +
  'hZRzgQlbOoGpQUWkIROvb21uL+5U7TmQjS63rgocYCIjhgoWvGF/RDzEnUk35ytqS2gqQmQTAIaLZHiMjgY5uUz0uNYysTGVRkwtWJfMxKrH5CWrL1BIXa16' +
  'jvxaxkGUQMeANAFdGvkMHcBVbQclg5l7KXoSOcVy68QpfSTYpnl2+aqJ5RpOwjekSFksKslZCu6cFL0ZtEBeYAWJ7An/qhSA+F6RyJA2BgicP1N9ZbxErBtu' +
  '2V3+5V2lpXss2SnUTH4s2c1PNPYPNYHP1Gt3ND5WKFTuORV0iCz6VJNzF/a7x5xyznzuloTvQ22ag0eOrIYsnKlz+V/2kerUXQe5UnOH75quWYgn70rRwGRe' +
  '72nGpl9pmPHJWLMaB/57fBuAcNYnnX09C4rQ1Zg6gWW3akbTElgIpMsCDnHdQK7nsonQ+HKS8hOu4WZyVYQfhlB1V5eVuAJA6N+To0JPOdf9Hu9Dm3MB84OA' +
  '4OuhKPc+vfqhIllSty0EogckY8Im4AofSVEKl/cbWCdvT/SOq5nFAddJnaejM8AxReMm0jWXz4yeYo27D9nB1FkqLVtpZWznJLI4BjX5pvJL4RnXwWgQ8bKI' +
  'P4ElHPhp2q8yXDqgpCm6jKSkVRs/9QVhfYvSMIyJGRPLeYcfqAkL46f0HcKWzwUajtXcaStP3Riuo2gkJBLqOTsNbFpdZ5zDCRvzhEuean/uwD6sz5PGB+a4' +
  'zr5452f45A/33v8pSc8PHtu7Sc2kwu+x0rK50N664jRe6ohur5NxUyJnTsUi6sTSv/dP//n83XH3aMY1SvuY0KxPCVC/15WdKcUBK2yi2iHuABc0D4JsK+x5' +
  '0KFFSrS9gf9y8AoTDYP+DVhfKycNW3BXo+BPl8EvOZGhzcIdGUfuFTlEmvmI38wf0heBspJgCV3NO3xPuf3wV8l6cPDkAh57V0zgE3Fn2Fg0JfQCNEtx+Y31' +
  'l3PtCY2ZfUPdSyO8NF1KVRz8Ohbv+WG/x1U8yTlQ/TxTdOKf6T1xy/FJPqEfH026JdooZ8ROTvhPeEugC1VOx2fuqXQ2x2L0GonP5643ul7/LeFS1Q+RnAud' +
  'yfQXi9wlumwN869rUzKulonc+DWQXdAhBtjyK9AMPdFtTBjHrNsiJKbdz6WvNqsJ4/7TXNbEsNoIyFsAe6xMVhGIGc0Olsc48BqFPP89XzTlFLq/IvLu6AOJ' +
  'jAXoSDOx13fcNO7ZmNMYDcZPYzRwToOS2Q66o0jKS0Mfy3psNJuAlLE9lwlQpNTtmiTOv687BCWxVqxs1dOlBvqO71O+fQleFNybYW/Q9WM4M5oyzpxDkqPf' +
  'RFlK2O9euli1xKbX5nlbA+ExYJihwQSAjeoumh+fGvWBL6pjrqW8zzGK+u+EXUDf87njcDS8nrSnNXkD1H4AYYZVoRLPXGjSeOj/YBQM/Za2bkuAOTkYiB5x' +
  'MMiTNAkMA9HOAEXycCIovnj7n51/bAA0R0OMrtC6ngwIcVb4RKNRoxeYOzabdsIIRjjlKR4YZwUrBCBNeyxFp7QRCK1hv0n4PKmGeaau/M8lw/qU7Y8GGAmD' +
  '+gDW86PIa/umHReZjNgHtqnn9UdeFyAZEdt0V2kMOPF8Ii5fnQlEjHKc32uDKc4v0iXr/HJ1dZpn/NKONeO2F9FOi8fOrX9VGElmO/mjwSwnv16qVXj91FXm' +
  'lX7IKqUVdp2Vp6IB9OiPfPxfArjSFAJANgOFILz8hE6HdLtDHH34hMkHn2oGzLtKXiPnvT8yBMnUVWqFo0bXT7SOhwGchC8bok0+zlQANeRczptzTuzRHx1i' +
  '7eBQksur/iFwCUCPtsKWzwohuY173eLM5xFY2SnAsEseUlJrOpSD7227YHDCSwYm47pkREKIE1wyQ2jsx1MxaBnXjKZPM1R3UsLhd4rH+yRIlJp8nMSyzQWy' +
  'N/2GaieUc0I8Et3qMmziY3+H+y8Yg0uPI2Fu/4kpZDmvoJQpyLFYlw+VYbgRMhq9EYlrE+M4cok8ZBpjeG1FodKwZS6WkrDSG4hO5FGygxi33IzllY2Cjybq' +
  'pt0E9FBCU7OUMwRPNXslBqD8diWEz8eUyqKQj/1hL8oX1wyLf87t7edcbY7L1k+F2wTfLcSet3EZ7D9+N+OEgPO64TWPTzulx7rnMDFN3BX085PNClqARH7a' +
  'SXG19ccSv5Gh04RcSfbtnUfUbAVem/KApvgkI9BUw3ArXHhJLy+1cG5xcWkllca+Jpz/7WlsHjM6+2jNh/nIww7iC/PaQ99HEz+IMuwAcUkYbAGlWxTuEJXP' +
  'aDqRkxntNzcuXdrZZvtbV3d2Ls1qpm94/b7fwhwDvqaKNtK3KKAaIaiVNWYqMB3xFynTv5FzJVHq6JHTqrx2WiEq/QWcMrlxQ2hGrgXN/sR7dhp5kdLw3hNH' +
  '4rGvcW2suFbYJg7vt8g7WHf7EOAF/MCoNqtjUVwtt84PE7sRhF3uwJvY8U1VRqYAxjC1kHZEKeQHL9fLo7hQLMcdv18oFM+vp1yEM1Ut4Si2pTToS78/T4St' +
  'U/igXLnyMrqxHZoyRShcCU+fJ8Ggl7Fy+KhoxZmSOzLotWkkrh/qhHGY48FVGCnF49XQ7+NrN3vduVfrW+i8Ah/70fk8Rl+J4KujOsWYodMXNs4r/5Y8eZ9U' +
  '6P/5V+s70ANms2Hc4SSPTxlXPYsv5H+Sf7VWr9cXqouL+Xn+Ep4pBt0tQpPj8/ml5TxTR+V8fmEpL05dv9kJh+fzvPSO1tvK1kZ9YxdncA16m8fGvGOcLnwC' +
  'rrAbn89dizQtqA46VVhKv4k71QRyJCGuY8l0IKfkE5W4wZh27Em5WihjCOXeoAoMMvemGcRs2cx0oUNUrcqt722valcNPY7b9MsXbz9Qwgj9o/elr9pRuMi6' +
  'Trd5PSF+nxZzjNzKzue2sAVeIOJ3Y7r2hK1aR2i4/9lTbeoyR6TXhf0FKFfKlUrm/J2d61WPHHRDU4uK+TrgYkkGDp2zy+lOcv6p5OgJmpmUUhYBs+B8iVIQ' +
  'KDB7wwAkehSczufwp8OAk0dDt20vE1p3tQvDZEVEjgPK0D0h0lGVUEBkLGFKE56Et2QlUpIXUEbNKKMep7su2pjKcJiGyw70B9QwN86UmjQfQ45SnIaijU80' +
  'wJvgjcsXd5SmSxHiTtjzSwMevCtYAtS8CTuBi2SkKsJYO0psldxQt7StV2fBU/Hu79BmuidT4axyD++negCUcul4R5gM3dwbE2EYaD8R0R9XupgiDERlr6Wz' +
  'ffpLvBYjow2BTXsl6xAoByZnJS9ljX+uIh+NJSiP+MckZIpA8XkrgNPlgqSq9ahN0p7MoIhMqv4gnmSTWlmkS3HXjp+TclQoKjxTkotNYcYoXazCUsKV1lgw' +
  'VWxKr5o/tl1s07ulDZZZxQa6GXVpVNUEM5cqwOKXEn3OqgdjpinDaY2665kTsau+CL2L/dTBBfLKMVr1F+Fd6VYrmeVQLDWSqELD3dejOdZDHz5gyiK44nPZ' +
  'c+fJHxH6fIxm3C1FqH6gJy5GQObKl/SwIlKU6XWeZEmibPulzP+k7JfIxNHI+FtMWSsS26Ef78MvhTz/Ba2Gf7j3zl0mQ2WMGLZJIxpDobTU9YauscRPfLBf' +
  'fMTofD8yc0agFuqEA2PxigsIY8fI4jcc+sXDf+UWkU++eOdn0tj/W1IjnHjYN+AayhwXf0wGTsaj4XEeMwxs3CJb3lAxXw6NNfxawnicAeCUMtzrbp73Miy/' +
  'FmVFBD6ErqUPtouYqoz71aTWxMTqAnYyw5qs2mAU1VgqTlP8e3F8mrGaK1eRcZjQG77fdujkVjQtixJ+v3jvQ3KtFTHJylTxW+XD80y6uXBvJLz4EoaLgxOz' +
  'HKFKQXEurxp+Sa9gfh+c1CSfWFG4w6zXZumNuE6P/N64uvcJuSu/1tDmEwc9JKql0ir9QVeaCfeGRI8usVSNEPDDRJLxeGFnkjtdKjmX/7A8Elqy6Jw75Hop' +
  'LVhlYQR3ryKm7J3MtDHc+PJhEpJL7sJSQ2hv7BhRQIzP03nUtLoF9DmnR1J7rQvJRjiJgnCodOFQjS+KxyKkCJKDQyEmRNt44giMUJ8krbZzxCU+YmYMO4mq' +
  'Ke4lU7/U7oRRPNn9ND0Dk6pKYxVRVvaVr7DUw8I0PjakM+ca4Yc88pB8yhJTyT3DLv83up0FvvyT+w7OPoIRkPlZzt44mmyU0lmWRLm+NHeuBnS5TvV1Mkve' +
  'GkXlvyyinBzBv/tQuUne5f6GhqiQQUOJnUSIDf1o1I1zzsCAxTFlYw0qu8oL3SMqP5ARpyK04q5ukP0HEZdBxoLpkDrba8VOHGrk5dOZEVjmmx3f744jCBJn' +
  'TTHLmdFgkhBhVgDMmfEXVhshG10gJpRd4dx4xDKs77y+EdOz8TuhsahTMiOwIksVJznw3OwUua7VWaLPFjnZ97tdf7gN9ytRSVtZdvE4WTYX1Pe9rh85dqoR' +
  '3vQjptcIyCLWqanb1cecU9xotcRMsokc0jexDQJl4C25gAm3RibC6BW/TLEs40bhhIIltwvD5P9qX3jlMMrfvEocV21NaWeZ6DoiNa11txhGZ1RiHFy+wvZ3' +
  'LlzYu/R6WiuEOc8jn3Jcp5VDTq2QVfTGAV9M1cDsKjw5t2lH7H6ntn4QDtg+nwnZcl4brF8eDVkPr0Mhc0kplnn9libIoslmhn3Rl/zy92aqLXlzb/+NC3v7' +
  'B+n9OAqiDukhXtZmwI/DePJubC0sr6xouwEn+k0xFbkb+94NAMRhOGQobg9nBbta2UuE+XdQzSc7ZkHE/N4gPp5iAy5f3d65up8GP93z0UsDPtXCBNo0Ef68' +
  'Qp0J/8s0Fwl9zKDwFhuMhs2OF/mSzLbCoz5yzBMOgV5wimHllGwFjCjBZOpf4CEs1++3SAi/wj9MFPhFV3of0muphZH44uNJ+hn6mFsfu7kqPk3HY4r9nQ0F' +
  'Fdnlb091wq9cvby7d8GhhoeDcRh0/ZOimGYbEWZP2SGl0zTsn8IkeIU3sG58TN6rMgRXxtkt6oo1FgUUXfZ4o9jBDUxsnU7UbXBRNWPyDuNjzeUoNl4WkzzT' +
  'n4eYGki3HcpxMAMJZtD0TRPiQLkMm+zVtJKGXr/VVbRznKShvVvXqp26spMvmVZUXujAVcilrlXK4Ym6Se1qFF23FbHZ/lzntIzXZzfO7da3K6mQzszk1w6q' +
  'yA2lgvV6k76wTW4adVgtgd/WdzCxspIp1ZHDTpusKBqsl1dgSZYyw+724uG/cquszmq7me3JhTZUsY1lmx2fJCKlPS0rPLF+usTteDv2NGyvMhWnee/Medoi' +
  'y8zzfDOIO62hdzRmot6AtBBeX05UvjPbTGUw7+nn+kaAjinH2VPu8AZiuqK5U6ZxGuHNyNI/3Pvbv2fovbrB3XBRH8IKkR/Pw93fbyNvzR2si2YQpcF+JSUR' +
  'hYOSgIFVg86snZEiXAtGpaicfTAdeuZlIbamHKm7YcN3CH60UB4fy5ebOoHTEv8kAQLXZMiwXYfHbwOtipRRxM49cRfjKYUjIUWoaJ7HlFlMBlOwr6ltSCJe' +
  '0+kAByliQrwwpq+m1ZYwy9somrAgPaNDzlYkTj4Aut7FGl5XBRi6l/S1ah0Nv8H3K/tQvOXLPd4HCj/Ptjj2JqFbGZK2fRre/xCdBjZaIPHBy32/KwzwPN+a' +
  '0Evq8bkfqthdLfMH7N0Mp0W/cjwceYzZaPKRWoEjVUF1YpUbebQzNSWLcW5l7hycSeIwloppBSeVBc9luUHplgPk/2v2nTTmLMv463Pbtd0dZ2BZJ/C7rVLH' +
  '695AhlwoVNRm2efZ8kAw3XVss4oOuFpSWExMJuVzjtnALu5dmuj7ND1VObeSmRA37fcxx5yOH3N6koAPpfVSJGCZ0+PlP6d0288Ffj/n6T7e5QkOP1C5SShc' +
  '+bMk1sEiMrOqYI1MFinGyDz1tK9bYR8YWN9w+nG6a7W9EYovaFZOoYUdXY35WO0Ye0zGamziRB3hNIk8DDKXbVbheYNd66f5T149RvogHEtYm7AU/WDkDRMV' +
  'NSzvxxJ7fp2Z0DFxY2Ay53gSdzIJMuPUxMvppedOyFRZ9YlXJrBVREz/YgSfN0h7XshjCIE77jz2404YNQHwmmofD8lzrbDGJyoXyt1TsoenXknclm4o0ya1' +
  'ea7yc34iv8PfH0zBOWrcBL+ffoAzQd/xXKYIZ+24GRyS4iuctzHXsrMtrin5MthPy/SWyX6Ov96mudEWNhd3t503Gnmhe93Yxa8aEKDLbYb7TF9crWjNxHGd' +
  '7XjDPrsITMax0lWc8CJbzrzHcEEYM6PU6/OoVac7yMfh4ej4N3wgpZHX9V9xsbRZVMbOmzPuehoNB5qOylWdfhJtns0ANI3l5zTUY4Ypp8xqGWYzMeWLx9y6' +
  'Nr14OSkjhn5cTVOnOyCW6WXA9ehYoZUmrN0KRwNgFFJJ4abD1npamuOeMTwsNsKURkGsEgfwqFBAQB4T1KSx2ahPATrKU8jKCKlBgBwrS5h4kSSiKWJ5vUOQ' +
  'DQLU/fCATPQ6xsRi7IbXHUHL1zEfDYWmkaOlg2Uhn4dwcFxKuhqT8cHlGwcvz+Lq4qSWQJw5ycwiWWaxPV1DmdYaL7vjOvT9NcJPD0LMqEqoE606uHbhOcGt' +
  'dtC0RGHQiZuwQZ5d3g9VoRGuODwo7LyKC8ppPQWTVPZSR/k/kD1ueEHXa3R9ifuwpM6Cw2eDoydZIQw/4In2iMQUwbtw2iJsHKMKpEDSu4GPFjR6zx32nWaa' +
  'zcvb9DxPSFl2VQFrVCqTmy+aVQXO83oIE7Vq34J1YPZR7DGhLtNm/Yn8GA+jtP04T4Zqg+FMiYmOl9Ro+YfeqBtPyPXXDIN+5KCP5kHgV0VufVvUVdii7DHN' +
  'Y9cRoIIySQBUUzQFtM9KI2DYeUjNb1TwtS8mIrVjykjSRpPqBsahf+V0r8AUCjHsUpmIXkoi4ikSJEXc3D7IrcNfIOk9/Nfia/P817GvXNvHd/BvVvgz5ysA' +
  'MQLQxAQI7i0mmyBcxKUIjdulHgocLX46suwWLucV5+Zye/kV7xjPA7vIu5ZsnMM36AbQJy4xGic+g75PXNbgyAOEiIBqdi1vGfH0ypsbWp0a42ynuXJN/4QK' +
  'rPGHoBc2UG/GI5unhpeda1D6GkphT1bjUq5cbkhKk7hj3HEpMieSAbo2W8GQO32tcouPEf4IN4wfNztrFsFw2oFmiafUWGlnRNyU5CZ9/XJtuNQ8fcwLT0rP' +
  '/keZEgdF7Tknb1f9o9gZyWs4Q0VtBtnM9ugKulzXE0qrHOBPFDpo3Bo53FHeT67O9Q8x7wZOMG7neN0HOKEJdUMiQLGIRNki7XQIKVTzW66mt9SRB+ZPDCpn' +
  '2soTAYzCuL90iM1Mu5s8QYlKjuIm3CKpielzOYYSpdKe/LFoNtZXGMWGUSZNivWAkeLahCQCzMjglLVkOzDkAs3j5azbFVr82jwPWcWPfU8RXq6XKMGTnDMH' +
  'A/xAwDKdk9BHRg9vdex/2PO1xa+/EfZ8Rd2M+Fr3eMZAKY9JtwOkPp50bZxlTMaPfekQs2dqw+seaobEAA1LVOJvjB+aXqRh9pWbvokZrob6uhMPwhPC2nCW' +
  'yohW0D0a+LDC4ckx6mvzMIzKm2HIW6EXxdI/1CPvsNlSwby5s8k2trZ29vczTPUXL29vXJg1R4xmqSXZaUKaGDMtjJ40plY5SZqYdAYOW9VaZ4JA8bPLBrpx' +
  '0alAess/ntUNwFCwNrth5JduTiN+2tBLS55UzS63/hUMGovWdPHLToNg7YbI95nthWbezhmJb5zljbQMdXxUT2VwtBLXiaR1GSlhMxRXWncvOyHk2KpNjmXJ' +
  'pKni6dj4drFWLnrGWflfx+QhTMabKgehrD7CHUZUV9Mu0Zy2nEDfP+I5L3Lrl/yjky0C+viSs1KebI3rdibJ2bbm5aSHHDt1O/EzDGumfZ7NfC664DkVLRGb' +
  'P1Q+Mq56sHW3QEc8tjQ1AXedXF+Jc/EXv3gb/iTlBWTiM9REyx8Nx+OMPINiLokzqaDl9H1wE27iqONLP9WF5bnqUn2uurzAHVVNf2WHitcqT7u8pJFFUY/m' +
  '5RWe0uuwfCqT4WPiP0tn4HIKR7CN8cMy4pKFsTTtloXYXGoMfe+tVfq7hA/WXBkW1JBeUyS8GedILraTe04MyHMi6oBQ0oSzVDB8oDQITHSGInNI0YkriUUZ' +
  'SOXweFykfII4BibVToxJ7rOXWYcgw2FKlE2eO7tcXd7aXS5m1ilI1aUxK2g4yjtTRsb8fO+YO4XRfpQ7ca+bH5e2aIKHVEahgZQgNcgMeHYipx40r2oWfT4O' +
  'O34vnSvucAThwf+fU53yn8o03vd55RCjQpEs8KFV47rLC1Pc0UqDPJufmENcBJ6yQuL+KtQ8egEvvJKLuufTKWsv7l64vHGA4XFbG1cPpmXRdSte3OWJKsZn' +
  'txifk+oQ6xKLPFRVnkiKExf8LFn5lUVA0wwV4fJUodFnF3YXlnYW50TIkXE4xlQmX7JKHrHqojxAojZs0O/4wyBOeZCl9FZGzTxyxa6ponmWmtmqZs6llSlS' +
  'hJzR84LR79x8yNNQoat/wupbDTP9NwhCMk8pwdCC0cqKDiNY0TlHOXQtwZd2s0+Jp4SeJ5IjaWkzS5C6AFl34t2fQH40ttslSabSw5xekEzAd1oRknoS4WcZ' +
  'DHZ2lg+6tVjFvG0rs9y2+mWbEe3j4HZy69YhQRwoEc8J+MztB1yx/Gt+tThzG+rW/ORMpjJY7+yc2zynnZuqyK/BD61mxD8x006DE5+tlK0KBeRjpNszcO2N' +
  'UOVrVX67tnfwmEQEzqvdlUbb8uBz5Z0wr9ZnKjDhgVXiyDE94SaDBbq16mSqF54H5DlPfv6RXn5OlimjLp7J6m/ifT7KR0n/p0q5fOXyhb2t75yMCg4o2e+f' +
  'gA4mx/hmScVc3ugkedGOjXC80xBMfaEiMQXPcfwy6KAOwNNSQtFXI2wdO7VoxCvYld1sm9dpGb/LV7d2SvvXNve3ru5t7vD62zMiFYj6WDH2dFi1cBqsmipd' +
  't1uU1sImy3o9SCFbO/1FtXzddXcWquVE6viVFCNS7u38hw8USUqnapH46q4OWJsklYsaFaqYm7vcIncfvM9nw0tzfialjaeq2uuHiozOthKiiUo6sqtFiPIO' +
  'EoOsyg52pbvZAzpUaqJ0zv/JDuon2jJv7H08ZW6rnEPwlknTJyf/cU/vjlFIVcQLZN7IJ6MmFHvE/uLa3tY32eaGTBOblNjUdDXCREWybcEqxiwz8j2VN+49' +
  'vbYwv3HvavWNedIoUufMmJqdtDwNTHM5hWSqmE0holZ0sbTCq4nMBq/9a1euXAaJZp7n1T3YP9mtLm3/pzSQLf5XMZAZ3gpW7IF0SDj9VW5A7QR3uXmZy964' +
  'pX2cwmoKum2lQBQFsMUh+VTR1M9FVKf0X7rLo+1SgWXqGN4VkgqVXb1DCeq4Suuuqmn7oai8+lgvoZqE6N1JGtocNf8xU7X2N3TH8Eo0T5U6SyjZfi6EBlWt' +
  '/p4gAElnd+2r6rGWk/FOUuRVr0Q0qeqVsNvQwERZRN5a2ymHG27INB5geSc0eWC2D7exBnjcrt9vx53zuWqtkjLe8FhsAMyjVSaj/D7RxIt7KZItd/aRgB+F' +
  '+z6TwZJ3FSy4t+DnuYmpusYDI4VsJyiI9ho284a+p0NN1Dp0Qw0D0s/nFkzwLVbS8HuiBcDdlzjwOTd0GLYwHlCZkvHeIUBhlOr8wfDm3rZ2hcgLXihh8a6d' +
  'lwuZCFTbuCYWnTawzSqti454kS93vHqGUJ7OIzGBVKQ07ipLmphD2PKz64jbxdNTsV96lhgjHYzQ18h0JZbqtTZbtskpkuuKHC659S8++CsHTOCI/TVHK62m' +
  'Gj+OIgewTgWf0zF8mtiZKZ41w+aWAVNy93YGcNRd2Sut+lC1JJZRaI+0reBCAEx6vG9hkpzamNvg2MA4i1E13OprGfZcFaTDtuDjFAELxn3q9VuYSNFlwXUm' +
  'MDEvVlN81mI8HaZbvevlUxmHi2Px8aTWYSlU2tg65q7MxL9xYdGu4C8NJyhaAJF2CleFg28elL4N/9kxgmOSJZ2ZJfLQnpaLOPLEuS7M9IA0H3EnzqmiyMZZ' +
  'qeMOVd1IGZIlHvPfJ7n4zJbr2o4ufS0rPpoPLjbNERS8OAWNqWrx0vUtETc8P2HEMT4FNaeWfUz05iSKxUfEO8eJBuNIFEcEXlSLCNUm9DJdPj0xrGBtIpei' +
  's14zKkAITadx9NyhFfJAyiWgkbCWToAzS56DVHZ17XjzlYhjPIUXks3RG8zXF28/yKXcys9MmwJMRyGsAZtxrpenZHum88g+kTL+6uXta1sHbHvnYGPvwj7b' +
  'vHxwcPki239jZ+dgZuW8yBg6sxifEtGFGzlcT75LQqcBEB1I9THRHJaiDudU/mwr/jO1E1huzcj3bErzIu6cbfuxF3Qjy1qWmnFr6LUFQ2AfAV1C4Y25JsCy' +
  'beGzicHxJPFLxMlW4RujRc1hiGFmqMtP1eXjTeT2wtNUekr8IWf22PGHIbV1HXPFDRNVWxbJ3HLThDvrUb0qrkrX+1BzINxDO9JTZKw0V8MtLM7IY4f9or7o' +
  'SDyosg/oGS/NCF4+pnK/12N3U/m8+fw7w6D/1mrFkdQzlfBX2/+h7cV/8rDyCYov132tu2IIjBfx/CWqQOOWD8altxfylO3xkT3g0G9jnmk5XnaqAlurTvsM' +
  'JDsctTtrdtkVPQ+ncMhyzsfNT6SNPMSypQK+JB0VK6HUA6Iyr74OGSaYZfkHWekf3tH/pGaFYOt53e6UCbQWMxICShcOcugQFNHejwhuW+VnICuU7cND+IxT' +
  'mDb1BQ/vH++qbxDzTA7dLk28mDAYZo6+FJNFNAZxwHUVbPs89wrGPvMcGrs+8I5DzPLhTCFgkqEWvJ5b1zpReQGy3owo84ir1EYi8KUZ0i8diJykV1gGEJEu' +
  'u5OPYJKDyHGeKflBNOplZIjQCsYITd4YaPPeorT7ztj6mca1Jlx+eVp0Wx+mET6/F45P0TAme5uep8IBQ4AeRn90S9wHWfmtXAhu+ICHvTDFLqamF3W8of9l' +
  'zY93rtU/xu9aYpnJ02uMjt2Ts1LXOlLKGyrFdBmVcWSs4Uls3Bwds0vhUWbpzpNw2ltv7Gx98/K1mblq5eZ0KveE6iwOLjzyd2FRE89froHMuDlc1HRLLHoG' +
  'Oxk9ke8p5nha85eCchT7g1LVybSOz6tTL5o6XksHXEldMylRNutOXt8DvnY1dWEa3nhy+uTXZ0SGtYQqPmFTnZWIXHub6Asn6E+1FIQyXhbTAl3xjjGZjswL' +
  '5Jwwd+t1sGvZlXWq5ZrDo3BSpiweGNpud32RzMZgulPM2QRNlS5r2nhh5I0vGveqwPJiWvGcTsNk83V29gfLtdqdnF6fi8wEM8GunAJShm15LdvZlr/KU3KR' +
  'mS7dBSFl3kWPY0WGMVXQsUgUZBdVdu5veuCM7ChjT3JNO8kL6ZOc7JauRTfrA0446TykcDruW6bFVampmio1lW2zVG4hsq1K26RVsHUp2hz13pNKBTLrfs3J' +
  'UBr5McZqXZaksNwLYU9bvnv+J07npiiKQIJsDb9Vly6dOQnrelvaQr/cLrON7c3L34bbNDMZHGbLOjbIy5Q1ApSOn1B+stTOrwoN5ZVp2tpeOmZ2PFF6V6zL' +
  'xTpeVPCIp06izEN9LEd07Kp+LWo7wK+mYPJHLsOxMPkETzihU6feHq91HF9yY0KGKiPPyeQyG67bNam1YXvpK80Kr6IyIbWeY3+5aYQH5Ljo1rkMmdJ5sRLf' +
  'htEgoiqIKrmZ0rjzY8+/8IPPzQ4lbWpjRIdJzpbaBQmiOb7B4b7H8Z4qOmFUAZwvJLCtsYEEwP8wJGFi76awHGf6AytXvqHf9TB1ypoZUGIk/RyaqWeMcDCX' +
  '8de4/qpmcrAsTiehlBoNq2h2fB7ukBLU7TOQXhjOsCTw4vJVdmXjO+zixqVrGxcufGciEzCFf9A+T8dnZnU7kYuQlthPHbgB71bkoXPeP+tWijysdAwCTwji' +
  'i5wNFj0WmfLs9HgZnA/3BJWjo9liOs5napeWcfQ0Q7YZ7+Uy0OaNt8pwJGpxZhAUw+1QEFRz0EWRDBlLC2LCZRaHq2a+WI1E8oG5h3apP+o1NN4orTYwiWYq' +
  'UhyO95rzxtU0iqYhYSGT8tq5ZeWe8jnOqLNR4kWKo5xK5Wm5vrBLNIeM3HtpNCSl5oQANVHANsWR66XXJ2asHVvMIzdWNMzO7+Y0LglEtmSvCcJidoI21DZU' +
  'ZeoMkTli+vxrmbxHPTPD7R7reDd8FiHpizuY3YiTQXE9Ho66Xay+aJJZMwuIhqB9YlNQYzKG2R135ZoeUDxQUN2tyVXcDg/CfRimhiqdSzAow29sVoeYKTQ/' +
  'tVk8XLJvGb65QIkAT0W6GKp0uSHyfPCDxObZ3vaJrp4JIpAYWZK1ib4QYjrH4YhjBiefWPViJl9crmMZ3hwHFPxZQOQADQtcn/4lwQEGC1pTrJ+ku5U/3zj3' +
  '7eXNS7XT+R9f5JIYK1ymC9zrFic4FycK3snuxTVr4hv9Y9YPY5+KuuJ5JgL89cl+vzOSPc2mPp701aYmfZq87qJ+mshaT4okTiSGJBAc971e0FQdT8NRGGQy' +
  'fVXvMdEZANmLmU1F/ZuYbNLr4dkus12vC6wcbGLQi4D/B0G9i651cQjSTX8CcZ2lGMOshQ1yaYJaRYLqchYz6bzIkCS0/FMYZtSISk6SuaVIgjqpPxNPyCzv' +
  'LJHr2YolMtJAn8pmUjlFwoSkxjzXGJippPeAPzeiI1OqQF7jN/NuFxIzHB8eifJT6Sx734wyQWgwHsZohBUYhdfe5SErvO7Vb2QkBsbLmClaJIjl+TJAnc6G' +
  'MBaNM136ZkdqIiZkDnKkAN9CbUI3y+I4QTtnDIGdm33jnoqtnNpOKLPfC8WsFc7nSrb/p8DemY19aOVLJfa3C+vMENs2ZdkBZ4ybK1Td7o8cAByurkvumP5T' +
  'mn7f3Dt4Y/vqxpsz5w4VxUtPiQiLJ7D91k5l+9Xiym11oyPVPPCapQZck6UjOFBWvdhE3zkZm+hJqjjteOTIqvKkqUUqyy69yFidc20qnfOCJrmeLKO4IZas' +
  'z+TURbyPqbPQjEzSHqBrTExsTNVvNjfaVcJljLl2vJvc6Rd2MeiXtRrEExcHTLS9MKGoyF7GFOk2hYigkHtm5aOuc0ymTL2U+E9u6SHJ987dj9UpoVd5WVfy' +
  'Jc5WTbp0ks4Uu9a0NN3elMZYU/UjzhH5XmqF7HcXV3Yqm5MUQw7pZLweKs36T72t5uplBWIh655O8M9KBGwPNm3sww5VJaKKceLVqdZpZovdIHFndrF9jJnX' +
  'HSa0MEamlCoOExy9SdCwTcC2WN3jMJlgfZpaDSvNu1p6WT++6N2Ux5CPhwfw4sa3x8ftJJZftVyK0C31onbOtQ3OM2dbgNM+xIZF2JGoSxML1USmsrthQaqa' +
  'WxOYTr8rer7q/2DkR7Ez2oHUBkYOebZPLzPx1unTgry5ceHCzgF7Y2//4PLV75yYixPFsP4E3NwiF7mS1FWLwOa+RO5uqbKxuLuxNrEAmLBhv8EfnkpCcEP1' +
  'hCKCPDZeg6A4DLsRF8AzBEZsiAguq1iQYhOe4VzUcdCxGZ41O3z1YvEHXiNZBBac/cO9n99XLIrXjSbIrGIK1tgtn+ypUwwtWoqRP2Lb/HuUIctqFzzVbEiB' +
  'P0uiWlx0S1QTK+WxwXFpQZXLUw4Bk3MGZhfBe+lYtYX4enr6sr1z5fL+3syewWIL/wT0pP6SpcP65nJtd2kto9CrSdyx3qvtC3MKOmIA8XTkI5tVEoeLnZhl' +
  'ymJ55OwnczxpewflJgn79Duc6kHLi30xUaGsPYCpaVXSx2r1ljLCaKZkocbWXDY8wBZVwmNx60zl+GpZLdJB1QZrJsAg2DI4JgCEr8E/2Vry//NWtchXtfjf' +
  'a1VI0sRmVaaxMkyU1U/sJ6SL6orIzC6pi+V9CYK6oh3CBefLcxmqvQyXIeEwJGeNaoVs58PlSb5CC+N9hXTVkBzxZL5C49yCllxVJ9CXyOkbdEoZdNHlCrRo' +
  'lTRHhx+BcQe0XLfINSEjTopB4Wif5Q507uT+QMspzFoyjUuzeQelZj5ReZWRXzW7x0bYB46m4fX7Y2VzAZmlmSGToanWWy0UHZoyHaKORY0H29TUdJ8cUxIt' +
  'mFSLvQxtmISwcH6ZlheyfV+418uUJbAUbUicXsRKLeeWAqVqK768VeKIM7F7mnuLvrhEnyR7/hLUSU5nQ0PBlNYqqQNzcs+ylD5JkLaTqZMkE//S1Er7Oxcu' +
  '7FxlV65tXtjbwkwsu3sXZk9ezcPAZZ3F0wWJnkQWXLJ0SyuVl6tb2lrYFMma0rHk4VDtEYGBqcKRp5AIXRA9henZ6o5nWJlV/aGyAZzSEn1151t7OzPboUUQ' +
  '/qlwq3barPtfkmFamfWcqQpkdgIQjVmS5uXkuKVD8gQ4pV8JnaDV8oX+b3hD+GapnASCW4YfxiS60cIw0ox3BmdjOwPBCAioyJmQnhx6011b2SPwPhjvVbiQ' +
  'xJUIu98Mdrl1SgfLM63iB/R/+nuZHf19nouQJwgWOQifUGZM/vt77MXDf3nx8AH84RU3VI7Mp8qv03TnBIA0w14vs0old+SsG3li6440sY+lV9dPZPJXVePx' +
  'nkyqKxPxWgW8fmI6gGZYb3DntMqHs8dL1V1XLE/k4bxa09lclaEG33lpF+rBztWL+ye8RwH5eqd0vKpWTkDWFmwLzfLLvUUFmZsqIQbdU2QHAf7VvF8PEDxT' +
  '++Lwl+id2dxxnFkAbe8YN50a50woEy4adpuIbzniud9PGU60JVyAtwt5v48mk51+uxtEnQk2GjPBozZQY4qBGjSQzCn+Y37CJ1tnDDy2EW5CjWO7VostatYr' +
  'cwvVucUVTYS0VXlmJP25aeJwE1PRBOe76fNO2/YeNzaCZO8X0bf7GgqMGN/ZApGU6P+PXjz4R5W//KURpo3tbZVw8WTkCYBZOnGaRcPss3RSVv+PwtrDho1a' +
  'pdEAS4bomYQACowCaV4GM5YF0xMy+1muhPWVuZWaygaS4c7Eazm+BHcmNOf+7ENRnFSwm+Ti/VTUIGHdgHzCZakwng1cchvIJ33OIk9UNtH1oAJcPs/bhfnp' +
  'fFMBa7t6LldeVTpMplUwxTz2r8yggRdJNg+QgT29AiWRx1qSJ55OgaKq8+5wCLCLQT9Ah+5ZeNEtgFo7BFp1MkOCPvmm6CojyDhL9T/RWHnQGfUafS/ontC1' +
  'a4pMvka5aLdjFzIhxobFOK0Sf+wBbzqIz+eA7Lf9+a+O9fGSR2olSWhSWcvO6JvOLyDGF8RoxqwelhqKdyJuIglnJ7PMW05M/2to8AxIWamrTTuErmOupzV0' +
  'S2kNXWawnXGecOQpztPlIRt4wA8xnruB0T6ya1cvlMvljArw0wVFZelq7UTOAtWv8myhcJsEzROTFt0erwNj6LetvFbZAEFb/PpUIZYZK9kWiVb5UmaaJ4B0' +
  '6nnKmMYTqv9VhkJ2AQvdp0Mkp8AxzKw4xUw7cTyIVufn43LPnwe0YuGQHfmNKIj9Wei1ntZzXqX0nAVVDOWAuRA0h41VERgrkoPPsciPRwPW4kmn6chkSPuT' +
  '1oasANxFu0BUYXXbQ9we2pmXesu2sF9RG2/qfaOXyu0wbAMj1gx783yds0QCSHboFz/DU3EDdXic2dGi3xqjYxBrB6Nhs+NFflL0T+OXWhxMCctEQXEihGCS' +
  'BJZZa2Ycmzgu4kRrtjhzxEmaVqYmfBiAJFTCmOIZDJ4n9JMep1yqWLxt3bJUY7kMl35hvDYjO/WsoeFAFWFS+pKqR2IBHYyeLDq8ZdI3MIESF5a2o5n4OjlP' +
  'VxqZ+RSTeRnYqsqrqDJQznJjwIcnWPzlRohPmQnD0FtMkwhDA5byChKuM9yZje8o1zHuY4VJzZdtQvVsVwS41x76PkZxY8S3ji1l0hrwyqOfy1+oaOlTrcjX' +
  'E1LNvq32g6qU4c+knP7oPtYS5ZVDv+/d8Pits3ojDFqFSnEy3lsy2Ma55c3dDUfCsW+RotVbHxOFPt7ZXyfsJ9QbO02zfE1C1ptNfYy5D16yCnl7Y/+Nzcsb' +
  'V7dPqKdBkt0IvWHrT6Wl+RJVyWO0Nh2syz4I5P5cPJanYVvC42UobCzgfnnqmi/tHjaV1JkpNLPrlshNmORd5hIs0X3fbwVxsklXRg2APNsMQlueN5jX3rE8' +
  '/Y0gnJClxCyCmDJu8aqdH6gazYoYPpZE8y6nku+T/UsrKekqkphpuQMW72OX5S43ruq1I3XKDBXHZkstoCsnUpo8jUR6N/yLx7A/TsIYJWHTmJIg25132pwK' +
  'U84quYqE20VhPx7CewVgAIZwaK8BppVHQavomrR/LOf8LYtwT3DVtfYBU8CvUR54YEPgSeyLhPBw8g6HDP6fSjrhPoXjEn1nutjplg+tUX1sxjLboU75Qswi' +
  '3Swtu+Kcr/h9HFWqKCNXqLM4w6gfKg14+9z01sLpgrin9xnOyOD6J4PgxgBYG8zVMi0IPfHCFIHwk2D4ZYWlaTxblGV4xJgwYQWJRFDYA7obxLNZw9EkiDwq' +
  'fpk9JjXgA/7sKdAv+MYuhO1oaktnwg24eCLBAy0sv5QotLQb1pcShTYjn/OSotB2vn1wdYPtXdq9PCvTy1mKmyBh84Jpf6IA1z9KQBrs3YBviiwigzFp3M8X' +
  'PUODoX86JtcJzJfL454sw8LCtCZJrfaHs9qQw93fFZzBTZh7iQc+prxPivuY2Ed2Th7JMvR/kO3wYAr2S9l+7FmudtrO2C5347WtZLa+6keYf8g/sQJZww6u' +
  'bB1bitziug0LLJWJfvARr7prc9UnVypfI7sV20OLTsQKF72bbMGt3k8sfDrK93gVUteyUla/3qgbB4Ou71Qe5tbHKzK0jXyZ/m/I9O5g15gYbDY9Br4x7FE5' +
  'Ouv2G2ioJ+yQ0rznuL2MBAupfIeOJPTcqfNkt8aJnO1egpddpfIl5jJ7yc5zXGHLC2BtAVdACc+nd6P7L+xAZ/F1pp/cXNwJohM4y2V32kg6HesYd6LOO0HS' +
  '+f3fv7j/+Yv7P35x/8GLj96ezItyhPb72nmcwf9uTPJRuqEGZi5JIYmsV8s8mybei4mbzV2h3pdEXtoxBHPPWppF88WDnzO0pzKZ9/EZKVB+IxTWpG15j/oz' +
  'K7KLtJBZE6uVZaZLc2qa3U1lf0UvI0pheQcvHxz3EcyBhYeHQTPwuoyW8onQ7pAGiGervCdcoh98pmwb/6SmzadIq8IRP+VWEkYxWIw07nwcgArsExDifoy5' +
  'WScsq15m0mRqLOtDocyievYcjGyM/zbP0cuE3DjZ5IizF4bLu2Itckc+oTG5Mg11ZB/xX/jG2Y3/4cWDX0sP8s90j3HLQCQMnNlwWCgDH3OI3GQChe2gHWDJ' +
  'r1Z41Mf7iSoVSZSTxo87DKkjzzh6Vx7gp3SvRxFfLLUaUu+MbxEmI5XzUVNYLMOlSYXptTlselHQFMZxmHaAHp1Nnx0OfX8NgH4Dv7VYE6hg2At+6IkT8I6E' +
  'xAMOlvckGH6KeypGzjzyjUlHPiu08yWc/xcPH5anOfmIfw8po6tAwaeEMI/JRPWIiIBs8gmePckL/pjjTSZlkIeWvjwSqDgedV48fFSegiLg/MdQAEZx2xcp' +
  'btsiSxln/jzpmLGLj2gF/GC8PcWhf/HwX7QZb0w8uhKSz7RsughvcYJJ0c2P9ClO4IuHjw0wfiyT9j4jVTex9BrJec63PyEnfLhfiYlOdeJePPzYGPKJRClh' +
  'a+Zj3BNChrRwfkZDEsClnMFB9vka//iZ3Bd48xP16IOJ5zIBUebR7AR/wqP5kXE07//yxf2nwEggO3Ef0BSgc/85/+cx8RrP+Jd/I67j37Dx/V/D91/AJ/jn' +
  'Q/j1xf1PXnwEZ/P+By/uf0acyXuMv4dfJqDLR8apu3+X3oJhAF3uv0df7r64/86L+3/z4v49Picc9gHN5pc0HlzS93/F/4F2D+mXu/TLU/6Z4cJwWk/4y6KP' +
  '38Oq6dtHf62W/Bsa8YMpp/4vxtTfRWgAKHDMR2Ip8M9fEVh/xIHEoZz8+ITm+YAAie99QH/f48uHJd9/8dFPacJGq2e0X/+mlvETaniHf/nraWZunNH7H7+4' +
  '/+80xB0+8H0ONNp/nPmP+I5+IgaXaJJaA4f3xwTrDznUf09T/bHj0H5kHFroBWH+XO3Yc/p+j+D3mL4jMsJAn9L8PqP54OQ+JhDdX6MJ4Ws/pdc+YRILPuGb' +
  'APP+FXz6Lb30jJrddRzU04RxmNKQHrxxehXopcsHe1s7bGvnEoi1swq1/TAOmv6XLdWaTjEri68mCrql6XSgtQnlek3hlxNA4TFVdEm8Db/bFYLuJQAB3Npe' +
  'It9OsqA6YoLJXFdzFXdQiABo8tZGt3uJIB5d9b2W5gKTSgZspiCyvJOmqMnHUwK0wlFDpQS4CBNgaGkawth2Lb5pZHo+9XFliscaQTV8i71GlBublkvZPW5y' +
  'u4dEmAVe17Myi8Df8mKv1Icxz+dg+Slxmi+LDDvwM5p1YJumls21znk1v3H98xbKcpRRYm+KoegwROOG4i34UO//VAjdJxkKY2fGDYS/82Hu/+PYUunjBvG6' +
  '/jCOxm8NthBWvn9mG/R1spJDIBwdVkdFWT2Nfu105rZLIVa1SUjJy7S6uY7fBAvaa1xjsn4GjTOw3GHQjPNrZ+a/OvmK+C/4B+FHlWwpoontd8IBCSdbXazH' +
  'igFN1GIE1wvbDYZ+Ax2j8Ssr+D0v6M4PAOSYtqpYxoYyLGqVvb6xX4I9h22DjQz6QbwNSMm+eOdn6KoOtzY8igDsSafNod+CIUHIi6irfR+IcxAfrzJ+uOf5' +
  'wZvHePoABHosmOENfXYEjeAyZJcvXfgOaxyjQya+/jo5i+MCIrZPO8bQ8oWyYiHyfdb2onksPFxuR8UyO+hgjR5act+HaWMP2LEfySKk0RzjE8DYgWQOrBu2' +
  '+Xz/T9x99tX5M2fgkEQxOxT7QNke2yAj34JFeYPgmz7sQG5j74fe/vFWtBMG34+vByuXNpYb3z7XH9SDxs2dc99sDrzKaGn7Ym4OXwLs2A4BOfrwotdqhDdL' +
  'EaBVadmvN+tlOQ6IzejJT28gvcJn165egFek07/9aqnlH3qjblwaxq1G2YsCrxSFMJbvRXFV9Sv7KsMA1DlI59/3m/FeyzEbaoCZY7y2vzkC7IhdU4aeokEY' +
  'q+ny0lxwafIEVtRzfWG5Wq2fW16uVpY5FAYD+qG6qv+0euQ3VhsLzebyQn1laeGwulA/9BdXGktLK7kzt9fEXsDZuQ6wgE1QwOBERw+B6HnNYRjNR/Mb3zw8' +
  'bjZuXt39863m9k5940rc3Fv6i9qb13dGx0F0+bh6fK3y1qHf/+HC0VuDGzt+e+Pq//XDc7vLN99svF7av9zfWDmKF26GF+f9m34zJ+ewce3gjes7Fzf2Llzf' +
  'vgz/XMLZJKAh8BLVuxACKNibQQvz4ang0g9IeyCk/Cco0XPvPrTu9b2ezwrfIIc+FOOF3zrWFyKygVrgzcsH1w8uf3PnEpNamrtcO8EVvp9K9ebvuL4AIc5V' +
  'ib9M1LlWZaPn0pVQU3pxHSzpXP5aqGYsPY6xkAf0y12hfCAF0xN6+kyqxVKjinpKz6RS5pFUC9+xXtZU1XAq+SYgFK7t71y9tHFxR8EfwQ/cOkCfLp1fvA1/' +
  'kIxGcDJGfdYeeUNAPM3ay8uVtW1IssMhELxW91hoSQHFUCiw9O9yAJhT4XDU574N9MLrOFChSIQCBAM8aA0fZvnn+5cvlSNy/gsOjwsmYSmyr7H8X+bhb4Hk' +
  'a+Jtoqd9JDzzVzb2D3au/+V3Ll+7ev3K1ct/vrN1MB+UY0zSRWMU8Z3gkBVeES8VgfOOR8M+Pv9unhv+Ue/sD/NzLC8+fa98GA53vGYnWUYhaMH0aXi/CyNn' +
  'uWFAszUa0O8WoaXpfQHvcf+LNXa7KFfT0nsDuHqxLzos5IGLyFPDluioGUWYXBc7UgWQD4Obfmst6AOkVytKKlyh//RwobOV3eq52oYUa3ZqO8u7lbVJUlWG' +
  '8U/KArUFTVDg/BpJRodeL+ger0bHEXRWGgVz6O/W9Uv8wVzk9SNguuDOX8vz9QWY2PCNg4tIyvK62Jd46yxSshMR1VGpvGosrrpTW6lvpj0Ez9brC9XFRdsR' +
  'UE9diFmpWW3J6RrIiZjXgsVVGOaQYugmz/0OK3P4vzLVvc4Td/k1c+qJRLmwkJHm+Iv3/ud/Pn+X84tJH52qK02oFnALk6kwLrcrrogfTYvygDBd1ToeWBbq' +
  'lYWN+uby2gR3l3P6qDwMY12Rq8dEAj5Q5iFOWMkYJ6c2L0i18tn+jNNkos5IADmlva8pmrld4KP7rzWG69JI8J5y+35IXTwmVfSPuI2BE1Mk84Zqn5KzJusP' +
  'u45yQZSY0sxokoogMwGykgKIwCXuDFXjWohk2G6QbJOWM+EDaXYTV8sTcSHhYqW6/arvdVHIZ9uCW2HDEfo6DtD3PuoYi2WF15rAp64rxoaalr8foWMI/YIe' +
  'NYE5MbWRiTEAx+U9mRRZdCK3kjeZkt8T7zIa4b5manjAb1LTs5/SE0ccJBxfHqVnrjHsPOkEjaBx68mYj4XVQUJaBgW81li/5B8xoF8R955ZV4YYvkvPlNGF' +
  'B8UBjAGZrfkmRos7vPvfk9ErNZwD+t/yh02/O78JskEbyBO3ar+T2Dhb/qAbmtYqq5P5sDvmgC8tnFtY3lxL6baSCjbcI+JzOd37yvLED+Sv5Lo+XIWrcxCW' +
  'aOeFavjqzsb2xZ1yr6V5JevHjZM1IvDyhsM8hsgRAjux1Qm6rUKLLri4MwyPQKA6YjuYRrSQ3985uHbl+tWdv7i2d3Vne9WgJTrHEqHEjzPDRy28LW8XC/C3' +
  'xNwyCpQgKcLaAV9sFkOysCiIwMWjXsLv2AuwTV89w77K/nDvF/9vyv5M2PErzqqRuPriwc8lsyZOOLT7GyKOn6koFMPW/qmyKrLC7qLCMs69/lyN8A51c0/L' +
  'vsLttcU5ji1PcY69Y+7IOPD6wHh04l7XYQ0T1DoxmvNh+MLuKHucMPA+1qbXDZted58LQOwtsqBygvupiiWlVX+IzDnOJz15zi0TeSEmBXCEJssZyR8R6/8T' +
  'btV0TOYTavJ+CnDcQHpfcMo5Y1cSPvbhndycWtFz2il74hyo9JRWMH8mHh4D04fIUIbb9QpSCWBfQMQvGJhSRi1HWfu5fOHy1sYF4ARvs6YXN1EDAtzjbYFs' +
  'rYaOapJYFxQyxsjaFo4AROFRWWWP+cpXmPWo/KbfAJwusq9n/MJWWX/U7ZLsRRHAidEU4fzUFkDuaRboX2ko/InhMmKZih+rW/k39Om+skSrG+2OdMB5OuFs' +
  '/FJc51I8+mfBHUhDNxc3kq3THF34gRDCnRS7HvxaIZEm7EkoyXssAiZA1zzpSCP6FUj2VxJXqMHDvzNIAEdZfi88lQzKA8v3QQWswdMnFsIxjEnTQfuhArvi' +
  'Gj5Vy+BGe/N84yznuZtQOlaOu2nc4Vf8/MSjYJwiVQgY97WYSJ1BXwIT0e08e+WVAmAvoGrcLkt4Krw+eP06SqkX9i59E5l8I9MGinkiCgy9fMNDS6A9Dy9w' +
  'QTEP6G78tsryurCbL5bFbVCY/x/fmAepLq9mkEw3Y67W1zKPRWTrwPoXhRA9hWfrhZ3Xr25cZBf3Lu2xjStX2BsbV7d3Lu1dep1NpWRF29AxSMv/8Tvm3wQC' +
  '2eKfia24I53Cns7LoyQ9Nowj+zdSF/Eh370fYw9xB+TKEg92V946zw3vn//4HSlx+61hGLQEO2Jz38+JeiiUQV6JH3U+4kMcKvIO/RJ5n0si8LFShfAz+hwP' +
  'ABDYeaKQYqhPpNvbvyeH7jERgadCplAbmDjJcFcVcSh+rn74n8ZVKZQliUSPeyw72wLuo+cLBQWpC2JDU8DvAfxBICfgCO0SR0zZZ76ofiikib+7G77Drn7k' +
  '3k/ZEVxQb/iovthCzs/VodmikD9b2azsVlfyM4ywqSTucaNYrWYfye+jHyBaV+DAi6JC3O/OHBCPa3Kmi2NfdQJyft7C9Y8lQn3C8SjR7hkeWFMcCY56xk1p' +
  'nhLLq4q3Me62d0iovqsxYefK575WzABaK4hw6SBRxAGyakfBAEQoxw45G2aBJ32jcXbxWeJHW6A2781r3IVaM1dgPldU4GmR24z29xXD8FSXd7nLJ4eNIk7i' +
  'GD+RfmMJ0Di7fAemqs416pmO94H8bMBBFEdaAEwYQwWXFeKFBVdAWai25Dt7qEkTF4HrpzK8WWR/+ZessmZ0KNwieJ+RozPjWZk3NztSUpL8IDSBQvuHPOgw' +
  'HMC+HRfypVLcLhGZhfnk52g9IHMNbnKN4cm74xODHsWCjE5TKHKbGzB0kK9xzKHbxqX2Lqg7jKvZ5zWd970iZ98+J07/R0poEAzg7xVraOjvz+gbbJ6KsL9z' +
  'A2119jmQyJA0KeRpxrxWUgvWbyxLAVV/AaPH0Jl4/DsEJhNuXEY9g8XotKB3wB3Or+NzNH9Q9hk0sN3mz6D3xOimbEDX9rcPrl/dOEC9PyD8+XWQqoaRv9sN' +
  'vbigXimPolZMCekB46q1xaL4V/Tc7cqIXejlu99b0+e2Txkh/ZbMqKlPk4Rp4YLL0+GdZ5U55ZW7G/S9rvYc4RP4cC+MBmEf1TSpNV8Z+odbNG4TFea62InK' +
  '9r3Y72HEsX94vSla5Wkp+c3tg7wx7W1KEnjVP/ThqwlcEb8OvxmPeQDtJhYq2/JgCRro4/bW0G9Fsjki+C0ya89Js/ZtU5zq+T0sBMlRdw6YX6Zs3AqPRc97' +
  'EfcPBqnQ60Y+dc61TE+kkP6+wvo7OguUKS3cVVo1os9PJDF+5AiaoPMnBC3xyDZoFaXt988Qx9AWAlg2zgYimvtR8w1URMBLEb0jeHy8lwiQwMzn88DCRxrX' +
  '/t2vvLaey39vvg1ohO8UbuW/kl/NUxxUfi7/Gn7uxvhxHT+26WMOP/5gFOKXXD4HX87WV9byt7/b/F5RTeewFwNq4Wz6NBvtdEhk2j/uNcIuIdSLh/+aL5KO' +
  'Qp2mPpHrIlwBu2h1KdRU1x1vgD4K5zntod5viWtaSRlvUJtd32+h5cL5sKz7r1xu0qxavEv7fmaKAIDkc3QQehGezEIvArj1EFHrtUpFTERcefDwz4DMYVPk' +
  'xeAq829i0caYKCS81caH5BtzIYjistfCqHLoHVvDdXEQ9Hw41AVOZfSWQ8D2G75sjBPA+aoJ+vEFMq2JCRqzInsaTIsb3yg8NW8a0RyzhK7VjQ+0YOhHne3A' +
  'a+N9L6COJf7wiVCNXL8Oc413hkMHHCVyd4KWn8yTT/KMvN7FLAFjpMFQGRe7OKq09cVYwCngzCrLh1irIj5m5dpilF9TjeRjaFHJO0CbdOcwHc6x2mIFlyGG' +
  'T1ZI83oT19YK2zgpjIMdyq6z2q2xjF8UsbuNDgfzXKWXxCU95d71n2v2pmca1yq0nboZuSCltHvzlnKPc9fPFTkr8iw8D5T+RgapSJlWBE041PBPZZSCxipy' +
  'kfOvpPb1kQwd+Fx2LKbBQxvuWURSy3etRO4nMkJBs/I/fFuZUX6kYszuqjAYpqUpepAw9VkQSwuv2duURqBp8PYVonNAvbfC3gDd6PYR5QCdE6w7L/EuLQ5j' +
  '9yFgKPr4FvLfJdew7zE+BjuSc0M9Z4uAh6QBzfaka28DI+IUBycco3r2KUL/nBnPUb1S4dyq0o8a8t8jTcOsKw1t7djvk6owicbQCBeUvippRF+bjFQKNVSs' +
  'TOITgjocRA2+oYY6TvK4CHdUUL+OmQxvMSrTtsryX7z7r/Y6EgOqbYZlQsUpwwClPoaOMmdVHtJMn/KXU4FJ4vjYcnPCl8igUSkoP1BxYXnhLJHIWTfFPdYu' +
  'ocMB5kqVFwZ8LGKD9KaTTychyW24UiJfAId32eZsNh4TAFRJIKeSJvA7UlP8N90zek7kOTUGOjnHyB8fuXsvOu43E8G07UUFXthvDliKYzwoRe2cBq2D8C0f' +
  'sV2XCL7OvCMvMKQE4oJ5Y0ByqeInJP7i3f8FdBNg+XEm3UzUGNTibY6mtD2OfRTCVrbyfxrqxfGTr7IZdyWPBPLZRgOFJ56iCNP92ULa18kiaLUyFi0YGzj0' +
  'eGdj7193UQFBseJu2cPOCg4mgG5VZJiSzpE7B85izRAvMY3zebErhz70UBDuSXNKpuR1S+GMXbm8f5CfE087pHuLVmEiecHNlA4ADnloiBzOPCBU0F/DZIiw' +
  'gvOj+LC0DLgvX0fD6artMXW5gQ6LZYxabffhcEv8ksh0W6EaUvpbt4tF2R2+4HVXBcgQMvwJLH/Ub/mHQd9vcem1uGbLr4mYjXAvmlwGf7YmYIVXBiw4fGuV' +
  'yzZziv4o+uEyQNx1UEqJo4KQPn7x8G/pnn0/if5WsYlK9EG7QqHgI6/tl9GbkMuKNAli7vPFPDKTTHFT49ck8I1csDgOAD4Qg1oolglEAufynIAgCqGFT4mZ' +
  '8vYUD2k/ScAoQKeuC5EuamwtAY/n/L1/+s/n76Z04/wAO9wXpOXnkfJIyFCkMPTAmreuhcRm/A6nKiomlUfPCn7mqWXqkuVwnBo7ThPGYwhfznPd8ZNRtD5x' +
  'ba6Y4uTOYoU3Dg6uMNx+3CCe9YS2Ww+olYY47upgAnMaQOLNqLuNoxPARa+PFnLuuEG5DOjxFx+8i1uGHzWPE/uik4gowILbvnbm9pSGp2qZXd3Z3bl6deMC' +
  'u7KBFij4e3/nKkgIfoN9HXMEo1sGqiIo4fJ1wDvUmk/l+62uMULWq/7hFXw5EgrWhDzyAzIadq8gysNKgTLuw1FqdsQLqNDBjsoRPaXjKC9bTnBRJ4Md4EWH' +
  'pQ8PuYJHnh/ejFZAXWpHy+aCEjWf0bygmfiu9VHpadn9+MOyASVjBgYPYfWeTJ0eA+Ntz/+2mmryYtFSTwfI1atfy+QvcfmwkL+eqHdprewVuDNLVRL2MtRe' +
  'WjfRqMEvj0IFLglN8uNFyoWCb6+V9VYA+FMVoif+R1DgO5a0J/3VYDSkX2ASXleb8CvuWQL8NSCiWUdbGGB/koXEHzAsCeBkKBsgNDQ7imh8IhXLxMV/dV5M' +
  'm/8NcxRVRCK4cf1VJnfr/GujoLV+/bWBBMY6ndqhnCr8ioLsXckW/VbeZJbKbE5NmrhUzHqq9h06K5pKSHiSYPAr2k8ACyfIrPedbdbkSv9w7/2fsa/D0vRF' +
  'CYGWhPH30t4FYk05qY9/xMl9zmbbZfYCcpM3kkBoBGEQtIyjIc6E9oBPTGe7B6hnzEZQoUocBK2iWmffu3GexwCxeRmEwz2zbK71l6TIeGYnYXiuNAnSr1U3' +
  'zmkLgpGMBcF3fe7w1Z77JXpDzBp/T/FVlkiN54qobR7uRDp0t8/AGpvAJvauipNlu/A8ItmLnEE9XiMd2aU523fNlk2MPvcOL/l+y2/p9nAN12DbXtHEEV0x' +
  'gE2V3aIsTkxr8xjXlla5yxfZbccNMlQMFspNeWOCAI9b6jxi6IxEBTVEUcmMdNrK4Vs4BaUnLeT/cO/vfsSkW9LHCgvucvVW2sXpp8pGZdhtucj/CoqfYtqJ' +
  'cNBqIAR4YsaIHFys/MbIjswnQMoXyyG6luXJ+RW7dIESSUVUvoHxh2tpy1IagziWEPiAvwq6ZKXyxbsOM8i0zEatTHE/MzIPPKQUtREYUBp7DY5iKMxj7leQ' +
  'QAKQ+zS9chy2212ACY8jRjOn1xDeQKLxmvn+aDDD+9hYvE8pCdUEbCHfHhXNFlyjgO5HXKFk9UMTGdsPtMjuhxQRQkzJUmHBZiWQFVoe7j5LOvZEtyBV7Hqn' +
  'SgmISvbkCLvU7ZxHE7/ac8HfXau4LdWVxp4jo6B/5y62KZc8y5lQ969+VFKCSaKsmze9Dp6wtEkrXcOHFMLoClkyBJ6vMemTcE9zqLpj4DFaCq4Iu9+1PUEo' +
  'SUGunPuBlPzfXK54h/tPQ5fz0tv/mXCLKKRy8Ihr9lM93VBxlWnoOcc0HJsjdSoF83OR6rt59QAjmnS01r+O0GUANWhHPBoPdWjwgN71urFo2w7j0jA8yn+P' +
  'SGlmVJSGZC8nLkr18oORPzzm5udwuNHtFvJltbw5dtaAylkDLGcTMBSzZu+T4WbCbIAgpg4ZqVLDQRypjRcFdk6HxQ7brIph/MxUqU2LzOgQlzMiCiS3/Dul' +
  'zM1NUCDbyM4vVlw+gIr+Id3Sy9TRCtKEnZeJXhVZ8hmb2klpM2zid01nyHvKrfgnyj5jKO+/ePtB3pLBr+ubvtcbdPnGm4iR0YgAmFgVC/KyIZkwk6ozSxGd' +
  'pXJWuiTDAOpQIY3dE+6sc/A6toqD/shnlruAhmQTEJwjq205O8Ocu63hGpe+yb+imHEjCjsyz92nXWbiCVWJS+60xKwvfsfidEX5ernDJVZnK9kF4TXMS0dB' +
  '847VfhFs01d52IPbKWOeTmTi8a6o/R1d3SksglIVRXoow3Fbz7jMo7ZUMrYCeX5/g5yhyyBPlRutJBbDjnfWbUlCdy80ayrwOnH//UyuItHjvaPMXGaqyUdJ' +
  'CJlMqfcsiYDCuaRnaXxx+0UmltKnttVKWc+Ea77WgQjjUMe0j3mSMRTomlhiYegd8VOKIqMmn8FzoZkqw4NeAV0+LoRH/nBLhGpIlGyRy594Kx0JL/uwX0YU' +
  'w1cBw26UgQuP3gziTiH/DRQT4HmxSJO5UY66AYgElTlWwubSHx2VMKqbG4ly6BsgVUu1iXh/0A1i+uG7le9RyDE9Tnxt/odX+mGltHK9TP42QhMnSJ82PPm/' +
  'c9lA3mJPRbmcQstvgKDZ9IsqSiLDKeljoayht0uEu8QLJc1/BZwxqQXzTFO1CssgIZXhw92AlXPlYsHF7srq3KLLLJaXnLA0LSIwBF6rRS5+FyigByh3nnKJ' +
  'A1uUmNdFX4e+F1/uF+S8i3rPaJHGp5h7DAaAjkm2EyglLkzD0CAexk6bviD35GO45cVeN2xjEZwMa1aN27Zvq5C4MykxJ71MnowcHRlJQVDw1XJ9OJ8+Nt7m' +
  'uTX0Q4CnhSDOey5JCgJD0IKTliOEs/MUJm0GRl/SvS7dFybv0VvCd22P5//HdxVq36rP1Sq3/2yeZwYYqT2yKHpeTmiV1Uu1CiNT3Jx5BUKfDDpl11kZuXeb' +
  'NieEWwVEPzLoo62t4aT1ngyD/lExz2gNsBjpqI3KrngIK6eHZqB8qqbTgH6XH2WieAJQmwX9crmcN+2ZXFnBY9yg2V4fKdEOejZu9FuS7SuMUFlB1ClF4+bY' +
  'wFJlDYdFQ5fT5H6e8LxMH5U4KRugDAkcAf4I62t2Ry0/KuSPMKJU2398z2oS9AEnglYpyQg0tlkXE5BojSM8rsBwfPGPf8vk3ks/IWKCmBw9uczIULOqkrbJ' +
  '/6wRqTRBH8SnQwyDyKtRhAundcVytRNJqUJrZ6RUnWK8OAxLPa9/jFUsRoDkkT5kwmeMEwMciq0kfbTwx9aqof06UZq+M6FbI9OuazE0T0RSRpFr9o2+SnY8' +
  'xKsyT6jjyz0W5DKt/ODPrUMkvGunOEWUBqOPkrB2gtheXwgHt0UwmMXSzY+5+2xCcU+PnUoCY3kAEw/I4rTknsPL7f+n7s2bIzuue8H/+1PcBiVVXbGqUIWt' +
  '0VW9GCuJcW+vgRbHA/VrFVAXQLlrYy1AQ21EyJpH0Qo9mWNTFP0kO9qUuT2Kojg9ERI1MSFG+JM49AVGH2HyLJl5Mm/eqgKasj0Oi426N2/uefKsv/PPBj43' +
  'wCp9mromDcHdgkts4NyVcIUKn155bPkaNaK7d21mXJR7rVHfuycNHYCsHMELQN+Mjm2LioP9A/8Axsa7QV2+KjavwR4C39SkBwNSVTXawC1VEy9GPfkidHWi' +
  'Zu+rujrDF+LXAn0RM5S6J1XB7Hty3ym3TzFR6WJKKML94ZRG62uKawncv6rsv/f9axvracb4WrSUVfc9S8nJdPeJJWZwej76NNIPfm3xtDU6hyFvv5OxKJzV' +
  'W3QEd+n+FH2wAe/Gv+q540Bo6v1KOYE1ABiijGQeH8BmSdwCadskPq75DAPBFcGqXZRpQOUD7HHQ+UXdDkwWmjw4pAYvSITigQDjIPoW6xhemP3wblQM7lA3' +
  'AIZzFolcsCrR/T+4ZrU/jnO5Wyh9otpO3wOI6j83YfNGt/UlUXXGSLHA/JmX7JtO9DoCUwTs5Nf2bvzhZ+/pS41hTxwFesCHGr6ySBFikG8bLolr+tDTFegw' +
  'fnFJIScQmMyJjM5JUn8seUJmcsTJIhCBT80Z0yleM1k3rGDF8F3OMv2HsyL9LmANytOb6L56zMg5ItNv3X1l60702tb6Kxs7UX4P8n6pE9jttE6n9AZiXVda' +
  'H/iGlvJFpKYODNCoevDis2o01B+TCaL0lwPaxc9dpBCdIf33WrP4OQZ8fjP6TtcoEAlSEKYdzc/xdyIdDU/xCp+aPvxSJ//5jYmTei50WHnwx7untWYjisl7' +
  '2mwUwI99MHwEO75g9r4iYkfdYffRqN8iO8wjSB9fiI7qg6MzqABcD8CL7TvDVEe/g6XMefiZMS7rcywAozQQIUX/c7j+b9ITLJzgWPPFJrjQTIEC1HUCyA8P' +
  'yaAvouDRCRks/vRnCTotmUDvgqMby14qirgb2ugvIxr24xR3+9TzYT0jlLAfgXLIzo7xQHzTAQGD7tnNqGOIhSaaY5odiiTyWQgzwhcMg8Ki088MB0Aq7/9h' +
  '8MtQ/41k+32ziGN15r/UGD82lMVkIXqT8RG0o+nhPXbfvW4sLOzz+zg5HegVC9i2HluHMljK3VyzkSvk7C5WPyAgSv9t2MxCzuxp9bfZ1OpvmNvcQ6NsVA3c' +
  'AEWjIaemr7uPHwKfgl1Tf0smPMO7I3080MWDXZerYhqkW8dl8usIs1pA08VqjtUYM1Hvs3kJ+INR53Gne6L4Wa2QM+GfTyPkDKqRKo7xn+b2g0dGX3Cmv7PB' +
  'nf1SU/99nfk4G5vuBroOdKDr8JCo4yMBkCLRT+KC7xL+FEBDFO0YVAEyLimpYeTB0Xm+rAjSEsQmFLSSocqLpGY1ZDaaVjdkJsIOP8Nn/AXWiE/8+VQNMd+Q' +
  'fEEKSvRuyPk5eCM9Ny5BxPqTI8Fqd7hZHx4ZyLb3sJSR8D+2FhYbD+TEwsF8zKhaQNtfb4LiA1VUM54BDSmLISFwQ4dz5rwtZRQXe5ZhibBnVQqEmxzFxji8' +
  '0Sx6RQZ4urEhIQbH6VOMfQ5gMAmwJV+5wU7mQcAWNWEbHXVeXBVGd2hNMA40EFtfAnhAJjoOXElRiD0Eg+jQE2JbaDd0HdyguW98I7rsgM9q1Fn1Mta7HT7W' +
  'tsY02hFUo8Sjm8bt9CTZY6kEP3S9cHLyVSbHuAcco97FzDP+mWhM+HyGGHxkKuT64UFKB005A3tJ9iytFUH0fNAH6ZjogDIkRRcQFNVFeZLniVGX7bbGceHF' +
  'hLh3FkbRSVsbwpaWCJNEMbS6SGh+hodFtQX6p7Q5xgySNT9G8ROAEvJUJ27VX7m4/y2AHDgNyvtjL2JzBetzWnVQskLOlRe4ISfdji9y/7CXN+1af4OZS4cV' +
  'vefmCV5AnAPlBq/OfVh5ewOCOF4EHXPAr9MbwJ1kqIb5mEJlLng1/snHcMbHJ+CoMQ2hwMOT4ckRJiOYnySf4wyPRNsdQGLA4pHkww9zpYhk3e9W9xDyCp73' +
  '0BM7J7l0ydpl8eo43MfWlK/xIau5GA9EOXY5RAJcQCbxMRGtNAPnHZ+7I9Y8mxCcfgJMdR7V3NMqEVxPN+ZIdNz8lMqDF0eGFALWzBjgSvdjE7/wjoN1aALC' +
  'xrvmWXuc41OSQPbt/UTPyF01IcJx3nOoY1mFjpplQjTmhB+nT+gS+CvmUmO8xhjKlukp1CXh7bk2fBZTqYl1heOiRUz0uIhoa3+o9xuiFvipa4G/YywwsS/C' +
  'fQ02ndOZaVwKfX6Pq0HESAPkQcQlxeRI5EqHZ4OEIMmLsWZZfOskTEvBz51n+xv3Rt4th/Vmx5kQiFMSnnTwPqZi44g2Ur8UXYlFvGuGYzD5QgJDnR9fJGOD' +
  'hOgenzKSsM8uXZqSss2XEK1z9e7dnXMRMm2l/QIJxnMnuvZdD1XVYK2nPZ+cxLj5ILQKaVA/0aIX3/X/rG37vyfbVOxghcAWWu2iiEQTQuth3u+pd4jb00Nm' +
  'LzChZl3S679+9zbLKOjh2ghch9nO0c4VwGFaDsX9uRf6+xUS/YJ1JnR0ALQ8HxiXR+sazZAFAXIfAKUMXgpSDPCjaNnrF91GNBRVsSesrxBs5qGjqRvbjQZ/' +
  'w52Ij3SkNAy7Sqm4Wrx0DMAayPn8uc7n8KVIsWuNn2zyJK2f/Y7zxnwHWY7v+EyWUZvc31lftRgTBsL2OZZ/zzk5CKVOHAy+/amJy3ZgSt6nZwb8OTJDLBqQ' +
  'lC8oDoMc53Gb+TBG6YQ/1u3QP4TZgD5R3vDBSpgHcECWRN+SqC3/gD9+TkrgmNkJyoVVShtA83yeRp7f4UhE/DJ24EgLTNpemvfFIMcV3Y1m0NFkMe2qWZsJ' +
  'iNTTv9H4n/T3l0IzZvgnbWmDxz9j79B/++iTTCySN3SUpXEq+n3BqsveMluBYkt/qQnms4A66i3chz8yen5fzt0/ODSS7r1+t92E7Bhwn+5qrEyO1qNh+7F4' +
  'peFR0gHUuhsRB98xnoaG04BId643jwghN9L+m+p5HnxM40K0AEgjpDp/KGRp1cvYAXlUD2p2AcOIS7xQqB4fUoO4JJwDbTButnTkw4df5jJUthg8/Oy9yGad' +
  '0mxy1UU/11y8RxFwz1gSzmv7rggxftvPnvEzozqM8j3I/4fp8x41kg6BJzpJX36GPz4x0EGxWfTMmZLUzumcCLoizSbt7MAgPzGCyQ8mu9TRSBwkEjQYp5FI' +
  'WPPEIRmaljQ7A3VujTERYSRPL2VhHRisvXzOaH9MXaAGimsZiLgvpgtytEHCKHQxu8m0thNrP+ljhj0ss1rv58MGDY2f8qv/Y1JKA5l94LnQMsoQ69k0ZghU' +
  'UNRRwhhlROhhrzhxgP6RNNkufkRir7vp9G0b8Z07LVyY8Cr1YiU/wTPPyC2BqLNUXgVzSzHehdlj/VIbvWuAAyJvoAYGtY4Pwwo4w7gxWFE1HeI1ZWQXLRmQ' +
  'NKgo9raJmMkXM265m8/gwROOiIGAtwDv9GIMpjv9X5oA84yHQdw8o5llulwcJFZmaurDnitIgJJYnOAosj2Rjp72OV4H//P/Zqghd/dbTJufWVVNXtvIPzNg' +
  'QvLAfPQ/i8SI4yoSZXexil69vbJmhIV34zDD/pEZuCHoxuBvInWQjDSa9UMZr6jfHjXRztIoKdr3LR6I2sfRLowUo3LkG0WtH+Impfd25G9ovdXHWQkMpsEV' +
  'epjTnctYd3M30GUwnf4abxkc51kIzXt8iyxknA9/awJyoBR5gZ4WIpF/6hMGH5kQumoufuFgfiaBt0m1yZlK7917tPpg69Y6qA+O58pzS8XKXLFcKQ4Pr+Zq' +
  '2jnkHez8FwwQouGl/ncUPGiOP9MJL4Pr60R0Z+1MF0OzqeRFy6fsjZotEKVNd9P0QgdipcUW4M6fSTxUF0RN8+f/FE5b+nOKXIm0cGT8i97Vk2KBU51cpVEe' +
  'e43R81ZAewv79bmrkWAgXrZqykyhGMFqsAsCH7CyzGASxDZC7WpZmHXHxqLngAaAISKxeq4g0nCOhoQOrGbnvBylIIWRUPzrb7Fg6l2VDM4GDiGtRCEWsCAc' +
  'sZLjWCAYq59It48dwp2jPL+RhnPAXZ/ZxqijxMlGK2n0E7BLgJ4i1SAnJIV5Ni2qm2zQ7TC2KvUGwZry1pfWeELG1K8eiUGRbUnbFzx/MyumWmNpBrCMvbsF' +
  'ewv/AnOrGjxoqkNkeVu8pX7y38bz7lIa+FTiANEp/RKuLisoOPesq5hCHTNKJl764bet9cnoDf7R8VuOM1jx/TSMTFgwdS+xfYju3NfwMDKU4tiTK48DF8B4' +
  'qSnf6w6GFEGFgZ5oqvOkmcQoHMwxaHYoM5Rl2TnuAQGhPEQcx0UMNe9pEJ2RwXvimPBOvSfAGA9C8yNQGKG4nh/rSYYv1QDor5JxDwA/D3yCjnN3AD/S3pRc' +
  'I7UMgHFbSia6R5sxPwKn0bwcH/KRhmzJuFxzXZkOYZsMWoi8dTvpQ4IJ27iPKgD/NwWywJgbXp2Yd62GeiyvjTeACSzjq4M8w5+lxakAqx7IBPuWTvT2Yw3F' +
  '5FtppY+8cBtzEio6Wl9mGymU+PsaYWWSDJHmqNOcRbZt1Wedz7LXdK/e6Uy1puOgIJyVnXIDqGLUdpESeY+FmHC6rz67jzdCLCqhOwKUZM7t6X6QPTcy0QkB' +
  'XgrfwwxgMi6j6PxxcwDr0Km3TofN/UFmsp8GDgvUdOuo7sTQsf16K4GfzFbkkk5xbSXnrbEmQaaNWWyzy/SIqgYoL02dwHszD/QuK2cO9LC+/xiowgrgUjWH' +
  'p2ZI1CYo87a9ZCRy1IQlfIkXk4JNKUhMGiA5+4aAZDNkDOkQdACFgj1oZLPbJ6pVWeSO66qHh8VmI7W+tlatKdpClGFVh+XKlmGiH/R6EvvAVoyuxrD7+vtO' +
  'hfj8QR+pZaCsnQekWZoWjIUxlLiEPtF4SyuogbrcjPIeUCJTEWv1vdZs3IjZkuAobTT4kzUu2OTOhjK5eavc3Qr81+u9CyCnci75JOndw4v19Z6Ds6h/uoik' +
  'ppDGXpShUXzquUa4CAcJKmJTyXigDPonc+FYqi68jwZZHxWiXEVqa4T23LKpNrsHWKkZDPK2OoAt3dEgFMIiw/xbmhM4kmqf0akq7tVbdcVDpDY8ZY8Rp4mQ' +
  'JlepOGWGsVuzfqD4gCaQNXAMcLCRhibWXILQyOcpBwBzbky12pNKWwetJviSjkvLB71OTSNAs1Tzdl9rAsYVVCO75br9pmL81HvzpFcfHulqEFvYMmeaUR/1' +
  '7tSPm4c6/Z59DNPX3H8VJZL+wBC29P13jtsv++6TsFIo4Ps4JOy9VB2HXWKEZ5G/7x1tLeWwzfe16tYiz70tPPwRt2MzUQxAPwHeC3Pukdp6Ta3A6mg4zEhT' +
  'KBP+Xc7zzQgZtjbByrw92gNZcA9CoGMLqpmuRJwpXPM7XbUKiRYSCQCfJx6R7XVGMLF2YUQSvK7AFeZ2MqyH4UiWy/JwpOB8bxo2KQPwVSio0r2w8dAij5m6' +
  '7DqN/BMo8aTUpBSbWZWTG1EvTtOVXomISiG6YibHAAjftHizf0Vos3/Fwqi5HdgW/4XRdacQZjk/17NAUgxrOg6r/UVq+Yz5u1M/HjdzmcpxDoxF0eppREOs' +
  'omwPoyv2FC3PFbTknX5Bk6Ge0x/8OBDvyYxvF2K+c/CPruGkOTgCS756rP/Ur4bdHqRM6PaKkK+tiRghY6uXZXOhT6XVybCMOH8AcFnv7TKDmJ7bh0CqM9/K' +
  'WoUPiS7YIeqY7HRTmS/SRfJUrdTVh0wIZ6AJKwczD7px0SDoJ+RNrBUxOcTe52/TxDhDbsSD7wTKTBc0i/0xzvYCTC/AHIdB5iepEDpdgCWyUVCO/qEHYW1k' +
  'mARVHbalNiF840AZIrP/5wneJBgxhw8e8W0nS7YoAxu69mx1hvlg6kJdHfFa5Rzki3E61hxAfgBIUad6UsRKIdKusgyhW2WBcg/lYj2OEta7hiHMgeType2k' +
  'f5z0v4U4Ds2OkvpAG5qvxCHU/CAYfhghf2TiRcXMYvBfqKRkLEclxTUdjtTUPCL1kR6IfszJIfls+cV1Vfqr5uCeGlNzhAD86tejnv7pmYvFMRyVFFnrngwe' +
  'nfSbw+TRsPuo12bJvNsF+JCc7RWVvHcbq09/Ju+FsMqqRDXluUL2KMkLX3de0GAcoN41BYMf3j2JbayKl1x0Sn/HhVJ0Z+VbW6+s7GzdvXNeIGefuxPxWJKs' +
  'RZps2etmHLgrUmPrIt/DZKaBNIMM56yjM8dVqXpTVOvUFtV2oNrO5GqZrQB6BR6ymgATr4B6ePivny9RV1JLocWHuyn6uAvnFa+k6zOoW6A7SHHYMw+1rzMi' +
  'y6v/jG8WtznfYLCjnfs5Zq5T6yozvpF3t/7kLj4D8O4cQ4Rkteje2vr71/ipblNjRO9Dbid1yZULUdnC9ZxzXTGq6gZGsExyVRb3KobBqHmHpMy4qrT8oUta' +
  'fOYBA4ekGg1tvt/tnRat3DYpnkSyZtxet69Wu6kEQXCUR7KzAxmHMsVBj7pQblJAKNrfV/dvjn3/GAr/D//4RmTSCaB/vOpwM2lcFsFw2j8VMGLrgKjI0Tzn' +
  'GcsYYNanKV8myLKsNhi8zvioRj5xGuFAFQ4XLES5R3vq8nicc70hxQy8UMCQnB7oRXFQP04aRcoBNpg4Q/DJNnxxmz5AqcNMd6s7SM5ZIU05oDI5n7Wh3jFe' +
  '9NQgfDN1S1BYdn0SdPdLgqBEJQDspxbOd3wT9qV0qVFSItoDfNbKUN2ReyN12eaQnqqWFEmP4+mTGyyWonv3764/WNvZnu5e9CybYfWtiA4LmK4020A5qB+B' +
  'oWCQTgkRyFBtLVrs15LmB0zHdApqrGD7W6/kB83vJgXVnVaX+Th4AJXCP5AgfKlGbxEgqcWeJC9VyqtXlys5gRWbuzY4PozA53m1++T6TDkqR3ML6v9n1Alt' +
  'DI/oPsNa4TaLjpLm4dHQf4qb8/qM6qWiV3VAX2oedqrtZkNR1FpbLTCEMyUHw+pC70kNLBTFwZFihx5Xy7WZG9dAI6VY31aLqqXuYr2N6zO35+ZKc4tRZW6/' +
  'XKyUFuaLpeXl4lxp6Yr6T+Vqcb40v1BaWFKv5q+W5tSzq6pART2+WhmoX4tz6s3cFfwNL/aLpSUsXFH/UY9MHfjXACuGBtSj+Qge7UOjRWhhDquYg6rmVE0D' +
  'qHgpwiZKyxE0sI8VU9fmIq5/LoLqB6XlqxFUHukn+1BpBN1WlVbU46tcywCqjLBy+Amdhu+gaqwTu4VV4F+q+NIyTEpkhrGPk7GwiJXORXrsA5wJqF3P0D5O' +
  'BPVKzYOpHWfku+1ipVK6UlHs5tytJdW5ypzqcUtNB8zdwhyMZIn+s1BaLi6W5uZV/xawp0vFJdXwUunKle/OzN64Nqu22A037UVTnSSIrsANnR8IT4KBibbL' +
  'ifgvKE9C32q/2/lugnbPD36oCMt2s6X2Hf3+G/X7lW6rQb/eZP2ArgGUrfD3rhJWkuOkBfYU1APk+QExQMMu5ff447OffIC+Yn989oN3HHxldWZ6dSXvNoct' +
  'Zvi0xUbUjAdOSQYc8UVkxRyV1KFQF3QRDlS1tLyYtNWxgGpVn9W3av5Uc94EGtMPUZatRgHPo5xIfhGcz0FTpGIyJbVXzYDVbrmuYlP2CZ1VY0uHKBFRHHVj' +
  'v7S5eHWjvCqRGgYIiexSv13VwMNa1oprYJiSbkutxphmIfOnv52cqQKBDlaEXlooqC0nj2uwn1qKpdIPRe/0ilNuypfVnIHifnyfKwuhvsbW1ci/jzxtrqdN' +
  'GW9yzPC00NcVa3IHYccUoY5VX+4yFhDeWPrW3z8CHyuhxkUfFniosxwhyDkhpTcHr6rLICEwUDSxOhrf3mhwlMqJ2lTHmOp7nJyCfuzYSs5OD0sQUN63Vkqt' +
  'mh8mh91+Mxm4z810ihoKkcEcByHHlQEVPYA5KJVK4ouHpQHko83XC9EeMjb5PfWk1SBNDpqUoqLim/2HwvHN6I+8fqn2Cq6uU/aJJBbGTq9Npyd0tpGjLBRg' +
  '69SIFwjbaB7rUFiwqRX3UeUY4d8NiHPqR0pGWjBk7bAPoM7d1qjdqSKNnFOUDLEPcJ+y1xf2g5SL+hgJHWNMNE81fSOXVjKSszoPZk3JVXmuUJ7lo/pgvTnY' +
  'Z60aFwDmGR/d66sVgH2JGr9N1bFhPlgG9HdlkTJAvVPVycpvauNixvdVh+j2k0NrjtRfqIejVr1PnWJbpFFhwENeDNHsJYavpGuI1wfLFjvdE7o6sLP28ggU' +
  'VRuTikK3xDVziWyIY2v3PtFo/Gon7tQPDeyNKznumwOJc8/D56enwWdALXLq1OVcYNA6+pSuKMH3FMJL4N9gO4AyGWy/qmEekOgNwh9LGgDrrlqVpinosLFP' +
  '+T2XsWGIhKzEnMNYzA9NLp+aXnfQhM1dre+pY6sEoBqYSpYVW4D8AfyxV99/fNgHTPJq/3Cvnl+8WqjMlwtzC0uF0tUYXzf6imQoNlod0CqAOecVXxHXkJuu' +
  'vnRwcCB5jKW5vmIy8MEJcvTVK+VyrafEN3VEgSGJsFEU/Ip9dXBHg+qSeqK4dR9VBHTW5vxza5tr6/ML65rz72MD8/T5bPOGPPc8Md5eOpO8lqBBmlYB8MBM' +
  'pO4tEC6vz6SMf9/OQRt6UShj37dz8Qxv7pfDtTbbh5Bbh3Y4LZUprt5Fg/6+y+3pBoZHo/ZeR3sJatv9cbNewtj/I3XSEvC7bc/Ol8tPKotl4gln1CU2zKgR' +
  'WEvr/J8TfOOTIgpm1Uq5/PUa/CSRjH53cVurNRlWUeXT7NRmNOW9PtOqf/fUzkHeJWTTbklaTW9PvrSxuaD+70K7TW2M6ErGbtuutxK9MYhNMiuCF0RwGTsH' +
  'XbXRjhb8FzipMzfGz/cDDRZEjRwt2PnShTW7jJMGHeA5kyNehhHTbBzX+/lisa3mUDHYfCT2usNht42D7Cre5aDVPakeIYdUw7vVPAQOoDdoDmonR81hUlQz' +
  'sZ9UVQf79Z6anr3TKDQa6qARQog7dB3G/LEodmReXrzeZItpRvF9LxmeJEnHbEsU+FGtO6hiAcXSwGmnul4WF5ltwqk8PYVX5jKm0CeFc4uLBf2/UnkxdsjY' +
  '0rRkDBx2esBsKdqiYXtzzqp73F1gIM7PvE4wAxUS4PG1PXQVsYQLgZBKA3W0FPnq1Y3HDWW/BOeSDFJWyKUP8CRuhvtdDRVMMyE4wAK1rtO0BoiTxTfJcR4i' +
  'prW1gIOML/1qkiIImr+4V64Wrqhrbu5qoaQkPV7KakWtrFoPNRt+oQVz460sri5srnmLf1W1prfHFVfsvhIkUvj7oN5utk6rzc6RkuiGtf1RXzH/1V63Ccxw' +
  'aDP1WqMB7yEXvwKcRa7N0jbIoGia8ZVMrych9IzYwkTel2XNY7R/yUKcEcI8SkPcqdlZI+Af8Z0xRllRwTChgjaob4u6EIkC6YuaqNFKo+Hc2PHMjVBFRRCW' +
  'i/vN/j5Q7tQ877e6o0Zx1IMbzib94IlUF0Caqlz1F3lZLbJLlBfo5lHdjP6iO+pH2xivg1fBtV6IUGXQKQhUMpdzaX7Ra6ZSxnYeYOejU2ip0TxsDust42X1' +
  'jXq7V4uUrNeJ2t2OEoIh+EbdDKfRQN2Ll6/N9ly+Hqm7OWT+UaosFSrLi4UKnqVFc05IJZxxsuQ383EtdcPps7SoPsMBucdtrhwmtuJ8qI0Q8U7Qooogo1Uh' +
  'SVzW256TRnDkC21RR27VWxhI1FgRFldqCgn2TteIrREmBirpY+rkwg73xnS7Xe/lU+JrXPpLRUfyRDi546HDL9UZ4qTDUSQYKC16aG2BBkIFNxQ3ZxpAbaIM' +
  '0jLroj7G2zsia/QMOvSr0zuEq701c2NFHQZNfq7Ntpo3xsp3/3HSGspoWkFlXTRYBiNdHQ7/5fD45cBdMQXy7AAj7kkvWv2X41kxjlGEZ+NsBGi4pl8ELOO6' +
  'E8K0pnoI+FzNiXZDkvtWT3mbnKovQyY11UQuLqgK2axmNY3+96okcIUJxV/Sio4z6wc6Dwr1GxCdOcFhg+I4uR3+Y5yXhHcbYk/pggJVAewiob2seq6lMEzj' +
  'n6L1DPAxVhMHNIFpf4F05sKmTcCTSl5IB7FJ+VkEJDE8GJewMEkldnodYkO0wZRz+8hESk5+Qmz1daNaP7fyM/sDZxbzPeYHQX9Df3qdMjlAXqdAU/WF+oWX' +
  'KkwpficejPk6Dnb17BwG4qVS9NrW9qu3trZ3LmQgJsbcOMP0XC9nIK7afcaJizEP1fB3jeFDP7VjtPXFCPVmqjJFeeqbqHlX/71slU/I3QnviPt41hrRQb/b' +
  'NhVoZwoGljL1ogZeVjTe90Td2qrmYdf28Q//9P7/+8VbuvrA0O0gLLiga5KwjneebyhGPNgRYJyW/uk7rTseMoR9AL4OiutotpIGK52Nqpl7i759elWRIWWZ' +
  'RcyIITzSFUpamaaoRIKfayRpdPAoGq8rwpOm06v+TvPnXfgun7W34tBm0vDU8jIimIwUZ3aUAGy80O9rlV3VLdw3hbmAMxf+RElKiaBC447GlIRHVSTGCvcz' +
  'kAczj4J6T0UZrhjXkej23fUVUFTc3/jW1sZr2+f0sExHIoSWX7P4gcgHvpxczbIV3Yy5Q2wMOi50ISdasLKsJzsJ0U4T2k4TwXd+ReZCufxkrlzOBavGWyAV' +
  'hhVQH9T+ZBYbmCpRp+ZITVf1V0XUTGWFjIXbqLlVse5kuprC1p4xtaX8vpodRMBIgftfcGgv3iETy3Um9wKoy4qU7iprI7gateBOAr7AM0qaNRE8BLpadCP5' +
  'qH6stjFApJfELmuoK3HVJbzwyE0eYRtod7WbI3+YtRpFiro2xVjhAYRaOopn+EmmGgy4SPplXO9Icadn9pSXyVmjo3pf+7WmuiwdCKAceK5CPWsQvxYBWOGM' +
  'ox9NmyzUKiAUBQb6RttH3d5lJ33fCwRUhiH07DInvVsEGH2BSMoA8/HI1cHqmAReRN0NXEy3QZy52VG/dVP9D2tPOhAH8eD+1lq33VNL0hnmdXdx2r4BZyWr' +
  'pFmI2ISoCwrgYWWfNwY0MO5vXHBi2N+dXaCx13HkPcg/JQeqauBi8LYNxI6pQVftRixEaj6rNNKzuIT8n3abtlgPODfjXbEROVx6XQv2EYPUt6FJz71aRmk5' +
  'ZGtvdJp1nCL0CXZ1njVkFvBAqfPkcAt4qqdhTUsMq5LBSaY6EpZgdC0YwsWdxBT13nvQVfLr7S44htn+XnK8STLdlhmfwsAq+ewSsKbeI4E1FZhENbXTtEvk' +
  'LzLtpmrC3MPes5oX3BaYGc3W+UFuF0GuoC8fU8wauOQmjUdTHLythiWKwdi1xxC2hgFV0Ck3F7TvDzbrVIwUEnoyWOOrHGSv6cPUnKMVjJB6DMFR1K/gOc72' +
  'iQbahGe4A3sALvXbiqyV2vUn4F1Ffzc7+UX+GzXhqmwc14xvwR/+4Y0cWLCSOtbyMjz5gXmyGBWjDoqIps1es9Uiv70hUiHUoReiPUA+87xDtfFZfRFSyeNV' +
  'hE40rIh3XJ/Z/xMacXwjZF+Es+IAeCPtRYuOjBYqETW+jkuOdFJVPLX8iQ435LQqN/Oa43m7m3tp/eqVK+UlRZdzZIKtXClUKlcLS2hZyD20Xrmq7Nrq+uJG' +
  'xZYtzxfmKup/c4umNPnsqrKbq6ubcwu27GKlULlaKczrit0QTxBd1lLevKqaq2sr8yubpprK4lKhsjRfqFzRTXKoLKiB7ZLqidnaZ5aSXXczHHyVuLm/W34I' +
  '/608NFpfmuBhfzQAI5DfhLpT3vpBtENvc+gwO37EwhnsFi6CoicwU+CTHEHAKRv3oaqJoy6wep8qePaLiIJnZR0cIGDqkDajOawCo7h30Ts62un25Mfs/GvG' +
  'sqC+XFxWO8NZPWZSwF30ll48XLhbJTU44WJ7BJTITF3rGCdb/VOhf+Yeongfcpm9nyDNWj1VpCppNQoRRVdJb9+QT2yfPoNbE6xYq6dr4H5KdcSl5PVRHULd' +
  'OFIr5TXrGGRIleE6zEpnWYzLkI6yiM7XLx35brJWO+f7x2Ift8BJVjvI9q2DLH6WdlEFnHFFN9s96aLqPZSe7qSuE0RHUfD9lePDPNmVnspyOpf7TfrVT9QV' +
  'kmDzfWy+jtKCFeD7pT6mNI+pWQggjGadmqpKKowctRKsD1wbSO8U4QVu7V7a/5MgY+24btprWDzOvJFfWc1Z182QHxp1hCxGNyY6xxzWyc1BFR0MFQ09DBiR' +
  'l9H7gKi+66/eLymuUnjzIPgTwBrj462Gdp7Dmm84TlzaGw+PpRtiAK2pm2GY9NGnCGy4FewiBvbom9UukfAkdb1cxArQDmbeYQeZ+WwPKWE1f2mpvLK4uVIT' +
  'XiFzpi+a8LoVZ7oqIb5lG7iPMW0L5yy+nWTbi+B36djuF2sAH10Ep6vqXh8SmcPvVAe54encqKz9eSbkP4YLJDq1YCakEfYV8cggKVGJNmd5SSPYqlUGYFkn' +
  'y9NlQFd1k2he9h3HNKOQtAKu4xmeCPJiKC9nefXIUvOLsedaUJkTrjzgehDhE7nK8zCHLAKgV1pNuqmRH0ANDie5hKmr+dNoW3Ei0d5pxCfVWWERpgrQGeZE' +
  '+tKqeyKhhnQkyBUZLINcxqST6zsl8TGaJ7pxlwN13EOqLXl6BUlLNMHHP3NTLlNTU6aw1CivtFFKpZLoky8sOdFIqR0mWb7d3ra6UxXhh38eplKD1Fut/K4X' +
  'kckh9CTZDADSwbm6C8EIzozCMunH5Qy1u9oS4Tcl116HLgVSFLNoSDhIGRtaIK7ef+xCFaAarVfSerPx3qC17FMbcNfSiAPkDziwHtV6m0xzzMhByPdKmr9a' +
  'uDpHjuzZtECWmpoWpPz0cqwXynbodhAMxxtAFjzPbHJiXICG+eLAv92eLvo+2ooy6CHPmSG/tLy6uLa55PVY3mVqlqvq0lKXAzVbZmfbc7inzdxgWicv9LBD' +
  'rnCV813pJq27e0faYLnxcXJL4Tg5z8fWdBbbcOsMCcdVLdE5t6fcE7574VFyrGg4BTAIjzHpZphLKSlSh4qSql4KBZuHdWnijib+a8O5qekZA6EXkGP2CpAc' +
  'wzZQRTtG7VCBonquWIxT9qrhljyCIHUZcgbudJkdH0SnyVAGb2BrwTTY1NOLXj9XLnT/uBdPJlsUzLHM49OXjCda5oyWjBDVpJ70T3RDYKXcLeEF+WLzqkUP' +
  'B0DDy0JDSQp+hf/9oZNTNegIaVz/jhG0nGVG7rj2LwrtNyN5qC+t8kX9UKLaZvNJ0shXJLcU2Jd5Ck+TU4Q5muQO1Xs0sNOD/BcRsUAvZqNFrjf6w/d+EYWb' +
  '1o9MutHUYulvTGjoXDlGb9E+QWb4Ui+moY2t52iaBIV2hCZDU7lDLJeitVc31v787oOdC/g/hE0af8IATVBC60bpaz9Oc3JVUwZGoKqHm9psduot3V6qDxoM' +
  'hp/hxajhnqdyjZAfD7tDtIuPMemnexX7tajx9sChvttIBAStbY1es3dUqh0qB3Co6pJdw7KM9gbp8dw60I2xCJzeeFxzSGCLJindNzJbjQGDPezudLeHSa9i' +
  'sm8O4FcR8x3020UcrKoC/5UZ0lXJDlAKKM7NiDTqGmxOTtcAr4tiZ9TegwAqOWHu4vSfINB21ns7oekpt0szufuD0V67OSwSSzluBJRBulc/BYUERsRNWoTG' +
  'qdqZzX3TDVj59AbYivh9NDyqD6MtdciOE8VsqbfDoyRKntTV9VZvw6kqRZt1TH4ISPCDqJXU0WFwr94pkRuCkrn6yeBIH5nXCJS5+4SWdXY2agHg3jBiWOdL' +
  '0bSOghLdOSMhJGp/tZNDFjD0dUkQXLQe4SXzQuDTxtd23FSEDNw0Q8bJJaLDM1CUBG8LxQ2jRU7VXFSdbhJmplox3DqYbjJ2ooU4z7eujw/joGhCGoyOe+hf' +
  'm23V29BNPCWfhoMGRQE3iQwbVspx5YqPW9H9IqJjfBspAMpMB+/3iIGwrLJfa7rMYdMng0rS2AYpYbhLrkS4da7PzNwoFlVvu121qQk5KyoWr81SIeqrUBFx' +
  'CwyxpZ0ztS2g7bvYgOvSNsB1Xo/ybfRtSgXYzWCA3TdeH3WHNYsGIfv8crrTUvpq22gFjnMgwpYqhU8dVx4sDb2isqa3qYiItoyIkFPDm9ahiufxEXBYCnYS' +
  'cJ75XgIuD8JuApPbDvoJ+I2nH4rW9f00l2oUL57KmFZThefGXIW2j6ZF9db8HehRJdyjufP0qHKuHlVEjyo1J6gpi+JJH+l6a8M/uUQ+gdyiZItpWXQhfqeO' +
  'XpFe8C1WsN7WjWYflC+ipOP7dxmbTDtd7+Gyi+tgQjKBiPoevgv2GCgQGoSKb1wPMJQmLSyP0CVNgP2IkIYfyMR6EsL59zqFBsHef0H5sgDw/rJWbjtEm/38' +
  '6TRnM5SOajvSqaE5Aw9JhW+b7HMyja6GR38H0NRFGzABxSijpZhlJoT6tIwOM0TwFIdwh1SfOVhl9T89FvxbJhHwfeDTGp+9rg4ije7VT6PJcxGdNJWUR9s3' +
  'ym+pvVJXF5Joz/pfqTsLekVluSQCIaZceVmhm+BgA7JGEXZXbdz20Jnlx20HtRKfXY44i+eHbwd3BWQUU3ezsyugX6l98KGTzPaD9y+2cEq8AYXUBRYOIkpt' +
  'nDCs33qCGBZRqOfRne5JcI0cZz3vBiFvPa7WPAOaQo+KxPeS5CNYffQ+2k+aLWq/xj59XNEa8dOo9NBOf1nawglskIlBwjjgAUoZBRCDzcw7Si7FMB2AMgOl' +
  'Qdid7a5hI/MkQHBmYMwbx/nkSvujwbDb5h7QCf9SZ0f4lOiASaf3vknWTRHwb0rnHazHcfx1qzYBIeaLlUAkKX0DsaNcoR8tygU4PUa3H+W181D3AKu03sOk' +
  's4txNpsdiz0Oc0pxK17bJaMCxOhV+RuysIjf6u2u+PlQvd596KT6g3gWVhpB0h43vMXqA9O9Y/T2QdLYDjm18JKSuETJH0FKgvKrpyEhKiNTIYK/cyOl5Elz' +
  'AIh06d7QdpPI7Q541r7Ruuyc9jj/dC/pg7UAEzrcFCWgn18HE7omwebNSluHDdhnpqO8+1/2tddfUXR8oz44UsRMv/GMTNoKtaQD4tMKbGtfy0p0+u2gwubb' +
  'mqZcJyucDUImIH60yNUwWY3VzQDqRloSG6rmFftjEBOijPqifFG+YQMtzDhZYzytqsmvgjK/mqS+hqfmTXhJbCRmn7goH3p7FuVJhT2rDiuf68fJ6SC7ApnD' +
  'iqEuKN0pJw/An+jmOMDR5NJbeKyPmHOcYJ7Cp8XQrIabu5L71Ai1mklmGj6dafiEpuFRmkYmqXlBYnM+cnNhYjM1uQkRHJ/kNCbSnLwoI2iLfRinaNGED6SS' +
  '6OJESaK8CaI0v7o8t7kUIkr85j8BUTovSTpsHgSJ0QVJkUkYd2l8slwaCnJXAIwZWyAPF7qhDvCuvIjVMVqvkN1yUdjX3tS6/iIl2fbzeAur26gD+59Jp2dz' +
  'M/qxNKOYmm0HF6iRbFmogrBZoOYUB6bYfMY8LWumCG0gnSeSc1ANjNnaNysYaZtW9ymV9XXNejLeMzkgf2ozutb4G0eMEGHLnkGSkUp8uwXAPozvAi4ZL0G9' +
  'pdjhxqk2gFwe0wmWm7xeBNvQ+k9Ig51dIe6uXIqBV2c2wY2mRnOP4pUjneZep+QF3v0AhMeINcEUPADqYfrQSOmXvoq7z7rmy5TNkr3OmOytDvaPZ/vyeZeY' +
  '0TZLdNcQ4Av9vevdOQ+nXG+TRhyeqaqclMaRfoUqlYt2tjnQGTxwQ8JdnMnawNusd7uwHA/jzIH94Z/+u80VMqwPHlMau++j1P4vNh2dIjogdjsJlC84uMuh' +
  '0e2XuicEKKZ+MA03z2Lky/RTj08YOzSZ0ZrT8V14F/2Jhb1J3FemY0g8adeKiyUjaz1eIh/+/pyTIq0Ux64WdLxEJnkgzOSunq+0h3ijjGfJYH7zaZv+N1UH' +
  'IEagUi6rKW0ccwSbqdbEfPGjQtomr4lUyIAvw8fSjRd1Q9b09xUY5zMuhW3SYF4mCMrJQrNaGI9B1Z0l5kl/n5Ntpldfg70wmFbA0A90ZhqbZRQAkElNm2+F' +
  'Q5MCsGoIiZSHmA36S30C+5Ijb11+Ljh/BDm+75oWS9Ps+zNrdvI4KVJVySe1S5fGDicA2kXjKERObmSL7dKD3g+PmoMS2c4Gu/hjwNRgq9NInjwUPBaZIcEa' +
  'xrxZQbGyJ4j7SO9cNCX7ZQcz7sFnAZQw7e9QQENfdjlCZxApNjoHXbUD2JYccEGgCjOKUG0FVctgyGADpgw8649wxtimIxJMoJNGiK313DcKind68gp4pFA5' +
  '9Us7qOCrUBXs2eG3dqu+p23K3EgLnnBF4i20YV6x78Q2yH/Xs50u0FCKIfQjzOkI/6DGQsmFieLkFCMo8ExogggUzHqquOdBPebbh1ZofK5lMaFGia0qFymj' +
  '8rS5nLzjlHUcV9fVqOIeUsOAf1lmIEgNLDtBrw8ddvX62v5cMzWMMUcKHIDM0iIXtc7ZTLsku2K9WTx3HnPNQXl9q6QJfwGUIPDR6voOQBsgTVf9oLWTsdwn' +
  'CCXJnEFu77GS8inZu/+qUz+sN8Kv+l3Q9eWEYkwfsAw+AiaYCQtcHcQzgFAB7NWnRpUfbattEt1GXFLJLlaNBC6OirvKyFh/oiv+3BH49c7KbDrg+qmRqr7p' +
  '6wDkThYO/NSHX1uOyG9C21XfkfaLf8b/skOsFQRIAjBN6uPvjninX+8M6kTxt9aj/I7aQOvxeYaid0m7uwdpqp3NwsbD4J5Ruw7dkiYvP64n4cwOu3gJRav0' +
  'NdpCt9anWFkEzHW/+orWKykdlqKrV8pX5pbnFhfldGecVXZg4KP2YFudtZp/NgNcmWIvoeyj+ys7G3nAL2CP37m4ZtbAHeDkRRgNGsPw4dzvn/aG3QuuDvQz' +
  'yq9u3JsrxwAdq9ixwbRrFPr2K1qp8hNUZfxHLhCOjkeVCyLlnGOa6ajNTr//V/ZJ/LlDflSz5zwEU1GQWQBOPt+iCb2D5UNiyZS4LaZ8PdHNE108W6eTfUic' +
  'ldSe/LDYjueAmuRQqKWac8/FAP36cX1B2es5l/7hB3+vHUu9lc5keHj3hXgdydFkTtWfyjGW1gm3PTpNfQt0YphLvWafzomnl8CzTmer1bw07dlzpHmVUsE0' +
  'TCV0dDyyEixhBrASeC+tCTAlHkHYjXuMEJWepVh6AQbmUIzVyE5jRTjcE0IjbpyyJ7mds1v1GIfzy8zroF6MPkJAi90sAaYQ+XLJQ+NQSoCwX8uDRS0bUzi9' +
  'gWLePFle6NPM/tzY2Z8bP/v5ydNv7A1hUfZ88t9UQp6zzJM89IX8O1B8HSe68yVMnwJdl5KHHAimIfSIEotNOAA0dj5Jv9RYP/Tx3cfa6Qc/wp/aRooQNVhK' +
  'ayEBlfmy7L3akuorHWIWi0zQrFYISiWpd0IsSb1LyyWi57P/tVzZnS9effjtxtPls6/NliASgDvteKTIXsdmpLP/dXel+L/Vi98tqyqeLhcqZVOHKhKnGLb0' +
  'oCzb7PQKulOozIV7lF2dZQBTrywH6DSU3+ERVGAE8/Nnf1V+slsvHqwUN3FMC+WzOLsTT2Vl7lLfuB4t1sZMnV12Lirj+RQ70abufbsRf7vy8tdm7U0J75z+' +
  'xKmtKMxA3mazH8P62N6Yz84uuTwnnSaygK9xnmN3oDf1JlcV3YxyFPvMHEqMwBz0iLilmBBf6BFVG9vME85M2bMgjog9k6Ge0XCm6YWziGPr9PvqzRlZvjk+' +
  'amzY0GU7T3Ts6Q95JQFHAKpPN0Yrm6/w9KR0x4TCvLKrcBSkpBId56M+VdCZ0QvFpLkNzMuYMaGZ3eeYjGN5ui6Nuu1HaE3hzRqOlLlHDsTaVnwRTmZa9bC5' +
  'iiZGw4nbx9j9ve+86LfUFy94bdKdKCu5CWjAw+h+8vqo2U8acMwyo/W827NXbza2h/2w3zVIMaCz03QhU9kSEvXpDohFC+cSbrFxEpJDoerGVn9Yx0sF/HbR' +
  'uVztXH2/GoNkNTv8vGCcNvXhrQbsQMiQ6aK808A0pchZu94Z1Vv+S1IbV3nXFXh/kYBc5V/EnqlC6p9CxJumCvtJV0byU1VPYSGiaA4yMjMWGg1s3XlB/aVL' +
  'X/oi9Evdx4pyH/W7JwgQhlajfJ/S5uJHOIWcOyA33rAVdBnXSvoApXEoAHuBR7Rk4z4LxHtGGin6EUtkyU43n8OPBooOHCZuSg9sY7BT38vneuoB+kCy4t8V' +
  '0WjwqN1pXI5WQCQkrA6j8NXa0k/on/dQHfpcYwX8nnADMDogKzAEfHkcxxHYpHD6ghvUrh0W45SxJSVj9etbStLXJx5Yj+FOs52opWDxk0Flj5vgynTQpQXq' +
  'lxhEjwAcwMpeiJbK5bSZMTU///TfyTZrckkE9ks8KQhiwh44Q8nYd/DKjCPJB/NLjIl4+hPfTv95iRRNhnn5lZCRp8HtkU1M4lrGxhhjWPdcVc5NiWZndTS1' +
  'boUNXqcehHjQ/esFwq61yPYCodZfWbC1hyh8DvqJOJ0lCrkiVmS/2+6pBsgim6av4nXNRRb/2x+C9QCjlXn1Dkaty9F696SD+QARcJxqQu3mmq6J3Xs4li/K' +
  'a/B58id9ezprVUxkl7cRSxtjbgf/Zgh1ne6HRtJqQty543YEHogU+YfN/zUa1n4MYYvoe/YG+qK9KZ7+3rEoOp1FpWwYVgeEljDJ+CouiGzHrBe7Mu4kw5Nu' +
  '/3GEdGLCnTEBJ8C6rmTeEePjEKfDhrlaiu7eX9+4P2VmHH246ECt1RXXC0jGZ7UwZqXdgHTQJqaee0mc1Kg0rO8xp6RVo3gT3rBBh5hUjoRRk1cOI4RDLi6q' +
  'uhxhp3NvPKhf7eLMfbBZyabCZMrIRXleiEVqfALEYoii04c+3jES+i2QkDTk8TRBGyA9UX0G/tgHQIbaJQhyF8Us9VAGx3QlgdVbgEc4AQcZq2Is5K7FQo70' +
  '531InqoFXb68+dU5wbSyFu5ON2IAXRgBiGw8JWOyhtrrJ31CROf1LHZpBgPf7HY1tQJgzK4dPgvmp/cNoFn4DoPUicSfJcPbuvTtei8PujHojllonUI0F+4i' +
  'UZobfloWQlmGvkGBMD6z98piNLNfsAVmFnsbR2PUgFljM3wSuOvKUv3kL5GmYyH2BIyQTSQv/jjUHKLEj2sNpXv2XRrfJI5WlMzto6Iq5gmnKSfb7+qwY/G8' +
  'hB48kykxEUip73U28mbj+gwEXKubRRFgjLKhReDNRAggOl7Ji9Q+KYIzbntYnDOhLxKIMw06LSKNqEG+SDF5DsUQpVoHoNE0Tex397o6ZAjudcAKwqw/w260' +
  '2h1GW5297hObbNtMBMJEUxvMrZziZyJBuzfYQaLWuvGiw6UrZ52bxNicc41XETYeLeQfiVDGmcURm0EinYL1bLSy1tHDawVdWs1Lxz42NDYeEwvrTIUH0erP' +
  'DkwOomojoDbDaiuWxKRvv7I5v1728EPTq5YBtq3Xua9ICuXLQew8/L5gKaE52MIWJE+S4YDFOXLUFBOS91F/3USM9syO12FgaABVAPfxBrzH1E+iL2NOtdjC' +
  '5960YgNoCERelYODg5qXzz3FM2du6oJ846SYCW/45In63a6T02+/qeiycQJdIY5Rz1U14l5E68lQydcDe+ztlIs1njzzF5j4DB4B5j1y3GMysU19nO9Qxntx' +
  'qRigCxxytI3KQkX2HfBv6/mjtx0NDT087nSHSlJxh/KyB97uEYdUYKOGylxbn19Yr42Dele0Q++75RSBWGYM9rf/iSXJjupbNUqfftFxe/QnnGN725qlFdWM' +
  'uyMvMhEriyuL6YmYv1pYWob/n3oe7if1Qbdz/jmQXAPInxybY1M/WlULVYfeSWh/uDNqg1DKrbQp9NlRwjCwa3tInBxzZfID667hxYXqDUgfC9MImjUoNzQT' +
  'B2k1CLp/lNqIiDcLVpW/YrvLLJic5XhzX8NkVv5wbTfLWRYWDWZhUsWLw03LBXkSsnN/RO09dep5ZRWbAsAkPfVoRvAhL3uYsxkbygPtJin+pRSJZfDY4rI3' +
  '8TJ9VLppGYUe7R0WrfCyplNRBdNTZEEx2++RPUZ4OOO1Ty8yu+ficaeQyB2kcYSTB3j1MOS4U0cQ6d25hG51D7sTAd8Xy0HA90UB+L44F+Z7UojvM9nD9DDd' +
  'jxYC039VJAehzSXygwRHuOMl57w2e7Tg9IGL65wL0yVucbam25957M8eQWjh9trs9r1GClFlfgz/hpt0gpOpOO5OFpwAwHsY2j5AwJcWriwsr/pM8cyNe2gI' +
  'I3KsRdkUIj204t2nHoHWQnlAzwDkJqxG1KAFqCQ0ehsELMiqbLzSgqRc1lpsokkC5CbUPbM0L/HtrWbRU9IherXzROZMTEs8gGj+1Ms/w8JKU6e4hqwzSSvl' +
  'vpF+ZJwBYLuScwfsIR/CMd0NMHalHtYCSXR8AZWJbdDQFpKhbdrucC73fhOcJRyTWyhZe+6cWKqEJRAy7002y9EQYLRgldPDcCxeZPCyqm040pRwCYwDKEz7' +
  'IT5GIGf7xRRGisu4mKLG9//to78xJmVtAAHbAttJvKgdMjr/VNoQrLljkq2Om6RuOoZrAtOj32p0XwaDUr3qPR0/6f38RYbNkGETlMfP25J4AL1n6Z2cVug9' +
  'nVZHnJEUL8fpx86pJWZVpFBvhnLktXcxp91DmSTvLJbZjKJ2etL5zdMziuK1x3iCEkCm2wDPKKMnVcKC+bHrcFsPtQtQPw4miPMFwGyZb3ymp3H52OQZ+zKQ' +
  'o+FD/Ms5Uqos7/Qj4ykVSjzl8Zx5dn3UfKSfScXNk/cCOrSroQxeroDpaR9odSYoHkLKBZhTrTxU+4NCfZhbktqDs0sgRtEhuI+Tr7ZIuSbTsA6pE9uqxgEl' +
  'o/WKd2oyCytBmyHMhHpQUfdDdI2ccl9+mROGMnduRuq1gbclxsHQ/shjDbiakNEWyeY//CAXu6lj1RXVP8ZxDzz3oyNxWbpNoVetfFBzEz3I6Q/cjWDgyYes' +
  'G5i9Kt41p4ltMekb0skM1rX8KbGyxpu9iUqbAavdMiFEeI8K6kynB0CYCDYETdE/RtMzQA8xkCWi69Ktkj5lKdcme0MYwA2dqUAtAIkHTroAngZbRkN5YD6I' +
  'lJdDN8DV2285C6GXjcDbQWXTIcoEdC4obrHoDMQtnqSsuuTDRiVcsAM+otczJqZ2/m0kkKsoB+T18KRo6CqTcGWeDfgeSwfnhVzwXJTobiotojzxoX1mEHkZ' +
  'UihCyFTcVtqJ7gvcU8+FJ8QzD4cnnu5cdDkX4J/AyYt1jEEnryDbMCtZYUwerrVtjucde3x1rVq44PqD4Vav2gEH5Fq7mpW5clwwQSU0M1WYskLEXEvVd2HS' +
  'xU2uVdOWdSY6aPYHQzcPq2h0ybZJl3TVuQYKek8WIrp7qyY8R9s6q2gBLXW66pw4omI2lMqk4yuwDTwXnsmULIBO95FFWeJY+Q8vZzqXSuenKYTaJOCEitBO' +
  '56K4TM8/eB8Qx3+DB+cj9V/rP0X7jqWQc1XNybjPLk3t0ZlGqa73VNtqcTqJc6AiIo+S0EqyCbew+Dmtn06lXIru3b+7uXVr45w5nGgtddJHWq+vYcIzeFBs' +
  'QVxoEVMlwqbrA0SMPSZOCkVwoqk22/XDZHZwfPjyk3ar8PX5NfVnpP7sDK5/fe4KKN2qs7MnJyelk3nFuB3OzpXLZSiuXkYw4NXuEyhYjsoI/aT+p359fX5D' +
  '1QT+mRHqy6AEvYlIHSceqF634OfX5+bn5xcqi4vq71mqAK7WCKtfxKKn8OfSMn6lOVF4tLAEj5Cvr3f2j7p9eNhWJ7mVeC1QGnbq4QPVwix8RI3hoOY39G2t' +
  '55NzQsm9o7V446mP1K35BA2SiHntQL6wIqiu0gAx2v3CtgeF4RE0Z+lSMGe2347N0XABL01rbqBduKJus1ZTFdOg5+Lda8neCpLEbVQtYzS0SdyBcaprOCv7' +
  'p/fUpQRNm6gixQegtw+MZXvY7asdCtcTpFmDgSQHj/b50xymj1cSKJSFj9UFB3oyhmvHs/i9n4AeQnUnov5EYB7Qj9XJCnq6pXofyM18kuwV61iIU1qMyc3c' +
  '7Ghn0MykzCmsAKNNncbSqKt3NS2qwx20rrGf51vItLwZ1RkGAYZA5PZnnIeA0SklNDwFA6CeRqIWOLH8LzKaw1Z3Tw8DlqnVPWx2IvL+qwYhCJwDlbTrzZbh' +
  'M3qtprqd/iwX75YfeunXZd+lDgK4ZLPeJiWNXe5+3yYxKRo1ET4en7dLFYeDxCTES0CmXvIogu/UqQ9/Q5EIqXRl4U3m7lLbngtfEdw6AzTedALKP9oKkRbP' +
  'fsbimV6omW3FJeBCqhtAMVNDxe4OZryEFF9KsE5XzDsxWyCgJzTclZjbKTLZRe6Mn+MLtQ4aJCyFDstBIZhmRE+i//H4/D3Ogk7ujBR4JrAzyalhYwLLkT7A' +
  'U+2Ue6oFcAyKiIA7IhABx2OCa3YbZxbuUyzyYyAr8PP9r/BIx3/y/SCx1yZuiDvqptZTNM0+0DGvEzdCuhfn2Al4WRgjBK6b08kzc2WDftre1v6eOJcewqWn' +
  'rIpwH/L1/JPvjf9/e7PpSwvjL2ajdqI43Sm+V1f87De/eSn6ZnS72WlGK72exff+FdKX9xk1TfRf3QApnFYDSWYjOyJcmUHU6/ZGvQGEbkA7WKP68s2q7bya' +
  'SNUy1o3WqhhDR7C+9/kAAYD4hx8X4fTYzECfmExBFNL3QxT74F6ugWzTAl8Wy/0cKeaIOmEG/cdnP3+P1Buf4fljjbTThlGwOfMBjIKFIobi/+J9+J6p1Cjn' +
  'fq3NRhBtyFzHDzRj8SHJbc9EyU9nrVBHaWpA2fJ7nAvQsfxcN/T/8FOaYrWSQ8Xl1l0gaF0pMTNvBu6ugl2cjC5jhZ/K8MnfY5cc4Ru/e8+wTUKfKPZG+qL7' +
  'hQ6wgfWO9UI5jAg6WK2R9J23aYOOugMgMVkJABgUiKV2oQ2D7zQz4NdBQX5cDQQjHpswWlUS/SQjr2LxmsjA/mDAeKA5TJmkhlHFzEW1Zkex7NVy7buKiWgk' +
  'T6pX4f8c98XyanmzctVNU4+OOhTzB1Xtd1ujdqeWkwaqvTpCLEzKbo9uKODhIf0pI3RMkZ2oVCrLc1dqjjsQ+s+q8TbBfXZz7ur8lZocuSC3rFRyfBfIq6Jv' +
  '8i8a7wPHq9uZ1yKGBdpUE+TFi/6/Tl+pL2x02VjcuLKxKt3VeHSOk4sx2wjLVSDB+B/+8R0kNKxD+siaWdwBeEm4uQ++/ws4yRHVWVm/vXUHycDK+urd/xXp' +
  'IXAkPdWAqNu4mdgHzYM+8BLpucLn1minlr9aqZFbDqgUalmzx9ttBhyDuydqCBoYq4jAWHhDYt3aG8QclL1u4xQQh9UlSQZWPFVeobEnkhZ4GrwvebgCqS+N' +
  'mitcjK9iC/oLZqz88BDRQw5LmmoChrf4acI2phwMzpLWLuEs5NqnRSyjJCwlCoKzzM2kvZc0rle+MTyEdq4js9cBjOoH97dA5adGpMiOehcbXfV5O3Cgig9Q' +
  '1nfjRh1WRFJUZkTkI5n50ry7B8NwpMBRv8W6mAf3b+Vzs+kB5wr2HgZ/gWYnxvs4LZ3RavCaaI5AU2maCPEir5qW4cV+iCz8j4fr8AGg+Ou3aoHJwNHJqcAH' +
  '06ou6Uj/lwdba38era7ctxeef5OPYxZ+R9aU+ELKT+zzal0H1c9KJmdSi8K4A1bEzw3r80MWWbDIz/Hls2gGm5qJNEfwDOqyqhTDAHxCn52HqfIZD+QG4P/G' +
  'jOFjg8/AQ5Fxu9KvBjkrybBqruojrdP5F2I3LTspOanPiVt8H2cBI5JhFdwL2CARqp85kTPV5OxTf6YI1PBwa0Au5DeZWFmnMPORK87wnel4FrhM0kzQDTWD' +
  'Jbhibki6IbRzoLqtxWWhRIyk3ldiobpEgUpV5hcbyWHhpYXNhaWNxcJLy6uLa5tLsQy9kJfssnfJwp0oGhIuFVFlPuyXCu5Yg6O6OrfVcoTJoeCCR3f1K1cL' +
  'V8qFOQj5mV+M5WWLM4uH2Q2yOLPGV9B9XpcKYaas6rldRfgVY9nxK+j79UHKI3Ua2Tjh6JNof36hE1Ky0V5ts0hrkN5RMp1++oWxsX6mf78JklhaXYvd/y8j' +
  'tTUo7iT/WBE7x5Q9ctDqX4eixe5oKE3Go6HU16qfFzLAIjF4TnLGH773oWeChZagb+Qa2WjWZehS0NsPyxQop7xA1dOQFulupp2FdMSDYvDYk07rW6RDne+N' +
  '4kbABiYEjJSvrGx7FUIALyyJrTL6198q0vz+T7UPn2KvH2glkdo+f+Z+L95iJCmZGD+lfcAZtlwfZKr/7z7Q9SMKBhkp2AsLTKRU6u3/U+rI1Ub8nfPVa83h' +
  'kXkvoio8bOLgQoGL30537ag+RLfMk6Okj3BLELs+JON4DjvgbW8IbVesZTWNuu729PsIiK5I8bsR+mV+SVePcbP8xzdykd0k/mrBfkGf8cD2WNrYuLJ6Bfn/' +
  'N1KHbSpPULwNHZFXaGxTwQ3Vr26XZqSQg9EHshClwR0on5xNKOLREVhh75GbI91XmEm3Y51EAzRVxjZUAJOGeE6u6AOZ4Fx9p3p2Wb2R9GjW0kXCb3pX6IM+' +
  'uwDXRTzQj+jqz+BGNBsg+B6XvXg7yjOdZwsSMyfvuq6Nb8dmWnA+NzpAEgVBTuCBnQRbKBYfnPMailKMooCkO0S/JmPhdFN3DXknb0no2A6kYtsBb8EMHl4L' +
  'UiY7CDRi+KBUIo3JB/HXAonlfXvUefMDQTP92FqvRtf2bgQSMGIn+NDs3bD8Rz49XEmVo7xDl7MLcxp48jjltET7wzD75nmc4oplptaU8XhzsR+8Z0OcSUXj' +
  'fwI8kdH5VCA8RCbQfNCBw6dnLx9yP6VTqx4dpW2rn2qT149RNfmlVph87NhCUpHtsAa9kJ/xnPCivbqwMr+6LINbljC4ZYpW9bF+i9gsSQDe0Wrjj62rpFWp' +
  'j4bdoja2We2PxYCjOtWb7/u6ajIlP9MUZKyW1IkOsOhy12Z7mpBbandmxGU6dec6RtoR+Ybx6XsL6RVfXv6x+p10TNKHi8Q7v6gzzT7B/YF3Z2sz+/iVELOc' +
  '10r+X7MZnqys8OSLAtnTeDZpZgvEGHwaW5votEdPo0OMPYYvKeliY/3qmHN0a8wp2sM81vzSMMe4N8UkBWfYOz6hzTHVRuCzNHNDNDhJOveDVIiJwSXXEg3Y' +
  'bKwnCV9875or0+w3vkgz99HvJ1yu5oBYZie1vrmaH/ll2RET+mUfqbuJC7uLB4yOK1IxL0Poyh3JFF9WNx79I1SJTkSNC3k25fzCmuc8BD1mGbI5pvR+D8cP' +
  'ykiOtdX1xY1KbWoQp8zlo6OrCfJHb47Hd/LFhWG9P+REJCaWS89n1VHMBrEMAzthupgpAW+YzgnaLw1OmoqPlkgL8Kze2+k+ttja2peYCm8DqqQSumVBLYfY' +
  'Uxs5zbR1et8cWnCFFJxyg51APf3FedvgnPK1RHRYJ9sNZIaKbdYYD3Iu5VBWiK6WM4RCr99jaFx2B6a0tQtV2XSdvmI7HXT0DZGVgKuvEyVnzbrWTko6nN8a' +
  'v3mHoGvv3DNJhFxObDwZYt+IfO48rJj2W7v5ImzOxTibXJwOl/kPp2WTJ+zF6NoIF5QJm1RcvTD1oq0yiX51khPt2OJr1ihVptUqyKL6NI1dhH8P3KUrjNyQ' +
  'GRXvwi/5Vt0Q6MAfn/3k7861o/Na4fS5BwRqD3Mcit3HdPQafCEEHWUAEEgehfI3PHCUFPkft2GDeqiJx3XS2HJfOa2UpG/2m9+MtpuHnQjcWweYfGow6h83' +
  'jyEUUXs31Q8gMLXO7k15Re+LEIWC+tYhXrClgBrcvY69W3si/UHFCyid/n0I0YRr/VN0nHnuaR0vymypqeBpQT7LTE3V/lk4D/c1iVZxY7wikmZNc11X5uC+' +
  '9sgbDUddYkcl8Mq9qyrQ+hb3zVYH1Ngb4D250mloCpdnh8pCBOg9DtVLHbkP8Rw8S/uIBdZpWu7qPLzVRJTe4PSmGZKwT3Na5pi6g7Qw7DoejqM07o2T3ccL' +
  'No7Rc+YUYYRq4Bt9TEbRZt8Q8jl31dvtTFd0k1IF6pzkrh4EpMj0K0eVtAjhwtQDTfXlziuoTC2aCX/fcIiul7eaQEX/hs39aN+6JXtS8JsZCOjeET9Uy3co' +
  'nZsny1POmRYRoWq+M471pps3YCqHaeE49ZWyEnMvAOH4FbEXS5q9+PsUnAjoR24hry3WpJoB+HMDiVXYJZzJlpds0lNrteqdQzg5Mx4UXCs5GGIv9aypSYuW' +
  'XS3W+CSJBFmgndEJrEAnTbx+w5Klb+c4X6J6H8/cUD9OLejneJijlKpXk+ysCTHk+z94TnQ//uTTAr1zdbsp7blQ9ppLyoOZMSo140VzmYRzuhh+xHzGXr97' +
  'MjABqKiv9ImT9OdVAmWEEqUDh+/gW2WwtmuZJM/yO8/hLzdQ1gMVMd9xUE6cC2VRcOlaEO0mI2g2pXslWyTE5wCNx0u350aEWD+TUd9cb16YUyHqnJh3Isyp' +
  'EO0f2G/cMCc2gwrtIllCv4+T/95kkwcQJtNXxUpr/WQjUdx2W90PA7iKXr29shZw2/aFfHyD7lp4D0p+9Xm2eeUHdA16QQWOmxaFBDgKClIW/1Q6fv2I2oYb' +
  'bKIV01hPJiywu0umMyQRm5jW+JKn2QcB/TeFjbkqcrMq4ybS4+J+gWf2HZoUX59j1+3X5uC7bv9vGQ537FS7QW8apErbpzonOpvhtWgJzllWWgh3eu/Z4b6D' +
  'pvlPrDAKnf7o00g/+LUWXi3ohGGmfmeiNJ1kTaJ30eXr19WJulDPtBSAtOgzxr4gMZvveduaL38BxYRGmv1krz5ISiickEii/mIs4H7JEtZ05Bcm9HAkHFlE' +
  'sTIjuG/UgVV7HQSeNVFXP2lkfjnqQYC1EYs6J2EpSExEZhBbEBPNYj+cS5UbRl8AoBREw0tK+yZlku0vLBk8F1CtJ8AMFPV5ItBWr0izcwwZf4t29nMxQhPh' +
  'of8El/1zvoXEwfwVS01q1aVjFm9SmpgPqgEnG2g+Hg/N4MMqGCnKICuYJ1N6KP9n/n9Yv82NlZ0H9zeizVsrr2zDFX++kCrMONRRnF8rWiMUM486fmyvL6Zu' +
  '72uHIdi66EGH9+vh7EFSV0QgGcxee5ycatM3O/J8oKk+Wzbfw89/ib9RAwAyItT1/+sFAV0aHTdelkfrG5srD27tbAMOHpqbYQMedbuPqzhiyPTdBr/Yen+Y' +
  'cx4x8qfzjLOZOc+OklZPP1EN4LM+5jFTx1GXbILKO9lO6v39I/1MFdo+qveT1WFHP4KMWHeSEyBvA4Nac9Dt7yfbo73Bfr+5l+jHmKVXVnfQbA3xM/q5rwZk' +
  'WwJsj3uAFmLe907q+s8WSIU7RwlA8dCT7uFWG1NC6lE1EowHgxxG/RHpGnVZfrXa7YyCz+4lfXDYrkaL7vPbTTXsSrlchvoZ/p+BKXQ14GuHUSP6wbD/ZH3U' +
  'Q+xN/QjCtRv9+slmoj4r29+qesSTh4eXNDjRK/1678j0cm/UevygByohMyn10+5oyCkuTC/w052mmFz138FwFaRwRek6dppamDQNxSzzda/Zee0oSVp2PcEX' +
  'abveSuRS3U/aEFjX18+A11ztq67t16EnZs37e/V92f8VdzHao9awyTYbU/3geONJr2u3Q72np5B7hI3V9x+PeroIChRK7LdDO6n32/CeP+l0h82D0/uJ4hfs' +
  'PPWPm/vJa0og0eNAPbnRqwF5yivKJPVpICPkoUNIwYDvNT9KmpzFhD5mdWnHcN3sAmylVncfowl6pGbwQJ0zBOeiR51Ry6B3pGjCLiFfOl/exI6rezFYWMAv' +
  'Htck6gT09W7HHx12VI9afouNYkMAxT487SXdA36a46y/MBfHyPaVYzueHHyUSzV9Z9T22+64qf5MN2Q/moM79TsApHhTFg1PE/lhV6MONA62D7w9vtQxM5/7' +
  '/Ld74azfve1fbF/oO8yy+B9qX1SZNCV2YoaARL7aRHzjQuQNmaFcmg1jBskAOJarpfglN+bBBiNAbu1N2oSvqGZdTXAbEVyJw8sRKQY5d1hX26ivCD8/49SX' +
  'uf1hqzhQh7DY757AWybX8jXQAVQbQ14iuI/EO0FZKLpDlRHPnFZ6OgIEOqHJjyyBFMgUMfQINDh4yjjvl5qeQV4N0yZ4s9Z8Qpd2FkOV3G02HhoAWZSmv9AM' +
  '5bNZvV+ee8IPK/mtplzN0v3uiYxtdlLR5XMlf7oVp1qiCcXptWiVVFWs68zaCGY1Atvh3ExqdO+1FeADf6lVUW8yFoAAInweR+fma+zsgwJcNSJdKvRA1LUe' +
  '8lbYPwB/56dRB/H2LIkdqPlMDNSVF9Sbwxu4P3w06qvby1hRevXhEdQDSaHplEbgBNVRghHMWYEjv7Ra/BEp/KIch+xCFAXwGqnntPd8AbRFyMtZYe7w2uTF' +
  'U3+DjQfEsXa90zxQl3hOvOIwSkJKwyy2NKJZXfjlvxx0O7X9IyCFw+uj4UFxuZAR6Pq/bN+9o2YPPLPVPZhX8xv7IcSQQdWJM4ZOpM1iZ6m4opxzk+ZAK2n0' +
  'uHAr6LV2i8W+l8QAjtCM4l4OAnHKTchG2VJUIbl+A4sMHjd7rykRG1HG4lrGZwjjBLBm5rv9FoTUDSDhIwB9Zn55kAyBGKrPnjYPlFjZJyarRHnK1TWXe2Vj' +
  'JxfzxlUUZMbNg0IRuw/u3+IdQDQKonchine11d3L7w5OHoKxaEiph8GwNvuX9eM6MM69IQTVGHOP1Ys7k6h6dQg97mOUbglXiY2Ixv3lLL2AZzFYcC9GKLbu' +
  'bO+s3ILkBXfu7mxt/kV07/7G5vb5qYMJfPEnfi9R1Dvh9e711Q4Gbx7oOacNTEo9SNfYGa4nB3XFP5I1WoPAPuIv7+GXoMAIoLcqqlPkci5+K2Lxg6IgE2Ym' +
  'TsHY6gYNgePLXX0V7pSJuEmCeLD/7XdkTgjjrpg4qY9BJw/i+MxKAzM0vNpVZFHtnSThkGELx/k7863vbAKTCX2SMSqKhTUmzgTj09aOumrPGWTzBAHQ1T8l' +
  'JX3sQ7PI6oHKqSeTCzp5jd9+HqWxZfxrxne2gEDGLDO5ph6cm4AOwj11n8CZUss2VPuoXY3y9uzAUFYOYeeANVYNIeNVSX+NjKwtpB+TNkydz4wTV4gqi8Je' +
  'z7vA7hMM5dE/apeQ8XhTK/c+Q3PLj8lAFJ4i6y73BkPWoApMgsFoTwPkZi/BqnEvMDvS7aTRxAlIPcznNC8LqkNFluxNGec4t1LCwPjpFZE5mEEpEE9aHHkR' +
  'h+YT5nK+jHNJnA1pB0mDrhk0CvD9jVRakdr6l0KFzeEMJuM08jqR3mt+9FmkffRZzS2AdgLeT/Xj5A7Kl4Al6XLdw0Md75wcFEkILQ4PkW8LPC0hWpaS6qom' +
  'Jwd7T/V66XrUw1BF+Dizpm5veBdjki9T/NhlVTyE1syhpUMxMFy7IcjYhyiUI2NW4BqruuazlFqbX9yEMNSfvMOxI5NX0kpnyOCqb38y+SOKHv1Vpj9QdjIO' +
  'bcW1Nfgq5pwbs+ktOyiM3ScXuWLXVu7vADNO3k2OLestbQT7yMTgfvJvH/4LdfIC/DkAO4HYBsCmA067QfAf8ikyjihs5x1E1EONiAqFHyHQAen8c0/PcloD' +
  '4k231xrYdM0hgndroAbKi4QdUrAzH8ds+YLvnc93ukMCz5zweT9pjPaTfL6uBHKkNHU3F5wtu/v4ISPJq2uyqRFoCxCeLRuHdV9T38jkKRn4sWK2CpHPlJsu' +
  'xgGgFRf9lWRvQPjNOcqDp6A+cF20xMzWQsoFOfPqjJLqtxhImhRlkHfkEFD+hxsAIS/EUoduyTM/ExTOnkV4j3C2OXw9IDWitiEei6b/jvC9febren4gSQJD' +
  'TvCKm048hMlsJAANHoVe11z25t2/CzTq6I8YFl1bLimGI1g1ir44BVW5L50tyJH9Qwtzr2jyUALFK/nU7eLP/97vojGSc3R/gGZiX+0Gr3FkF/yizDkOtLJd' +
  'TZNIC36kY9fl96GUWY5+ScSou7myQpx63t0kcMfJHX4DtIJB+Be+sMX5GgJBKcJp0tjKwzgahjGrBQGS+SICp5UEDSVmjDmnl848XCiYLwkOPOY4MHYmtjkJ' +
  'NTMSywEimLOYTrsM2GR+h5eU6giBEWB3IBmddDIFyqxeh+l0LRBtCUW048NN+tWu9/IAFnjDUcM09YzS2WpSCpDITcl0DuAeCqCwvpOUB2kw6h/U95P5OB0X' +
  'TgXocez7S855wICeeyNlFZTR29IPniDnvGyQGY7yc6HkwSdHanjFQU/1vKooRb/eq0HuyYNW96RKGShqiJltHiatVrM3aA68PJJNdRQ0+Wk24nTKwzFpFaUL' +
  'P6MP+BBG1BgfL9UWkj/RSrot1w+xqXYC+SF6idaRkpEvYVP7ENZS5yBA52aygENSsQfDvonf990OkQuNEUQ/D6gi1Qn5GDHXVjo9tw7O96+cn2ok9S9Few5B' +
  'y0Ld9ymY/gjOQpGiqvwv5XF8GXBk2LHJ8qWkkvYEJpRNlNgoeKYp6QGSPdFqOHFT9pzkQrl8cJS6T3zhfLXJcdIh9CFFR43RVrugQC4XMLqAUopFlBmMSVsj' +
  '6h7gVDmgfY72sRfKQP8EiCSjcyiyqk6sSIkFWbAc7/Qe8D/QhZdfrkGtw2YHpuBsnC88qzqB1pGgbxP4gMXFSd6s9v1r5J7g+cUbhKnH0HKKAwNSrkNguXsB' +
  't1PdcQ1RGOZg+KgHeZqL53LZ67aGZuG/0KA4qfUXqriprmzDqHgOY5hH6bFz/sK7zWXtwFsKd9hNQrJCYsu+5sJD0ROBCW7FnEVYKdSU653mJdqw5xyuY/Hz' +
  'IrKxsM79DHocNtDhC2vGu6BcTELOdhc7nmuBNRXkG36+ieY3BCgGmwR7tuwk/TbH5bk22bW6oqrdw2/ZPGfQBjBD3jGllFHWHGiqdV3zXsfke/qdm/7cZv1V' +
  'heAfNjTme+L090pDmR7LzZ9u/PVeRzHefKIeoWHCgqxlf+j4qrqTdvk6T1s8uZfgYnnYVdQN2qNvgGQ5FVoZTq4ZNIIMwy2wr1ITYFRFqX8PJVEhWdXhnOEV' +
  'd0/LWHWwrYxa9f49K3VFRfnRXvqjvcBHpGYHapXdyVcV0zO5l1M26PZyyqFN6mW3Bx+M6+NWB3qomN8GCjFuX+Bl3X8p0vUY8gHVF2BWKM2hFhgsUJp3nuAA' +
  'eY/cDJwwhvwxap+cM31cC5xNks3SRnaQIaXa4+mZkxaTq+S/Lkbafonk6rnQRv/GKCOfX4yIPUJPCVQm6HQ2eIeB4dqT3Ta1T4XDjlm4Ts8Lw/JihNWZyl7d' +
  'kb4Kxl8DJ5J6VaIeiQeqH4OVoZLPrQYDKwzBgHazgNcIULPjicLU8x459qWYWG6fXwtNgBIZQJ8Q+7IlBDLZ77jfRa/f1Bcseg1dop6Gh6LVa/stRdC3gO2H' +
  'rMbGcIhtgJWln4rLpc7A+t6uD49KSlLr9qnB2Wh+qQz/FxcwobL//uv6vSq5xOUGc8GCS1ysUjZIHmZCITC8n5pOJt5HcUnJKpBTdJifUye6TACKVWAzuEh7' +
  'cpHBXLpMTbv9TDFloI1Vy+iZiG0JOrWmDihb0GNNyy3gegka3URxsPWMTNkptB0unkakQCwjGQMq06hbX8K0fyGiauofNWKctfPSp76bWzFEWt41YLj/A5++' +
  'gy0beqFq12cW1d9p8mE72usqnqXpdlQ/w6r0D2d04CIM2WA6oLMWIxTPqR/igUwmKegVh1ukfd9keZ+1jxxCLx3T4hiX+ZZ9lA/5wBjy7+wJYGbk74tdBRRc' +
  '9p7If/YjiyJx7psgsIedwaXVid502M05Ya87/n12t3PZ7gnsh3yfkJ3gJ7KXuw+d7BoGu1T4D1qtoUUqdc+MryaE2q2aEH+BmjCv/ipETcd7gJ0jE1JxNpHd' +
  'KZOt8oM34XKhRxV+9Df20Rw/+iE8ykPW7QrSr1LOxaC6oLJRZtYoZ2YIoRjuheVCZWm+UFleKJQqCMrtRrdKiDpSGs4teZk5QONGai2dNzyahwFy4Ctes4xr' +
  'R2Sa9XM0cwIaN7NhVlyOVU8uGb2fiTpWZ6yTym05RWsXUTZiaxgM4eI4O+4E3LQTY/sVKPTmAjH0oOBzICTJ1v1Dv0s2R5QGk7SqxjF0S9ABplziyUUldCBT' +
  'nwjMX0wOADxsXt85n+kyzy9otUYlG6DWmCgu3yNDexGHyJt1MR5vQfSHMt6CqPskCZPop+uEoa246PqsLvFRa+hpJgeZ7sQrrVY+t2tU2mKoMw9NXu+BcYHe' +
  'I8ecvbQy8yx2abpiIf747G9/bZIfZ2IYmd+/Mv41DjI4q5pgwd9h1sMkYbauOGx8/CWj70uvpl/7aa3iMQyWGv89RVCzEL+EYpGd6112VaNsoJirg68/lh4X' +
  '7O+dw0jFtz6PxhUizyuCys7IY2piGFMgHzi5n+mNB5MgEAL9LT95lbnc2RhIROQa33A8oPiAskcNKZMSis4oy5u611dkCnbpbrkAoVKQXL2M/8zRP4tl52Yf' +
  'eqy268PX0VrcMSul7tq/fQ9njdreFdIK/tmvK8rWVhV/k0toI8FD1Gl+9H/lZBsdJWpWFuwO8eWJoZm3sbun3kaFxg3NNPztD32gBHIk83OYRgRlwZ9z/8jP' +
  '6R/eMICAlrhzohWBzqCj9tmhDU0cDgzR5Zw7AtlZz/sJ+x3oUeSSgecMbzmF2wBayylOSF2oisYd6SzOeNI0qc7F3ut8bG0MgW1v3px/+59p58yrWWBP2VuP' +
  'Yo4/1uieadLIbm3u6WVHuBc8utLlTBN7OEz674td1J9oOeMLuUv/8fwXMjplUnTuJxrW/0uyu7muq9ab+R1216Otmxl/TMqvZ87VQKTpA7qLPta8BMTHz+r0' +
  'Qp94oCYZXpvA7qynwkTz5N9/BwHmU6xDIKz0XBJS+ns0k7XZIGbbjqZSFXgyE9eOnu26+oli09hsrywcIaGjztnQxhAU9pQ4U+XlENBUqtjiZL+JFJePvmtH' +
  'xNdXSlc8NwpCLMpKfvDHZ2+7+T/aRvKQu8LJ6r3Xl6kN1AcYDAlXgbc9IU2CblhdqBD6BR4YMJLSIvl7uC1jRSZ/QpR3XwNpFXlJYuwIGedkdwbDpDdQvbEf' +
  '4hPwgVTrrajt7Lc7s4cF8J1Q38d+BZAVpzMaYP6WbOAoH/1eXSZ/zZcJfl6CRBmqky/TM9Kk75+ybBUgHXC/yO9ZNQsffD3SChEC/PpCp250e56bUgJKEwAW' +
  'hNIvapfGkTqHLtH9+3OD+OKg9zu9T2U1ceLmetBv7skq6MD6jnp+oMUIffBplxYHKCkIJf0gaTliibrfApkgEUJJ0SMfAtkmXkPPBqdFXJ8ivXFpDT5KazY9' +
  'SoqR9elQsB6ChepA4VwgPB9ADGFbZZS63exY3pn6Mp7SmVIOQcOdzOlN2EumDYkV9enJlcplNWMmOdAeAx3/3oEe/FSz019mb3duBAYOu9xU5e6VTySWWM5B' +
  'A88apIDsJpNyizCt4qwL0JYgT6WaDhdz/BHvgVb3lDwS/ZxnPSdG3mqDyZN6F4qjWzUkJZFKElKM+CqP5+Z8+Ckzojzl4EljksQyvQeER2Bvi2j0TjsxmbRo' +
  'AMY1QDkP7OqD6BtQbaNJ97yiMLakki+O6/unWPYe/R3RlCAlup+oyWroJ24nIOeWlzW955Y4V6pzsRDsoime1MKuV5sOQkdIR+JieAhFidZjTGB0sBn1/SsY' +
  'e+lK5qwB7j6mfwHoBycVmV5LCUA9MtqDiO0iBc3qeNh+CWNsYQO9lKulS0/2eRW6WSFVnEkHUT1O16tIviQo1qlyllbKpYVoe2VzI3qwvXE/unf/7ubWrY1o' +
  '9e7dne2d+yv3oikZbcyovsnQVlF/1EoGFixN+sK8h2lB/toIig6KX5jfng2rdrTzOskKPzVajQ+NUFuFTgHeBvhyaRnvX38boa/hfdKlqp8DtTOH9idoS8Fg' +
  'iq8oaQh8Y5DjnET20XhFku9o/7Y3+ncsORkk4HCY1jU5MHhaoP5cxoIhNJWqAdEozR1PIXvPLWWifms0/5l7G/dvb21vb92982h9487WxvoMSehfEGZaIGOL' +
  't1QY5onsxY+03ul9f7GziCQneE9Fqx0kWxCQT0ll8iPwzBsBo3u/fuLkHEbm1xh0dRE8eCNUxLO/Eup84rQbko4mhUPbAE+VA4oVGczCVTdi2AvmZTr1XtnQ' +
  'EFW01AVlQA5vIqkbJWhHLA7XVF66/wBBgX8xmlOz7vD7oNkfDJF7N4RMPa5Zy6nJPesBLtJeMJv/U94jjEXJqmI8iAjbWdK742NT2Vt4wj5OrRlCUOhTUOAz' +
  'UHCPURylA8E0UIXp07m3KA/KASR8p2hSCr9jNLoX2IqEDclQOc2k1UANIRLW3ZxelRzvt4cFfmGWJ/XmpDk4QvNfIdp9+FA9fKidZE/63WES8I7t1Zt98I+l' +
  '1t201nZz7SPAAZTdLT+MwYeHflQADgSr1s6jkRvBRll/Syf1vroldxGA4mHEyWypzWgGGTmqGpi5mQgZzaRRVaNAjxfC1Iutd6quttk56Kar3et2h4o/q/d4' +
  '0FA//aVqn53nocIhEZigpGb5Mr3vnB0W2oKCcP/hex/GGTr/Dzmk6QtDPy+500zaeUV60GgHag69/lUmLWfpMDeHHlSmoQcAjsEEoUIEwaookKWBApYgQMQr' +
  'PrEkQYKK+xmtHbrKmbYkXKqLNm4sRr81F5P68YEv5BWIQHxPArD+APWKXI+BIjKXLdpjNPGB3h41G8mtLhjr8iLeFjAugeXKPyVELLA0aHOWCYz+kTYb8mAc' +
  'fFn/YrQe6lH+PjMcn+q72FptoAAw3d/uCHWL4VRgpu4n9RZmkoAAe/vUkE4nTUiDy5SQtJYA5iS6N9pTlODIcZy2wKqfE1qmC8OP2S62UhjJ1uFc7lcvwUE6' +
  'AFMVP+p3TyLA79iA2TVZrB+R3/sjPucWqZXvmgYm5zwHt7gYbT+4d+/u/Z1oZ2vtzzd2tiN1/TZfHyWEyglT05gyeT3QSnLf2Wmqzim5B2E9AWfMl+m2Rz2A' +
  'XSOhDikUJbifjfhNdFTvNBRBmgVYwnRCVkyYCiwWgLIM1A5YvbvzCDjeOyu3NxwmLRZpBtgSSi0UqQWRGGRw5GohqADwIY6Qyd+/Sh3U7sl9gHippb5Wn9pq' +
  'bkZ58wMoNsp3fwaSnS1T5WzR5glpylwtrHB+cwZOnfHK3gXXQvgGCNLsvZXtnY1Hf/UXdx/cfzTbLIGzeV69dD7q1ftDvE0fWlGK+mNlJixT6o0GR/nctXoE' +
  'AtP1maPhsDeozs4Cds2s1CLS18zEVShX60w0rPcPk+H1GbWb653HfsjTUnllcXOF4sMayX63j4hElMze9zrJzMno1UnZHjligrdaKqusHirrWa7N1m/IdDkM' +
  '3wITGzvTQCm8VXUTpwMm/BxTMHPjz0Jfy44NjlwxH7tFfiLRNzp7g17tX39L/0YcO6/v00+Ezxdl6nRQKn6sM80993OMhmwmmUqTbT6qJo/n2aVIHsbJkrQ8' +
  'ud12EiiLBOsm66Hg1Fitm/hYUdak3hjzecDXV30+RJKm05qMUX7ZslBhca/7ZGxxlCeQAIKSbAc7Rw887Yskmax+kY8UhRUt4yVB8WUh/Sv4c0AQN4pr1jzu' +
  'BasFKqvJbC9OKZEDisntCEPrnEL8TIPdC6qpfeMIUFl+w88C3yDPxa9jShrjG1PTllKTtE9LNRwWhV9nZpaR7tBfcbiej7mfDtSbpADD9aErlzI/0SxX9R8F' +
  'Pa9VM8HBhE+B+RubIWbCnBGtdPJHTnc2XGW59w1z5SnnCHgpEtz5TIhbIHNHcpq+zN0ncqG5Peud8mljbynjzT8+zQh1y6QVgQ9SmaoIQOg9orOfuLkZrBtE' +
  'nJlc7hlD12j7UUrnwA1U2RDGxCcI6Ja1R9xsG1NsjIsGPPbqPSUGqRo7iTlB/gDd1FcEpCaII1DOiaTRJ4oMUe/VAk89wlQadh/0elI3xXk9G4k0UYWZYOor' +
  'NIL3QBEs21N2NVUhwvvGtWBkgbxmcJCBE6PPy+R717n7Jl6z7q3MA+WJ9FAqbA+4GJ/GgWfUmCZ5n8mTPTVhfm7OnU+VxyTlGxrarNWQPCGPaN+QQpIOvaNm' +
  'IBIwQApAygVJooeOseIcs+HCB6QcotkE9qalAqQGELmC0ueLNY4mBVAu2+vPdpZUPqk1zg9LrJNHYWi/1VXyZo4BvP4+BM317Bd0xH9EOnqyh+qoYqiO+Y60' +
  'LNQeHIJUM9R5G8DZgOP/cREGefsq9gMP8/VS3UYa5vfML5DPtKA0cW2gCxgf0A4EBjQ7cO7apYN+t82xq8A/j/XxJ7d+ABYlZ3qshDFnikmngZOGPwjHn/zp' +
  '2/UnjOixvPj1miNKCWcap0J0mbl6tVApzxXmFiqFUmU5xsoDYQELMbfj1uzjloyvfyGr+vkxtQfdd66qFlM+73OCNmzMbSxvumAlvX5SRLgSV9IUXjFqG/Me' +
  'y8ruJZpbmkuTIuHasmC8cvK8/Nft8tNh+Pl7oFtjCo8zI30/3U7o0wDqI1C4qkppt9q4QbKh7NdbCesRcnud4uo68o9H3RGo8+aKjeZhE1hK1YvRMHEeNRDb' +
  'WBRRYz0CkMUj7N5ZGjwlHb2Advk0reLpCQUoOGSJ/GC+YGfCTLLkea6lzmeNfNP2+91Wa6fbQ12J/v0qeneFPTi/Kjqsx2avGx8JwWXThL7Ucfpx07LlTAZP' +
  'QYIVPbigTMjsj88miAhWOA5ygpud3miYJbTpPD+X4bN0TK+VQP2OZybwnCglgR/NqRCS9hFyFP4rxCMcRUA2mpQK18uZyXhrGZPBMgb1LSX0B3juCVmXx2Uc' +
  'YuxluG8hK7JWrmq99TN0jcVcbP4l/5kOC3xei24S73J97e76RiBr3Bfaw4iS6VhQVGQmvjkLW3CfelDU7OELMrV5R5tMy7qp6OaDfssNK2cVtCKED+7foiQz' +
  '9+r9enuQN6DtBG+hFbmHyVDz+AKzDxnlFAhtkIl3BYC4EC1TiO/0QNhRpVKKVjY3t25trexsRLPR/Y3Njfv3V25Fa3cf3Lt7Zzu6SDQmRaeuHBw0W011Dax1' +
  'Rz01Rd5s6aQBFImPRTAmUqRviB2o2FYzaazq4wqpdIr8sEhfD3y9Eb++RXgc6iO/vA3BTPHWws3jukwCKJ4DSybpPvqCOKWld4gtjbFew3q75+u97Yc6cxHs' +
  'ASoa209cPnLsRz5nWVf85J7LqDYHA47lEkMrcmsak9R0URfHWAs7iFKptKKaPtXvYwA+aeUhAl+9onJO3Ez9WJExoCBg5KSmSGGPU+b08LDV3au3VsQHGBaj' +
  '+Epw0fB6Lb4GkohIhxT56N2Y8jtgY6aJsiTwO/Tng2BU9F32ewd1mV+xjudEG7bY+gfNw+0OZi5xBTjOIKZXkg9OLk6bic3VUz+5v4YCrK7U+o/oewWKsJmf' +
  'DlaAd0h5LEYywrN3Wpz3mCLdR3V9tHt1MElqNuE5uVakeSRxiDMBI0JgEHxccYepovhvqUm/8zy6mzwTVe940Gtn/hXZZWAWMJRj+HYTfCqElITzph4i46D+' +
  '9XHZciutVqTRXXyhCcoL+MaJ2GUAWoZMOLgO6Up6kAyI8YwAZqxm2dlCZExEPC5rDdVrmivoyU4/IawaE/gmvExoosHPRE65G254mV7FFjzNkSzJyKSTHgFA' +
  'DpUv0YsY05Xscw8EoA+X0i9jt9aD5hPoNyuLsKTUsbLPBH+7LswsTqU7EF1Ajq7kbg3aVjXPpkfgowzyDjtFpzoD86xWd6f7YJAI2k0T425LbtpAxQ2U8C4+' +
  'Tb3WNVmwIq+E8/mu//ahOxWkp2+sDMV8mUf2JjIJsiB/pd4WhjRr8KohaorUf29ctxXHztVgwyc50Oe66a0FLPDOXV6XQKtz8ECJ3m12+2O0b1cyiLQX0sGC' +
  'O/z0I3TmFhcL+n+QMZ4FeiwLgSwvgi4agNJ7QuS1p2SVev+U9YDfgoGaLOWuOEfDQhnGC6rRc+6F8GjRzN0XkB7GnCTLOujnTMoHbuZj/63efc2GcwBE5U78' +
  'KbldDpJGxpWHlIZ0laJ74AQGH62e0iuZclYRytCNKPgobKuUPFEMnuI7ZXcihwzaAF3xBknmy97NSNkbEdXCmM67EOo0PK2WljRYrV5n0ILtKeEJspbgmxt6' +
  'VQOhAan9gX7mxUZ3pE4h740V6ppd33EItGLbz9lIpqWFKwvLqzVIGw/y6LVG0nI2krN+pFJRJaRi5drRfKD/bvxU1Ye68MgyV300r7eo+m1OuBvixAGurl3P' +
  'Gt2mXqbpgvaKPE2V8urV5Yp+iFVUiVJcbJEHI8yzm7nM+83+vlnmBx1ytpq0zmOWeeXK5vx62S6zS028ID1FBmvo7UfRVVXFoXjLl94VDoUJbww95j/11rjk' +
  'bBFMQWmvMnVdMdMhNs8Lbp3Fq4XKfLkwt7AU2jrzq8tzmxekBfYq8LfJYfNAA6/u4HjIesqcFggcJMdciDbM3FjnRahGk5dGrLiLSg1qNPU/MwofB2YJ9OIL' +
  'ISwYC2ONO41EHsaxNntQ3zcx41rP3KCD4qNQj98wKUpimJbDPuXGJslSMdmVspIt5WaaNXvpm4CkJm6cF9xRDuNRNpjr0xKeqL1XnFOvM8TXbOk1tc1gPnmb' +
  '3UkSJft4m6yvNxnCBAV2MHiPq7WefMSjuwcHPhmRMiik9S3u1fsuALyYuJc2F69ulFdrZFci7AxeQ2DhazpSulz+OoxUbtsx/CMOAo1c1T7q4j2riX+Nmt22' +
  'poUHtUvcSZtuWwojZlhEF1vMGDKmE9jZ4PoZqux/928ffV9r+tEHe4SHqGhAL8gYoMXATDMH0FlHlmTkjXHiPfnWSZWcO0LLeRkY7MnagqCxREcdJOTMzPwl' +
  'BClYxclUapAGRA73A9PKahlUqAdsKGnDiB+tKAid1p5sNcLAi83GTvdx0jFss+SDIVkRvXbdgX2nLdscmSNMkyH7QwA6KmSGWINKg9mkUomyCIaFOsBbLmkE' +
  'PIDGiCNjZRWB3TBOZjGjfuj5aKU/4vW9nv1qbJtUZpfaeCjsRlGmZrx2AUuMBSS3Cwzyvv01tRFgrhRtr3xrYz26t/IXtzfu7ES3N3Zevbu+HTnZsab0zbdJ' +
  'opPhdv04aRAyfr5DYSkcnsB64FZrmmxcgHPfeERAAINHIXnQ5OgyGjRV9S5GXZG5pRYOeqUXZ17IgO31QKansaYLxgs4VQ0094vYPcYpQDMvFHGpS056nmI5' +
  'ono6mlzmEBhYBEn2O8WnRgmZrj0Uch4gXOQj7ahxuWHuFNidfNQ9GXSue6JRftoOiLDslM8KQWLEIlzfPXUht+p7SrLkRKcBbBLiEu4gVsi1WSp9DQ2bmFWW' +
  'RjmjqwaAqw7ZPSO9Ir02PZjBKJUiVHp9JqOhmQi1CO57b+9ycS6PMAlH3ZY6ytdnNnCCswZBgCczbpoU7b8mt80U8fFOZja5R53tSUeKqNMYrL2SP1U5m2C8' +
  'SYprOEFNOIQrw2G/qTjtJJ8z05mLgbI1XaM7jy2cJG7iIU6ljquTBTaKjuq9YXMfHNxQriSFj+d9ihNyOXfOyT1fgvGoMl+KXtvaeXX9/sprADvRPwZWvdlI' +
  'okaypy7c42Y9emVlO76Q2fT/a+9ae+O4zvN3/Yqh0nR3q90VSYm6LE2pvNpMaVEgKTuFIgizu0Ny4711Z2mRdQUEAVojH9r0jqL9ILgt3MBN0iAt2nxK/0qR' +
  'X6Cf0Pd27mdml6RtuEANJOLOnDn38573+rxIej7sTU+7k/SVTXZgNK/kMfu+Nwb5SalzpM9FPDfmoXrShrWBP15oLgHz9/byrAnTXX3umqJ801M9EvLsrSJp' +
  '7pxwTL+SFwbdmMlfxH5l37AKqKXvmgxkHKb8YsBIuOH7a1iHNg6eEigoyBmqj9H0QfDa2BMlMK7B1c73qc0xC7FXi3l4kcPB2B6KJ4UBiyiE71S7I8npUx3E' +
  '+nMVCyNYlTFQT4yG8Uy/ww/dGTVdxHeqLWtm7Z1IR+pS0+d9ig5nBZ9h867RTqMCmUpCWCAGAXJvxhGn9hASf/NRo5Fsno5GIF80Gu/c5rdKsDF2NM8y79p2' +
  'wpUUOoxiDdwRuorSgsq8QnfoADXuA5U+YEFvBcvJx4IeLKyXrVtMQCtYZWFJodhGNTa7002gMz3Yi3XKmDyuDslX9ZOEg5+HUiNQCLgHW2xwFIB15H8x77s7' +
  'ZL4l/WC3Bf6oJBOWlQxTszHSe9Vjxc7YIqzaIlK/y8IoEyIagweUE0Y56WhIsZuEKPbbf3A2mq4ij+dutVvhXitkN+gOxTa4DFHMACjNWHT0HtXiWuQYOOh4' +
  'pXhJ9sdph5QzUacxp9ygqFj8bJdG111ZzgnuR4lNc55ZSUDIwzu4UOfrrU4Pq2Usvy4StfyHVusc2vmhc4Y2CY0sDndWRNgoFTXBzPabvBXy5/g3v8+6uyBR' +
  'nr/wxQuaGvGCqAND9oo8rfidi2nCB1bKR5g9fGt7VeFO21AurqXbENpF1n3bH6DadfQWi9G+Kiwmu06JQ9RbIG34r6FiqlszYnoQisK1uNAJhKpWdQ3FwURC' +
  'iIvKeTlXiQOF574oQf8gliyPWp8mLs/CqoyV1s1koKq0P0rzU3Zn9l8N0xOMgYm9mozYxRCnSVbEnabfH515Egz3kSSYp8DnjYaw31keE0+pUFF289HvaHcn' +
  'PTZLUsKGFpe+q/6rWPmCo0PtDZmxKO/1BhdLnsIS7G5dq3NZ86SZPLy/eH/5wfLKyqz+neXdaXy6O5OL8XR01enm7IHJerdL+uzrDEiqSrmqipOg+TIdoz25' +
  '3pFkmZZsnty+7pyz8CwnHc7hNO31uaea8hbTUQ14EHvp5st6Pz1XhdYHOh97gWBRJD8wIzzPxYhVMnY2/AXkdgf9l6rLgq/gZNkKesaI4sHjMBvAWXvQm6pC' +
  'BxmI+F6WYn0TlNwuBdHRakXWZrML4beD0L1r1py50d7BVWBJvXXjss8z0NClPPdf5Cy2KXS8OmDvPq7bEzkGq/K4kO4r7YPhSSitXPwjN2mXOtkWFwtd0jzs' +
  '+4pN/ZVCM/pUgcK9CfBdTEyDrENhtXJWRflkQfvbtfTyJ+mTKi8G0TFZN87rVVAz9VTlRJAPwuq/1LD1p3B9ZeRV3Gw2K3OFX9BRUCfDwqKuq31dV32PBqeb' +
  'QZcHYMTCzqOaqnKlBNQ+zF6p3yj7nQFLd9wbIhrO48R523Kcn8spVdKQUdasKPL5tB4F9doVXU4XMqvCGKteEGWu9RKyzgnFg/zcBQVRweoLlcLwcmeV5w90' +
  'mWMfR/x6DolUJUKlbbTTKBnHOyD2fG6Dzt1m8uH63t72UfLe7uHR/sHvJ5dNEvteD5O8XRylbRyjorF2Elhb9JLScSHrlF/OEg2THL7onDLXYpo3FfG6RIRB' +
  'u3VPJrRfhVdovMFp2pZrNDIV8FIFiqdtGlrD9K9JG4G0O5yUvVphdQMQoSl+vmbPZc2vSLCe56xHlzZXHga0qMuT3LqCNTAhL1x2hg08yPCElqS7c0e2I5Yb' +
  'E+6SOPZjxQ2GM4TxqOrHSznvhFmsBm8eOpE4MUfTcoU1YWFTR6KupQw47vmUXm8KHf2VLE88bMKNicAzCqO2g4eoY0qhRSCQyO5gIYaLkpAI6FPvZFgFWbnb' +
  'SqgYJqPH3CH8g6EAajrFIHzuR6a3m1MVXWQC1FP/Yc2oU09BjLA0RVSp6in8CEPTkdLCC6vKxya42HkRxBXb8GXcejvtkphQcWQUfto+MR5LIQm3vKGebj/Z' +
  '2n3yronlsXLPQH9sTIF0DNfix8gdzGr6Ul6h60+fHux/sL3ld0ELp34/Jtn3STc0ux9KVAu6QdMcqkqq8UN6sP2d7c2j7a3ktzGC8NmTrW3Oraeeu+ntvLgN' +
  'lvqiBEB72T3WEqh2aXUT6sEMKKHFJJDQXmamIujUITlhFNeT03sRcSOVJX+UHE3Od7cKXPUNlJpf8RS+6ka7587IkEFgaUxosn+Cv4uzVTxw8yquljmtLmkH' +
  'Q0yF27qjERKU86oLbnDPy0Zyh0PI1cyxQwF2r2VmJ1gWNYSa7RJnH1UiErdmpFqBEdxdqq/YGVQsgAf2buTH5QlW8IdMnso7uciYCAG4QpG/ZeLkrUzG4oIZ' +
  '2wuSPsR2yZQwfH+aLF2LvzvgFx9YM3/z9FX7nGL2zQc0xlLX4KifKOtH+YTe4owq7+QDYJkeadsFdJQexLoWm5QSOiLe95yXk8+RIHCY3i41F1fMFBZU1KAq' +
  'btHHIoPQXhxYWdwj8TKIZCEQxB6WhFxp4Y2Pmzc0a1yaNRBvQ+YN9tizMJY70HLKEfbAzqQVZWhRmoi+mFucWGkmW9tP9w93jy7pAoasuGTj8DwaVK6V+Rwa' +
  'rA+KbVF2Kabhs0oBQS4watkNIv0iy0FpF+fPXnMdI3W13GesVuCadTnbZsSUfmn7JuueglL+pXp1a6jtSaUn+zI5Rux9KVKj/chVIMsbUR4PRcSdsSeBZz8b' +
  'w/gy+ZoWbjIgOL6aqwZ26mcVsPMoMCyqrs60KxZsxK/erAhrXWxV5I1QuYL18Xi04aeGs08oVxgUkdFzdSBET87fRWdEtxCSA/JRNFpS6KeFwqMLkoe/HoSn' +
  '84LHIjVyZ8thJ2cTrbgB0VgKS+2iMhvXsIuqGmbZRQvLWc4Hat6DQsX2v5iJjY1vtQIE3qTs1N0w4WJFq6N9Ah0LVOTAaQNU5J11YIt7Y7ttDkKTSSl50W5Z' +
  '3vmsFp958yXhiMczm6B5e7sf5l6k4GPbCDGYstVAmQw+kU990E4UtxC0K7tIpqNketrLxTBxG0QoT71BGCNMTQq2QvBW7QVp3Nnn1HR2nnam/YsCYe34+Bg4' +
  'yd8iVhLHcjt5drh19PJg/Wibocu07Q7tnvjOSDpVym57C+fAK1iDobZoM2qXgSv3rbAR0xFuTG/Yog2HEQ0Fr2y3mdH4QgpwvCEpdMvBZeejjWXgs5ujcY/8' +
  'd+2LMegKeYp6zwoso1ImZhgtsFCWHbfYSZt10ALLKNN398sYzQ8+7OVHk/P3CGag8Mby6dhayJxCafTZtioDAgqSOdklepOMIBzL2OOgY5axNsLQh7ZanWHx' +
  'G2eqLTSHJkvF5tD3e8PeANgcGVYCR3VpcaFS+4rtv7KPoJP8l8LYeCe5O5/lVirQZLjARLxgbxXMQrWAOwiahX9Mmyu1+RolndlXbS1mQ9u0xFqMGv813wYg' +
  'rqEFBgNlJAiMDjXWr39i2Xh3u62Ek4/BjyecF0gbP3V6HrqDOYWQ8r8dsGFaWaptJWRLfhHfig3AP+o7Vvu2ENNmiAoutBApDXnLQuF01BhBRqPhaNo7VmSV' +
  'LObx/lAPYimOSmzf88hnFovo3QvSp/msvQkrJEUNz9m/fpFIEh0xUfs53n9q+8bPDCft6inKrEBH3PNVzn/FhDfIkFchZhVNzTp/0DibEFwa3FhwvuDyI/BN' +
  'zn8IzfRHF5Eh6mxOP+Ep+HsmGWEyoJa0Rt4KHG0JPVSg/LD9sppO6PPlG7rVqhUavN3bWdu73cdz66fuNZPt7x4drCe7T3b2k+ru4GRjA1gdCtBFzMl31w+l' +
  'gdoVFFhPYTP1utkuyAusxCLt7y4cCsTe2XWzxE6INQiQvsZ4q40V0pd8t8pUFn/ZyKTKeMsYhyTbwu73s6vCR024HScp9ktd4EYohEroLYt2rK/udS2pUgZh' +
  'N8gfMJ/vq8ysAr2BQNB6RfgtT3sRCLfunF0f9vBy6WG9FVE5Yr3Hqzc04tsGnLh7d5HBQK8VTpeQvVKhT9XqJINT/nFWT9h0VrOjAiYC67kDXx5kkp0smTQR' +
  'SnU9x8xfzw72uF58PBrSvlNZGaTmKpbPz/pTK4yCE/PhF+xetCats6d/lKvFO2NbrbrD1Mp6MrtVsvQxIN2C1Q/YPRxjHnyi9wO9jmDrCvNndYr4P5Wc70h1' +
  'I7qBNDNC3QUuhFpR7AeepsWSKBESeyR7NfXTMCAWn+ZU+cjjovywk1+pYHfOY81w/X8PvN8XkvCF2ln4WpgbYWkmfeMOYPgdQvYjzDpC+4N/3nEmD57cumUi' +
  'gPRiyBkkIRR7xxYhMZbXtNXOlPeO+DNaQIQJ5Rmnu6cH/7fEQvTomB45kw7P1ZjskD85tMKpqGPM6/W898KDCTwbu56AvJN2sRPE01B3WlJtXQKXVF1Nlb3R' +
  'Bjs8G5NPoJ8iDx4bh0CqX902xyphjWIJYWmYSYRv4IcT71Q4g4cgbJtFLvBz5FOliQGNUN9MWGGdBwzMIW2QiK+jPy7bzxFVjt5wZuwQ4ftq6MpVNDKK1OVt' +
  'jNL+ahnjGIAgf3Kpi0MjiiLjuo8Tk5M7mWKUkYmtJ0vLguYTsn4zhssWu/LRKgdSh/MyWY2omS8vP40wX7gbJgNCnNYQJA7z5Vwimvdyns7Net1vJofbe3vb' +
  'B8kR8LyHMNj1rS1MBr71bPNofq/DPOv3swklqD8g1CQbW9wyxGCp99KcClo+/FMncNGqTMNBLCxU6faoVqdNlmbxX60oh2WBF2150dYvWB3lqXIPqX6ebRLs' +
  'nIvYv/a4Nw1k2Izegw4h/LL5PpHt3SHiGOM7pCRR2AK2zs1OsRrm1NGvEP/NuoGuMBiRVhUGbzwP0EMz1yFURuGymPButkxbtezBsSpYJJCgsiEr+4cm0N8e' +
  '56W4SL/rKtWd99iPKAxGjO7aINePRl1t3Z6vU44Cyq8lKTgTBkxG4EhOP5LtFlnwVXwdQes3n6Pi7P38JFIFYUORHm9VIqCoZE194pInJOy8tCRuf0auCjEh' +
  '3U4Q/xOTDcBVDHlkKzrvKgCzZL3imwso5skld6lofsmt9JMkG7YwdOkEM/fCtdseUooUznPwQ8kVlFjfjaanpPbFhlk/kHGulTbv5mxoMXOnab4v5ZFmPaeP' +
  'X9BZkL/VeVh1IGlUkqPn2IqUpz9V8RvsRydPb4gzXBi9JaikeG/BgKU65NvU8jqpOY0upSA1Jy6nzp5c1aOD0UPJH7FuhjbHLxLVpAz5FhUx6SN0vqg/VSkV' +
  '43qP0NkwOB08X55ILU/VB1wUUQ2zYblLtrOutfD79tzfM13z/Hm8/avdebznQeJjer3e7YomIiTPx1n2tDMtwoDgGXvaT6fITuxkxLssL3p0N2OxoDHBxJ0i' +
  'PHp5t5YWF5OGNFZjkG1r66ZTxqVxKBBdlvAqOxlNLsRSoAqW+s6k/f7NRzaYdFJ9F9N9pP2a6zviQnJIU70sd/Myw/M8gJyPf/Y4iT0PAOmjHwtBTqfGObrD' +
  'DC8BK9eig5/hktNReJkenmsZtACyEs+dNSAE+krdfXZ6Nmh7zybZCYJ/dvyycPXEn2eDUfAo7/iPJnBAGv3e8KPKC4NO1FWyAOJA2zqo1z5PgB1toIAXKquc' +
  'IiXKKktbAudM+5U45ISSi9YT1u6z765fhN410LcQS5bf2dgk3NrCq9mXNqUODxlE1ulL/8q9Tdw8I9Zdtw6i1xh9PmFm9UAKhaooV1HGsDixcmUNKEue1wJX' +
  'UiYlKH5mMA8rMwAuZuASEkoCGHIwlgEh5FX+ma+kL7ic2BKEg5GQMxpx8dpoFrBQsnC3dNrtNgT1/yrMrncbOByv9y5M58nyDBeWki63T9kqAjLOJKRIpaiI' +
  'fBn5DxSXeGgjDRFdKmoIKNRTJESB2T9OxkK7P0zwB2k/bNaQuKKmoYRqWip5bPeBn5noFRUWMRhFGkO6WdgOu9IFn6DPW9EnSGH3gMBGvjPEt+jrOURdXXaY' +
  'ZV0+XmuBHK+97VQZRdRYCVdGr5DRXYjQhVIV7p8Q2O2nCe/l4NQTN7ngxH7NEKhLNdBYHrjmmKwjjbzWOm48KyWVybGToxZTZS/QKSjrD74fpr2+UlmKdvzZ' +
  'wV60QnaMUKeHNCX6KL1Trnx3zP8iDYhk8HOmn9wiIpjFB4N7t6SBLXg96TEL5KVZd2rRmxzz+ehfTcpTmmOoaLVyOp2OK7V5B7OV9aESoFq3ky2sLqHa3SF8' +
  '/a4NcAoPsmOkMnPFPOZKD/tyrDKviENDzfaH4FrRSVk7OsAjdEOQNx9lF3U50vjUR3VU31CBco8IPo/aJ4J2eV1fEXUm/Lh3W/xnXWdeOjnrpxPalC29PU2u' +
  'IXmh6LD6DIkpLlyL/mLPYdlOLfpRN/RR98kmPi1D1epX88RwqB7RslncmWPxSJFNNVXrrPSXiHyNtII8Bax2Oo2gF8RI8Br0w7ZrFLiXWMwNuT2QxULWeOyu' +
  'kENlLu1uchleqdjzRNFaPiaz3U20CgTduBKkD1dxMOG+J9Jvz8/ER+R2zQqHqqMFoNzXcfUoNDagkZHv3FlsrGeEcPhIbYRwnoYsKF9ZovhQxMDVafQ8HtQR' +
  'AtnYt2jFNfCp3e5HvlFSYR3tZ7uEL1zEc+qrhr0LwkvE8BxsE6Vuzvb7k1tMdXKWZdYU9A1RP/73RJtlXePxhDwaYi4ONxJ5GfV0MG+1w4Of0Ne+oVyb7u7g' +
  'hLwdpPbQL+Iahl2o27btxuy6Ytb9RC+s1g6wlXZ1xowHls7IjAMF4RknO6fOVcPyYJk9+VnMkuxhl5T2zjdMRjoHBOTZuDh/gZJeHTtR5OTRhEWez209fKCt' +
  'h1vrh+9t7K8fbF3BQYtb30rzU/JLd1BI5LB21cs5UUhkQGQv1szRKqV8eP9iozeq+lgksT444rX7qgCLxDSrQUgEIMQiOvmcACFWx4N68rSfzVuPlF0tSt4b' +
  'TLFWr8snc6Xb+DqgRkp8f5U17CQ/LEcPcfmml/hFPEErmrWFFTykULjFumIVuvoBza2HNqw6YWGN6EcByodLXckoZsA8bJoHREDnv1S37mGKtyISFOwG8/59' +
  'pSMrQrawx3DLUab0nfjqVQs80alLO2DY01Ne02uHaTZ7Dqtt6Pri2FOmkfjnZmjx763x2njekWPmLQZwNPPupZgkFs1wyD4CXLGDRXPdY+ZmhfBZXzsjhB9/' +
  '7sLTyL6fcIYL2NZqGlzLBhXgDddRwDOr8vRaoDNR2JlEalZdGNsn53JQMchJPeUd5cOZ8OqMr4sI8/bNm39M9oAGh/XrAzW+JtzL2zd//R/AtvNnYTsODMm4' +
  'GITEhpBYNhAS39rZXF9ZX7ETaK0Q/AQhhTgAIeM54EG+GQAhwim0kE1YRUQNekr5wijDW97io+UgiTAIRg+43XzSce1z46bWZhDbhwqovHX79se91EZJBeZu' +
  'cHtlUUXLy9g589kK9kCSndHf7rAQ8mNExkcQf6atDuamjfTOXk8YW2tpFT3OuYXFsmSGNrzIPYYXccMYZ6CeSH7rS4CdhB2OY5ioJJ70+hVP0P3FRT+jG3dH' +
  'XRNNR1uEazJu2oqlmpvRzcUJ8XO62Z6pEbqsQEOCpIRM31PjGfvl0HbHZcMi9NjSPKBjiXAIXwVp5poVac5d0mywK/I4JFg+NyCYkfiptiiVJgJXTp5RsFuX' +
  '8opyQjvVPE6Si2tUtBiFsU2MTAKWxK7xCjdR7ZtFMuO0pgBVaely9MS+bjbvbqzsbHnUJVfZ0Y/iRCafllOYePpWQjqKuUttnF1goJ7bgzY+dOP9agpFKYBP' +
  '8jsRDQm3CRujITFdvWVRsnwWzNHViVWAc+RqLzPJfXZZYhUDPypJqxhCHmm52XeOQpAjT9K2ZHiTcrEMOVIkPUG8zefJR66iwbA7fk4jlD8GF0oQb/dGlnPK' +
  'uAm/ownrInkkMWGAPRBRsPXEbBxtQ0y4zbwPNxpiCC+tsEeXEZWvMHjW+mrzEOJLCgn2iyozCuvnpNAMc5DV23uLugb8qKAW9UohXcQ+H5+OpqNnk37kc/Uq' +
  '+HxlaVl/D3PqyKShNcK3J8BCkcYXr9qfFWMVl6ZHoaCM8GzE4jsrAqVgToraLpJrgv6eW1P3UGvqnj7b2NvdRBf/nd297avFUyJd3pmMBrzC1XEvcJ1W+NKz' +
  'wjvIBdj1cFy9nN5PKrJ6xvVgp8K4Q7fnJvDQfb4ay+2mbRs4sGquxpyTUkp2YU6NiqeXRItWRsfHvU4Pe68sC1jdvjxVFdp+GaNu4FBDs4kvfM/5mTOtM/fg' +
  '198ALd7zMSeyy/kfzrKdF+SzU6beEnKWB/S7Hv8KGbxZnxxncHjZIJZvXKhPd7uVOn1EpV44edjwkhj7me+gNB7TsoR4SsfixhpTgq1zZKJlR503VRdqtJvU' +
  'DtMm5I8p/17a76x/fFKVyXRKgFQ0IaB6zBp2lk8P6XcAVO+8bSXDs34/qGVTLBVS5doaFSPkx4eb63fWd5iVpreP1pL7ix4opHl1l19xJnDGi9zeuQv/6QzE' +
  'BlrkCPuFA/Cdmw8z8qcQR3/Y+rqwTsGGNvm88IWeiWC0II+QITKIBL/M2tAlhlyBus2qUi+2TX81jVtFzb4znb5MyU2gSjlf6ugrTMKbc3hJE9oenbvifr/d' +
  'Z6aaPrWkXasMVKdzoUfkYQ5x8wiHnBVHNrHSr4sixZMo7joSRYlexbm/y9QqD+Jqlfv3jFqF/nZFn5XFb4dqFRGeLDzdBxsrmzv3vB6f3inA73W0SxGl0vdh' +
  '7/WOL5RpxdI1WUNXnt1wUKFPvWPElHicqD83UII8/ODd6jIloulBVfvD/gU9ruY1ERRO71gdhsnUvNTjosTzN2PiGUslv+sujKor0PTVbkS1O9Yc3dPqGndw' +
  'vP1pDDnuLRiIHQJiC3c0HOSOH1PC5Ein79gy5cbWyvaSrTEikbYP1K4he2OpuRJotKB+aXr8qFLcE2eYau1PJr3uKv5fA1YenkwzWO7+2WCYtybZOEun1eX6' +
  '0jGI4grPd8YBwTNdVbaevFIXJbjSK6kCR6MpnNxDMvLVkYrjb/rJAqRX30E6ZecmuSpUBLfWc3gAyESgoV+/+bs/Ji4V7huNY7bkROoQZskP/rpiuib3aNCY' +
  'vV/8NTakOo6Y7c7WTOVmoGF0q1kRPUVBENXbN//wWcK9oXtRhloIi2xdkgh6zLuLbxmMhrqdLC0u+sK8fSixpUY7nbhIz0zWnKq+rQgcVPhtGzE82gubphed' +
  '29O78Yl+4EKIK0Xw2zd/9bkVpIPN2tuTQPSAGt39ug9N1enFY+kU5js9N5cmcH4gE360djMuznyvgsM5b7J173uV2s2vSAGHV89xf/SqdUoYXasgbeewk8aj' +
  'ntwO9ow5N5rph/JomRzD5XindvWbKH4dn3tmDu/GHaTnYmqgjYg/7Y3p3LOkVzK70RqajX5fDHJOqOGhSUC3uNy8BwX8OXUp/Lljs/D7UWx9eABNBVdNmTni' +
  'PDRHnDvmCFu7F5zOWvP7sAeqONutmfc2nR4+NC0iZMur4VXumA3QOqmNxBHzQQl9vjSh+M3P/lwcDIVMePdOhFBUg6tJPdCqnOVFTmI8YYgefItZ6omFIJSz' +
  's6x2qUmMzViR1YW8RP/7fz7/Gf3/j6IzuDqHqvWS8vg1tKyB+sJxbZJnUaVHoKWwVZVfjZpiPvF4wRK+bG9I3mlKl1AizltqGSv5YaE07Uh0liA6hbtWazzX' +
  'tzb2v5scZTDBh6ejcVTrcuOqolPIEswh6Vg3BfK+6aRxgm+hmerSnZVudlIXFq/+rY27K3cWH5obpDckbvmSF4k5SGTiCQWrnY2NneW7xEL8+Kc2efn6BKyI' +
  'SFU3yghfkppHqhn3+n2WxCpv3/zFXyTq2CSHuD8qVDuNG/8k1mF5Zam+9HCpfgezuqzUQjnj1jXEHHfY3m7dEBOF7mO3d9JDGUI5LyVUrKIFIb9XXxkbN6dG' +
  'Q9BpDkuUGT4v6tyx87VysH5EaaNibRQJSZXo7VUpkJ0seSnGBNz4eljzr4Exv/X/bPj/s+H/p9nwGw47/BXzwN9QDngepvf1nPbI5cWmAI69v7+1vjefFdJi' +
  'Zh0YIc2wqqCBucCkMDzCxie6VpVihDRVsheDDfpiqkS8GMJWZ2a6O+qcYSag5h+cZZMLxgkZTdb7/Wql6ePdKDcrzA7zKMmKUNF1xAB9zhaA4UmtDFuipBff' +
  'sgafNLEmjg7XvWljZ9pWMALsHyAAOhihpm2iNGgMVzNlgeiYgrCD5jVpLy81kyf7R7s7u5twU+8/STa3n8CWmh+zDiQL9Gt4MprCkVJO/FYKXX4hGXShcIXf' +
  'Dukxyl+IbkiRV2Q8YgEBe7S5/XJ3c//JIYFNccJkOH7HqSRbBhaQryh6BsxHA3c0hgqmkyE/7MCxZbXpMYiLaZ+fEnTiuH9Get6LHE67lKZFrCfkiiu1QpdO' +
  'R5Mh4Vhxz/a2P9jee7m5v7d/wD0TV4eWsdDVOYGyZYyrJ+Kv1jL8cZ1Sr+ADzjlIbejdzdOzKTG/VdnjFCdrRTDITGiDuHqwGilLk2UVpd95tCjOYAVJuv1Q' +
  'TaJVBZXjEDh+kALDQVloLbDAk2yKsXS7XUYqZD8j+eA7h/tPmhTwgLhqaR/Z/PQkwxRISIUxi3nafclzkb+MOd3QNf78RcUPjlUtoOv9axu7EG6aj3hLYq+q' +
  '5H5gIYvavV1VIKE6zQqUprrZZR/NlInT73zeftd56DkZQIGBqU7ITQU6GvPTwv6CkEFYlrmrOxBH99/i6OJO1qAnCuFlwWrWxli8dETQ85P+qA3jJFeDMeyb' +
  '0VD9QmgM8UHQJaYT8U2Qfzsd/Hc+3wQ1a9xiZYZPQhhFIt9f/sPx2aRzmuZZ9yUN6fIVOEndL/85WZwO8JRdoe0caN/0qh/DLQI0uLuZDsYpsNhBDRF3jTbd' +
  '71askqy9cdNYlPIFSe/h63ba94tYc0BIEV6VfnFr1OhOMau4P07c8524cwkcqFOKy2209XpG46LgtevHIpA8SlHHgza18MEct2tQsqxG2/9h9CqCb4CXKObX' +
  'tMLmVFxiX5Dkquh1WbNdyfPS6DndoBc/x7RkSLghQwJUM6TEOOwPm9n5uDe5wPscXTOc3++s4TDiHy7wNVPT1w1cJHgHV4Ji/ezjrI/l6A8sSOnuTDmcECbO' +
  'w5rv2PvaxBYaamZFj8m8WS8tdAqb5kW+sV+rxbt9O6EJQAhwoihJ9U7STS/yBJMO1yjPRXo2HcldbwIfFUG1Ix/1s0uGPvLMkbS70LcWxF8J+Ro6hgid9so1' +
  'cOGcEEos9ChZxDWmv2Ft7yS/kzy4d3cR/6uFgQs46LXk/XR6CsLWeXWpzn93sl6fq7ttvq7FVpOztVegW3ybqrTtcNXAjoE3zMghiiTujBZyQsRwEfwIyMio' +
  'JPrxLxRAzc9J5vo3hW32OTz6T3r0X+yRymj26I5awdwv5E2Kol/7kaNO6IfO9Tffud1+lOiUKwzG80Oye3zKj4K2yQUeZ4iRPgU8R2N+/g0HGlqIo58j2tpn' +
  '9PJH9PuXZFT5LIAB5cu5pXg94IfRWQrjMeBKBhYF/loHntpbbnstLa94E3yqdrfiCBNOdoZABp1TSeDib2xlF+Bweb0TQAKvxqm/jqOJU3s7ogYp4SR9dbDp' +
  'mBRU7zZHZ2NonDPDOkDynXVOtuXiWlJN6MnHVfrIlfy6powoFMbZkY5QjR52pXO+pip9G12cu8NptdPkZ05oqxSD88UT9mgtMY8WqiUXGrwvfvscwTBf1Ozz' +
  'GZywznjIJ6yJTKocLs36m+OlHLzN8Xr75s8YtQO33xe4g8+GKFFFMjj/lPy87ZNFwCBfcD4fhYErQ76FbxEyLFHRt/9qARL+yw+V0e6fClCWlakOzXoCMPKp' +
  '209qnI5RBEpXnyG50N2jg1dz4REJJGOcbdkp2fEky0/5FVs81B7ijFcsHfdynayz2AaqOGZGySF7ZSBGTrqk0RqC0JmjfGPLEAo3w5Zsn8sV+wKPjf2i2SNY' +
  'fJ2SD/6BT21x/Tnf4vQlydAZyfx2ENuwqafQDmKzHgdBbJVs2Hh3g2BOgFbCciw3yN6CuwgYqFPckiCp4+/T0dnELdAbnlHErXoES6Rj4pToaqv1RJTqwLTd' +
  'dNXrvC6iUx/GdOqsF8dLrWEcmjrai2g0Tju96QVnf+e1QNNGc2WFfImWJM/7Tc+qMFe02AMvEpdKE7pbGERm5aA3vRA7GPaE3vs550UT63r/3Vn1/dqxVtoY' +
  'rm6dNLwT+kri2m73XLtiNBJW6XIXTD8dDztW2D80JtyHrknBnf/QtMuzdDrBUx6JjbXd8mLWReg1Yxk9LnLFlQJiakj707WbNxMBIVq72U//8MLzvA2MDxTV' +
  'XOBsq4byMLAd3cf+J5JVae0mppx1NZdr3yM15/cIG9k4shUHF1uxxWyoIdV3LXAHDZ0DX0FfG68msEnbcMQ/auBvMTEMdbhOxHJbFGgY6dy9FRNb3eWFQcpN' +
  'EOu/+cE/JjG3zHuL6ys766Sj/5wuh7/VaLbFAOuYSy22Kzh+Ubt8W1Q4pOkO+XVgZIT20Alu6HdGoaOe2Ay8gbDaJWcPR4l1gxkkqpAdQaxLSbExQ2JjAoXt' +
  'mqhsSRcYaCTxtf8Nq6ixrUiUtKH6VpS099BKu0m1fPnx37+2QfSVM9LQUrHNDgUXrdkQpxxzyVJP7alckMUwqkOSm2vuakU/LfnSChzntsl0RV+FFz2FZ1i2' +
  'KzWv9J2e1RuFUdJF7jRk7AXpD28bdYzu3r/7YMO+KO7HrJtCsMi9AqrAoDRYHHHjWKmr/zWXaiqm2nbF+M1PPzWYtcz+/YTWj+Fk/5VPKr37TzylVeJznCBf' +
  'Nc5ZU+dZ/RRqYFlcsBeJaxs9jMVKo1lFTCNTjNEttx8JaYCS+Xz2owDMqo2a9fUpsFRtOBjVSjedpg0YVLvCpxk7KJh2IRdqmydi/KtF04pJkXdySqhR0RFS' +
  'advm0IHrnDLU2iNOz04vPc2bLvHwId4XDx/eQsrOT1fli0KMdsGuKCglyJp6f6D9AZZTRnzA0+DYSeeYRX/aZAMMTbaEotnT5IWVZE2yYbAE82VZMrgBtY8i' +
  'ck7R7rLtlcnbN//wl8ne7gfbGGK7v5OAgPF7tlkSzY8RUwn65O5kWdfzsMR8BfpowWxu9zP8c+Nit1utIEhp4zhTMIMy+SPyf5z9UQNL2umsRpQcegEfl9lc' +
  'JpnnX1l9d/3w5bODPZRxON8wMBdP9w+PUKYhXXTeglcV2baNI5CyKlAEt/Jt2G694WrnFPUK07Wz6XHjQQUTu6HbZMtfok+StMPwvhUYlpoyEote1+K59qC3' +
  'ze/no2HVSZ9HALVNFAF1PCANvUmzZ/60bvF2Mf6/h7biSJifaGMvboxKXSUbpwd/+Qs05Y7Javv2zZ99Br+QdvOvH6HEfpYjJ4q//+qfjOWVfiVOOCl0BFVC' +
  '5xIbaEe0mBXHS9sLd+kfN3riuIY9fn7e/AjOOwvB1Iwb40PSAfrvYGJO44nkYlBJJiS+8GUi8daCPrqXU0K7NbiVoEa6nJIETlaepYM+MNpwSkZjPDz6M16N' +
  'dNjjZHlbZxPmgmyF7YN6UrWMPRPUxWVsfb2zzEFzufQ6usDaK9lVZJRtBsvv2j7YqEaxfq7esPIj2i90TkOkZMi+oD7cLfCQ9M2rN2yPGCZKDklWEeowiW/f' +
  '/MsXyfrtDQKxR07jV4xW2zLMZIK+PeJN/mvl7aOVUj/R6LZ/S8V/qVNF/ZK9g/6ZH/xKPsbSP1N/f8ppv3+t1GSf8jL6hOXlkIJ8XeUTaT9rsdjbnkTdygPF' +
  'a/IRf0np514Om2n74AxYfsKdnU5AuuaK99nlAggKvm/pkhhfO+mlwyk9kr/ZtxvJTJM2gcpn+TpUcRkmexjjEtQgzlUq6Z5OI+3kEgyN/auFqjdlYgKZkf0H' +
  'gjvKFQHQ2YlfK8AF3ec+Z5LgylTdfR9rX5TyFXIpkC34cph+3DsBeehopAuMUzboB4lA/Zye3ALjBzc4r3I9WV5RyJEGh5K6Z/xHGiqduzhpAQd72p2krxqn' +
  'PXRhvpgTLPZDquw9/oYwY3W9szqgWvzSe2AqLuyCBSmr8CtL4HQjy1AClVvHSMWZTQuy7LXblXpmNKr02LXonlNma9l0N4wrnqGOhd59wn7PWqzY0Yq4uQSu' +
  'hdds3TgXGuwgPI6mI5giTRjHWH8cWjtfWgHbGUW5U9QdbHCkJFk6UUvrucVp00LoLufde05n68nKovK/KKCu/rXofY+XJ1Xx+gYwJZQP4hH8hewk/ot8xaMb' +
  '/wuFAvoa7zsEAA==';
var ADMIN_HTML_GZ = '' +
  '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';
/* ================= EMBEDDED-HTML-END ================= */
