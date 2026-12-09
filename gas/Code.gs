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
var GAS_VERSION = 'v2026-12-01-tg4';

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
   দোকান ও অ্যাডমিন প্যানেলের HTML gzip+base64 আকারে এখানেই আছে — আলাদা হোস্টিং,
   Vercel বা বাইরের লিংক লাগে না। ফাঁকা হলে Properties-এর APP_HTML_GZ / ADMIN_HTML_GZ। */
var SITE_HTML_GZ = '' +
  'H4sIANwEGWsC/9y9+5Mbx3Uw+jv/ihYUG4C8wALY9y659r4obUxyGe7Ssq/LHzMAZoExAQyMGXC53rDK8r0Wk/LnONc2rURyilFCkQzFSCymYtNffSVV5S9h' +
  '6R+I/4R7zunHdPf04LFL2fmuTJPAoKcfp0+f9zl9/rXtva2D71zdYe2421k/dx7/YR2v17qQ83s5fOB7Tfin68cea7S9QeTHF3LXDy6WlnPycc/r+hdytwL/' +
  'qB8O4hxrhL3Y70Gzo6AZty80/VtBwy/RlxkW9II48DqlqOF1/AvVcmWGDSN/QN+9OjzqhdhxHMQdf31je3Pv2+zA7/hsvx32WYldHfjdYNhl20EriL0O228M' +
  'gn4csa+yy9Az2+j3o/Oz/GVjdk0/opZB2NMmaPf/xY9+xTaHx/SkNfC6SaczjL8PH+ohjOf1mqwv5tIUc+kPwuawEUdltu83hgOf9b3jLoyDi45irxezpt8J' +
  'bvmD4zIusRP0brKB37mQCxo4q/bAP4SJerG3GnS9lj8b3Wp97Xa3M/OVuS34yOBjL7qQb8dxf3V29ujoqHw0Vw4HrdlapVLBxnmGe7AZ3r6Qr7AKW5yHP/mv' +
  'zO3A+wO/ETO+HXl4yNp+0GrH/PMA2lfh38Og07mQ/0ptbm5zuXZxMT/LX+17cZs1L+QvV+dZrdaeW+yU4MOit8gWGQ5TLS2yhbdq8/qD0sIlav1D2etRO4j9' +
  'PAv7XiOIj2F+5ZWF1AC1GrziVaGHCu+I1eCfPIviQXjTV53wryWxGjXxXtjzZZcIDfiEUI7iY8SF1UEYxifnGPxXKh3C/q/mdwEJBvmZ6DiK/W5pGMyUvH6/' +
  '45f4g5nI60UlwMzgcE28Vm+tvl7ZrFysrqzBt2g4OPQa/urr1Z3aytym9qi2+nptaW5hflt7NgevXqwu1TZkZ7F/O159/eLyxY2LW9iuO4z95urrK1sbcxsX' +
  '8UE9HDT9werrc3Pz1YUF+Vp/ALgxOIbHtElryaNSqxMerQ5ada+wsDJTnavM1OYXZ8q1haJ8Nxo2Gn4UwYwrmyvLVXy3CScdB9m5OA//4ZMjb9ALerDSiwsr' +
  'OxVaVn84ALisvr68ubAFQ567c+6NExixFfRWK2t9r9nE9pW1eni7FAU/xC987rCE23fOIUWZqYfN4xOOdKvVSuUra7gFpUOvG3SOV295gwLflOJM/q0ATtZ+' +
  '0Alaw0GQn8lfCeOQ7cNesE2/1/I6+GzT64Qh2/ZYTd8+bcPqXuNmaxAOe03Reb1VXGuEnXAgviP0i2ulI79+M4hp6FLUBQxp4+zhpAKFCrzIb66FcFwPAbCl' +
  '26vtoNn0e3fOvQ5oAuu/zTFwdaFS6d9ek/Bg3jAOJVAAAHEcdldXoMWdc+U+HOqTZhD1O97xKqKrAl51AbrwerCPSKBWD72mf73PynMR82EWpXAYs8NwAFvT' +
  'jEQ/Za8RAylR3dU7YePmnXPfuOkfHwLh8iPGOzk5HITdE3HuYJPiAUAJ+uqu0qeOF/vfKeDwxTtxqNpV3e0qxTt3zp2bfYNdCqHzAXtjFoDR7Aa9Ut0bnMhF' +
  'x2F/FYh5o7DSv82+xgTAW6XIO/TxxxmARrHIXgu6yC4A2BykpQ51etIPo4BDIbgNGwCk049h4j8sAWL4t1dX8L81uezDjn977fvDKA4Oj0uCrK82fDzZa7CF' +
  'rV4JSEY3ko80vBh4TWRDLfwXfiw0gkED2IAXs4XKV9h85Ssz4mAz/MiPPUPULcIO8Kkifp8gJpVoKDmIMTf8q9QMkP7imgAHh92eY2pJp8gMTjhqLc8DWohT' +
  'Q5+1+QP38L1BMv/q3ELTb80IujAjDmtxTRxFbDaMVmvYizFBB5Qy4MlRXOJ0dRnng0e+7TWB8CDVhv2egwFYigjNAxHS0BtWGl8ddiKf1SLgjYcoE/gc1WEA' +
  'wHYTkVXzE9gK3IKTDOxkJFQUqsU7C1mNSjhL1bBcIQjpi1iE+c+rRVTnVmZWanwRi4j9+i4x4DJip+a1naLPyJNWXz88PExeIankhNOa4If+aq1cBQGCU8Ij' +
  'scmVylrHj2OUh/AoAmkolRdGbzyQxwG+PPP6YmVj4eLGzOsbS8ubFzcS8pa8XGp0gv4qouya86F8g5Aal1DiRJMA2PcGPh1WuR5opC2nvFLD5ehUlnhaUdJG' +
  'QBhg6rWaQer6uK8HrFpeSDDB2H3eQO28pFDlRdpjRbC0rQFaVDoaeH2xNdXlSrI3iyYsaY9rCwsz8v/lqn1iEF8UF1A8QBtLYgAwNZ3BOXoZsYkrFTy8Gpjt' +
  'g6z/pp+lqBM0/TdhagDCee0w8QEMSKqmJ+7D8W08HEjfso7YtwtzC/g75wEbQxDb3oTHnA3At1ILvk1Cv5fXDC7oppET02o3qV6CmSbc+3gV+TLsG82TsCPh' +
  '4PM13B2BLbh3AmF1Vr5aQ/RF5AXeQNyceqoDbJoOHmDSSnxNvtEJW6FAmaVagpj02RAiWLX2Sih+5fQU30HeK07yXtRXp5HFueVkhfRZJ4sJAFm7qhGSanlx' +
  'Urpo9tI/cRAfjUAtL2C/YmtQSplPemiAbHWSEhuF8C5hulqF1UchnCMh1fDHKZKBK1V4U0nxSYlEHJCVGfwfskg5l9irRyfGlrW8vk26jAnOpaZQ06awoFBL' +
  'Me/FZOUw2gkOAkKfEkerNGdaMp1QbVyNDq1lgVvs2lKlYk0LJMI10IwjeKsfBoRjOgNR255WDLTZStE3BQyhCElJH9HMhDyydYK+0Z4UJxwAqV0Je+yfWOCa' +
  'I3Alv7OOV/c7pvBtYJqNwIsAikzOKIfhmwKUzYPj2esP4xONJqm9mcNFzKsNMnZ8HJpmo09aOcrYCGPD6ECBvIakiWMKoQen/+VaZC5n9TBsDKMTMW99RLlz' +
  'cpf9wSAcmKpSimuDZLa4jH/K1ZrjgNqN5hVaXNzaWNhYMLaLJBcF4YpAExcPtxADW+HiS5L1wzmWi+iFwA01akONtVGXNHnp9cX5pfnlzbU0JzF7X4TO63FP' +
  'gSbo0e9T0nUkJzqN0nGHAzuNWvbBzkIP63ib+KCfTBuP+MpWxeFOxA8uqpdXFouiBawdDYXNRBZcWJDDAswBfHCe/SZvLVFrBLVIk4j5TBKBPQoziotb0A9Z' +
  'PXKFYnGmurwwU62tzJTnVI8+bFDTOctJOVDq/Mrlk+3GsXp6Pnqqmu4zL/sjUqfRJXjcDG4FqLiPEzIQ67QzREyIVawDoJ+PBZuKAt4l462u1n1AEH8meeAd' +
  'wjgnEtlzuTXB1wQ60yGEMZte1PYlhTCEf+TBKNu+5Uv7RjmKYYxSmx6cjDQ7oGTil+p+fOT7LhU/OW4E5wWHKlKtzlRxLjMgq3By3RyEfdTE4H1gM8NBgfTX' +
  'NSVkwxQaN4/XcGmJjF1NGK8kVBZd1FddWUBGNMKcBTDn6y91/MN4sn1GCQINQ7zTitkFC7qZirNJehaUJrVaszBfnd+w/n3QHABIQN9Q4NehKhQDGJ6cDKAe' +
  'hZaw6cCxceKy6q2pq79LGdrvSHUTYa8kRVjgYgoCXEZFc0MJCf+rIxBrUm/VNqDiFiskPFqDoLkGnwDNjR3PFOmqZOJAeHWAoJeOgDT7Mcja/WjY8SdlYqlD' +
  'ArCbm5mvzZRXsvi+TmXR9mQjlS6fo1aDqh38fzlh8IimCHt7bQa9FLJ8akiQRyy+B2gJBxV0WM7bu0Gz2fEz4JLNAokKG6/Uvc5JSqSwNSdBYYXVXyxwIO0h' +
  'qsumT1Sl1Acd7WQCvZP3J/XPYgZvX3RRcQX9OQH19AZxQnzZG/xg6JOJAb794f4Hv2CXdr+1w65e29u7yA52t765c43INPrVSoc+SAWTkKdlncTxXVRTWkLi' +
  'PJG5JrXv1Uox/bAyV5wETWvLk1ie1u6IpTZDqR0saUYEN/3UySHHAQuL8X+pCS3pZiYck1tsq+XlxMzEGSy+TrYSw9ykXkFz0yQDgoC35Gq65DhiFWGlmqDf' +
  'CjfbSvxImWHLi4sjDs3izs7S5pJtfChXFuEVEtaTUzrs9/1Bw4vSUNFHH8BuSH1bY5CZG01vDcIjh0WATKnkFKWJoQaGli0g7Gi4baNrb1VNz9rM/cYg7HTY' +
  'fC0SpsJkT/WRV9s4L2ZPRfVVwhmVotiL/dW+N0SPWQoJ+FDcEeW0KlbI9+S2SAqDozYBPMwGzZvX1Kjt6vbC9ubahJwFgYhiWKp/Vj+RyuLKxY2Lmyn6lX6j' +
  '3DksBca8yAgADbuchpGc6MF0Brpan5IO5gFrF5ZnQBJMbNEp8U1rNDcR2TB024qtxab5nDZtMvM7sExp09tz89tpM5tt/bC2hJtMNDs2IckBjMXmKymcNO3Y' +
  'qmmmIXucHbtU1QzZW/CoFQ4C6Bo5SYN/BaxGe/lA2zbNF2yYhufJsUFMhM+NPBC0x6hN3xnR5+qqdLmoNw2zB3+X47wTgnIOaJ1Ghcpk78vj3B0of7pk1rQJ' +
  'eewGpwSlxJyQxh5tXdOY8/iG7QNqNNpcO6OP2h4pxWjgw1ZDv27Lp3iPfK3qFa8OZwwAsEbCHyloqFchD3X7EhGJHOC7c+51EQpU4uNk2/EW8K85YQ+2D/K8' +
  'Y/fmKjPz1ZkFYpfTi/wjbXepaY+312VaFIUe/SYoDOyrDI3rkdgv8vG8Gn3aYYsTwt2dZCSb3VfLp1H5pAUeoy8EjFAZOjE0I/wLAN3tI3qUuBsrAkTs+15c' +
  'qM1UD2FPSDmuGR3Zrgdrnxem9T4sOuj/aKvc+IgFa7rZKspSUWsKaj7FSKQPpTRo2oK2bZY+ZZyHzu70+YD6f2IYPYUgNkHIxkjs1MZIiZfLy5rXSeDqsqZU' +
  'Ky99eFv534nANzpeF4S8Na1BCdkUDC7VydQ+m9biOZtI0zwxGBOo8ImpFtryr8M8y18NO02Xn42E4abfCAdSyISZxG3Y1lY7bfXWtWzux6t7zZZ/orPUtF64' +
  'aNmh+YrqLZdJNq2cWaxOWmt5DzwQ7mSUl8F6n78hXhdRcycjxTmrA/GOODAlWHkJkcg282Sp3yIuwKV+Z0iNlqlTnZLFEf6OlEBrE06LskwheS/ajlHlnkuZ' +
  'n+e4c1RASFLfFOVMgWp+IdHTte6qNaGn607syrKmp6Nz2bATm4FALpJrWndTXvfJqEo2SUt7hizIozIpT74IOFQoReZDHjUh7a6LmtlvcZzd4BQ4OM5mqHPk' +
  '2kKaRFaVDWiTHrCed4tECP57Cb7aoSbizQqX3yprXAaujDZur03Owhc4C8822q/Usoz2GGBpuyEy7fHLRUtfYxROSZ+/xvzerQKFUnoD3ytReI2AGeCv5gFA' +
  '0ghA4rpDhgNfF9JPFbZIB5nUxzRHcFmFnY59OUsWGHJajXMd9StMumfYbVxedu0FqVhkOJr5AmBGdVaGvwBwiWo+r8WtzC+POx3Z0QfTH4KMoEWBPzaxXMhy' +
  'VOK5ueq1hEqLAcNC5M6IWU3HK63p4bzLKn5ZdkOaUzL9ueWUbzz9DgzN2jVjj+cdpjfHW2Mje5Y4rsSwj0hKQZW27GXZfhM9Smb6kAqB/2JsZN12LE3llcTS' +
  'LKZiaZYzYmmcR0xMbjpduywSXMbz2WWyh5uATcVNn0KNUUBMo1eVi40UWALUHYPAtLgIZSNddrRiPLjG3qgMCUibtRAIsnXgtFBhMkUjVCZ7t4CkxzClCPSA' +
  'yPK3ugmzdK3r7xo2o5G+Wt37YbulzxQHZzMGzQihofWEkSSpSGPNqKIRNOT9GKuFcBLa2dnMDHh6sHs6lA46dIf/LFUQp4rBmwgdw6VE8AZSi3BqCbyJDGfJ' +
  'YGpHGMKrh2eUu/VS1Qpnw5ODz2snDpELf5g7SRuI4Yc4eYNkmIp4Omc8pbZ97N3KghEIagQmnKTDFLKjM4rJ2zDSycRRHaRhHZfmlXZJYbwVAVG+y2meKByQ' +
  'YdPrCC4a9of9EmrcgEtZYc42MRDRnYtZ4RzE2HWprWLGRk+gIBCq+z0MeOJTFG1PnFlQHDdW5r+iicXz85pYbEY9p82Stcp4rohdC/FppXarbcdhOwKLU/Gw' +
  'RsYIWZd2e6xcW45YY1gPGnBgfxj4g0K5uoTRMqDkl+dqMyBFLaGqaHgL6FXb/STtVcU1lRtlOqFkKsmakWIglA/ANH8kfEUYual3pFNxWI37Dipu3cAE6gR8' +
  'QIf7nAZ3aR6y8gasHLN0toDMH3NnjZGTxe25E7li5S4eH1xVSfdsnDF8qiZ9HVPEOAEfJpBF7UHQu0kBSXxuzYHXKrW9XjNRjbWQpIVxDpSU+42LJbzvRicE' +
  'yKJcIsLhtYD/udo4tSLbACXTNccGvdoW1MlDRNPuQFoR91KVKJ3TPtSmPGWY5aUJU73C+8HdjMNho636b/uDsJREh6ljJIBWmyPnph7wRY6fSUzIIkNSDOTR' +
  'uYm4FT+FWay6bIc9uS0D1cMBg/8nsY1T6PgWPr7OJyYNXJiwLk20O7Wd5YuVVKi8FRq8MMJZNF+cxChYWSoaZiyXPHcEjyiBZrU+8L2bJfzuzJJNL4e9oSXd' +
  '4NYmKaBZycOuXhA9xKoR74xObAVJTz2jYHQ8kLcNFZTUbkvWdPn0ylgVwTbOjtHgxrBJwwC7kG3u1pIKXELxeFlam/2U2ROjQvXFj6/YfTVv2VIdbj4Ye+Bj' +
  'rYOUccuB03PTTsBQh1QugNO4gZFyTrf8SDPV+AC4miaPUbaQCFBEHI5DD5RCt+mzSnIG96q4vdYipIZpnLpGEcXpoNkssLkQRc8cYtVltyklFUJgyL3VRBJb' +
  'E+hd8m/BwYrSmSVzkSZcrZgKoCt3bdlIXVMSpoRmOWqHR6OT3x1wq5DtMozRKeY8BCYezk+KhzL01A30UciaxlPiSSlejvFaZAh8RTPOOjlrDqVKDc7KnboR' +
  'vMojRbNci844u1RuQNL5LSMytlquLLii/DTFled4xQOQh0hYHSFSyJR8J8UeA7JUKvE3un4z8FghQeg5zFgunoxwKaO1MyutvMp/vnPu/KyofaJVmukPMNWk' +
  'B+KTrDeD5WSi1dlZ7CAqt8Kw1fG9fhCVG2E3N927CPygQS8ykO8iQLoAoCs7GT/ebCOKal/n7OsClWdZPQJAf2MedgpUqDXkcEg8Yee+KsjuhejI6+f4BGm5' +
  'pJqZE9eeW5NoNHvfj1AqGDYPO8DFaRLe973bs52gHtEcS96RH4Vdf3axvFCu4QxnvU6n3A16ZfhsDtQF/erQj9Qw8nv5+1HYs8olxW2/63POqhUkEgZT1RZQ' +
  'AJA9Pr6QC0FUxp0eU73o5cMnLx/97OXDZy8ffv7y4Sf096cvH/7vlw8/g6/w84f06Df09316+hyevqCX7mmv8m7uw2+/ZLKjx/A3fPkJ/fQpvfzEPVV3uaVT' +
  'Tk6+9Oin1OIzOdH7Lx/dhefQ4iH9do9+e8z+83fw6AF+efS3su3vXj78F+r2Hg2DLz6n7/9GL+GM+Hu/1Kb0nNpJGDyjbx+L9tQDPH2Xt8/YseO+vmGgBQEH' +
  '891tqeaT1jhslSidpRzdatm4cxRgOPIqch3tjWjYRR5xAzC55d/g/WEFJNoJFg0aCeLHosAV1Y/6fqS+o6KGZZAAY3PrQEDo1Yw+sAKVduZnD4OBXweyDN0t' +
  'l6uVclU9+TJ6HMbtV9wlVt7CD3a3s6IEGiq96+fOnX+tVGJf3Pu70X/Ypb2N7Z1rEzQslaDvZnCLBc0LuaQODuwcY/S80fGi6EIuqTlDPzl/pEJi/Ff4HYuG' +
  'yYpgOVURDNYmKm7lTlXSK6eqeOXKKwu5Wa07dwGvnCzglUNRMWfW78rN53j9rhwKedgb1u4SC5yFFWaulVNDu0Sc/k6fQKpVK8mtb3EGBgIKi0NGuX3lcvn8' +
  'bD9zGFlNBMDm/BFRBYdUA4sP4p9J0WXj+sFb7M2Ngx1WuBQC02SzbB/EJna9X5wah2QpjhQKqeIXDgxK6igkCGT/jNUdYL1fEl5NhUmCT45EJg1RFxYUamkY' +
  'AktsV9MYBM/kz/31zIKDXre/phcd7BtI64YvEWwDvLhhcQvJWUhHm5GwciFnOAFYWr1heuA3L1u0pnoWfYuuUpU1WKrsALx6PpAzxYiIQ68kWYKaklD3arWV' +
  'ne0VfGM2MIFJRy41qAiAZOL1rc3thZ2qPQdSHXLrqu4i5lcCc/31y0fvvHz4DooEj+6SJIDMN2HR8Og94sQfwN+vqT2gqdSH0HNPAnjgx4NjtH/k5DLREawl' +
  'iDOV3awWrKvEYtUj0qXn5inSr1ZdInPbKIgS6BjQIiBEQ5+hX1qVnDw/yydu7aXoSaQ659ZRCnv40cuHTxEKs2zvmonWGhLCNyRB2FTIXgDCvyEpSwgyq0m9' +
  'S0573g6aLT9mBYndpZcPf84Fraf00l3+XpHoThqZj+j106GzyKWoWOhMRPT9f/qvFz8ftZCMdZCQ9ky9+Ckt4/f8LUaf3qcfPuBI9hhBWtgM44tAjQANZyM/' +
  'boZdDzrENvjahxz91Pzovxy8wkTDoAf6ZwDCGY39AoH18qMHjOD4a5RRaQ732Rfv/mKkdC1k+nsk3z6Gv7n0+lN8B/H+Lu/rBRdUabAnjETbz/jREOvBwZPN' +
  'yjqo8xMcVNwZZlqel/StYpil+TM4fmm6Wl9nUmjnsvd72kZ+MhIOfCXvC5H8owfn6wN9SA5NbATjgtrrDWIx3MNEyeC/vnz4Ww4jTlue09+PRWuO3vcJ1GLA' +
  'z3hr3g9XCPCXf6b37vFmfJJP6cfHMLsEzAZF8uiAtJDQx05SNJb8uCxueoI2Nz7aodiukh6VdCj1Wk7HZ67Bvp5jMWoToF3cqHe83k2havdC0Fx6QkpVCxxD' +
  '8JJdwq3X98W9KRoYvWnI4XVgHqgoAV28Cs3QQ2FjwihqaTNtLMeUSzMWqwnjdvUcJ4JeHc5UqxfAHoe9Rido3AT1DOh8o41l0w68eiHPf88XTUaBdTvpVayE' +
  '6HViATqSBXd7Dubgno05jWF/9DSGfec0qMhBvzOMJMMa+FjubaPRAKSM7bmMgSKV9MklAir/vu7gVGKtWPG0q3MY+o7vUx0mCV6UnECx63f8GM6Mpv6Yc0hq' +
  'N5koS4Wc3EsXq5bYdH6WtzUQHgPJGGr5AGxUMGh+fGrUB76ojrlWCinHKBq0HXYAfS/kjsPh4EbSntbk9VHeBMIMq0K1yVxo0njg/2AIKmxTW7cllJ0eDESP' +
  'OBjkSRoHhr5oZ4AieTgWFF/86J+df2wANIYD9LppXY8HhDgrfKLRsN4NzB2bTjw0nFRnPMV946xg5SikaVzcfWEapZ4RX/yQoelKEMu7Sg5+rlj+5yTVkH1s' +
  'f9hHDylKcazrR5HX8kmmwK6QzpKQEfsgNnW93hB0nIEfkdh0T4hVkng+Fcw34WrnZxGjHOf3en+C84t0yTq/3ECQlhm/tGPNzmNcuWynxenl1t8AhRF+W5/u' +
  '5A/705z8uRIotlRXf5V5pR+ySmmF3WDliWgAPfojH/9XAK40hQCQTUEhCC8/odMhbbuIo4+eMvngU81GK03F9OSPDsFG22/cLDXDYR1tVVLtOwzgJHzZEG3w' +
  'cSYC6LtS9H3GpGzOJbHHf3SItYJDSS6v+YcgJQA92gqbPiuE5E7wOsWpzyOIshOA4SLmVjalrjuQg+9uu2BwSiYDk3ExGREofAomM4DGfjyRgJbBZpTOjAK0' +
  'ODG6hsN5isf7JEiUGnwcUp2JL3GF7G2/rtrR8Xwm1SPRra7DJr4X+O2FPfj7wv9CDh3+iqZkOVlQyvjmWKyEqh6vbFjOhI5Gb0SCbaJ/L5foQ6Y1jNfcFiYN' +
  'W+diKQ0rvYHoXIiSHcR4tkYsWTYqPpqqyylFWnHnISZmIb2coXiq2Ss1APW3qyF8PqYQ50I+9gfdKF9cG/jxcADSt9eJgO1ay12Z35jbXHZrmDmuW3P55IHY' +
  'LcSeH+Ey2H/+bsoJgeR1y2scn3VKTzQjw10Smu6STPX56WYFLUAjP+ukuAf0Y4nfKNBpSq4k+/bOI2o2A69F+eEpOckIQNIw3AojW9TLjs4vLSwsrqTKG3Fr' +
  'bHoam8eMzj76T2A+8rCD+sK81sD30akCqgw7QFwSJnJA6SaF7UTlc5pN5HRuks2NK1d2ttn+1rWdnSvTOkbqXq/nNzH21PcTGmyE9SugGqFJlTVmGjAdcbQp' +
  'Z4sRi58YdfSIOnXtStogKj00Tp3c4BDJ1s4n+TayZ6eVHSkN771ds/DW/Rq3xgq2wjZxeB8UwXbNcLQJ8AJ+YLSD1bEouptb54eJ3QrCDp0JzflmmjIyFTCG' +
  'KSfaESVXMDLXvWFcKJbjtt8rFIoX1qEtH2Hgo7uuUMw0tYTD2NbSoC+df54KWyfw+l29+iq6sV3ImSoUroSnVUow6OVNHV5BrWhnwiODbotG4vahdhiHOe50' +
  'f3V3V8Gxw/87bq/Cp+r6KvqS3FtFNyXJO6DwTDHobgGaHF/ILy7nmToqF/Lzi3lx6nqNdji4kOclGbXe+E1MOIPreKMUNjYvlwIqgFehRZoVVAedKjiqc+J2' +
  'NYEcaYjreJUOkFPyQieOR9ODNy6GnyLJKSabKnPJnGwzuM000htKh6hmmlvf3V7VWA09jlv0yxc/eqiUEfpH70tftaOgpcVOt3mdSc5PizlGjvwLuS1sgQxE' +
  '/G5M156wVQMzt/6H+794pk1d5g57HdhfgHKlXKlkzt/ZuV4N00E3NLOomK8DLpZm4LA5u8IcpOSfKpqToJlJKWVxWAvOVyg0VYHZGwSg0aPidCGHPx0GnDwa' +
  'tm17mdC6ozEMUxQRsa9UucVNctKltRAZSxjqzoszlKwEG8mAMmqJGnXa3fVyR1QMxvQsOwAUUMPcOFNr0qI6OEpxGoo+PtEAOcFbe5d3lKVLEeJ22PVLfR7U' +
  'JUQCtLwJP4GLZKQqBVo7SmKV3FC3tq1X7cNT8fPfoc90V6ZIrJJjTdoQNTPJM+6pfI97UV3SG1fpyPPJrYaz7GoHU8dAVfaautinv8RrdDPaENi017IOgYBk' +
  'RoVX7gUlTyoF3dlLmJUa5RNSMkUA4ayMa3zC/Youd7Wq4qg2SXsyhSEyqQaJeJJNamXxViVdO35OypSiqvBcaS42hRlhdLEKjorgJWPBVMkzvWr+2A5qSu+W' +
  'NlhmdUPoZtihUVUTzGhXgMUvJfqcVSfQTF/DaQ0765kTsasBCruL/dQhBfKKglpVQBHe4jYrmWXyLDOSqE6orgvtYhAFCGURsPhc9tx5UjBCn4/RiDulCM0P' +
  '9MQlCMgaSuoGRpG6ptf/lKUqs/2XMi9I+S9RiKOR8beYopkT36Ef78MvhTz/Bb2Gf7j/7j3ucXigXOmjfZRyRGMo1JY63sA1lviJD/arjxid78dmLDFaoU45' +
  'MBY1u4QwdowsfsOhXz76d+4R+eSLd38hnf2/JTPCqYd9C9hQ5rj4YzJwMh4Nj/OYYmCDi2x5AyV8OSzW8Gspaof9PuCUctzf01xP9zM8vxZlRQQ+hK5F1JuT' +
  'mKpKTNWkBtnYqlN2kmtNVvMyiq0tFie5FGZhdPpZzZXDYhwmjD/stRw2uRXNyqKU3y/eR7/dxwTG55qr4rcqhue5DHPh0UjI+BKBi4MTs1/QpKAkl68YcUmv' +
  'Yd4HTmpcNKAo6GbW8bXsRtymhxP7HTf3PqV4sfN1bT5x0EWiWiqt0h8MpRnDNyR6dEikqoeAHyaSjMYLO8PwbCmGNUfkpDwSWhER23ZsBE8a3D4LI3h4FQll' +
  '72amE3Dni5TMENw/VbJOemNHqAJifJ5RVNPqWdFnjSSgbeRSshFOojAIscJ3zoVDNb4oHgyaIkgOCYWEEG3jSSIwgquTcivOERf5iHSCfso94UYIH6mqKekl' +
  '077UaodR7PC8aCdh2SqEyGdgUlXprCLKyr76VZZ6WJgkxoZs5twi/Aj4KeMhfpqr5L7hl/8b3c8CX/7JzYOzj2AEZH6aszeKJhslFpclUZ5bnFmqAV2eo7qL' +
  'mVchGJcNfVlEOTmCf/uhCpO8x+MNDVUhg4aSOIkQG/jRsBPnXCHW7kRDF5Vd5RcgISo/FJGPtI8/pzklDtm/p03lHozHkyF1dtSKnVBu5Gvqwggs8+2273dG' +
  'EQSJs6aapceWjMdEJbvrlaENm9mc3UboRpdICGVXuTQesQzvu7gtVK/S5ITGgk7J2nMTmOKkBJ6bniLPafU36bNFTvb9TscfbAN/JSppG8suHyfL5or6vtfx' +
  'I8dO1cPbfsT02lFZxDo1dbsqrXOKG82mmEk2kUP6JrZBoAy8JRcwhmtkIoxeCdZUyzI4CicULOEuDItCqX3hFWWprscqSVy1NWWdZaLriMy0Fm8xnM5oxDjY' +
  'u8r2dy5d2r3yZtoqhLVwIp9qn6SNQ06rkFUM0QFfTGFjdnXGnNu1I3a/XVs/CPtsn8+EfDnn++t7wwHrIjsUOpfUYhler5oosuiymWJf9CW/+r2ZaEve3t1/' +
  '69Lu/kF6P46CqE12iFe1GfDjIB6/G1vzyysr2m7AiX5bTEXuxr53CwBxGA4YqtuDacGuVvYKYf4dNPPJjlkQMb/bj48n2IC9a9s71/bT4Cc+H70y4FONdKBN' +
  'Y+HPKxeb8N+juUjoH6DhjPWHg0bbi3xJZpvhUQ8l5jGHQC9EyrCiXrYBRpTmNO0v8BCW6/eapIRf5R/GKvyiK70PGbXUxNxH8fE0/Qx8rLmE3VwTnyaTMcX+' +
  'ToeCiuzytyc64Vev7V3cveQww8PBOAw6/mlRTPONCLen7JDSrA3/p3AJXuUNLI6vX0O/XBnlt5hTorEorO3yx09w66EhE7drxuQdzseaK1BstC4mZaY/D0Et' +
  'aOq+QznO9+EXzKz2TRdiX4UMm+LVpJqGXtffVcx9lKah38CqVcF3Va1ZNL2ovACWq8DfnFZBkRdwIbOrcRmPbYjNjuda0iqhvL6xdHFuu5IqIJRZFMVBFbmj' +
  'VIheb9MXtsldow6vJcjb+g4mXlZypaanq8cTGXcMytzUeSvXiPvdXj76d+6V1UVtt7A9vgCbKsK2bIvj41SkdKRlhRdcSl99MNqPPYnYq1zFadk7c562yjL1' +
  'PN8O4nZz4B2NmKjXJyuE15MTle9MN1N5jfHZ5/pWgIEpx9lTbvMGYrqiuVOncTrhzczSP9z/n3/HMHp1g4fhoj2EFSI/nuW36DEZYF00kygN8SsplS0ClAQM' +
  'rNrEZk21FOGaNyqI5uyD6bAzLwu1NRVI3QnrvkPxo4Xy/Fi+3NQJnJT4J5c2cEuGTNt1RPzW0atIKd1GmC+3dKjoYspQ0SKPH2ArmUzBvqa2Icl4NWwNZlyw' +
  'KeVjWRNaLV1WOIzGLEi/qCdnGxLHHwDd7mINr5sCDNtLmq1aR8Ov8/3KPhQ3fbnH+0DhZ9kWx94kdStD07ZPwwcfYtDARhM0Pni553eEA/63BGdhl9Tzcz9U' +
  'ubu8GM9dyh+4O81p0VmOhyOPcBuNP1IrcKQqaE6scieP+8bFUSLG0srMEpxJkjAWi2kDJ10Xk8sKg9I9Byj/12yeNOIsy/zrpe3axR1nYlk78DvNUtvr3EKB' +
  'XBhU1GbZ59mKQDDDdWy3ig64WlJwVkwmFXOO9Vcu714ZG/s0OVVZWnHfBbMmknyNuI8Z5gz8mNGLBHwovZfcSEk/qnx5aP1jTD/g+P0CXhNUicm6Ajzv7r3k' +
  'c5rITGuC1YslpgUj89TTvtK2GiE/zmCtljdE5QWdyimkyMyttiOeJjB5LptS8eQiV1pAsO5gWBkjIhBh+IshfN4gS3Ahj+Hw7hzq2I/bYdQAIGpmatzwF1rx' +
  'sE+YTJO8d0ZR58wriVsypGJ8Hv19kcQgS7R9Ir/D37+ZQArSOCOntT/AmWAcdC5THbF23Ex0SPFIJ2fhFmO2xbX+L0OUstxImaLUaFI9CXWe31y4uO2kzhRR' +
  '7XVil+xlQIAI9RS0WV9crWjNxEGad7xBj10Ghnms9O5TEuXlTJqMC8L8D2UqnkULMdFTH4eHo+Pf8oEMRl7Hf80lnmVRGbsGzChSOxz0NXuL6wYefTE1h3Q1' +
  'nTNjEi/GWajHFFNOuYgyXEBiypePuadoclVpXHUH/biabjt3cifTrzrRMz2FhZWwdisc9sOepZpMjK1zac2ER3nwFE+8v/5WEKskeJ7hCAjI81saNDYb9ijZ' +
  'REW9WOWlNAiYtwvlJshL9Q5Bzg3QjsGTCzGCNux1jtktrzOElm9ibRVKs6KgQYewQf77sH9cSroaUb3AFecFL08TtuGklkCcOcnMIlmpy6Yd12Lp9drHmMeM' +
  'VMqDEOuxEepEqw4JVEQBcA8UNC1RSm8S8mqQZ5cnvyqsmxVHNIAFofa8CsBOwSRVCs1R4hjk6Fte0PHqHV/iPiypPe+IP+DoSRZ1I6Z1rG09MavzLpx2dRvH' +
  'qMo6kPRO4KM3iN5zpzCndV+TeZtR1Akpa4aNYRfmWm758U7Hx4+bx7vNQt4ela4CyBfL1F9Z1v/NI0bmx1qIvgXrwFJm2GNCXSatYGNcyJURLGZcvJW4m3jt' +
  '7aZ/6A078VpmvSRxJoNe5KCP5kHgrCK3vs0hwLaoEkrj2HUEQHBsxEkyT0M0BbTPSok3fBbGXUAquDhFakeUyqaNJjMEjEP/yulehSkUYtilMhG9lHbD0/0l' +
  'RdzcPsitw1+s8PLRvxfPz/JfR75yfR/fwb9Z4c+crwDECEBjk/ndW0z+LWDEpQgdtaUuKhxNfjqybPCuQAzn5nLf71XvGM8Du8y7lmKcI87lFtAn7mcwTnwG' +
  'fR+7rP4RXS0KVLNjRX6Ip1ff3sBwFNfZTkvlmi0FjTGjD0E3rKMNiGfpTgwvu26ejJuTyh4FV+phSW5ISveuY9xz2fryeDIw/j5V4DB+3GivWQTD6dOYJjdQ' +
  'E6Wd2V0Tkps0++WWXWlF+ZgX15ZR6o8zNQ7KQHNOfuoLoVICslm50JVAqKpdCFMzr7D0VKGDJq1R8BjVsOSmSf8Qa0jgBOMWkE78FU5oQt2QCFBeHVG2SDsd' +
  'QgvVYnCr6S111DT5E4PKWYLxVACjlOQvHWJT0+4GL7ahCn24Cbco0GHGD46gRKkSHn8smo3VmYex4WBIk2I9+aG4NiYhnhnViLKWbCc5XKJ5vJp1u9Jkz8/y' +
  '9Ev8iJeCS0FU3Quec9YTUPdIG4E2GO+hp2o69j/s+tri198Ku76ibkauqHs8Y6BU9J87mE8fT4bpTTMmSy63NobXo60MjUFdgD0ipkqv+Dz9ys04u4ywOX3d' +
  'STTcKWFtBP5kRN7r3nk+rAjecYx6fhaGUTUgDH0LLxGSsY4eRTpNV9bk7Z1NtrG1tbO/n+F2vry3vXFp2nonmteRdKcxJU/MEid6AZRa5TQlT9LVJGxT6xwz' +
  'bnBkfd1R5jQg3fSPp3VpGwZWcQHcJOqnDb205omAAs3zq5gAFa3p6ped0m/thqhdmR1RZXLnjCIuzssRtGprfFRPVSO0irCJAmwZ5U0zDFdad6+6uOHIOx8c' +
  'y5IFQMXTkbnaYq1c9YyzapmOqKmXjDdRPb0nMmODgh9UV5Mu0Zy2nEDPP+L1G3LrV/yj0y0C+viSKyyebo3rdlXE6bbm1ZQ6HDl1u4gxDGuWMJ7OFSy64PUB' +
  'LRWbP1TxHppcrKync26FjmRs6WoC6TphX0mg7Be/+hH8SUrlyyJedI2V+NEIos2omSfveVWBkSPu467OL89UF+dmqsvzPOjSjL11mHiXKsZ9p8uLGlkU16G+' +
  'ulssmFYD8VNZ2B2L2Fk2A1eAM4JtREyRkWMrnKXpECO6VJXuU9VvVXVVC1BDigtscyODosV28jiAPsUBRG1QShpwlgpGPI8GgbGBPeQOKTpxJfEoA6kcHI/K' +
  '+k4Qx8Ck2qkxyX32MmvqZwT/vL44t7h4sTrz+nJ1eevicjGz5r6NrTnzNgg9wVbUIaPqgvnZ7jEPcKL9KLfjbic/qgTPmGifjMCOlCLVz0zedSKnngD+LnEC' +
  'x7UMBnb8XgZX3OUIwhPZP8cf8A1ekvoBvwXjOUXUiMsr5GUVsni1DAqkBuqai+ezY+thiyRKVkhCOYWZR2GuKCda1KN4znhz08VLexsHmOq1tXHtYFIRXffi' +
  'xR1edGF0pYbR9ZX4LbA8zlxcjc6JC36WovwK3qGYYSJcnijN9/X5i/OLOwszIn3GcVew87IJvUoJvyF2QR4gcVdx0Gv7gyBORUOl7FbGBTwUVlxTN/BYZmbr' +
  'qmSurUxQ7uKcXuOKfufuQ15SCcPWE1HfapgZv0EQkjU3CYYWjFZWdBjBipasAKLEFUlDa5x9Qjwl9DyVHklLm1qD1BXIOSfe/Qn0R2O7XZpkqtTJ2RXJBHxn' +
  'VSGpJ5FKlSFgZ1es4LfbV0xuW5mG2+rMNiNzxSHt5NatQ4I4UCKZE/CZ+w+4YflfOGtx1unTvfnJmUxVY97ZWdpc0s5NVdSK4IdWc+KfWminwUnOVsZWhQLy' +
  'MdLtKaT2eqhqj6oYVDvSdURSvZO1u0pCWxF8rhoKWfefPrSu63FMT4TJ8FtUn2pSwnNxLxI+ecELefMkgN+p+MXH/C633ysZQL3PR/ko6f9M5YOv7l3a3frO' +
  '6ahgnwrX/gnoYHKMb5dU/uCtdlLj69hILTsLwdQXKoos8Hq9r4IO6gA8KyUUfeGVrE4rGskK9i1lts/rrILf3rWtndL+9c39rWu7mzv89s4pkQpUfbyp82xY' +
  'NX8WrJqo9LRbldZSAMvzGrkRurUzXlSrPT3nrqi0nGgd70k1IiEmj/Vrbn6jSFK67IjEV/dNd7VxWrm4b0FdTOa+OpCHDz7gs3mXtKHPpLYhKmo+kddN3596' +
  'JUQTlXZk33wgriqQGGTdUmDf2jZ9coIqs5OuXz8+QP1UW+aN5McT1mnKORRvWQB8fCEb9/ToglGQUniWiMgXyOTIp7wAGPNo2F9c3936JtvckCVPk+siNVuN' +
  'cFGRblvQ8hmoUpioLvdMctz78ioOZOC/E9e8S/z9SN6mfnf6W4bJyoMXIGeY3qdc//71q1f3QEOZ5TVfD/ZPx6WlL/+MDq+F/y4OLyP6wMolkAEGZ2fNBtRO' +
  'wZtN5ix7457zUQaoCeiwVZ6PBORPJNJ/qmjk5yLjUMYj3eOZYLZ1LDlW94TmQVeC3qXiadxEdU/dt/qhuBX0iX69Z5I+djdpaEvI/MdMU9nfEM/gt6Q8U+Yp' +
  'YTT7pVACeME3nuzzMykI887u2azniVYv8G5yAal+S864G5mEH4YGJkohaqraQTbcEUOu7gCvHkIXBlaicDtfQGbt+L0W3s1drVVSzhieJwyAebzKeIiRtPgl' +
  'xMskwXJnHwv4USrqc5nId0/Bgkf/fZ4bW0ZqNDBSyHaKy7rOYzNv4Hs61MQ9fG6oYbI0XWaug2+hkobfUy2h7YHEgc+548LwbSGfcOhs7xKgMINy9mBwe3db' +
  'YwmSYQujKvLOWbmQsUC1nWVi0WmH2bTat+iIX0DlzqXOULLTNQ7GkIqUBV1V8BJzCJt+9h3Xuo/DVb7UqGBilCoR9hdZSsMypdamq4Q4QeFXUV8kt/7Fb37i' +
  'gAkcsb/maKXd9yWvXDeup/6QE64fU2vpN374L9k+tAyYUvi2MyFjzlVZ0bq7qJbkJgprkLYVXKiHSY+OFUwKJxtz6x8bGGcJnkaYfC3DP6uSbtgWfJwgAcHg' +
  'p16viUX+XB5ZZ3ENk7Ga6rCWs+lwxepdL5/J2VsciY+n9fZKJdHG1hG8MhP/RqU5u5K5NJyg6H9E2glCDw6+eVD6Nvxn5/yNKORzbppMQntaLuLIi7q6MNMD' +
  '0nzEgzInygob5XWO23QjRMoxLPGY/z4uZGe6Osx2tuj5rHxnPrjYNEeS78IENKaq5T/PbYk84NkxI46IEag5reYjsjHHUSw+IvIcJxqMIlEcEfiFT0SoNqGX' +
  'yWq9iWGFaBO5DJdzNeN2AmG5NI6eO1VCHki5BHT61dLFWaapW5Cq/K0db74ScYwniCqyJXpD+PriRw9zqTDxc5OWp9JRCO8nzTjXyxOKPZNFWJ/KuH5tb/v6' +
  '1gHb3jnY2L20zzb3Dg72LrP9t3Z2DqY2totqllOr8SkVXYSFA3vyXRo6DYDoQKaMse6tFHVYUrWdrXzO1E7gVWBGLWJTmxd55Gzbj72gE1ner9SMmwOvJQQC' +
  '+wjoGgpvzC0Blq8Kn41NdieNXyJOtkneGC1qDEJMG0PbfOrOON5Ebi88TZVOxB9yZo9tfxBSW9cxV9IwUbVlUWgsN0n6sp6lq/KkdLsPNQfCPbAzN0U1RXM1' +
  '3GPizCR2+CPmFhxF8VQ1Ab0ao5mRy8dU4fR6Lm6q1jSff3sQ9G6uVhwFJ1PFaLX9H9hR+adPEx9j+HLxaz20QmC8yM8v0e0obv1gVOl1oU/ZERzZAw78FtZA' +
  'luNllx6wreS0z0Cyw2GrvWZfCaLXiBQBVs75uOWJtNOGRLZUApeko2IlVEpA3Bqrr0Om/WV58kFX+vt39T+pWSHYul6nM2Fxp4WMYnUyJIMCNARFtPcjAm6r' +
  '4gbk7Vn78BA+4xQmLWXB0/VHh94bxDxTQrevzV1IBAyzflxKyCIagzjgYgXbPq+lgrnMvCbGRR9kxwFW7XCWBDDJUBNez61rnag8/6w3I6ok4roGIlH40gLp' +
  'lw5ETtIrLAOISJfdxUSwaEHkOM9UzCAadjMqPmiXmQhL3gho896idDjOyLsdDbYmQnh5yW7bHqYRPr8bji65MKKymF53wgFDgB5mc3RKPKZYxaFcCm75gIfd' +
  'MCUupqYXtb2B/2XNj3eu3c2L37VCMeOnVx8euydnlVV1lDs3TIrpKz5GkbG6J7Fxc3jMroRHmddKnkbS3nprZ+ube9enlqpV2NKZwg2q0wSs8Eze+QVNPX+1' +
  'DjKDc7io6ZZY9BR+Mnoi31PC8aTuLwXlKPb7papTaB1dJ2euaNp4LRtwJcVmUqpsFk9e3wW5djXFMI3oOjl9itMzMr2awhSfiKnOW3Jce5vYC8fYT7WSgjL/' +
  'Fcv8XPWOsTiOrPPjnDAP03WIa9m3vlTLNUeE4LjKVzzRs9Xq+KI4jSF0p4SzMZYqXde08cKoaV40+KrA8mLa8Jwuq2TLdXY1BytU2l04XZ+LrOwyxq+cAlKG' +
  'b3ktO3iWv8pLbJGbLt0FIWXeRY9jRYax9M+xKPxjX/jr3N/0wBnVTkae5Jp2kufTJznZLd2Kbt5dN+ak8xTByaRvWbJVlZpqqFJTts9ShXnItqoMk3a7qsvQ' +
  '5riLPKmiLyvC15wCpVHvYqTVZVEqy90Q9rTpu+d/6vJsiqIIJMi28Ft3pqUrIeGd05a10C+3ymxje3Pv28BNM4u7YfWrY4O8TFi/Xtn4CeXHa+2cVWgor1zT' +
  '1vbSMbPzg9K7YjEX63jRZTy8FBJVEurhVTnHrpuZxb0D8KupmPyRr4iYH3+Cx5zQictCj7Y6jr4OYkzFKaNuyfgrIFzcNbkHwo66V5YVfsPHmFJ5jv3lrhGe' +
  'YOOiW0sZOqWTsZLchtkd4sYKdR1kyuLOjz3/wg8+dzuUtKmNUB3GBU9qDBJUc3yDw32X4z3dNoRZAnC+kMA2RyYGgPzDkISJvZvAc5wZ36uSxgZ+x8NSKGtm' +
  'gohRxHNglpIx0rtczl+D/VXNYl9Zkk5CKTUaVtH8+Dx9IaWo22cgvTCcYUngxd41dnXjO+zyxpXrG5cufWesEDBBfNA+L69nVmk7VYiQVqhPHbg+71bUlXPy' +
  'n3Wr5B3ewgsKTwjqi5wNXsgrKt/Z5e4yJB8e2SlHR7fFZJLPxCEto+hphm4zOsqlr80bucpgKO6JzCAoRtihIKjmoAuiuDFee4cFlFkcrpr1XzUSyQfmEdel' +
  '3rBb12SjtNnAJJqpzG843mtOjqtZFE1Hwnwm5bVrxco95XOc0maj1IuURDmRydMKfWFXaA4ZtfTSaEhGzTEJZ+Jy1ZRErl8LPrYC7ciLJnIjVcPsem1O55JA' +
  'ZEv3GqMsZhdcQ2tDVZbCEJUgJq+nlil7zGVWrN1lbe+WzyIkfXEbqxVxMijY4+Gw08GbAU0ya1b10BC0R2IKWkxGCLujWK4ZAcUT/xRvTVhxKzwI92GYGpp0' +
  'rsCgDL+xaQNiJrD81KaJcMnmMnxzgRIBnoryL3QL44ao28EPEptlu9unYj1jVCAxsiRrY2MhxHSOwyHHDE4+D0FVmyoWl9tYBrdHAQV/FhA5QMcCt6d/SXCA' +
  'wYLmBOsn7W7lzzeWvr28eaV2tvjjy1wTY4U9YuBepzgmuDgx8I4PL65ZE9/oHbNeGPt04SieZyLAXx8f9zsl2dN86qNJX21i0qfp6y7qp6msc8kFfmOJISkE' +
  'xz2vGzRUx5NIFAaZTLPqXSY6AyB7MbOpqH8bi0d6XTzbZXbR64AoB5sYdCOQ/0FR72BoXRyCdtMbQ1ynuVxh2osKcmmCWkWC6goWM+m8qHgkrPwTOGbUiEpP' +
  'krWiSIM6bTwTL7AseZao3WzlEhllnc/kM6mcoQBCcv85txiYpaF3QT43sh1TpkB+/2wmbxcaMxwfnonyMxks+8DMMkFoMHkNvZZWYFwK9nOessLvZPo3mYmB' +
  '+TJmyRUJYnm+DFCnqxuMROPMkL7pkZqICbmDHCW9t9Ca0MnyOI6xzhlDYOdm37inYisn9hPKavbCMGul57mK5/8psHdqZx96+VKF+u2LcqbIbZvwGgFnjpsr' +
  '9dzujwIAHKGui+4c/TO6ft/ePXhr+9rG21PXAhUXa54RERZO4futncn3q+WJ2+ZGR+l4kDVLdWCTpSM4UNZdpom9czw20ZPUxamjkSPr1ibNLFJZdtlFRtqc' +
  'axPZnOc1zfV0FcINtWR9qqAukn1Mm4XmZJL+AN1iYmJj6m5hc6NdV7KMcNeODpM7+8IuB72ydj/u2MWBEG0vTBgqspcxQflMoSIo5J7a+KjbHJMpUy8l/pNb' +
  'e0jqt/PwY3VK6FV+5SjFEmebJl02SWfJXGtamm1vQmesafoR54hiL7VL1i8urOxUNscZhhzayWg7VFr0n3hbzdXL23GFrns2xT+rsK892KS5Dzt0yxDdACde' +
  'nWidZvXXDVJ3plfbR7h53WlC8yN0SmniMMHRHQcN2wVsq9VdDpMx3qeJzbDSvauVi/Xjy95teQz5eHgAL298e3TeTuL5VculDN1SN2rlXNvgPHO2BzgdQ2x4' +
  'hB2FtzS1UE1kIr8bXjBVc1sC0+V0Rc/X/B8M/Sh2ZjuQ2cC8sX2fXmbirbOX+Xh749KlnQP21u7+wd6175xaihOXW/0JpLkFrnIlpagWQMx9hdLdYmVj4eLG' +
  '2tgLvYQPW938fgYNwQ3VU6oI8th4dYLiIOxEXAHPUBixISK4vJWCDJvwDOeijoOOzfCs0earF4s/8OrJIvAC2T/c/+UDJaJ4nWiMziqmYI3d9MmfOsHQoqUY' +
  '+SO2zb9HGbqsxuDpDoYU+LM0qoUFt0Y19uY71j8uzavr71RAwPgagNmX2r1yrNpCfD07fdneubq3vzt1ZLDYwj8BPZl7xdrh3OZy7eLiWsbFrSZxx/tb7ViY' +
  'M9ARA4hnIx/ZopI4XOzUIlOWyCNnP17iSfs7qDZJ2KPf4VT3m17si4kKY+0BTE27wXykVW8xI41mQhFq5B3KRgRYcr+94DoTBb5aXot0UrUhmgkwCLEMjgkA' +
  '4WvwT7aV/P+8VS3wVS38/2tVSNLEZlUm8TKM1dVPHSekq+qKyEyvqYvlfQmKuqIdIgTnywsZqr2KkCERMCRnjWaF7ODD5XGxQvOjY4V005Ac8XSxQqPCghZd' +
  't0hgLJEzNuiMOuiCKxRowbqiHAN+BMYd0HLdKteYijgpAYWjfVY40NLp44GWU5i1aDqXposOSs18rPEqo15qdo/1sAcSTd3r9Ubq5gIyi1NDJsNSrbeaLzos' +
  'ZTpEHYsaDbaJqek+BaYkVjBpFnsV1jAJYRH8MqksZMe+8KiXCa+0UrQhCXoRK7WCWwpUqq346laJI04l7mnhLfriEnuS7PlLMCc5gw0NA1PaqqQOzOkjy1L2' +
  'JEHaTmdOkkL8KzMr7e9curRzjV29vnlpdwsrsVzcvTR9MWqeBi7vTTxbkuhpdMFFy7a0Unm1tqWt+U1RrCmdSx4O1B4RGJi6CPIMGqELomdwPVvd8Qor05o/' +
  'VDWAM3qir+18a3dnaj+0SMI/E27VzlpF/0tyTCu3nrNUgaxOAKoxS8q8nB63dEieAqd0ltAOmk1f2P8Gt0RslqpJIKRl+GFEoRstDSMteGdINnYwEIyAgIqc' +
  'BeYpoDfdtVU9AvnB6KjC+SSvRPj9pvDLrVM5WF5pFT9g/NPfyWrnH/BahLxAsKhB+JQqY/Lf32cvH/3ry0cP4Q+/QUPVyHym4jrNcE4ASCPsdjNvneSBnHNG' +
  'ndg5R5nYJzKq66ey+Ku6s/G+LKorC/FaF3L91AwAzfDe4M5pNxlOny8152KxvJCHk7Wmq7kqRw2+88oY6sHOtcv7p+SjgHzdMwZeVSunIGvztodm+dVyUUHm' +
  'JiqIQXyK/CAgv5r89QDBM3EsDn+J3pkuHMdZBdCOjnHTqVHBhLLgouG3ifiWI577vZTjRFvCJXi7kPd76DLZ6bU6QdQe46MxCzxqA9UnGKhOA8ma4j/mJ3y8' +
  'd8bAYxvhxtxZbN+9Yquac5WZ+erMwoqmQtqmPDOTfmmSPNzEVTQm+G7yutO2v8eNjaDZ+0WM7b6OCiPmdzZBJSX6/87Lh/+o6pe/MsK0sb2tCi6ejjwBMEun' +
  'LrNouH0WTyvq/1FEe9iwYbM07OMVIHolIYACo0SaVyGMZcH0lMJ+Vijh3MrMSk1VA8kIZ+J3M76CcCZ05/7iQ3HZqBA3KcT7mbhThHUCigmXV3/xauBS2kA5' +
  '6XMWeeKmEt0OKsDl87pdWJ/ONw2wdqjncuUryobJtBtJsY79a1NY4EWRzQMUYM9uQEn0saaUiSczoKjbdnc4BNjloBdgQPc0sugWQK0VAq06nSNBn3xDdJWR' +
  'ZJxl+h/rrDxoD7v1nhd0ThnaNUElX+P6Z3dgFwohxobFOK0Sf+yBbNqPL+SA7Lf82TdGxnjJI7WSFDSprGVX9E3XFxDjC2I0ZVUPywzFOxGcSMLZKSzzlmPL' +
  '/xoWPANSVulq0w+h25jn0ha6xbSFLjPZzjhPOPIE52lvwPoeyEOM125gtI/s+rVL5XI540b3yZKismy1diFngerXeLVQ4CZB49SkRffH68AY+C2rrlU2QNAX' +
  'vz5RimXGSrZFoVW+lKnmCSCdeJ4yp/GU5n9VoZBdwovr0ymSE+AYVlacYKbtOO5Hq7OzcbnrzwJasXDAjvx6FMT+NPRaL+s5q0p6ToMqhnHAXAi6w0aaCIwV' +
  'ycFnWOTHwz5r8qLTdGQytP1xa0NRAHjRRSCqsLrtAW4P7cwr5bJN7FfcdTfxvtFL5VYYtkAQa4TdWb7OaTIBpDj0q1/gqbiFNjwu7GjZb/XhMai1/eGg0fYi' +
  'P7nET5OXmhxMichESXEihWCcBpZ518woMXFUxonWbGHqjJM0rUxN+DAATaiEOcVTODxPGSc9yrhUsWTbOctTjddluOwLo60Z2aVnDQsHmgiTqyzpNki8QAez' +
  'J4uOaJk0ByZQ4sLSfjQTX8fX6UojM59iMi8DW9X1KuoaKOd1YyCHJ1j85WaIT1gJw7BbTFIIQwOWigoSoTM8mI3vKLcx7uONkVos25jbsF0Z4F5r4PuYxY0Z' +
  '3zq2lMlqwG8S/Vz+QpeQPtMu+XpKptkfqf2gW8rwZzJOf/QA7wblN4F+37vlca6zeisMmoVKcTzeWzrYxtLy5sUNR8Gxb5Gh1VsfkYU+OthfJ+yntBs7XbN8' +
  'TULXm858jLUPXrEJeXtj/63NvY1r26e00yDJrofeoPmnstJ8iabkEVabNt6z3g/k/lw+lqdhW8LjVRhsLOB+eeaaL40Pm0bqzBKa2feWyE0YF13mUiwxfN9v' +
  'BnGySVeHdYA82wxCW583hNfusTz99SAcU6XEvAQx5dzit3b+Rt25rIjhE0k073Eq+QH5v7QrJV2XJGZ67kDE+9jlucuNusXaUTplihvHpistoBsnUpY8jUR6' +
  't/zLx7A/TsIYJWnTWJIgO5x30poKE84qYUUi7KKwHw/gvQIIAAM4tNcB08rDoFl0Tdo/lnP+lkW4x4TqWvuAJeDXqA48iCHwJPZFQXg4eYcDBv9PFZ1wn8JR' +
  'hb4zQ+x0z4fWaG5kxTI7oE7FQkyj3Swuu/Kcr/o9HFWaKCNXqrM4w2gfKvV5+9zk3sLJkrgnjxnOqOD6J4PgRh9EG6zVMikIPfHCBInw42D4ZaWlaTJblOV4' +
  'xJww4QWJRFLYQ+IN4tm06WgSRB5dfpk9JjXgA/7iGdAv+MYuha1oYk9nIg24ZCIhA80vv5IstHQY1peShTalnPOKstB2vn1wbYPtXrm4N63Qy0WK26Bh8wvT' +
  '/kQJrn+UhDTYuz7fFHmJDOak8ThfjAwNBv7ZhFwnMF+tjHu6Cgvzk7oktbs/nLcNOcL9XckZ3IW5m0TgY8n75HIfE/vIz8kzWQb+D7IDHkzFfjE7jj0r1E7b' +
  'GTvkbrS1ldzW1/wI6w/5pzYga9jBja0jryK3pG7DA0vXRD/8iN+6a0vVpzcqXye/FdtFj07ECpe922zebd5PPHw6ynf5LaSuZaW8ft1hJw76Hd9pPMytjzZk' +
  'aBv5KuPfUOjdwa6xMNh0dgx8Y9Cl6+gs7tfXUE/4IaV7z8G9jAILqXqHjiL0PKjzdFzjVMF2ryDKrlL5EmuZveLgOW6w5RdgbYFUQAXPJw+j+28cQGfJdWac' +
  '3EzcDqJTBMtld1pPOh0ZGHeqzttB0vmD37988PnLBz9++eDhy49+NF4W5Qjt97TzOEX83Yjio8Sh+mYtSaGJrFfLvJom8sUkzOaeMO9LIi/9GEK4Z03No/ny' +
  '4S8Z+lOZrPv4nAwo/yYM1mRteZ/6M29kF2UhsyZWK8tKl+bUNL+bqv6KUUZUwvIuMh8c9zHMgYWHh0Ej8DqMlvKJsO6QBYhXq7wvQqIffqZ8G/+kps2nSKvC' +
  'ET/lXhJGOViMLO58HIAK7BMQ4l6MtVnHLGuuzKTL1FjWh8KYRffZczCyEfHbvEYvE3rjeJcjzl44Lu+Jtcgd+YTG5MY0tJF9xH/hG2c3/vuXD/9FRpB/pkeM' +
  'Ww4i4eDMhsN8GeSYQ5QmEyhsB60Ar/xqhkc95E90U5FEOen8uMuQOvKKo/fkAX5GfD2K+GKp1YB6Z3yLsBipnI+awkIZmCZdTK/NYdOLgoZwjsO0A4zobPjs' +
  'cOD7awD0W/ityRpABcNu8ENPnIB3JSQecrC8L8HwM9xTMXLmka+PO/JZqZ2v4Py/fPSoPMnJR/x7RBVdBQo+I4R5Qi6qx0QEZJNP8OxJWfDHHG8yKYM8tPTl' +
  'sUDF0ajz8tHj8gQUAec/ggIwytu+THnbFlnKOPMXyMaMXXxEK+AH40cTHPqXj/5Vm/HG2KMrIflcq6aL8BYnmAzd/Eif4QS+fPTEAOPHsmjvczJ1k0ivkZwX' +
  'fPsTcsKHe09MdKIT9/LRx8aQTyVKCV8zH+O+UDKkh/MzGpIALvUMDrLP1/jHz+S+wJufqEe/GXsuExBlHs128Cc8mh8ZR/PBr18+eAaCBIoTDwBNAToPXvB/' +
  'npCs8Zx/+Q+SOv4DGz/4F/j+K/gE/3wIv7588MnLj+BsPvjNywefkWTyPuPv4Zcx6PKRceoe3KO3YBhAlwfv05d7Lx+8+/LB37x8cJ/PCYd9SLP5NY0HTPrB' +
  'e/wfaPeIfrlHvzzjnxkuDKf1lL8s+vg9rJq+ffTXasn/RiP+ZsKp/6sx9Z8jNAAUOOZjsRT45ycE1nc4kDiUkx+f0jwfEiDxvd/Q3/f58mHJD15+9DOasNHq' +
  'Oe3Xf6hl/JQa3uVf/nqSmRtn9MHHLx/8bxriLh/4AQca7T/O/B2+o5+IwSWapNbA4f0xwfpDDvXf01R/7Di0HxmHFnpBmL9QO/aCvt8n+D2h74iMMNCnNL/P' +
  'aD44uY8JRA/WaEL42s/otU+YxIJP+CbAvN+DT7+ll55Ts3uOg3qWNA5TG9KTN85uAr2yd7C7tcO2dq6AWjutUtsL46Dhf9larRkUs7LwlcRAtziZDbQ25rpe' +
  'U/nlBFBETBVdGm/d73SEonsFQABc20v023EeVEdOMLnraq7LHRQiAJrc3Oh0rhDEo2u+19RCYFLFgM0SRFZ00gR38vGSAM1wWFclAS7DBBh6mgYwtn0X3yQ6' +
  'PZ/6qGuKRzpBNXyLvXqUG1mWS/k9bnO/h0SYeX6vZ2Uahb/pxV6pB2NeyMHyU+o0XxY5duBndOvANk2sm2ud89v8RvXPWyjPUcYVexMMRYchGjUUb8GH+uBn' +
  'Quk+zVCYOzNqIPydD/PgH0delT5qEK/jD+Jo9NZgC+Hl+2e2QV/HGzkEwtFhddwoq5fRr53N3XYlxFttElLyKr1uruM3xoN2nltM1s+hcwaWOwgacX7t3Owb' +
  '41nEf8M/CD+6yZYymth+O+yTcrLVwftYMaGJWgyBvbCLwcCvY2A0fmUFv+sFndk+gBzLVhXL2FCmRa2yNzf2S7DnsG2wkUEviLcBKdkX7/4CQ9WBa8OjCMCe' +
  'dNoY+E0YEpS8iLra94E4B/HxKuOHe5YfvFnMpw9AoccLM7yBz46gETBDtnfl0ndY/RgDMvH1NylYHBcQsX3aMYaeL9QVC5Hvs5YXzeLFw+VWVCyzgzbe0UNL' +
  '7vkwbewBO/YjeQlpNMP4BDB3IJkD64QtPt//E3efvTF77hwckihmh2IfqNpjC3TkE1iU1w++6cMO5DZ2f+jtH29FO2Hw/fhGsHJlY7n+7aVefy6o395Z+maj' +
  '71WGi9uXczP4EmDHdgjI0YMXvWY9vF2KAK1Ky/5cY64sxwG1GSP56Q2kV/js+rVL8IoM+rdfLTX9Q2/YiUuDuFlX/QSh6gb08O/7jXi36RiXGmCNGK/lbw4B' +
  'D2LX5GBSUT+MVY/8Ei5gj7xUFfU8N79crc4tLS9XK8t8vf0+/VBd1X9aPfLrq/X5RmN5fm5lcf6wOj936C+s1BcXV3Ln7qwJqMMpuQGrBnCrZXPyoic7dL3G' +
  'IIxmo9mNbx4eN+q3r138863G9s7cxtW4sbv4F7W3b+wMj4No77h6fL1y89Dv/XD+6Gb/1o7f2rj2f/1w6eLy7bfrb5b293obK0fx/O3w8qx/22/k5Bw2rh+8' +
  'dWPn8sbupRvbe/DPFZxNAhoESo7o26UQQMHeDppY+U6lkf6G7ARCn3+KujuP40M/Xs/r+qzwDQrdQ4VdRKjjTUJEINDeu7l3cONg75s7V5i0x9zjdghu2v1U' +
  'GjJ/xy0DCHFuNPx1Yri17jB6IYMGNfMWt7aSdeWvhRHGstgYC3lIv9wTZgYyJT2lp8+lASw1qrg56bk0vzyWBuC71suaURrOH98EhML1/Z1rVzYu7yj4I/hB' +
  'LgfoE3v51Y/gDxLMCM7AsMdaQ28AiKf5dfnFZC0bkuxwAKSt2TkW9lBAMRT/LUu7HADmVDgc9ngUA73wJg5UKBJJABUAD1rdh1n++f7elXJEYX7B4XHBJCFF' +
  '9jWW/6s8/C2QfE28TZSzhyRm9urG/sHOjb/6zt71azeuXtv7852tg9mgHGM5LhqjiO8Eh6zwmnipCDJ2PBz08Pl389zFjxZmf5CfYXnx6Xvlw3Cw4zXayTIK' +
  'QROmT8P7HRg5K+ACmq3RgH6nCC3NOAt4j0darLE7Rbmapt4bwNWLfdFhIQ/yQp4aNkVHjSjCMrrYkbrq+DC47TfXgh5AerWi9L8V+k9PDHq9crG6VNuQCsxO' +
  'bWf5YmVtnP6U4eaTUn9tXlMJuGRGOtCh1w06x6vRcQSdlYbBDEa2dfwSfzATeb0IxCvg7mt5vr4ASxi+dXAZSVleV/CSuJwFKmsi8jcqla8Yi6vu1FbmNtOx' +
  'gK/Pzc1XFxbskD+9SCHWn2a1RWcQICdiXhMWV2FYLYphQDyPMKzM4P/KdMN1nuTIr5lTT3TH+fmMgsZfvP8P//Xi51wyTPpoV10FQbXUWphMhXENXck//Gha' +
  'lAfU5qrWcd/yRa/Mb8xtLq+NCWxZ0kflCRfrilw9IRLwG+UI4oSV3G5yarOCVKvo7M84TSbqjASQU9oHmkmZewA+enC+PliX7oD3VYD3I+riCRmd3+HeBE5M' +
  'kcwbRnwqw5qsP+w4LgaiEpRm7ZJUrpgJkJUUQAQu8bCnGrc3JMN2gmSbtOoIv5EONsFangqGhIuVhvVrvtdBdZ5tCxmHDYYY1djHKPuobSyWFc43QCJdl+JQ' +
  'mZqWvx9hCAj9grEzgTkxtZGJ2R/H5T2ZFFl0IreSN5lQshPvMhrhgeZUeMg5qRnDT4WIIw4Sji+P0zPXRHNeXoJG0OTyZMwnwr8gIS3D/8/X16/4RwzoV8Tj' +
  'ZNaVy4Xv0nPlXuHpbwBjQGZrvol74i7v/vfk3koN54D+t/xBw+/MboIW0ALyxP3X7ybezKbf74SmX8rqZDbsjDjgi/NL88ubaykrVnJXDY99+FxO94HyMfED' +
  '+Z5c14erwDr7YYl2XhiBr+1sbF/eKXebWvyxftw4WSMCLzkcVixEiRDEia120GkWmsTg4vYgPALV6YjtYMHQQn5/5+D61RvXdv7i+u61ne1Vg5boEkuEuj3O' +
  'DB81kVveKRbgb4m5ZVQdQSeEtQO+2CKGFGFR5QDGo17C79gLiE1vnGNvsD/c/9X/m/I0E3a8x0U1UkxfPvylFNbECYd2f0PE8TOVb2J41T9V/kNWuLigsIxL' +
  'r79UI7xL3dzX6qxwz2xxhmPLM5xj95iHLPa9Hgge7bjbcfi9BLVO3ON8GL6wu8rzJly5T7TpdcKG19nnChC7Sb5STnA/VVmjtOoPUTjH+aQnz6VlIi8kpACO' +
  '0GS5IPkOif4/5f5Lx2Q+oSYfpADHXaEPhKScM3YlkWMf3c3NqBW9oJ2yJ86BSk9pBbPn4sExCH2IDGXgrleRSoD4Asp8wcCUMtozytrP5Ut7WxuXQBK8wxpe' +
  '3EBbB0iPdwSyNes6qkliXVDIGKNoWzgCEIVHZVUn5qtfZdaj8tt+HXC6yL6e8QtbZb1hpyP7DXqqswvstdcKMA50GrfKyrpifi3znCu2DoJPUagQE0TwXdp5' +
  '89rGZXZ598ou27h6lb21cW1758rulTfZRMYktIEfg67wn79j/m1Ajyb/TET1rgx+eTYrD5n0TKMooJ+5x2pP4dGPsYe4DVJ1iSf1qqiEF0aUw3/+joxVveYg' +
  'DJqCGNuyxwvCUYU7yCk4n+IjPsKhIu/QL1GUraQWHytFkKufgIFPGaDXLOGHGOoTGd5DsQaqlNI7tAaSqNQGJsEA3CUvXO2/VD/8g0EohKqY6DO4x7KzLaC9' +
  'XV+oZ6QsxYaexE8B/oChtuEh4gjtErtwAYR12We+qH4opFHf3Q3fYVc/cu8n7AiO51s+Km9byPdcHZotCvnXK5ugEK3kpxhhU+kbo0axWk0/kt/DeCe0IoNE' +
  'KS5P4fFF5oB4XJMzXRz5qhOQs7MWrn8sEeoTjkeJbcOINJngSHDU04NHrFNiRY/wNglR5qzrvtRjOAtaKi99rZgBNHE1OMhTcYCM6ijogwDp2CFnwyzwyLU+' +
  'kwrHQ84snyfxggVq8/5sEnqSrJmbb14oKvCsyG3j+/s8suiulLRUaN1THnXze404iWP8VMbHJEDjwsJdmKo616hlH+8D+dmAgyiOtACYcPoIHhP2kckAPIRi' +
  'L9/ZRTuCYASun8rwZpH91V+xyprRoXD/8j4jR2fGszJvbnakZET5QdhBhO0DOfAg7MO+HRfypVLcKhGZhfnkZ2g9IHH2b3N7yem74xODHsWCjE5TKHKHm291' +
  'kK9xzCFu4zL6FRQP40bGWc3id7/IpaTPSc55x7x9PYlotKyX5/QNNk9F2Nu5hT4J+xxIZEiaFPI0Y34nTBPWbyxLAVV/AbNkMGhy9DsEJhNuXEI/h5duacm9' +
  'gDtcWsHnaPylKhvoSLjDn0HviXNBWcCv728f3Li2cYBWT0D4C+sgUw4i/2In9OKCeqU8jJoxFd4GjKvWForiX9FzpyMzE6GX735vTZ/bPlW+85uycqA+TVIl' +
  'RKghL/t1gVVmVPThxaDndbTn4uJwfqc5KqmpNV8d+IdbNG4DzYW60I2mxt3Y72JmpX94oyFa5Wkp+c3tg7wx7W0qhnbNP/ThqwlckacLvxmPeaLgJl7ItOXB' +
  'EjTQx62tgd+MZHNE8BNy381I990d05rd9bt44R1H3Rl28CZTvjyFx6Ln3YjHQYJM7HUinzrnOvZTqaJ8oLD+ri4C6ezlQxW/LI6QkHzwvD2VxPixIziczh83' +
  'QslHtjm/KH1cf4Y4hpZgwLJRFmDR3I8ab6EaBi9F9I7IaEe+RIAEyT2fByk9KpaFBluY/e5Xz6/n8t+bbQEa4TuFk/xX86t5yvfIz+TP4+dOjB/X8WOLPubw' +
  '4w+GIX7J5XPw5fW5lbX8ne82vldU0znsxoBaOJsezUY7HRKZ9o+79bBDCPXy0b/ni6ShqdPUI3JdBBZwEW3OhZrquu310Rd7gdMe6v1EsGmlZbxFbS76fhPt' +
  'ts6HZd1Pv9egWTV5lzZ/ZooARO3w6CD0IjyZhW4EcOsios7VKhUxEcHy4OGfAZnDpiiLASvzb+PldDFRSHirhQ8pBuASKHJlr4nZs9A7tgZ2cRB0fTjUBU5l' +
  '9JYDwPZbvmyME8D5qgn68SVyLIgJGrMibwJMi7seKA0vb7oQHLOErhXHB1ow8KP2duC1kN8LqONVZvhEKIY3bsBc453BwAFHidztoOkn8+STPCfZu5glYIx0' +
  'lyjXSgdHlZ6OGC+qCbiwyvIh1uSPj1m5thDl11Qj+RhaVPIO0CbdORwnM6y2UMFliOGTFdK83sa1NcMWTgrz/Qay66x2ayzjF0Xs7qC7dZYbNJL8i2c8ivhz' +
  'zdr+XJNaha1Hd6IVpJZ2f9YybXDp+oUiZ0VebeShMoHIYHyp04rgcIcR8pmMxtZERa5y/kTanh7LEOnPZcdiGjyE+75FJLW6vkrlfiojsTUf56MfKSPyOyqX' +
  '5p4K92daOZaHiVCfBbG08pq9TWkEmgRvXyM6B9R7K+z2MVxoH1EO0DnBugsS79LqMHYfAoZiLGMh/10Kgfke42OwIzk3tPI0CXhIGtBpSZbGFggiTnVwzDGa' +
  'yz5FGJ0w5Tmaq1QIGBxSLS5sIbBgiiUxRQEr/IYnCv9Nd4m+wzydkxlGcaco3XnRca+RKCYtLyrwC6xmgKUcI6CK2j4FzYPwpo+r1SXCrzPvyAsMKZGkIN4Y' +
  'FikNXLIbrKZ5Qbx06ANoC8J3PCNEXn553CrLX93bP8hTLABrk1kgWoX15QWhLR0Az8lDMyS+s7DOoLeG9agAxBeG8WFpOQ8ApJfRnr1qO7L36hhHUsa0oVav' +
  'cMLkwuUq7ygYIAqe3CmiVstdwhzPcCHkt0FB+c6EprdqmV3bubhz7drGJXZ1A21w8Pf+zjWgkX6dfR2rwaFZHoUxKq13A1g72g0mivJRG0nyAIiOV/HlSKiY' +
  'if7B92E46FxF+ukfYR3efSDDjbZ4AUVa7AgUMHxKsobUr1AgHJBUih3gVuMlN4dcxJU7zZvRCqhLJcNK9Ue3iUhFx2he0Iyc13uo9lmWT/6wbEDJmMEdYMyR' +
  '7+49mTo9BtJjz/+OmmryYtFS0AOka+rXMtnL9w4L+RuJgktrZa8BkSpVid1lCP5aN9GwzrG0ANpIoPE+fh2lUHF2m1lvBYA/VcF88T+CAt+xpD1J8P3hgH6B' +
  'SXgdbcKvuWcJ8NeAiIYtbWGA/Um+qd9nWPxVcCTTFFUHstloK2/cJ1K1Jk7zxqyYNv8b5ijqRUdwsP1VJnfrwvlh0Fy/cb4vgbFOzp2BnCr8iqz8nlQ4fivZ' +
  'uqU0zKhJY1hECetbqX2HzoqmGgZPEgx+TfsJYOEEmfW+s82aXOkf7n/wC/Z1WJq+KMHSSRx5X1OlHqtMLlxTTlokHnP3Y47pCpVaOE9bfWKk+2kEoR80jaMh' +
  'zoT2gE9MYjdCoY+aVjaCCmWqHzSLap0979YFHu3JZmW4JffM2abIX5Mo99xOt3uhZCkZ16CbJ7UFwUjGguC7Pnf4as/9Cr0hZo2/r9mWEUuowHNF1DY/w0gB' +
  'Ak4AawS1I+heEyfLjiF7TBo3BQN4/DZMNO3O2L5Lmzsbfe4eXgF9zG/qHgEN12DbXtMYsi4aYVNluSmLE9PcPMa1pY0O8kV2x8FBBoqPo+SQNyYI8DhR5xFD' +
  'JyUqqCGKgpuK01YOb+IUlKZYyP/h/t++w2QG+McKC+5xAd/GFxkKIGLxfq8ZbNE08RrKcmLaifzRrCMEeAmeaBbj2KxKdmhbnE2AlC+WQ3Qt5in4Abt0gRJJ' +
  'RVS+hZHma2nbWhqDOJYQ+NihF3TITueLdx2GoEmFjVqZ4j6nFB548gC6SzF1IPbqHMVQLccqXyAtBT2AQ6JZx2GrBUJ5nmeMoKHXq3O5XDZeM98f9qd4HxuL' +
  '96n4jJqALeLao6LhhvIB0HojRGqrH5rIyH6gRXY/JITT5amObmTLOxpkAbcRrjx8gqwMiXQtjQx6p0oNQjNDcoRdBgcuo4lf7bng765V3JEKm7HnKCjo30FR' +
  'SC3hTSyuHPbjiC8hsUsU5GaRTJUJFWYpMVkKi9LlDBOKQyuTHo7bwoLUKhFHhwd5ae4HmRq9JUFv6DPL4KjRZymXJsFw3An0QK9FYeve51DJuJ1ahCbmcumV' +
  'LLTFDIwSlihe5UBDBvGE6uknOJEYBsXvWMa/KF8vt7nE52wlu8D9w3nhv2VCuaKFo9ovguy8wcNG3GbdWfKQJNE03KLxWBWkMDyU0mtOZgdeieCuSmlXtal4' +
  '1JtKWy9Q+Mw3KHK6DPJIud5MYlnseHGVof6Zsl38k0hfl4HrSQDBZ3IVie/uXWGetotyPE5C8GTxgedJBBnOJT1L44vbs5rYWqy4Jc2ow20zH2kdiDAYdUJ7' +
  'WFEKQ6muiyUWBt4RP6UocmnyDTwXml0ZHnQLaDS+FB75gy0R6iJRsklOQ/FWOpNA9mG/jCiGrwKG3SoDF4veDuJ2If8NZLPwvFikydwqR50AWCooOyVsLiNa' +
  'UIlR3dxKlKtvgFQq1Q7xfr8TxPTDdyvfo5BtepxY6/+HV/phpbRyo0wWe6HJCiVeG54iaDhvldrJM1FYuND06yCoNfyiQIFMt8bHQtmht0uEuySXJM3fA85C' +
  'anWeSaR/LAvvcKQyokDqsHKunBdc7ELeYya6zGIZ5MbRtHBgEl6zSU7CSxQQBZQ7T1XXgP8mBjrR16HvxXu9gpx3Ue8ZbVr4FLO0YQDomGQjgVK8hWHkjcXD' +
  '2GkVFOSevJRboOZ3wta36HrRtFEcdqzGrWN3VEjhuZSYkF4mL9uGrlASsAu+Wq4P59PHxts8C0k/BHhaCOK855KkIDAELThpOUQ4O09h0qZv9CUddOm+MM1R' +
  'bwnftT2e/R/fVah9MjdTq9z5s1meWTFUe2RR9Lyc0CqbK9UqjCxmMyYLhD4ZdMpusDJq0TZtTgi3Cih/bNBHW9vhpPW+DCN/p5hntAZYjAz1QGURb2dco4dm' +
  'okGq+nWffpcfZUk9AlCLBb1yuZwIDoRqXNjnMYLQbLeHlGgHfaMbveZVAfzCEIV9ok4pGjfD+pYqOBgUDV2owT3F8LxMH5U4JhugDAYSAf4I62t0hk0fdKYj' +
  'jMjV9h/fs5oEPcCJoFlKcidHNutgApfWOMLjCgLHF//4P5nce+lpICGIydETZgZMBUQTld4u/7NGpCKOvTAuHWIgVV6NIpzAFovlahtFyAmt1yg+M8F4cRiW' +
  'ul7vGOt9DgHJI33IRM7Qg3/f17PKDFae+KxVoS0R0aHVjf+XxOjw7phujZpErsXQPBFJAUMdHB0EQUA8xKsyT0j05R4LcplWHvhz6xAJ//wEp4jSiHr6XZs4' +
  'ud0eYS0GgKwJVmiIdLMjeJ9NKO7r0ZdJYDEPgeQhnZyW3Hf4yf5JFRpyiEpPU2xSEdxdZGKRwSuRhWpRAfqxFWxUpYRZbDODUdY7w4HFJxUdwPqlTgYgOaNh' +
  'G+bN0X5IH1CwsTioKVcV1c9oT8R3hLmakyeiqrBaB5da034Y9vUfXKyTNONXxTrdDPHPHHPRIJTik9Awm082jHYNHlWZbgZKEeGH0Zq8FympxcF/oe0fm/8m' +
  'g/WlYHyeLWb1fTWh5Nz0/SQhZnh6Hj1l8sGnSeWx5Jp5Qd5+r0ezifvPtIkQljYmmEOSMKAqFz5XgULCa5x/9ZLAFiZo8trtlhwgzPqEAmnbPj1eswUGnu6J' +
  'u3ZaoYGMD4jjGI/Ewh4Ci0yGIiiPGCSlMmI+gDN7WdgYzix+WByVwsOAA1BAeImTi3wxxboYsdn3/+m/XvzcZu5J0UFOtY25O2rPfcCxSb8c+HNO1UWOWVLC' +
  'MJPJ3jVSRiixx+FnOl9f/+L9DyVTE2ljeuDvU0cUBr6VZNpoi/ylkpJETw8tW8E/S8khYVIkCTiAOVbQOfK9m7pMKIQc7WTxot1P1RmTl+Fkim7UwYaSu4xt' +
  '+pOLIoMQazXop9eXc7WEkSlyWy7tvbl7hb29u/3mzgEr1LFCOpzAsNc5ntCbLmxdaXvgT6SWr8V6y9AiWZUAf/hklcXy5SMqqFD+fsSx+LmZaSXvkvtMWhaf' +
  'Ucj4G+wvQ2VA5CUZEOzkvin+JZP5NDzi6amaw8eyTPJvVaTlc82GVcBAiKvSajbkUb0nQXOG0U2QNxDjZxTuAxFrh3F4YzjozBBBvIEX7c2wthe172AH6LrD' +
  'UNC/jFMT/Utqpc7D+8o5I8+xlnArCznw/CGR8PPbNIAfJvlswvIlTNguSKEB1HSiFeIWd4hpeTQUxoIeM/6xjJPWhUCLwXGOlTAVIO6KNtrbSI6xYkq6PbGC' +
  'Te7wLOufonEogY6sH4rvaEnUOL0EGWUWgmaJFlkRBkXSKn9qwbkcgd+TqtP7SgLgJu9/UPnfd8WNhUkO3xib+ccyRzIJhlP1mu+KDCsZ89m6KuJseCwz/iKC' +
  'c276x5HcMUe9h5tJQAZu5XfzQTM/k0+wGL5gSKX8rMTMmbzCafiskBo+I2zz31PGRhhgHQ2NipyquX735vdQTqGpwWddCM/wjqaPB7lIRYzRqgYG3S36GveL' +
  'ukUtpOnabo60GAuiPuDWfJIPhr2bvfAI5FlpkFMB5CeMJINVBs0pglxxP3yk7AV35HtJePigHMjPF4Qcl2S3mKHykQyVj1ucOt7AGQors14qpThjx26dYNoh' +
  '0I5oFVPu/TIso4Bx0HMVIEiLGN02I40Mq2KTAKout9GktiEFiGT56dgAB3Ocao/EiZ/O1FAUHFIwSI0SvefIQ3FzpOfKpc5F/5/STDbD+KIXt1XK+4fUSmn4' +
  'jxMPC1OOEiOaFuGRg17Q2u8FaPggE1XOcqARZVEkBDm0u7rwL3Udxazd8/BuYkxa5aG04+NgRR0jNktRRQ6ZLim27g5OIYpMVHdGzVgDtUrZTRs33hXNXSmf' +
  'ALCdHpwX04QRxokLxqgjJLwvytvxP74xq3wcIr4WQ7FIiW2hQzS2lNgO+Q3NABEc7qtfZa8ZxXtk1R74sSixHV+Wvsa8cQM7HmbsBtSjr6uwrSO/LrQSetH0' +
  'Yuf1nzIlxjpKjBKLhcz4DW0wLWbKJeCTUKHvHx0kLmbqAYPGwl7XZ5a2ilCdQbQHyawKhzEkRReoqIxZEko/T6JqVYLWtC5iTFQ3IClDYVzw46rNpVfo4BRD' +
  'mos0y0/cKgEKDI45coxYpLD8KMOPIxnZMp2YXb9ydf9bmLR07NT3RzJixYLlOV018uxdwUmn4JDjuONZ+I+IkuRYayOYYjrC0Du1THAGdQ6NG+quddwONRlU' +
  'x0toY3bERVkLuOLHsMybjE/udKzxS1/DHXF8HIEakxAKOjwZkRxuMkKVXAt5cRcGp+1GQSfM5tXJh12tiec0yHl3whbewDDtoefinC6l66JdlqxOy72ZuPJl' +
  'fY3VfJEORKVoSog8ZYuExJucaKUFOOv47A2F5VmFsA98FKopRn9iI8JcmapibO7tHUxmK1CJhmkQbu9dFiyOAqSaDmja4foiPIr8azLrr9TXzNQY1WolosLS' +
  'GNMFwJ+Y5TYeiVQiOjyrvLprR0xS1LpwXCPyTBYO+1y7tSGxEgvbMFePkvdEgcK/pL35SxsblXx57WB7kwqFPfqRXi3kObX/0Milppo9fKvpV4nsekEx2TVn' +
  'hzzzQy2xpCo0vuA1k0he5WHHdsZYurJkEp9hp5Jl506xgiIYIPXQbYWcZf9cLxn59/TlA64tF4U8yMurltOW4oLAnKEVoDHUUgtEmvZQchZpWC7Y/MKI2TMD' +
  '+2TYapFj1WxScpLr8b+VpRb45881FUJdeuK+n/tJZrrcT2Q4t/K+fjaT6BU/V6jAg9g/lsaF+w65/eeEhz9VBhFbIGgctpRIcHUQdgMsw4bC83dlWQIRFsyX' +
  'bQf9lkEn6mGC8DoTUb4iQ0jgHKXUiH4LlO20ng50gecFDMYB5XYes7G4jeF7mtABsywa+fTwYC3ZQHdym9gosiPEfEDaElFWNxoFLb5LiIv5DN2WshTuf8iS' +
  '8qayDOqqoduqjAOLIhDOfKiqh4i9fU/LZfilXabtfaVjsQJe3cUrMt9o+j2ep25UF3yfvjyRlqwnRbXpmZDSqZ0xuSQmT6iAHLMdi3yivBLvjo894CshuatA' +
  'KU0+OWx4gQAR9otqTFEq9iJ2VdKSoBfBuVVWV8rYPz6XlVSl0poLeSUmq75QXi6uZRQfOZvQbIjNmvXsdAamSY1MiaFpQKWcqc2mNyi4LT/JNLvkPcOYb+7t' +
  'a+b1aQt7KvcKPeSFd7QcjoM3uREdtwRjjqXArb1/NhsT/89KZ1PTUu63Z1pczbsytgXmRJOTJ1Y5X1XVmgLMny+uZPrHnrDZJIZHTeic7rWS1gW/eSWkzNRB' +
  'mX89ZzkP/3D/Fx86ikMYrsPk2KuTxUF+P22AuWeWELuvlTnKLFxa0EvojelMM58TlHjYp+nMW1UGC5FgqHPQE662rOrggVMthYunyT1gDz95TQeJgzrfsxyX' +
  'TyyP4zvcFqdFdMltm+3rznh5XVteO6aMJWdBD3tJnhPN/9f/Jcp9mKXORE1ORaZlCv2n4mo5UaBQf+Xlo38t8RhnWhEn35/oOe/srcsbWypA/72ibcLkG/hI' +
  'iZSKaiv3h4pbJoxsBl6LM2izGlI7IKtTswwE7ltiIYCq7Lu4UopR1n+Bzfsehevz35OV/0SGRj3OKgjnrFZqLfp7CpXcaJSo85ziT6bNEyuhdd5xVUcaPWJa' +
  '/3aYFF7Ii/r+jbujbW1TXeOWBMwnbvoReJocAEUWRITZ43Sw3R29jBFX80TV+6tXb2xe372E1wHmb9UqtcVStVaqVEtxax7Ud0FB79GcXohkQ3nR4f9NugWH' +
  '8CeyeLpzd427+LLw0qxIgJdQJ6JIfRh0UC9U003zKxmUntZMUAC/rxNRo0oFkyL4P7pL4H/Ao3iZ1H+Ur/U9CZSkDIVR954VaNaAX7oO9nOa17OiWQuClzUR' +
  'Fl696jxl86g8KMcLwuCt8puKSbT+il4YYWS99zxSADTKaMUSnHVb8nxJFMyjMOdrLFWghcjEf/6OGqZ+W+XGd5ValbYIcClvRnNK+7eKWj0Y+EqC4S0ZfsGF' +
  'Q35nBJOpYYT1mWMMe6AxNjt+c+CjjQYriqUGFMXtEc5qRBB/orAnKlXw2VDidyGJK1JRIUU+rz7XdFgykrS1WL73RBNNDMcZSaqJPKpJsPgvyq8wIN4qq4mv' +
  'xKN+9f+MFs91gf+pnlPMT+n/R927Nzd2XPei/8+n2EPFBuABQICvmSHmEb5G4sm8Dsmx4jueMwUSmyQyeAkAh8NMpipxXVtx5TiuRJGd6ySlqxxJdimK7aNb' +
  'lSj/WFX5JCl/gZuPcNeru1f37g2AHCnJTcUaYu/e/e7V6/lbX+LF5WQBz1DnJbZIKHSLhI8glcV7ThPnJbZ0PlylHG77IBuSGpc9/SvsACNdDkyoqXYrfR6I' +
  'js8j5H+yYFQc9Edj9iYn7ofUloHAklqdgj0G7R46sWmuXHxAKbg8iK71zOVkaskG5J7Y2HGJj+s1B3ayoGxsfjDaBTF7McIEipv5cVZ1egkD4L+q1lSCNi96' +
  'Qk4E9+FRyd2TUiO3jOAT2yD2POTNWDxBB5qiHh8x85Zs6Rgle13ZDlGbo3FzfCJ4mN10eOSJIWGEJf7fDFGWE+53ODE/dRlNJjLEjgVXV8drMuf8OaPM/zqq' +
  'sdb+gopD9sC5PSueMI0cVvW9WG7cGKPvnfQcziJfzxwyzq/y13S/2evNtKaTwmK9lZ1xA0AxbrvCSWEmhtt63YfPduhGKKlK+I5APZh3e/of5M+Nho3Eb+Rc' +
  'CopQHORAygCdf94e4Tr0mp2zcftglAud2qJhoSZukzSa5EZ/0Oyk+FPYikLaq2ysFYI1NiTItjFPbfaFHnHVCAtgqBN6shSR3uUhkGIPmwfPkCqsYYx7e3xm' +
  'h8Rtor5uN4B21KNm+KNLspgceMMO89qMJViGCt7BkjGiQ9gBEgn2sZE7/SFTrfqydNxUPT6qtFuZ9XW1GmXQNkEjQR2OK7uGE/1oMNBxoK5icrvC3Tc88Cqk' +
  '54+GRC0jZd08EM0ytGAiJEqQ0twjGj82OmikLreTYgC6IlTEeS3caLdulcRYwGLC31qk/h+ZSLgPVfrtDzRl8lGA/d2K/Nc7gwugMEleojQdPKSL9Z2Bh9li' +
  'fvroRraQwXHRbuJy6qVGvAhHKelaM9CmWIZ8taRwSSvLgo9GeR+Vk0K9oNQQSkHu2FSHlYjIPAIswzkcTduxsNBlAU1zNCdyJGGf8amqSPK/zIZnLE51mhi1' +
  'Zp2LM86m25rNQ+AD2kjWUOVzyUNdtnF3OiBfP8d10NnACvbc2GqNVdkYAJ2y95JRsxWjHji2EaRZ0Lzb14aAXTIKLbfl+sM25oG74uyog+b42FRDOGWOOTOM' +
  '+sngfvN5+8iAmbvHOH3tg7dIIhmOLGHL3n/nuP3y7z6GVmg4T9gwJlswFFcnxXFb4Vmhob9vDKKiRf2Iy2ho2veUtyPFMN9JgQEYpsh7EYI5a6Y3YAXWKfdo' +
  'jm7awadfLsrNiHjFQLMP0t2TfZQF9zEcrOQAerKVqDNFa845UI2QSCCd5qAQEJ/BV1ZrF4/OpusKTnh6Lx0346HZ12r6cGSgwW5bNikHPEqpp7K9cLFhChUa' +
  'Lrteq/gCS7yotjlhQV7lHOw3KGXpyqDKRKWcXLWTY8HIbjvsqj9i5Ko/EmHU3g5ibv/CRldk0KoE7dixxR4SyY+tsSjiwKjSFOXM3/3m80kz55tJMrr8LolW' +
  'LyUZ6yrJ9ji6ygBoeaFsJO/sC54MeM5/yONI7Iswvn2MfyvgP6aG0/boGI318Nj8aV6N+wNEeewPKoh+3aZ46YnV67KF2KfasGRZRpo/BMtpDh4Lg5id2ydI' +
  'qnPf6loVyLsp2GPqmO71M2Dv2SJFrtazAEVMWK9QE1aL4rj7MWIo6KfsWWUUMYgyhXDDOcQ4R26kg+85Dc8WQET9sY6HClMowhzHASunqRB6fYRocB7hnv5h' +
  'gC7+bHtEVR21BZsQv3mlCxKz/3sp3SQUPUAPnsptp0t2GM+avHe2e+NiFAjeVMe8Vq2A6Ktex9ojzG6GgN/QkwpVilEH9Wvoxl5TiJlYrmTGUaV6N8jcF0lU' +
  'VN1Nh8/T4bcpprXdA6mPklXWSzEEziiwZhxt88TGzqiZpUCIWEnNWJ5UMXX5CUzNU1YfmYGYxwK1L2crLG6qMl+1Rw9hTO0TAvOEX08H5mdgEVbH8KQKZK1/' +
  'OnpKSZ+fjvtPB12RzPt9DKUuuF5xyYf3qPrsZ/peiKusqlxTUSoUp5Gi8vuTBY3GRJhdU7ZYhP3TkvPbDVI1zOjVtlRN7q99e/vNtb3tB/fPCwoXcnfKN12T' +
  'tcSQLXfdWLX8Oyfp8IwzNfSHa51OsVAlauzcBQeUGiIC2i7QcCZSZVKV0BvKjqqq7WG1venVCluB9Aodlw0BZl6B9PD43xB93lTSyCBPxrup+vgYzytdSTfn' +
  'SLfAdxBw2HNPDMI8oVTCfyY3S9tcbjDc0d79XBKu0+gqc77Rd7f55AE9QyDAgoRL57Xo39rm+7flqWnT4M0dDPudDlxytXJSc9AF51xX8jC/Rd68E3xtaSuq' +
  'e5VcgmHeMcUNrSovf+ySVp81vCsrKtUYmMSD/uCs4uS2ab61mjWT9vpDWO02CILNYatKZAczChdzxcGAunCmB0RrODiA+7cg7n0Cq/nbv/1+YqFJyX8YOtxO' +
  'W5dVYIBxQUW8vCaiS4ln83nGMgGk7mXGXQlz1sAGw9c5HzXY/8VEe0LheMFyUni6D5fHs4Lv8Khm4LWcp/X0YC8qo+bztFVh0PLR1BnCT3bxi3v8AUkddro7' +
  '/VF6zgp5yhGhwvusi/XmitCmQfxm5pawsO56acqRfUMRlKSK4J/cwvmObyrukj41SqtMe5DPWhvDHbl/ApdtgegptAQkvXQOVPblavJw58Hmo4293dnuxcCy' +
  'GVffKk/5iOnKsA2c0ecpGgpGWXjZSL4fZ9ESr5YsP2A7ZhL6UAW7336ziPllywklnuX+4QOsFP/BdEsrDX5LYBEd8SN5o15bv36tXlC4eYUbo+dHCbo1r/df' +
  '3JzDJMsLS/D/cwkl/+b7jGrF2yzhtMzhU8mD+1zyvEmu5267BRTVpOKmbM2YvhktFJXRMbBDzygn7g3USAHr2+lwtdxdqrd1c+7ewkJ1YTmpLxzUKvXq0mKl' +
  'eu1aZaG6chX+U79eWawuLlWXVuDV4vXqAjy7DgXq8Ph6fQS/lhfgzcJV+o0vDirVFSpch//AI1sH/TWiirEBeLSY4KMDbLSCLSxQFQtY1QLUNMKKVxJqonot' +
  'wQYOqGLu2kIi9S8kWP2oeu16gpUn5skBVppgt6HSOjy+LrWMsMqEKsef2Gn8DqumOqlbVAX9BcVXruGkJHYYBzQZS8tU6UJixj6imcDazQwd0ERwr2AebO00' +
  'I3/YrdTr1at1YDcX7q5A5+oL0OMOTAfO3dICjmSF/7NUvVZZri4sQv+WqKcrlRVoeKV69eofzs3fujEPW+yWD6HbhpP0oNc5ow1dHClPgpGNki4oNFUsz0Lf' +
  '+rDf+8OU7J4f/xAIy267A/uOf/8p/H6z32nxr3dFP2BqQGUr/v0YhJX0edpBewrpAYrygBkgTHLHvo5/9TF5iv37Bz9438OahDMzaIK82x53hOEzFhtVMx04' +
  'kAzYDThhsmKPSuZQ6KzwaRczmsNn0GdK7YzNBRNoTT9MWbZbZTqPeiLlRXQ+R20F625LGq+akajdCn1gUw4Yqc7gbMYoEVMcuLHfuLN8fau2rqNWRwQP6VO/' +
  'x9DAk0beipsg+apNY3Z7UrOYmSTcTt5UoUCHK8IvHSzGtpcVJdpPI8Vy6Seqd2bFsTpc4eIIFfeT+1xfivW15FyNwvso0OYG2pTJJsccTwtzXYkmdxR3TMkm' +
  '6SNFEt5Y5tY/wIziWo1LPiz40CCmE+Aro8a2R2/BZZAyMBqZWD2N7+BkdJxJ5NKGY8z1YQbsV+XkuZOcvR5WMbhu6KyURjU/To/6w3Y68p/b6VQ1lBOLv4pC' +
  'ji8DcvrOx9VqVX3xpDoCzrNYbJaTfU7wtg9POi3W5JBJKakA3xw+VI5vVn8U9AvaK/u6Tt0nllgER7Yxm57Q20aeslABz3IjQThlq/3cBFSiTa1yQCrHhP5u' +
  'YSjTMAEZacmStaMhAlz2Oyfd3irRyAWgZBQHSvtUvL6oH6xcNMdI6RhLQTp7X8nIjv0ymA2Qq4pSoT7Lx83RZnt0IFo1KYDMMz3iJJGwL1W6vWgZ1N/VFHwy' +
  'vIPqdOW3jXEx5/tVj+gO0yNnjjRfwMOTTnPInRJbpFVh4ENZDNXsJfHG52tI1ofKVnr9U746qLPu8ogUhY3JRbFb6pq5JE7xk2oPPjHIxLAT95pHFgLAlxwP' +
  '7IGkuZfhy9Oz6DOkFgU4dQUfJK1JPqVrIPieYQQJ/httBxG3ou2vmpBXInqj+MeaBuC6Q6vaNIUdtvapsOc6/ItQIUHMOSqp+eHJlVMz6HP+sdXmPhxbEIAa' +
  'aCq5BmwB8Qf4x75NdL06PNpvFpevl+uLtfLC0kq5er1Er1tDIBnARsMBXUVgyyLwFaUGcdOrbxweHmoeY2VhCEwGPTgljn71aq3WGID4BkcUGZKEGiXBrzKE' +
  'g3syWl2BJ8CthxHWqLO2519au7Oxubi0aTj/ITWwyJ/Pt2/pcy8TE+ylV5rXUjTI0KoDOPdzCdxbKFzenMsY/75bwDbMonD2j+8WSnOyua/Ea213jzDPAO9w' +
  'XipbHN4lo+GBz+2ZBsbHJ939nvESNLb75+1mlbA8juGkpeh3251frNVe1JdrzBPOwSU2zqkRWUvn+l9QfOOLCglmq/Va7RsN/MkiGf/u07aGNRmvksqn3WvM' +
  'Gcp7c67T/MMzNwdFn5DNuiV5NYM9+cbWnSX4vwvtNtgYydWc3bbb7KRmYzCbZFeELojoMvYO+7DRjpfCFzSpc7cmz/cjA5zAjRwvufkyhQ27TJOGHZA50yO+' +
  'hiPm2XjeHBYrlS5mPSyZI8EJr2mQfeBdDjv909Vj4pAadLfah8gBDEbtUeP0uD1OKzATB+kqdHDYHMD07J8lsdFwB60Qwtyh7zAWjgXYkUV98QaTraaZxPf9' +
  'dHyapj27LUngJ7XuaJUKAEuDp53ruqIuMteEV3l2Cq8u5ExhSAoXlpfL5n/V2nLJI2Mrs5IxdNgZILMFtMVAGBa8VQ+4u8hAvJ9FA7aPFTL44419chVxhItA' +
  'IaojOFqYHr1pPW44kw46l+SQsnIhe4CncTPS79VYwSwTQgMsc+sm5VOEODm8ooLkZBBa24g4yITSryEpiqCFi3v1evkqXHML18tVkPRkKVfrsLKwHjAbYaEl' +
  'e+OtLa8v3dkIFv86tGa2x1Vf7L4aJVL0+7DZbXfOVtu9Y5Doxo2DkyEw/6uDfhuZ4dhmGnRORrKHFFaVuCrfmOdtkEPRDOOrmd5AQhhYsUWIfCjL2sdk/9KF' +
  'BB3bPsrC/cDsIFtNekP7nTVGOVHBMqGKNsC3FVOIRYHsRc3UaK3V8m7s0tytWEUVFJYrB+3hAVLuzDwfdPonrcrJAG84B4AuEwkXQJaqXA8X+Rossk+Ul/jm' +
  'gW4m3+mfDJNditehq+DGIEaocugUBirZy7m6uBw0U69RO4+o88kZttRqH7XHzY71sqI85AnIer2k2++BEIzBN3AznCUjuBcv35gf+Hw9UXd7yMKjVF8p168t' +
  'l+t0lpbtOWGVcM7J0t8slhqZG86cpWX4jAbkH7eFWpzYqvMBGyGRnWBEFUVGV5UkcdlsewHQlsgX3qKe3Gq2MJKoiSIsrdQMEuz9vhVbE0qSUDXH1MurF++N' +
  '7Xa3OShmxNdS9Q+AjhSZcErHY4dfqzN0zuX2SEDQjehhtAUGFA7dUPz8MQg7RjJIx64LfEy3d8LW6Dly6IfTO8arvTN3aw0OgyE/N+Y77VsT5bv/PGmNZDSj' +
  'oHIuGiKDsa6Ohn8lPn49cF9MwZwDyIgH0otR/xVkVqxjFEPWeBsBG26YFxHLuOmEMq1BD2EQnfZUuyHLfetnsk3O4MuYSQ2aKJTKUKGY1ZymMfweSiJXmHL8' +
  'Ja/oJLN+pPOoUL+F0ZlTHDY4jlPakT8meUkEtyH1lC8oVBXgLlLay9XAtRSHaf1TjJ4BP6ZqShFNYNZfIJvFqe2SEWQSOfFBbDNWvYJnxAeTkjelmSQX72Bs' +
  'iDGYSp4DnVTCy9VErb5Tckmuz6n8zP/Am8XiQPhB1N/wn0GnLB76OxxoCl/AL7pUcUrpO/VgwtelaFdfncNAvFJN3t7efevu9u7ehQzEzJhbZ5iB7+WMxNW4' +
  'z3hxMfYhDP+xNXyYp26Mrj683FRVtqhMfZs07/Dfy075RNyd8o7YobPWSg6H/a6twDhTCHaUrZc08Lqiyb4ncGtDzeO+6+Nv/+6j//eLH5vqI0N3g3DJIM+T' +
  'vNWNgOK0zM/Qad3zkGEMNfR1kHysonS2qmbpLfn2mVUlhlRkFjUjlvBoVyhtZZqhEg0Ea1A1ycGjYr2uGFuTTy/8neXP+/hdMW9vlWKbyUB16suIQTIynNlx' +
  'ihC6Sr9vVHarfuGhLSwFvLkIJ0pTSsINmnQ0ZiQ8UJEaK97PSB7sPCrqPRNluGpdR5J7DzbXUFGxs/Xt7a23d8/pYZmNRIgtv2HxI5EPcjn5mmUnullzh9oY' +
  'fFz4Qk6NYOVYT3ES4p2mtJ02gu/8isylWu3FQq1WiFZNt0AmDCuiPmh8bRYbnCpVp+FIbVfNVxXSTOWFjMXbaPhVie5ktpri1p4JtWX8vto9QsDIAB1fcGiv' +
  '3yEby/VK7wVUl1U49UfeRvA1atGdhHxBYJS0a6J4CHK16Cf6UfM5bGOEi62qXdaCK3HdJ7z4yAfSdg10+8bNUT7MW40KR13bYqLwQEKtHcVz/CQzDUZcJMMy' +
  'vnekutNzeyrL5K3RcXNo/FozXdYOBFgOPVexng2MX0sQj3DO049mTRawCgRFQYG+ye5xf3DZS2X0GgGVcZQ8t8zp4C6DpV8gkjLCfDz1dbAmJkEW0XSDFtNv' +
  'kGZu/mTYuQ3/o9rTHsZBPNrZ3uh3B7AkvXHRdJem7Zt4VvJK2oUo2RB1D0zOw4k/bwxoZNzfvODEiL+7uEBTr0tJ8KD4kh2oViMXQ7BtMHYMBr3qNmI5gflk' +
  'UDbg/6vE/xm3aYf1QHMz2RWbQPO117ViHylIfRebDNyrdZSWR7b2T87yjlNCPsG+zrNBzAIdKDhPHrdAp3oW1rQqsCo5nGSmI3EJxtRCIVzSSUrXG7xHXaW8' +
  '3u2jY5jr7yXPmyTXbVnwKSysUsguIWsaPFJYU5FJhKmdpV0mf4ltN1MT5WEMnjWC4LbIzBi2LgxyuwhyBX/5jGPW0CU3bT2d4eBttxxRjMauPcOwNQqowk75' +
  'eTFDf7B5r2KikNiT0YZc5Sh7zR6m5h2taITUMwyO4n5Fz3G+TzTSJjrDPdwDeKnfA7JW7TZfoHcV/93uFZflb9KEQ9lSqWF9C377198voAUrbVItV/DJD+yT' +
  '5aSS9EhEtG0O2p0O++2NiQqRDr2c7CPyWeAdaozP8EVMJU9XETnRiCLec30W/09sxPON0H1Rzooj5I2MFy05MjqgRNL4ei452kkVeGr9kxxu2GlVb+YNz/P2' +
  'ceGNzetXr9ZWgC4X2ARbv1qu16+XV8iyUHjivHKh7Mb65vJW3ZWtLZYX6vC/hWVbmn12oeyd9fU7C0uu7HK9XL9eLy+aiv0QTxRdNjLevFDN9Y21xbU7tpr6' +
  '8kq5vrJYrl81TUqoLKqB3ZKaidk+EJZSXHdzHHxB3Dx4XHuC/60/sVpfnuDx8GSERqCwCbhTfvyDZI/fFshhdvKIlTPYXVoEoCc4U+iTnGDAqRj3saqpoy6L' +
  'ep8r+ODvEw6e1XVIgICtQ9uMFqgKiuJ+TN7RyV5/oD8W5187liX4cvka7Axv9YRJQXfRu2bxaOHuVmFwysX2GCmRnbrOc5ps+KfO/yw8IfE+5jK7kxLNWj8D' +
  'UpV2WuWEo6u0t2/MJ3bIn+GtiVas9bMNdD/lOkrV9J2TJoa6SaRWxmvWM8iwKsN3mNXOshSXoR1lCZ1vWD0O3WSddi70j6U+bqOTrHGQHToHWfos66KKUOJA' +
  'N7sD7aIaPNSe7qyuU0QHKPjB2vOjItuVXupyJq/tbf41TOEKSan5ITXfJGnBCfDD6pDSu5a4WQwgTOa9mlZBKkw8tRKuD14bRO+A8CK39jDr/8mAsW5ct901' +
  'rB7n3shvrhec62bMD407whajW1OdY46a7OYARUdjzBMfMSJfI+8Dpvq+v/qwClyl8uYh8CfElqbH2y3jPEc13/KcuIw3Hh1LP8QAW4ObYZwOyacIbbh16iIF' +
  '9pib1S2R8iT1vVzUCvAOFt5hj5j5fA8pZTV/Y6W2tnxnraG8QhZsXwzh9SvOdVUifMsuch8T2lbOWXI76baX0e/Ss90vNxDTtoJOV6v7Q0zqir8zHZSGZ3Oj' +
  'cvbnuZj/GC2Q6tSSnZBW3FckIIOsRGXanOclLTnTjTKAypLHRiGeRF2rH6suuuSlya+edR3P8UTQF0PtWp5Xjy61uFwKXAvqC8qVB10PEnqiV3kR51BEAPJK' +
  'a2g3NfYDaODhZJcwuJo/S3aBE0n2zxI5qd4KqzBVhM6wJzKUVv0TiTVkI0Gu6mAZ4jKmndzQKUmO0SLTjQcSqOMfUmPJMyvIWqIpPv65m/IaNzVjOi+D8sob' +
  'pVqtqj6FwpIXjZTZYZrlezzYhTsVCD/+8yST/aPZ6RQfBxGZEkLPks0IIR28q7scjeDMKazzelzOUbtjjuXom6pvryOXAi2KOTQkGqSODS0zVx8+9qEKSI02' +
  'qBq92WRv0Eb+qY24axnEAfYHHDmParNNZjlm7CAUeiUtXi9fX2BH9nxaoEvNTAsyfnoG9z/fodtDMJxsAFkKPLPZiXEJG5aLg/72e7oc+mgDZTBDXrBDfuPa' +
  '+vLGnZWgx/oug1lehUsLLgdutibOtudwT5u7JbROX+hxh1zlKhe60k1bd/+OdMFyk+PkVuJxcoGPre0steHXGROOV41E592eek+E7oXH6XOg4RzAoDzGtJth' +
  'IaOkyBwqTjB3KRZsHtelqTua+a8t76bmZwKEXiaOOSjAcozYQIF2nHRjBSrwHFiMM/GqkZYCgqB1GXoG7veFHR8lZ+lYB29Qa9GUoNzTi14/Vy90//gXTy5b' +
  'FM03KeMzl0wgWhaslowR1bSe9Gu6ITiTNPdAeUG+3rwa0cMD0CAE1D+zPzhJwT/Sf3/ocpn+28cfRR0hrevfcwItF5lROm78i2L7zUoe8KVTvsAPENXutF+k' +
  'rWJdc0uRfVnk8DQ9RZSGSe9Qs0cjOz3KfzERi/RiPlmWepPf/vHfJ/GmzSObezazWOYbGxq6UCuRt+iQITNCqZeyX5ac52iWBMV2hCFDM7lDXKsmG29tbfze' +
  'g0d7F/B/iJs0vsYATVRCm0b56zBOc3pVMwZGkKpHmrrT7jU7pr1MHwwYjDyji9HAPc/kGqE/HvfHZBefYNLP9qoU1gLjHaBDfb+VKgha1xq/Fu+oTDtcDuFQ' +
  '4ZLdoLKC9oYZ8Pw6yI2xgpzeZFxzzCtMJinTNzZbTQCDPerv9XfH6aBuE2yO8FeF8h0MuxUaLFRB/+pssVCyh5QCi0szYfLiYLpGdF1UeifdfQyg0hPmL87w' +
  'BQFt5713E5qdcrc007s/OtnvtscVZiknjaCJGdMqg+YZKiQoIm7aIrTOYGe2D2w3cOWzG2A7kffJ+Lg5TrbhkD1PgdmCt+PjNElfNOF6a3bxVFWTO03Kb4hI' +
  '8KOkkzbJYXC/2auyGwLIXMN0dGyOzNsMytx/wcs6P590EHBvnAis86VkVkdBje6ck/ORtL/GySEPGPqmJgg+Wo/yknkt8GnraztpKmIGbp4h6+SS8OEZJQO+' +
  'LYAbJosc1FyBTrcZMxNWjLYOZZQsedFCzB3a+uQwjio2pMHquMfhtdmF3sZu4hn5NBo0KgqkSWLYqFKJKwc+bs30i4mO9W3kACg7HbLfEwHCcsp+o+myh82c' +
  'DC7JYxtlhOE+uxLR1rk5N3erUoHe9vuwqRk5K6lUbsxzIe6rUhFJCwKxZZwzjS2gG7rYoOvSLsJ13kyKXfJtygTYzVGA3TffOemPGw4NQvf5SrbTWvrqumgF' +
  'iXNgwpYpRU89Vx4qjb3isra3mYiIro6I0FMjm9ajiufxEfBYCnES8J6FXgI+DyJuAtPbjvoJhI1nH6rWzf20kGmULp76hFYzhRcmXIWuj7ZFeGv/jvSoHu/R' +
  'wnl6VD9Xj+qqR/WGF9SUR/G0j3SzsxWeXCafSG5JsqW0LKaQvIOjV+EXcouVnbd1qz1E5Ysq6fn+XaYms07X+7Ts6jqYkkwg4b7H74J9AQrEBrHiWzcjDKXN' +
  '/Coj9EkTYj8SpOHHOjmthnD+jUmhwbD3X7hkopeNctsj2uLnz6c5n6H0VNuJyf78gc5G+p7NPqcz5Rp49PcRTV21gRNQSXJaKonMRFCfjtERhgif0hDus+qz' +
  'gKsM/zNjob91EoHQBz6r8dnvmyDS5GHzLJk+F8lpG6Q83r5JcRv2ShMuJNWe87+COwt7xWWlJAEhZlx5RaGb0mAjskYFd1dj0vYwyeMnbYf3KWWp5PD85L3o' +
  'rsCMYnA3e7sC+5XZB5+ofOq/RoDNCy0ciDeokLrAwmFEqYsTxvXbTAnDIon1PLnfP42ukeesF9wg7K0n1dpnSFP4UYX5XpZ8FKtP3kcHabvD7TfEp08q2mB+' +
  'mpQexukvT1s4hQ2yMUgUBzwiKaOMYrCdeU/JBQzTISozSBrE3dntWzayyAKEZFHmrLkHEnN5Mhr3u9IDPuFfmuwInzEdsOn0PrL5uDkC/l3tvEP1eI6/ftU2' +
  'IMR+sRaJJOVvMHZUKgyjRaWApMfoD5OicR7qH1KVznuYdXYlms12z2GP45xy3ErQdtWqACl6Vf/GLCzqN7x9rH4+gdePn3ip/jCeRZRGmLTHD29x+sBs7wS9' +
  'fZS2dmNOLbKkLC5x8keUkrD8+llMiMrJVEjg79JINX3RHiEiXbY3vN00crsHnnVgtS57ZwPJ1T1Ih2gtoIQOt1UJ7Oc30IRuSLB9s9Y1YQPume2o7P4rofb6' +
  'K4qObzVHx0DMzJvAyGSsUCsmID6rwHb2tbxEp9+NKmy+a2jKTbbCuSBkBuIni1yDktU43QyibmQlsTE0D+yPRUxIcupLihX9Rgy0OONsjQm0qja/Csn8MElD' +
  'A08tm/CS2kjCPklROfTuLOqTinsWDquc62fp2Si/Ap3DSqAuON2pJA+gn+TmOKLRFLJbeKKPmHeccJ7ip8XSrJafu1L61Iq1mktmWiGdaYWEphVQmlYuqXlN' +
  'YnM+cnNhYjMzuYkRnJDktKbSnKIqo2iLe1jK0KIpH2gl0cWJkkZ5U0Rpcf3awp2VGFGSN/8FiNJ5SdJR+zBKjC5IimzCuEuTk+XyUIi7QmDMkgPy8KEbmgjv' +
  'Kou4OkHrFbNbLiv72rtG11/hJNthHm9ldTvp4f4X0hnY3Kx+LMsoZmbbwwVqpdsOqiBuFmh4xZEptp8JTyuaKUYbyOaJlBxUI2u2Ds0KVtrm1X3JZUNds5mM' +
  'D20OyJ+4jK4N+cYTI1TYcmCQFKSS0G6BsA+Tu0BLJkvQ7AA73DozBpDLEzohclPQi2gbRv+JabDzK6TdVcgw8HBmU9poMJqHHK+cmDT3JiUv8u6HKDwmognm' +
  '4AFUD/OHVkq/9FXcfc41X6ds1ux1zmRv96h/MtuXz7vEgrZZ5buGAV/478fBnfNkxvW2acTxGVTlpTROzCtSqVy0s+2RyeBBGxLv4lzWBt/mvXuMy/GklDuw' +
  '3/7d/3S5QsbN0TNOY/c9ktr/l0tHB0QHxW4vgfIFB3c5NrqDav+UAcXgh9Bw+6xEfJl5GvAJE4emM1pLOr4L76KvWdibxn3lOoaUpu1adbHkZK2nS+ST35xz' +
  'UrSV4rmvBZ0skWkeiDK5w/O17phulMksGc5vMWvT/xZ0AGME6rUaTGnruUSw2WptzJc8Kmdt8oZIxQz4Onws23jFNORMf1+BcT7nUthlDeZlhqCcLjTDwgQM' +
  'quksM0/m+4JuM7v6BuxFwLQihn6kM7PYLJMIgExm2kIrHJkUkFUjSKQixmzwX/AJ7kuJvPX5uej8MeT4gW9arM6y7185s1PASbGqSj9pXLo0cTgR0C4eRznx' +
  'ciM7bJcB9n583B5V2XY2ekw/RkINtnut9MUTxWOxGRKtYcKblYGVPSXcR37noym5L3uUcQ8/i6CEGX+HMhn68ssxOoNKsdE77MMOEFtyxAWBK8wpwrWVoZbR' +
  'WMAGbBl8NjyhGRObjkowQU4aMbY2cN8oA+/04k30SOFy8Ms4qNCrWBXi2RG2dre5b2zK0kgHn0hF6i22YV+J78Quyn83850uyFBKIfQnlNMR/yGNBciFKXBy' +
  'wAgqPBOeIAYFc54q/nmAx3L78ApNzrWsJtQqsaFylTKqyJvLyzvOWcdpdX2NKu0hGAb+KzIDQ2pQ2Sl6feywr9c39ueGrWGCOVLhAOSWVrmoTc5m3iX5FZvN' +
  'Erjz2GsOy5tbJUv4y6gEwY/WN/cQ2oBoOvSD107Hcp8SlKRwBoX9ZyDlc7L38FWvedRsxV8N+6jrKyjFmDlgOXwETrAQFrw6mGdAoQLZq8+sKj/ZhW2S3CNc' +
  'Us0urloJXB0Vf5WJsf7UVPxrT+A3Oyu36Yjrp0Gq+laoA9A7WTnwcx9+5TiisAljV31f2y/+b/qvOMQ6QYAlANukOf7+iPeGzd6oyRR/ezMp7sEG2iydZyhm' +
  'l3T7+5im2tssYjyM7hnYdeSWNH35aT0ZZ3bcp0soWeevyRa6vTnDyhJgrv/VV7ReafWomly/Wru6cG1heVlPd85ZFQcGOWqPduGsNcKzGeHKgL3Esk931va2' +
  'iohfIB6/C6WGXQN/gNMX4WTUGscP58HwbDDuX3B1sJ9JcX3r4UKthNCxwI6NZl2j2Ldf0UrVXpAq4z9zgWh0MqpCFCnnHNPMR21+9v2/dsDiz332o5o/5yGY' +
  'iYLMI3Dy+RZN6R0cH1LSTInfYsbXk9w8ycWzczbdh8RbSePJj4vteQ7AJMdCLWHOAxcD8uun9UVlb+Bc+tsf/KVxLA1WOpfhkd0X43U0R5M7VV+XYyyvE217' +
  'cpr6NurEKJd6wz1dUE8voWedyVZreGnes+dI86qlglmYSuzoZGQlXMIcYCX0XtpQYEoygrgb9wQhKjtLJe0FGJlDNVYrO00U4WhPKI24dcqe5nYubtUTHM4v' +
  'C69DejH+iAAtHucJMOUklEueWIdSBoT9nSJa1PIxhbMbqCSbJ88LfZbZX5g4+wuTZ784ffqtvSEuyp5P/ptJyPOWeZqHvpJ/R8DXSaK7UMIMKdBNLXnogVAa' +
  'woAoidhEAyBj54vsS4P1wx8/eGacfugj+mlspARRQ6WMFhJRmS/r3sOWhK9MiFlJZYIWtUJUKsm8U2JJ5l1WLlE9n/8ftfrjxcr1J99tvbz26nfmqxgJIJ32' +
  'PFJ0r0t2pPP/4/Fa5f9oVv6wBlW8vFau12wdUKSUYdiyg3Jss9cr7E65vhDvUX51jgHMvHIcoNdQcU9GUMcRLC6++qPai8fNyuFa5Q6Naan2qpTfiZe6Mn+p' +
  'b91MlhsTps4tuxTV8XzATnS5e99tlb5bv/I78+6mxHdef0qZrajMQMFmcx/j+rje2M9eXfJ5Tj5NbAHfkDzH/kBvm00OFd1OChz7LBxKiYA5+BFzSyVGfOFH' +
  'XG3JZZ7wZsqdBXVE3JmM9YyHM0svvEWcWGfY12DO2PIt8VETw4Yuu3niY89/6CsJOQJUffoxWvl8RaAn5TsmFuaVX4WnIGWV6CQf9ZmCzqxeqMSa28i8TBgT' +
  'mdlDjsk6lmfrMqjbYYTWDN6s8UiZh+xAbGzFF+FkZlUP26toajScun2s3T/4Loh+y3zxmtcm34m6ktuIBjxOdtJ3TtrDtIXHLDdaL7g9B812a3c8jPtdoxSD' +
  'OjtDF3KVLTFRn++AkmrhXMItNc5CcixU3drqj5p0qaDfLjmXw84196s1SK7mh5+XrdOmObyrETsQMWSmqOw0NE0BOes2eyfNTviS1carsuvKsr9YQF6VX8ye' +
  'QSH4p5zIplnF/WQqY/lp1UxhOeFoDjYyCxYaD2zTe8H95Utf+yIMq/1nQLmPh/1TAggjq1FxyGlz6SOaQskdUJhs2Iq6jBslfYTSeBRAvMATXrJJn0XiPROD' +
  'FP1UJLJ0r18s0EcjoANHqZ/Sg9oY7TX3i4UBPCAfSFH8+yIaD560O63LyRqKhIzVYRW+Rlv6Kf/zIalDPzdYAb9h3ACKDsgLDEFfHs9xBDcpnr7oBnVrR8Uk' +
  'ZWwVZKxhcxskfXPikfUY77W7KSyFiJ8CKvu8ja5Mh31eoGFVQPQYwAGt7OVkpVbLmhkz8/N3/5NtszaXRGS/lKYFQUzZA69IMg4dvHLjSIrR/BITIp6+5tvp' +
  'vy6R4smwL78SMvIyuj3yiUmpkbMxJhjWA1eVc1Oi+XkTTW1aEYPXWQAhHnX/eo2wayOyvUao9VcWbB0gCp+DfhJOZ5VDrpgVOeh3B9AAW2Sz9FW9bvjI4n/+' +
  'Q7QeULSyrN7hSedystk/7VE+QAIc55pIu7lhahL3HonlS4oGfJ79Sd+bzVpVYrIr20ikjQm3Q3gzxLrO90Mr7bQx7txzO0IPRI78o+b/hAxrP8KwRfI9+z75' +
  'or2rnv7Gsyh6nSWlbBxWB4WWOMn4Ki6IfMes17sy7qfj0/7wWUJ0YsqdMQUnwLmu5N4Rk+MQZ8OGuV5NHuxsbu3MmBnHHC4+UBtN4HoRyfhVI45Z6TYgH7Sp' +
  'qefeUCc1qY6b+8IpGdUo3YS3XNAhJZVjYdTmlaMI4ZiLC1RXYOx06U0A9WtcnKUPLivZTJhMObkozwuxyI1PgViMUXT+MMQ7JkK/jRKSgTyeJWgDpSeuz8If' +
  'hwDIWLsGQe6TmAUPdXBMXxNYswVkhFNwkKkqwULuOyzkxHw+xOSpRtCVy1tenRNMK2/h7vcTAdDFEaDIJlMyIWuou36yJ0R13sxin2cw8s3jvqFWCIzZd8MX' +
  'wfxsxwKaxe8wTJ3I/Fk6vmdK32sOiqgbw+7YhTYpRAvxLjKluRWmZWGUZewbFojjMwevHEaz+AU7YGa1t2k0Vg2YNzbLJ6G7ri41TP+AaDoVEk/AhNhE9uIv' +
  'xZojlPhJrZF0L75Lk5uk0aqShQNSVJVkwnnK2fa7Pu45PC+lB89lSmwEUuZ7k4283bo5hwHXcLMAAaYoG14E2UyMAGLilYJI7dMKOuN2x5UFG/qigTizoNMq' +
  '0ogblIuUkudwDFGmdQQazdLEYX+/b0KG8F5HrCDK+jPuJ+v9cbLd2++/cMm27UQQTDS3IdzKGX2mErQHgx2lsNat1x0uXzmb0iTF5pxrvEDYZLSYfyQhGWee' +
  'RmwHSXQK17PVyVvHAK8VdWmNIB37xNDY0oRYWG8qAojWcHZwcghVmwC1BVYbWBKbvv3qncXNWoAfml21HLBts85DICmcL4ew8+j7sqOE9mArW5A+SZYDVufI' +
  'U1NMSd7H/fUTMbozO1mHQaEBXAHex1v4nlI/qb5MONVqC59706oNYCAQZVUODw8bQT73DM+cu6nL+o2XYia+4dMX8LvbZKffYRvosnUCXWOO0czVaiK9SDbT' +
  'McjXI3fs3ZSrNZ4+8xeY+BweAec98dxjcrFNQ5zvWMZ7dalYoAsacrJLykIg+x74t/P8MduOh0YeHvf7Y5BU/KFcCcDbA+KQCWw0UJkbm4tLm41JUO9AO8y+' +
  'u5YhENcEg/29vxNJsgd9W02yp1913B39KefY3bZ2aVU1k+7Ii0zE2vLacnYiFq+XV67h/888Dztpc9TvnX8ONNeA8qfE5rjUj07VwtWRdxLZH+6fdFEolVa6' +
  'HPrsKWEE2LU7Zk5OuDL9gXPXCOJCzQbkj5VphMwanBtaiIO2GkTdP6pdQsSbR6vKH4ndZR5Nznq8hd+hZFbhcF03a3kWFgNmYVPFq8PNy4V5EvJzfyTdfTj1' +
  'srLApiAwyQAezSk+5EqAOZuzoQLQbpbi38iQWAGPrVwLJl6nj8o2raPQk/2jihNeNkwqqmh6ijwoZvc9sccED2e99vlFbvd8PO4MErmHNE5w8givHocc9+qI' +
  'Ir17l9Dd/lF/KuD7ci0K+L6sAN+XF+J8TwbxfS5/mAGm+/FSZPqvq+QgvLlUfpDoCPeC5Jw35o+XvD5IcZNzYbbELd7W9PuzSP3ZZwgt2l53+sOgkXJSX5zA' +
  'v9EmneJkqo67lwUnAvAeh7aPEPCVpatL19ZDpnju1kMyhDE5NqJsBpEeWwnu04BAG6E8omdAchNXIxrQAlISWr0NARbkVTZZacFSrmgt7pBJAuUm0j2LNK/x' +
  '7Z1mMVDSEXq190TnTMxKPIho/jLIPyPCStukuMasM2kn476RfWSdAXC7snMH7qEQwjHbDTR2ZR42Ikl0QgFViG3U0BaToV3a7ngu92EbnSU8k1ssWXvhnFiq' +
  'jCUQM+9NN8vxEHC0aJUzw/AsXmzwcqptPNKccAmNAyRMhyE+ViAX+8UMRorLtJiqxo/+7ed/ak3KxgCCtgWxkwRRO2x0/om2IThzxzRbnTTJ3fQM1wymx79h' +
  'dF9Gg1KD6gMdP+v9wkXGzZBjE9THL9iSdACDZ9mdnFXovZxVR5yTFK8g6cfOqSUWVaRSb8Zy5HUfU067JzpJ3quSzmaUdLOTLm9evuIoXneMpygBdLoN9Iyy' +
  'elIQFuyPxx639cS4AA1L0QRxoQCYL/NNzvQ0KR+bPmNfRnI0fEJ/eUcKyspOP7aeUrHEUwHPWRTXR8NHhplU/Dx5r6FDux7L4OULmIH2gVdniuIhplzAOTXK' +
  'Q9gfHOoj3JLWHry6hGIUH4IdmnzYIrWGTsM65k7sQo0jTkYbFO81dBZWhjYjmAl4UIf7IbnBTrlXrkjCUOHO7UiDNui2pDgY3h9FqoFWEzPaEtn86x8USn7q' +
  'WLiihs9p3KPA/ehYXZZ+U+RVqx80/EQPevojdyMaeIox6wZlryo9tqdJbDHZG9LLDNZ3/CmzstabvU1Km5Go3XIhRGSPKurMpwdBmBg2hEzRPyLTM0IPCZAl' +
  'oevyrZI9ZRnXJndDWMANk6kAFoDFAy9dgEyDK2OgPCgfRMbLoR/h6t23koUwyEYQ7KCa7RBnAjoXFLdadAHiVk8yVl32YeMSPtiBHNGbORPTOP82UshVnAPy' +
  'ZnxSDHSVTbiyKAb8gKXD88IueD5KdD+TFlGf+Ng+s4i8AimUEGQqbSvjRPcF7anPlSfEBwEOT2m2c9GXXIBfg5OX6BijTl5RtmFes8KUPNxo2zzPO/H46ju1' +
  'cNn3B6OtvuoGHJFr3WrWF2qlsg0q4ZlZxSkrJ8K1rIYuTKa4zbVq23LORIft4Wjs52FVja64NvmSXvWugbLZk+WE795VG55jbJ2rZAGt9vpwTjxRMR9KZdrx' +
  'VdgGgQvPdEoWQaf7uUNZklj5Ty7nOpdq56cZhNo04oRK0E7norhCzz/+CBHH/4kOzs/hv85/ivedSCHnqlqScb+6NLNHZxalujmAtmFxeql3oBImj5rQarKJ' +
  't7D6OaufTr1WTR7uPLizfXfrnDmceC1N0kder9+hhGf4oNLBuNAKpUrETTdEiBh3TLwUiuhEs9ruNo/S+dHzoysvup3yNxY34M8E/uyNbn5j4Soq3Vbn509P' +
  'T6uni8C4Hc0v1Go1LA4vExzwev8FFqwlNYJ+gv/Br28sbkFN6J+ZkL4MS/CbhNVx6gH0uoM/v7GwuLi4VF9ehr/nuQK8WhOqfpmKnuGfK9foK8OJ4qOlFXxE' +
  'fH2zd3DcH+LDLpzkThq0wGnYuYePoIV5/Igbo0Etbpnb2syn5ITSe8do8SZTH61bCwkaJhEL2sF8YRVUXWUBYoz7hWsPC+MjbM7RpWjO7LAdl6PhAl6aztzA' +
  'u3ANbrNOG4oZ0HP17u10f41I4i6plika2ibuoDjVDZqVg7OHcClh0zaqCPgA8vbBseyO+0PYoXg9YZo1HEh6+PRAPi1Q+niQQLEsfgwXHOrJBK6dzuIf/xXq' +
  'IaA7CfcnQfOAeQwnK+rplul9JDfzabpfaVIhSWkxITdzu2ecQXOTMmewAqw2dRZLo6ne17RAh3tkXRM/zx8T0/Ju0hQYBBwCk9ufSR4CQafU0PAcDEB6Go1a' +
  '4MXyv85ojjr9fTMMXKZO/6jdS9j7bzUKQeAdqLTbbHcsnzHotOF2+t1C6XHtSZB+Xfdd6yCQS7brbVPSuOUeDl0Sk4pVE9HjyXm7oDgeJCEhQQIyeCmjiL6D' +
  'Ux//hiMRMunK4pvM36WuPR++Irp1RmS86UWUf7wVEiOe/UzEM7NQc7vAJdBCwg0AzNQY2N3RXJCQ4ksN1umLead2C0T0hJa7UnM7Qya7xJ/xc3wB62BAwjLo' +
  'sBIUQmlGzCSGH0/O3+Mt6PTOaIFnCjuTnlk2JrIc2QM80055CC2gY1DCBNwTgRg4nhJci9u4sHCfUZEfIVnBnx99hUe69LXvB429NnVD3Ieb2kzRLPvAxLxO' +
  '3QjZXpxjJ9BlYY0QtG5eJ1/ZKxv10+62DvfEufQQPj0VVYT/UK7nv/rjyf/vbjZzaVH8xXzSTYHTneF7uOLnv/WtS8m3knvtXjtZGwwcvvc/En35SFDTVP/h' +
  'BsjgtFpIMhfZkdDKjJJBf3AyGGHoBrZDNcKX7666zsNEQstUN1mrShQ6QvV9JAcIAcQ/+UUFT4/LDPSpzRTEIX0/JLEP7+UGyjYd9GVx3M8xMEfciSDrK/nt' +
  'PATZxr/bToYd4TAf7dwtFua7ZxXyXxlgySraPAtlVztaQdq9ErWSvXMoQv2I/2vHaS4iUkXoF0VoWgdNhYE/+D9ZD290KM4MO8Fuc6OTneYezCqQrW3e276f' +
  '/PdH2xu/l6yv7bglnndCJ6XRSfz1+ZAgvb/k9fsX1hGVLiTSUZ/XmyZUcH5e6aFQ4Qnr/w9mI/zCqj15H/9Q6C1t0R/wMweYZ25R2pNmDzNDqMRwESnd4TAZ' +
  'o7CpD1W6taHGIYKfBZUxbVjCAhMor+gAkQW/qeUSSWoEz111+KtEZTMVjo+2R+yLFjEvSyZlGZDH1vAEfGHyItlJ/GViGJn3E5x4fvqFVfX90vx+FwlCVmqg' +
  '7v/3k/bBM3Z/LD6D3elpVE880NR3sGilfzLWmsuTsRYb4OeF9IDEy3/OrNpv//iTQBOILWHf2ELfaje1B23U6ExlypzaVIG7mMjKbDdjybrZ8W7uljHommtf' +
  '23VDo4gfiBGZENSVvbm2G1SIcSS4JK7K5F//Ofn3Dz76iTEl7/eJzSBeBbbP7/rfq7cU0MCars94H0iiB98Vhuv/i49N/RSMybKyGANRU8el3vvfWlSDjfgv' +
  '3ldvAy9p3yvnvgAiL7pQaGne68MVPybvgNPjdEhR/xhCNWYdbYE6EGxvjLDqt85Ws+Cffk+/R7icQIl+mpB7wJd4WJS1/2+/X0jcJglXC/cLuS5FtsfK1tbV' +
  '9au4PUj76R+2mRwSiJyp7nqCQ8bHbvWr26U5mUxw9BEw/GyMIac1cbjWAR3BFQ4e+ak6Q75Ne78YLGdkmKyKooyStXrOHlEjnWcTvoOeXW4eePRo3tFFhhH4' +
  'qWJLfnmBa5Lvtz9jhsZa935llvldY3Bxl9kH/L2+z95LiuriMpcbds6zsL/nUirTfG71kCQqgpziAzcJrlBJfXDOayjJ3OwKGeWIzGtW0eZnkBjLTt7WCGY9' +
  'zAiyh0brHKYL2NvxZnPctCDV2Iih7vsZPOfpB/FXKiD4I3fUZfMjQbP92N4EuW7/ViQPEHVCDs2+PYRXdKIxM1xNlZOiR5fzC0s2UnZ8EHT8g/BOijs+0Irl' +
  'ZnjSbuELpdCH3EXajPqYGiX8ZHHZuZLX6+ilqPM4Perh4TOzV4x5QfCphUfHWRXfZ0bz8iNcETpX9PcvPJE8E2CFazCIubssKGeO60tri+vXtI/lCvlYztCq' +
  'OdY/ZjZLE4D3jfTiWFcl2Z2M+xWj8/nMlPm5ylFLdcKb74UiE2s0PzAUBBv5IrCUMQMbOqk5kJMb8wNDyB21e2XlGz515zpGxh/mljUt/5jolVxe4bH6F20f' +
  'M4eL+fOwqDfNIcH9QXBnG23v5JUIMwHnZKUts1pHZpNntsyMwWclp5qb9ehl0snGjuEbCwvXtzavTzhHdyecon1KpygvLXNMe1NNUnSGg+MT2xwzbQQ5S3O3' +
  'VIOedG8vOKeJCH0lmYmhJTcSDaoOnEFDLr6f2ivT7je5SHP30W+mXK72gDhmJ7O+hUbogOzYEeuB7B7B3SSF/cVDRscXqYSXYZC/nmaKL8ONx//YKy9w7PSR' +
  'N2acX1zzQgDkIixDPseU3e9xN3btULixvrm8VW/MjCWQu3x8dA1B/vm7k2EGQnFh3ByOBQ/buhSb+VzV/EQcUieyE2Zz3VUoO9nUVMPq6LQNfLQO+MNnzcFe' +
  '/5mDeDQuLVx4F8GNQOjWBY0c4k5t4jXTNVnmCqRIVFJwxhtjCvUMF+c9C7cl19KPTcLlH/H2yyQoKDnw8gD5JGPXLCfXazlCYdDvCTQuvwMzqnyVIn22Tl91' +
  'nY76m8TISsTjxHPWlivyB1rVxTqcf7buWx5BN04irzQR8jmxyWRIVPTFwnlYMWM+vf06bM7FOJtCKeu1+Z9Oy6ZP2OvRtRNaUCFsWnH12tSLt8o0+tVLT419' +
  'JdSsccYmp1XQRc1pmrgI/xHh/5J1Nj84y0cBCN3iY7Fv//7BX/3FuXZ00Sicfh3gUbnDXIqFkFFWVBMDGEMwsHF4LI9i+VtBjG6G/E/asFE91NTjOm1sha+c' +
  'VmrSN/+tbyW77aNegl4WI8qBMDoZPm8/R494Y2RrHmJ8RFOsbEWg9xV0hiR965gu2GpEDe5fx8GtPZX+kOIFlU7/MYRoyrX+GTkqfB5oHS/KbMFUyLQQn2Wn' +
  'ZtX9WT4P9zWNVkljsiKaZs1yXdcX8L4OyBsPBy6x4yo6hzyACoy+xX+z3UM19hYa8dd6LUPhimLXLycYRO5RvcyR+4TOwQd8n01Zp1m5q/PwVlPB4qLTm2VI' +
  '4q41WZlj5g7ywogHU9yd31rZp3sxlZ07feBToLzZYeBbQ8JE7jLAtrg++ertbq5HlEX2xjqneU1F4yJz3ZtIJa1MmISA24Yv994kZWrFTvhHlkP0nY1gAoH+' +
  'jdsHyYHzjglNpjlAnMERP4LlO9I+NtPlKe9Mq8AEmO+cY33Hh6+dyW/H3pBfMSux8BpIQl8Re7Fi2Iu/zES1on7kLvHaak1Wc+LObxGxinsmCdkKch4Faq1O' +
  's3eEJ2cuQCTppIdj6qWZNZi05JqvxZqcq4cj54xPFMfMmdw9N285svTdgqTtgfeluVvw48xhT02Ots+oeg3JzpsQS77/k+fE9ONrnxbsna/bzWjPlbLXXlJB' +
  'tLNVqRHrSNFnicmK/T5ZwojP2B/2T0c2DoKzngfESftPgkCZkETpobJ6MAs5rO1GLslz/M7n+JcfrxHEttrvxDe0VIiB+fp0LRp0nRO7kdG9si0S3USRxtOl' +
  'O/AdE52fycnQXm+Bt2056Z3ad8rbtpwcHLpvfG9bMYMq7SJbQr9Hk//hdJMHEibbV2CljX6ylQK33YX7YYRX0Vv31jYibrKhkE9v0NmL70HNr36eb175gXbu' +
  'ieYgF880T0HByuKfWNkctwW3jTfYVCumtZ5MWWB/l8xmSGI2Mavx/YIKfhzRf7P3sq8it6syaSIDLu7v6cy+z5MS6nPcuv3KHvyycw3kDgiHO3Gqfd9rg5Vg' +
  '7FO9U5NU50aygucsD53Yn96Hbrjvk2n+UyeMYqd//lliHvzKppV14baGmfoXGyzg5QxQvaPsyAeHF+qZkQKIFv1SQjBZzJZ73rUWyl9IMbGR9jDFfPFVEk5Y' +
  'JIG/BJIObhdLArMOyIQr7Uk4ugiwMid438CBhb2OAs+GqmuYtnK/PBlgnI8Vi3qncSlITUSuL3UUmsOFIJ5LlRsPAhxTWnnUWlUPLHK/6y8uGT5XiGGnyAxU' +
  'zHli7LCgSLv3HBPPVdzsQ7HbxtXqU1r2X8stpA7mP4rUBKuuHbNkk/LEfLwacbLB5kuTIwTD6D4rRdkAP/tkRpfS/8r/j+t3Z2tt79HOVnLn7tqbu3jF5/rr' +
  'RBxzBPi+B5xfJ9lgMI2AOv7CXV9C3T4yDkO4dcmDju7Xo/nDtAlEIB3N33iWnhnTtzjyfGyovlg2P6TP/4F+kwYAZUSs6//XC4K6ND5usixPN7furD26u7eL' +
  'cCxkbsYNeNzvP1ulEWPCyS76xTaH44L3SACovGeSVMN7dpx2BuYJNEDPhpROA46jKdlGlXe6mzaHB8fmGRTaPW4O0/VxzzzCxAz301MkbyMbPH3YHx6kuyf7' +
  'o4Nhez81jylZnK7usN0Z02f88wAG5FrCENOHGLRq3w9Om+bPDkqFe8cpRoTzk/7RdpcyE5lRtdJBf9QmKP3hCesaTVl5td7vnUSfPUyHiBKzmiz7z++1Ydj1' +
  'Wq2G9QsKrcRHmmrQ1y7t0sf8YDx8sXkyIAgo8wijhlrD5umdFD6rud9QPcGa4sNLJkb+zWFzcGx7uX/SefZogCohOynNs/7JWJCWbS/o0722mlz472i8jlI4' +
  'ULqem6YO5e4gMct+PWj33j5O045bT/RF2m12Ur1UOymwragpkGfIa64PoWsHTeyJXfPhfvNA93/NX4zuSWfcFpuNrX70fOvFoO+2Q3NgplB6RI01D56dDEwR' +
  'EihA7HdDO20Ou/hePun1x+3Ds50U+AU3T8Pn7YP0bRBIzDhIT271akieikCZtD4NZYQidogoGPK99kfVkLMSg2A4XdpzvG4eI3qSUXc/JxP0CczgIZwzwojg' +
  'R72Tjg0izdCExwzA5H15mzoO92K0sEIBet7QwY/Y1we9cHTUUTNq/S01Sg0hIijmfO4fytOCJJ/DuXhObF+t5MZTwI8Kmabvn3TDtnt+xhnbDd2P9uh+8z7i' +
  '+dzWRePTxH7Yq0kPG0fbB90eX5qQ11+H/Ld/4Ww+uBdebF+YO8yx+J8YX1SN3V3ygjyQRL7VJpi9chIMWSKK2y1rBsnB2dOrBfySH/PgghEwxeMd3oRvQrO+' +
  'JrhLQGLM4RWYFKOcO27CNhoC4ZdnkoGpcDDuVEZwCCvD/im+FXKtXyMdILUxwuPjfaTeKcrC0R1QRj3zWhmYCBDshCE/ugRRIFvE0iPU4NApk/QTMD2jIgzT' +
  '5Rlx1nwGOfQWA0o+breeWBwzibwRhvKDebNfPg+EH1HyO005zNJOH5UK8YwoxUI1nG7gVKs8oTS9DjSJqyqZOvM2gl2NyHY4N5OaPHx7DfnAfzCqqHclJE3h' +
  '4XxeSs7N17jZRwU4NKJdKsxA4FqPeSscHKK/88ukR7AvjsSOYD5Ti7iwtrn+4PdJTMdo10GBbuDh+OnJEG4va0UZNMfHWA/mJuRTmqATVA8EI5wz3mdOLf6U' +
  'FX5J4Y3aeu1O/TpGUSCvkXnOey8UQDsMAGi3AqdU2+oQX8DWT5ueBf5GGw+KY91mr30Il3hBvZK4NwbsoGRqPKJ5U/jKH4z6vcbBMZLC8c2T8WHlWpk0tj2U' +
  'fB7tbCPECowRGv5vuw/uw+yhZzbcg0WYX2NLsD3FRF5VaAZYG8YTxE5kzWKvMnFFBe8mLaBW0upx8VYwa+0XK4VeEiM8QnPAvRxG06XDknWAKqQ3b1GR0bP2' +
  '4G0QsQnsotTI+YzQBBBdw3530GlDiRHmHUK8qdwvD9MxEkP47GX7EMTKITNZVU6XCddc4c2tvUJJNi5QkDkfjptDLB/t3JUdwDQKwy0x7HK9098vPh6dPkFj' +
  '0Zgz4KFhbf4Pms+byDgPxhhUY809Ti/uTSL06gh7PKSwyiqtkhgRrfvLq+wCviqhBfdihGL7/u7e2l3E0L3/YG/7zneShztbd3bPTx1s4Es48fspUO9U1nsw' +
  'hB2M3jzYc8lek1YHmDWoN95MD5vAP7I12mCRPZUvH9KXqMCIgIgB1alIOR9GjCBhUVGQG+1cyqCpmQYtgZPLHb6Kd8pG3KRRWLL/81/YnBAP/7VxUr9AnTyK' +
  '43NrLQIKfqsPZBH2Tpr25rSC5DNSFv3G6n89ZxOcTOyTjlEBFtaaOFOKT9s47sOeswCbKeFwwj9VkD4OsFli9VDlNNA5brz0eu99nmRDnMNrJnS2wEDGPDO5' +
  'oR4CkcsH4SHcJ3imYNnGsI+6q0nRnR0cytoR7hy0xsIQcl5VzdfEyLpC5jFrw+B85py4clJfVvZ62QVun1Aoj/nRuESMx7tGufdLMrf8iA1E8Sly7nLfp+Xl' +
  'lx9rjEPjaUDc7CVcNekFgfTfS1ttmoDMw2LB8LKoOgSy5G7KUkEg/lPBZ82uiE4FiEqB0rTF0RdxbD5xLhdrNJfM2bB2kDXohkHjAN9/0korVlv/g1JhSziD' +
  'TXxIvE5i9loYfZYYH31Rc//MzW3E+6n5PL1P8iVCGvlc9/jIxDunhxUWQivjI+LbIk+rkuE9WbXQ0OI9NRhk64GHsYrocW5N/cH4AcUkX+b4sctQPAYaKKGl' +
  'YzUwWrsxythHJJQTY1aWGldNza8yam15cRvDUP/qfYkdmb6STjojBhe+/avpH3H06D/m+gPlY0IbK66rIVQxF/yYzWDZUWHsP7nIFbuxtrOHzDh7N3m2rB8b' +
  'I9jPbQzup//2yf/iTl6AP0e4WxTbEF9rJOjPjNegnxLjSMJ20QPmOjLAXFj4KWV7YJ1/4eWrgtGABNMdtIY2XXuI8N0GqoGKCjdaC3b245JYvvB77/O9/pgx' +
  'nKZ8PkxbJwdpsdgEgZwoTdNPSeLKPn72RABN4ZpsGyC0MoZn68Zx3TfgG43hnQNjpmarnIRMue1iKYKM4YOQseyNQHMFT3nwEtUHvouWmtlGTLmgZx7OKKt+' +
  'KxHs/iSHvBOHQPI/3gCU90MtdeyWfBUmJKDZc0CjCc22hK9HpEbSNpQmgrpqFIsPQl3PDzRJEMgJWXHbiSc4ma0UESqT2Osge/BP/yLSqKc/EnROY7mUFL+x' +
  'qkn0pSlY1fvS24IS2T92aKtAk8carxTkU7+Lf/OXYRetkVyi+yM0k/rqNnhDIrvwFwO4ewh/bjVtPgf8kY1d19/HMjd4+iUVo+6nbIhx6kV/k1AKYrXDb6FW' +
  '8Lbw817QtlzY6nyNkaBU8DQZiL9xKRnHoRMVAdKwxZHTyoIGiBkTzuklTRoR2QbnS2PUTTgOAuFEbU4Db0rUcqAI5i2m164g7Njf8SXlOmJgBNQdl4uX3yJl' +
  'htdxOt2IRFtiEeP4cJt/dZuDYrvlBAKJmjczymer3Xri+ZvkpzGKZC+izEY1Pwsjw/GPToaHzYN0sZSNC+cC/LgU+ksuKC84qtl3b+TkNjp6W/vBQy9X640g' +
  'KVGOo/xCLIfd6TEMrzIaQM9XgVIMm4MGpkA67PRPVxkIuUHQjfZh2um0B6P2KEhn1IajYMhPu1XKZt6ZkN1Hu/AL+oDu5jWbaEGOF7RF5E+1km3L90Nsw05g' +
  'P8Qg3ydRMvYlbBsfwkbmHETo3FwecEgm9mA8tPH7odshcaElwnItIqrI6iy5jLNZIk1wfnjl/MQAen6p2vMIWh74a0jBzEd4FiocVRV+qY/jFcSREccmx5ey' +
  'SjoQmA4kWbrimWakB0T2VKvx/AH5c1KIQcrTKE2f5ML5ajHasyH0MUUH5SjHlN2oQK6VKbqAM1sknKBCSFsr6R/SVHkoa572cRBLhPoCiaSgcwBZbZV0ZgZM' +
  'xuB5pw+Q/8EuXLnSwFrH7R5OwatJvvCi6kRax4K+w5FHi4uXQxD2Pee7LwR+8RZh6hm2nOHAkJSbEFjpXsTt1HTcYMrFORg56lGe5uKQ4vv9ztgu/BcGFCez' +
  '/koVN9OVbRmVwGGM4Pyfeecvvtt81g69pWiH3WYkKyK24muuPBQDEZjhVuxZxJUiTbnZaQHeszvnlFfe/byIbKyscz/DHscNdPTCmfEuKBezkLPbp44XOmhN' +
  'RflGnt8h8xu+IZuEeLbspcOuxOX5NtmNJlDV/tG3XboNbAOZoeCYcuYCZw601fquee9QDhjzzs/C6ZLPQSH8RwyNnAZZDvugOtZZGvw0ntZf7x0S4+0n8IgM' +
  'Ew5kLf9Dz1fVn7TLN2XaStN7iS6WR32gbtgef4Mky6vQyXB6zShVNDIMd9G+yk2gUZWk/n2SRJVk1cRzRlfcQyNjNdG2ctJpDh86qSup6I/2sx/tRz5iNbtJ' +
  'gRvv5FvA9Ezv5YwN+r2ccWjTetkf4AeT+rjdwx4C89vacLlcTV/wZTN8qVDjLfnA6ss4K5xtxwgMDigtOE94gIJHfiIoHEPxOWmfvDP9vBE5myybZY3sKENq' +
  'tcfLV152JqlS/roYaWOMz8+VNvqfrDLy84sRsafkKUHKBIOqTncYGq4D2e2O8anw2DEH1xl4YThejLE6M0kUe9pXwfpr0ERyr6rcI/UA+jFaG4N87jQYVGEM' +
  'BrSfB7zGgJq9QBTmng/YsS/DxEr78lppAkBkQH1CKZQtMZDJfSf9rgT95r5Q0RvkEvUyPhSjXjvoAEHfRrYfk+tZwyG1gVaWYSYulzuD63uvOT6ugqTWH3KD' +
  '88niSg3/r1SmvH7h+2+Y91ByRcqNFqIFV6RYvWaRPOyEYmD4MDOdQryPS1WQVTC11bi4ACdaUvWuIpshRbrTi4wWsmUaxu1nhilDbSwsY2AidiX41No6sGzZ' +
  'jDUrt6DrJWp0U+BgmzkJGzNoO1I8i0hBWEY6BlRn83S+hFn/QkLVND8azDgb56XPQje3Soy0/NSC4f5f9PR9atnSC6jdnFlSf2fJh+vooA88S9vvqHlGVZkf' +
  '3ujQRRhByXuos1YjVM+5H+qBzmmk6JWEW2R933T5kLVPPEKvHdNKJVrmu+5RMeYDY8m/tyeQmdG/L3YVcHDZhyoNx585FIlz3wSRPewNLqtODKbDbc4pe93z' +
  '73O7Xcr2T3E/FIeM7IQ/ib18/ESXctilyn/QaQ0dUql/ZkI1Idbu1IT0C9WERfirnLQ97wFxjkxZxdkmdqfGtsqP38XLhR/V5dGfukcL8uiH+KiIyR/rRL+q' +
  'BR+D6oLKRqPpuTZ4kdQaXt76EH6yvnStXF9ZLNevLZWr9eVSY1JOe1YaLqyYkG2lcWO1lklfmSziACXwla5ZwbVjMi36OZ65iRntfcXlRPXkitX72ahjOGO9' +
  'TIqlGVq7iLKRWqNgCB/H2XMnkKaDDOKvrdBbiMTQo4LPg5BkW/cPwy65VAUGTNKpGifQLUUHhHKpJxeV0JFMfaowf1HDQTxs0dw5vzRlPr+g1ZqUbJzHVaK4' +
  'Qo8M40UcI2/OxXiyBTEcymQLoumTJkyqn74ThrHikuszXOInnXGgmRzluhOvdTrFwmOXh9YNde6JTS85si7Q++yYs59VZjJ9djQdWIh//+DPf2Vz8OViGNnf' +
  '/2j9azxkcFE14YK/L6yHzQXoXHHE+PgPgr6vvZoy2VpLExgsGP9DIKh5iF9KsSjO9T67alA2SMw1wde/0B4X4u9NGe1/++NfJ5MKsecVQ2XnpNOyMYwZkA+a' +
  '3F+ajYeToBACwy0/fZWl3KsJkIjENX7f84CSAyoeNaxMSjk6o6Zv6sEQyBTu0se1MoZKYY7PGv2zwP8s17ybfRyw2r4PX89ocSesFNy1f/4hzRq3/VhJK/Tn' +
  'sAmUrQsVf0tKGCPBE9Jp/vz/Keg2eiBq1pfcDgnlibGdt4m7p9klhcYtwzT8+Q9DoAR2JAtTaSUMZSGfS//Yz+mvv28BAR1x/5K+/BOFzuAl9GCTx+ceDNHl' +
  'gj8C3dnA+4n6HelR4pOBzwXecga3AbKWc5wQXKhA445NMkE6aYZUF0rB62LJ2Rgi296+Of/2f2WcM6/ngT3lbz2OOf6FQffMkkZxa/NPrzjCvebR1S5nhtjj' +
  'YTJ/X+yi/tTIGV/oXfq357+QySmTo3M/NbD+X7LdzXdddd7M74u7Hm/d3PhjVn594F0NTJo+5rvoF4aXwPj4eXKME79iDWqS47WJ7M5mJky0yP799wlgPsM6' +
  'RMJKzyUhZb8nM1lXDGKu7WQmVUEgM0nt5Nluqp8qNk1MOibCERE67pwLbYxBYc+IM1W7FgOayhRbnu43keHyyXeNk82u1qtXAzcKRizKS37w7x+85+f/6FrJ' +
  'Q+8KL7nk/lCnNoAPKBgSr4Jge2KaBNMwXKgY+oUeGDiS6jL7e/gtU0U2f0JS9F8jaVV5SUrUETbO6e6MxulgBL1xH9IT9IGE9QZqO//d3vxRGX0n4PtSWAFm' +
  'xemdjCh/Sz5wVIh+D5fJn8hlQp9XMVEGdPIKPzNJXEW2ipAOvF/096KaxQ++kRiFCAN+fSGiTtDzwowSUJYAiCCUfdG4NInUeXSJ79+/sYgvHnq/1/tMVhMv' +
  'bm6A/ZaerKMObOip50dGjDAHn3dpZUSSglLSj/zEtPAzEnfDEEpAj0IIZJcBjDwbvBZpfSr8xqc19Cir2QwoKUXWZ0PBBgQWagKFC5HwfAQxxG2VU+peu+d4' +
  'Z+7LZEpnS3kEjXaypDcRL5kuZsIzp6dQrdVgxmxyoH0BOv6NBz34mWGnv8zf7tIIDhx3ua3K3yufaiyxgocGnjdIBdnNJuUOY1qV8i5AV4I9lRomXMzzR3yI' +
  'Wt0z9kgMc54NvBh5pw1mT+rHWJzcqjEpiVaSsGIkVHl8bs9HmDIjKXIOniwmSUmn98DwCOpthYzeWScmmxYNwbhGJOehXX2UfBOrbbX5ngcK40qCfPG8eXBG' +
  'ZR/y3wlPCVGinRQmq2We+J3AnFtB8s6BX+JcGTfVQoiLpnrSiLte3fEQOmI6Eh/DQylKjB5jCqNDzcD3b1LspS+Ziwa4/4z/RaAfmlRieh0lQPXIyT5GbFc4' +
  'aNbEww6rFGOLG+iNQiNberrPq9LNKqnilXYQNeP0vYr0S4ZinSnJZL1WXUp21+5sJY92t3aShzsP7mzf3UrWHzzY293bWXuYzMhoUzbTOwJtlQxPOunIgaVp' +
  'X5gPKS3In1hB0UPxi/Pb83HVjnFeZ1nhJ1ar8YkValexU4i3oRPG/+s/J+RruMO6VPg5gp05dj9tKnt8xUlD8BuLHOflU00mK5JCR/v3gtG/78jJKB2bFK+e' +
  'rsmDwTMC9a91LBhBU0ENhEZp73gO2fvcUSbut0Hzn3u4tXNve3d3+8H9p5tb97e3NudYQv+CMdMiGVuCpaIwT2Iv/szonT4KFzuPSEpC2Ey02mG6jQH5nFSm' +
  'eIKeeSfI6O40T70kscT8WoOuKUIH74QU8eKvRDqfUtYNyUST4qFtoafKIceKjObxqjsR2AvhZXrNQc3SECha7aMyoEA3kdaNMrQjFcdrqqjdf5Cg4L9Vm5Ia' +
  'QcDg92F7OBoT924JGTxuOMvpD0wenQBwkfeC3fyfyR4RLEpRFdNBJNjOqtkdv7CV/ZhO2C8ya0YQFOYUlOUMlP1jVEqygWAGqML26dxbVAblARK+z/iJ73s5' +
  'jy+wFRkbUqBy2mmnRRpCIqyPC2ZVCrLfnpTlhV2ezJvT9uiYzH/l5PGTJ/DwiXGSPR32x2nEO3bQbA/RP5Zb9/MQu811QAAHWBaTi6MPD/+oIxwIVW2cRxM/' +
  'gg3a6MOtctocwi35mAAoniSSzJbbTOaIkeOqkZmb42zRaWsVRkEeL4ypV3Leqabadu+wn612v98fA3/WHMigsX7+C2qfX5Sh4iFRmKCsZvkyu++8HRbbgopw' +
  '//aPPynl6Pw/kZCmLyz9vORPM2vngfSQ0Q7VHGb9V4W0vMqGuXn0oD4LPUBwDCEIdSYITkVBLA0WcAQBI17piSMJGlTcKVp5gB5dlUxbGi7VRxu3FqN/thcT' +
  '/Pg4FPLKTCD+WAOw/oD0ilKPhSKyly3ZYwzxwd4et1vp3T4a64oq3hYxLpHlKr5kRCy0NBhzlg2M/jNjNpTBePiy4cXoPNST4o4wHJ+Zu9hZbbAAMt3f7Sl1' +
  'i+VUcKZ20maHMklggL17akmnlyakJWWqRFqrCHOSPDzZB0pw7DlOO2DVXzNapg/DT9kutjMYyc7hXO/XIMFBNgATih8P+6eUNn0LZ9dmsX7Kfu9P5Zw7pFa5' +
  'a1qUnPMc3OJysvvo4cMHO3vJ3vbG723t7SZw/bbfOUkZlROnpjVjtnGkley+s9eGzoHcQ7CeiDMWynS7JwOEXWOhjiiUyUgub5LjZq8FBGkeYQmzCVkpYSqy' +
  'WAjKMoIdsP5g7ylyvPfX7m15TFpJpRkQSyi3UOEWVGKQ0bGvheACyId4QqZ8/xZ30LgnDxHipZH5Gj511dxOivYHUmyS734XJTtXZlWyRdsnrCnztbDK+c0b' +
  'OHcmKPsAXQvxGyRI8w/Xdve2nv7Rdx482nk6366is3kRXnofDZrDMd2mT5woxf1xMhOVqQ5ORsfFwo1mggLTzbnj8XgwWp2fR+yaea1F5K+Fiatzrta5ZNwc' +
  'HqXjm3Owm5u9Z2HI00ptbfnOGseHtdKD/pAQiQj3LON1kpuTMaiTsz1KxIRstUxWWTNU0bPcmG/e0ulyBL4FJ7bkTQOn8Ibqpk4HTvg5pmDu1u/GvtYdGx37' +
  'Yj51i/1Ekm/29keDxr/+M/+bSOy8uU8/VT5fnKnTQ6n4kck093mYYzRmM8lVmuzKUbV5PF9dSvRhnC5J65Pb76aRskSwboseCk+N07qpj4Gyps3WhM8jvr7w' +
  '+ZhImklrMkH55cpihZX9/ouJxUmeIAKISrI96hw/CLQvmmSK+kU/AgqrWqZLguPLYvpX9OfAIG4S15x5PAhWi1TW0NlevFIqB5SQ2xMKrfMKyTMDdq+opvGN' +
  'Y0Bl/Y08i3xDPJe8LnHSmNCYmrWU2qR9RqqRsCj6OjezjHaH/orD9ULM/Wyg3jQFGK0PX7mc+YlnedX8UTbzumonOJrwKTJ/EzPETJkzppVe/sjZzoavLA++' +
  'Ea484xyBL1WCu5AJ8Qvk7khJ05e7+1QuNL9ngzM5beItZb35J6cZ4W7ZtCL4QSZTFQMIfch09lM/N4NzgyjlJpf7QKBrjP0oo3OQBlbFECbEJwrolrdH/Gwb' +
  'M2yMiwY8DpoDEIOgxl5qT1A4QD/1FQOpKeKIlHMqaQyJokDUB7Xg04AwVcf9R4OB1k1JXs9Wqk1UcSaY+4qN0D1QQcv2jF3NVEjwvqVGNLJAXzM0yMiJMedl' +
  '+r3r3X1Tr1n/VpaBykQGKBWuB1JMTuMoMGrMkrzP5smemTB/bs9dSJUnJOUbW9ps1JAyIU9537BCkg+9p2ZgEjAiCsDKBU2ix56x4hyz4cMHZByixQT2rqMC' +
  'rAZQuYKy50s0jjYFUCHf6891llU+mTUujquikydh6KDTB3mzIABefxmD5vrg7/mI/xnr6NkeaqKKsTrhO7KyUHd0hFLN2ORtQGcDif+nRRgV3atSGHhYbFab' +
  'LtKwuG9/oXxmBKWpa4NdoPiAbiQwoN3Dc9etHg77XYldRf55oo8/u/UjsCg701MlgjlTSXstmjT6wTj+7E/fbb4QRI9ry99oeKKUcqbxKiSXmevXy/XaQnlh' +
  'qV6u1q+VqPJIWMBSSdrxaw5xSybXv5RX/eKE2qPuO9ehxYzP+4KiDVsLW9fu+GAlg2FaIbgSX9JUXjGwjWWP5WX3Us2tLGRJkXJtWbJeOUVZ/ptu+fkw/M2H' +
  'qFsTCk8zo30//U6Y04DqI1S4QqW8W13cINtQDpqdVPQIhf1eZX2T+Mfj/gmq8xYqrfZRG1lK6MXJOPUetQjbWBWBsR4jyOIxde9VFjwlG71AdvksrZLpiQUo' +
  'eGSJ/WC+EGfCXLIUeK5lzmeDfdMOhv1OZ68/IF2J+f0WeXfFPTi/KjpsxuaumxAJwWfTlL7Uc/rx07IVbAZPRYKBHlxQJhT2J2QTVAQrHgc9we3e4GScJ7SZ' +
  'PD+X8bNsTK+TQMOO5ybwnColoR/NmRKSDghyFP+rxCMaRUQ2mpYKN8iZKXhrOZMhMgb3LSP0R3juKVmXJ2UcEuxlvG8xK7JRrhq99QfkGku52MJL/pcmLPDz' +
  'RnKbeZebGw82tyJZ474wHkacTMeBohIz8a153IIH3IOKYQ9fk6ktetpkXtY7QDcfDTt+WLmooIEQPtq5y0lmHjaHze6oaEHbGd7CKHKP0rHh8RVmHzHKGRDa' +
  'KBPvCwClcnKNQ3xnB8JO6vVqsnbnzvbd7bW9rWQ+2dm6s7Wzs3Y32Xjw6OGD+7vJRaIxOTp17fCw3WnDNbDRPxnAFAWzZZIGcCQ+FaGYSJW+oeRBxXbaaWvd' +
  'HFdMpVORhxX+ehTqjeT1XcbjgI/C8i4EM8NbKzePmzoJoHqOLJmm++QL4pXW3iGuNMV6jZvdQaj3dh+azEW4B7hoyX3i85ETPwo5yybwk/s+o9oejSSWSw2t' +
  'Iq0ZTFLbRVOcYi3cIKrV6ho0fWbelxD4pFPECHx4xeW8uJnmcyBjSEHQyMlNscKepszr4VGnv9/srKkPKCwG+Ep00Qh6rb5GkkhIhxz5GNyY+jtkY2aJsmTw' +
  'O/Lnw2BU8l0Oe4d12V8lE89JNmy19Q/bR7s9ylziC3CSQcyspBycQilrJrZXT/N0Z4MEWFOp8x8x9woWETM/H6wI75DxWEx0hOfgrLIYMEWmj3B9dAdNNEka' +
  'NuFzdq3I8kjqEOcCRsTAIOS40g6DovRvtc2/izK62zITq8Hx4Nfe/APZFWAWNJRT+HYbfSqUlETzBg+JcYB/Q1y2wlqnkxh0l1BowvIKvnEqdhmClhETjq5D' +
  'ppIBJgMSPCOEGWs4dracWBORjMtZQ82aFspmsrNPGKvGBr4pLxOeaPQz0VPuhxte5lclB57mSZZsZDJJjxAgh8tX+UWJ0pUcSA8UoI+UMi9Lfq2H7RfYb1EW' +
  'UUmtYxWfCfl2U5lZvEr3MLqAHV3Z3Rq1rTDPtkfoo4zyjjhFZzqD8wyru9d/NEoV7eaJ8belNG2h4kYgvKtPM69NTQ6sKCjhff44fPvEnwrW07fWxmq+7CN3' +
  'E9kEWZi/0mwLS5oNeNWYNEXw31s3XcUl72pw4ZMS6HPT9tYBFgTnrmhKkNU5eqBU7+70hxO0b1dziHQQ0iGCO/4MI3QWlpfL5n+YMV4EeiqLgSyvgy4agdJ7' +
  'weR1ALJKc3gmesBv40BtlnJfnONhkQwTBNWYOQ9CeIxo5u8LTA9jT5JjHcxzIeUjP/Nx+NbsvnbLOwCqci/+lN0uR2kr58ojSsO6StU9dALDj9bP+JVOOQuE' +
  'MnYjKj6K2qqmL4DBA75TdyfxyKAL0FVviGReCW5Gzt5IqBbWdN7HUKfx2Wp1xYDVmnVGLdg+CE+YtYTe3DKrGgkNyOwP8jOvtPoncAplb6xx19z6TkKgVdt+' +
  'wUUyrSxdXbq23sC08SiP3milHW8jeevHKhUooRUrN44XI/3346dWQ6iLgCxL1ceLZovCb3vC/RAnCXD17XrO6DbzMs0WtFeRaarX1q9fq5uHVMUqU4qLLfLo' +
  'hPLs5i7zQXt4YJf5UY+draat84RlXrt6Z3Gz5pbZpyZBkB6QwQZ5+3F01SpwKMHyZXeFR2HiG8OM+eveGpe8LUIpKN1VBteVMB1q87zm1lm+Xq4v1soLSyux' +
  'rbO4fm3hzgVpgbsKwm1y1D40wKt7NB62ngqnhQIHyzEXog1ztzZlEVaT6UujVtxHpUY1GvzPjiLEgVlBvfhSDAvGwVjTTmORR3Cs7R40901JcK3nbvFBCVGo' +
  'J2+YDCWxTMvRkHNjs2QJTHa9BrKl3kzzdi99C5HU1I3zmjvKYzxqFnN9VsKTdPcrC/A6R3zNl14z2wznU7bZ/TQF2SfYZEOzyQgmKLKD0Xsc1nr6EU8eHB6G' +
  'ZETLoJjWt7LfHPoA8Gri3rizfH2rtt5guxJjZ8gaIgvfMJHStdo3cKR6207gH2kQZORaHZIuPrCahNeo3W0bRniAXeJP2mzbUhkx4yK62mLWkDGbwC4G11+S' +
  'yv5f/u3n3zOafvLBPqFDVLGgF2wMMGJgrpkD6awnSwryxiTxnn3rtErOH6HjvCwM9nRtQdRYYqIOUnZmFv4SgxSc4mQmNUgLI4eHkWkVtQwp1CM2lKxhJIxW' +
  'VITOaE+2W3HgxXZrr/8s7Vm2WfPBmKyIX/vuwKHTlmuOzRG2yZj9IQIdFTNDbGCl0WxSmURZDMPCHZAtl7YiHkATxJGJsorCbpgks9hRPwl8tLIfyfrezH81' +
  'sU0u85jbeKLsRkmuZrxxAUuMAyR3C4zyvvs1sxFgoZrsrn17azN5uPade1v395J7W3tvPdjcTbzsWDP65rsk0el4t/k8bTEyfrHHYSkSniB64E5nlmxciHPf' +
  'espAAKOnMXnQ5uiyGjSo+jFFXbG5pREPeuUXr4KQAdfrkU5P40wXghdwBg20DyrUPcEpIDMvFvGpS0F7nlI5pnommlznEBg5BEnxO6WnVgmZrT0Wch4hXOwj' +
  '7alxpWHpFNqdQtQ9HXRuemJQfroeiLDuVMgKYWLECl7fA7iQO819kCwl0WkEm4S5hPuEFXJjnkvfIMMmZZXlUc6ZqhHgqsd2z8SsyKDLD+YoSqWCld6cy2lo' +
  'LiEtgv8+2LtSXMoTTMJxvwNH+ebcFk1w3iAY8GTOT5Ni/Nf0tpkhPt7LzKb3qLc9+UgxdZqAtVcNp6rgEoy3WXGNJ6iNh3BtPB62gdNOiwU7nYUSUra2b3SX' +
  'scWTxE09xJnUcU22wCbJcXMwbh+ggxvJlazwCbxPaUIuF845uedLMJ7UF6vJ29t7b23urL2NsBPD58iqt1tp0kr34cJ93m4mb67tli5kNkXS83Z7fNwaNk81' +
  '2YHRnMpj9n2vdEdHE50jQy7isTMPlZN9WBv444nlEjB/b3uUVmG6i499U1RoeipHQp6DVSTNnReOGVbyxKEbM/mL2K/0DWuAWjq+yUDG4crXMoyEH75/E+uw' +
  'xsFjAgUFOcP0MZo+CF47e6IExlW42tk+1RyzEHuzmLtnIzgYWz3xpHBgEbnwnWZ3JCP61Aax/tLEwghWZQzUE6NhAtNv721/Rl0X8Z1pS82s3ol0pM41fcGn' +
  '6HCW8xk27xvtLCqQqyQLC8QgQP7N2OfUHkLi525VKsnGcb8P8kWlcmOe3xrBxtnRAsu8b9vJrqTQYRRr4I6wVUwsaMwrdId2UePeNekDLtutoJx8FPRgbr1s' +
  '3WICWsAqc0sKxXaqsemdrgKdacNeLFPG5EGxR76qLxMOfu5JjUAh4B5cZYOjAKwj/4t53/0h8y0ZBrtd5o8mZMJSyTAtGyO9Nz027IwWYc0Wkfp9FsaYENEY' +
  '3KWcMMZJx0KKzRGi2DffOemPG8jj+VvtSnav5bIbdIdiG1yGKGYGKM1ZdOweteJa5Bh46HgT8ZL0x80DUs5Enca8ct28YvGzPTG67sJyTuZ+lNg075lKAkIe' +
  '3pkLdbbe2vSwVsYK6yJRK3yoWufQzre9M7RBaGRxuLM8wkapqAlmtlPlrTB6jH/z+7S1DRLliyeheEFTI14QZWDITsnTit/5mCZ8YKV8hNnDt9qrCnfaunFx' +
  'nbgNoV1k3bfCAZpdR2+xGO2r3GKy64w4RL0F0ob/OipmujUlpgehKHyLC51AqKpha8gPJhJCnFcuyLlKHCg8D0UJ+gexZHnU9jRxeRZWZay0bi4DVWH/WXN0' +
  'zO7M4ate8whjYGKvhn12McRpkhXxp+k7/ZNAguE+kgTzEPi8fg/2O8tj4imVVZTN3fqWdXeyY1OSEjZUq/+++b+CyhccHWq7x4zF5F6vc7HkISzB9uZrdS6t' +
  'HlWT61drVxeuLSwvT+vfyag1jk/3wfBsMO5fdLo5e2Cy1mqRPvt1BiRVNbmqgpeg+Twdoz25diDJMpVsnsy/7pyz8CwnHc7huNnucE8t5c2noxbwIPbSz5d1' +
  'r/nCFFrr2nzsOYJFnvzAjPAsFyNWydjZ8BeQ2zvov1RcEHwFL8tWpmeMKJ55nM0GcLLfbY9NoZ0URPwgS7G9CSbcLjnR0WZFbk5nF7LfdrPuXdPmzI/2zlwF' +
  'SuotO5d9noGKLRW4/yJnsUWh48Uue/dx3YHI0W3I41y6b7QPjiehtHLxj/ykXeZkKy4WumR52HuGTf3CoBm9a0DhPsjgu7iYBlmH3GrlrIrySUH761rao/vN' +
  '+0VeDKJjsm6c1yunZuqpyYkgH2Sr/0rD1h/C9ZWSV3G1Wi3MFH5BR8GcDIVFXTb7umz6Hg1Od4OeHIARCzuPaqomKyWg9l56an6j7HcCLN1hu4doOLcT7+2q' +
  '5/w8mVIlFRllSUWRz6b1yKlXV3Q+Xci0CmOsek6UudVLyDonFA/ySx8UxASrXy7khpd7qzx7oMsM+zji17NLpCoRKq3RTqNkHO+A2POZDTpL1eTttbt3t/aS' +
  't7Z39x7sfCc5b5LYt9qY5O1sr7mPYzQ0VieB1aKXlI4LWcf8cppomIzgi4Nj5lpc864iXpeIMKhbD2RC/Sp7hcYbHDf35RqNTAW8NIHizX0aWsX1r0obgbQ7' +
  'nJS9WGB1AxChMX5+U89lKaxIsJ5nrMeWdlceBrSYy5PcujJr4EJeuOwUG3gmwxNakpZmjmxHLDcm3BPi2A8NN5idIYxHNT+eynknzGIzePfQi8SJOZpOVlgT' +
  'FjZ1JOpayoDjgU/p602hp7+S5YmHTfgxEXhGYdQ6eIg6ZhRaBAKJ7A4WYrgoCYmAPrWPekWQlVurCRXDZPSYO4R/MBRAyaYYhM/DyPT96thEF7kA9Wb4sOTU' +
  'qccgRihNEVVqego/sqHpSGnhharytgsu9l5k4oo1fBm3vt9skZhQ8GQUfrp/5DyWsiRceUM93Lq/uX3/TRfLo3LPQH80pkBzANfic+QOpjV9Lq/QtYcPdx58' +
  'e2sz7IIVTsN+DNM/IN3Q9H4YUS3TDZrmrKqkGD+kO1v/bWtjb2sz+SZGED66v7nFufXMcz+9XRC3wVJflABYL7vbVgK1Lq1+Qj2YASO0uAQS1svMVQSd2iUn' +
  'jPx6RvReRNxIZckfJXvDF9ubOa76DkotrHgMX7Wi3fNnpMcgsDQmNNnfx9/52Squ+XkVG5OcVuvWwRBT4a4uWoQE47zqgxusBNlIFjmE3MwcOxRg91bd7GSW' +
  'xQyhpF3i9FElInFlSqoVGMFSvbysM6gogAf2buTHkxOs4A+ZPJN3ssaYCBlwhTx/y8TLW5kMxAUzthckfYh2yZQw/HCalK4l3B3wiw+sm79Z+mp9TjH75jUa' +
  '40TX4KifKOtH+YRe4YwqN0ZdYJluWdsFdJQexLoWm5QJdES87zkvJ58jQeBwva1Xa8tuCnMqqlAVV+hjkUFoL3ZVFvdIvAwiWQgEcYAlIVda9sbHzZs1a5yb' +
  'NRBvQ+YN7rJnYSx3oHLKEfZAZ9KKMrQoTURfzCxOLFeTza2HD3a3987pAoasuGTjCDwaTK6V2Rwa1Af5tihdimn4tFJAkHOMWrpBpF9kOZjYxdmz17yOkbo4' +
  '2WeslOOadT7bZsSUfm77JuueMqXCS/Xi1lDtSWUn+zw5RvS+FKlRP/IVyPJGlMc9EXGn7Eng2U8GML5UvqaFG3YJjq/kq4G9+lkF7D3KGBZNV6faFXM24tdv' +
  'VoS1zrcq8kYoXMD6eNhfD1PD6RPKFWaKyOi5OhCihy/eRGdEvxCSA/JRdFpS6KdC4bEFycPfDiLQecFjkRq5s5NhJ6cTrbgB0VkKJ9pFZTZewy5qaphmF80t' +
  'p5wPzLxnCuXb/2ImNja+lXIQeJNJp+6SCxfLWx3rE+hZoCIHzhqgIu/Ugc3vjXbb7GZNJhPJi3XLCs5nMf/Muy8JRzye2QTN21udbO5FCj7WRojumK0GxmTw' +
  'Uj4NQTtR3ELQrvQsGfeT8XF7JIaJeRChAvUGYYwwNcnZCpm3Zi9I494+p6bTF82DcecsR1g7PDwETvJ3iJXEscwnj3Y3957urO1tMXSZtd2h3RPfOUmnSNlt' +
  'r+AcBAVLMNRV2ozWZeDCfcttxHWEG7MbNm/DYURDzivtNtMfnEkBjjckhe5kcNnZaOMk8NmN/qBN/rv6Ysx0hTxFg2c5llEpEzOM5lgoJx232EmbdtAyllGm' +
  '7/6XMZqf+bA92hu+eItgBnJvrJCO3cwyp1AafbZVZUBAQTInu0R7mBKE4yT2ONMxZayNMPRZW63NsPhfzlSbaw5N6vnm0HvtXrsLbI4MK4GjWq9dLpS+Zvuv' +
  '7CPoJP9lMDZuJEuzWW6lAkuGc0zEl/VWwSxUl3EHQbPwj2tzuTRbo6Qz+7qtxWxoG0+wFqPG/2ZoAxDX0ByDgTESZIwOJdavv1Q23u3WasLJx+DHfc4LZI2f' +
  'Nj0P3cGcQsj433bZMG0s1VoJuSq/iG/FBuAf8x2rfVcR06aHCi60EBkN+apC4fTUGJmMRr3+uH1oyCpZzOP9oR7EUhxNsH3PIp8pFjG4F6RPs1l7E1ZIihqe' +
  's3/9OpEkOmKiDnO8f6Z946eGk7bsFKUq0BH3fJHzXzHhzWTIKxCziqZmmz9okA4JLg1uLDhfcPkR+CbnP4RmOv2zyBBtNqdf8BT8jElGNhnQqrRG3gocbQk9' +
  'NKD8sP3Skk3o89Ubus2q5Rq8/dvZ2rv9xzPrp1aqydbv7+2sJdv37zxIitvdo/V1YHUoQBcxJ99c25UGShdQYD2EzdRupdsgL7ASi7S/23AoEHtn288SOyTW' +
  'IIP0NcBbbWCQvuS7BlNZ/KWRSY3xljEOSbaF3R9mV4WPqnA7DpvYL3OBO6EQKqG3LNqxvrrdUlKlDEI3yB8wnx+qzFSBdlcgaIMi/JanPQ+E23ZO14c9PF96' +
  '2GBFTI7Y4HHjkkV8W4cTt7KEDAZ6rXC6hPTUhD4Vi8MUTvnztJyw6aykowKGAut5B77cSSU7WTKsIpTq2ggzfz3aucv14uN+j/adycogNRex/OikM1ZhFJyY' +
  'D79g96Kb0jp7+ke5Wrwztsyqe0ytrCezWxOWPgakm7P6GXYPxzjKfGL3A72OYOsK86c6RfyfSc63Z7oR3UCWGaHuAhdCrRj2A09TbUKUCIk9kr2a+ukYEMWn' +
  'eVXeCrioMOzkCxPsznmsGa7/Z8D7fSoJX6idy/8hzI2wNMOOcwdw/A4h+xFmHaH9wT83vMmDJ1euuAgguxhyBkkIxd6xRUiM5SVrtXPlgyP+iBYQYUJ5xunu' +
  'acN/6ixE9w/pkTfp8NyMSYf8yaEVTsUcY16vx+0nAUzgycD3BOSdtI2dIJ6GurMq1ZYlcMnUVTXZGzXY4cmAfALDFHnw2DkEUv3mtjk0CWsMSwhLw0wifAM/' +
  'vHin3BncBWHbLXKOnyOfKksMaIT2ZsIKyzxgYA5pg0R8HcNxaT9HVDkGw5myQ4TvK6ErV97IKFKXtzFK+41JjGMGBPnluS4OiyiKjOsDnJgRuZMZRhmZ2HJS' +
  'XxA0nyzrN2W4bLGbPFrjQOpxXi6rETXz1eWnEeYLd8OwS4jTFoLEY768S8TyXt7TmVmvq9Vkd+vu3a2dZA943l0Y7NrmJiYD33y0sTe71+Eo7XTSISWo3yHU' +
  'JI0trgwxWOqt5ogKKh/+sRe4qCqzcBCXLxfp9igWx1WWZvFfqyiHZYEX+/Ji375gdVSgyt2l+nm2SbDzLuLw2uPeVJBhc3oPOoTwS/N9Itv7Q8QxxnfIhERh' +
  'l7F1bnaM1TCnjn6F+G/ayugKMyOyqsLMm8ADdNfNdRYqI3dZXHg3W6ZVLXfhWOUsEkhQaY+V/T0X6K/HeS4uMuy6SXUXPA4jCjMjRndtkOv7/Za1bs/WKU8B' +
  'FdaS5JwJByYjcCTHz2S7RRa8ga8jaP3uc1Sc3RsdRaogbCjS4zUkAopKlswnPnlCws5LS+L2h+SqEBPSdYL4X7hsAL5iKCBb0Xk3AZgT1iu+uYBiHp1zl4rm' +
  'l9xKXyZpbxVDl44wcy9cu/s9SpHCeQ6+J7mCEvXd/9fetfa2caXn7/oVI6UByZqkqAtti4zkUpKVVatYhmSnBRxDGJIjkfGIZDmULTUwsFigNfKhm+6liwL7' +
  'wcjuIrvIJtsgLbb7KftXivwC/4Se93LOnNsMKSk2UmAD7JqaObc5l/e81+cdTnqo9oWOST8QUa6VNu3maKAxc70w2efyQLMeYeXHeBb4tzwPTQOSRiY5egS9' +
  'cHn8KYvPkR8dP51jZzg3eotRSeHeEh/MzQHfJpfXSM2Z6lIyUnPCcqrsyUX1deLrRcmPSTeDm+OrQHbJn3wDi6TpI1S+qH+VKRX9eg/X2dA5HTRflkjNT2UF' +
  'KgqohtEg3yXbWNeSW789c32ia5Y/j7V/lTuP9dxJfIyvW90uayJc8nwcRfc7kywMCJqx+3E4AXZiJ0LeZblm0d2IxILKGBJ3svBo5d1aqtWCCndWIpBtbeuG' +
  'E8KlMSgQXpbiVXQyHF+wpUAWzPWdCeN4YUMHkw6K70K6jzAumb4jJiQHd9WPEjMvs3ieOJDz/mp3At9zB5DeW5kJcjhJnaM7xPAisHLJ+/FTXHI6Ei/TwnPN' +
  'gxYAVuKRsQaIQF8om896Z6dt69k4OgHwz45dVlw9/ufR6dB5lHTsR2NxQCpxf/Ck8DhFJ+pKWQBwoHUd1HObJ4CBVkDAc5VVRpEcZZWmLRHnTPmVGOQEk4uW' +
  'A9Luk++uXQTfVcC3EErm39nQpbi1mVfTL21MHe4yiKTT5/Hle5uYeUa0u64lRK8R+HyKmVUfkilUebmKPIbFiJXL60Ba8qweqJE8KUHyM6ezsDKngos5NQkJ' +
  'JgF0ORjNgODyKr+hK+lzKse2BOZgOOQMvzh7bRQLmClZmFs67HYrjPp/FWbXug0Mjtd656bzJHmGCnNJk9vHbBUOGScSkqVSlEQ+j/w7iks4tJ6OkC5ldSQo' +
  '1H0gRI7Z30/GXLu/mOD3w9jtNiVxWV2LErJrbuSOPgZ6lkavyLCI06GnM6Cbmf2QK51TBXzesqoAhd0TBNZTLyW+WbVnEHVV2UEUdel4rTtyvPK2k2UkUSMl' +
  'XB69AkZ33kMXclW4/4Jgty8C2svOqUduct6I/ZoiUOdqoKG84Jp9sg538lzpuOGs5DTGx46Pmk+VPY+nIG888H4Q9mOpsmTt+MODPW+D5BghTw9qStRReidf' +
  '+W6Y/1kaYMngD0Q/qUdAMPN/DOzdnA62xetxn1ggK8260Yra5JDPR/1VxTylCYSKFgu9yWRUKM36MdtRLBoRVGsx2IbmAmzd/IQ379ogTuFBdAxUZqaYx0Tq' +
  'YY9GMvMKOzSUdH8IahWclJWjg3gEbgj85kl0UeYjDU9tVEdZBwvke0TQeVQ+EbjLy+qKKBPhh73boJ9llXnp5CwOx7gpG2p7prmG+IWkw7IaEFNYuAb+Is9h' +
  '3k4N/KOc0kc1Jp34NFKqVr6aJ4ZB9ZCWTePODItHCGxq2rTKSn+JyFdPL8BTiNUOJx70Ah8JXhfj0O0aGe4lGnODbg9oseA1HpkrZFCZS7ubXIZXyvY8kbSW' +
  'jsl0dxOlAgE3rgDow1UcTGjsAY/b8jOxEblNs8KhHGgGKPd1XD0yjQ1gZKQ7dxobaxkhDD5SGSGMpy4LSlcWKz4kMTB1Gn2LBzWEQDL21bS4Bjq1d2NPHSkV' +
  'lsF+tov4wlk8p7pqyLvAvURSnoNsojjM6X5/fIvJQU6zzKYFbUPUJ/8VKLOsaTweo0eDz8VhLuCXXk+H9K1yeLAT+uo3lGnT3T09QW8Hbt31i7iGYVe0rdt2' +
  'fXZdNut+pBZWaQfIStucMuOOpdMz44KC0IyjnVPlqiF5MM+e/NBnSbawS3JHZxsmPYMTBOThKDt/gZReDTuR5+ThhHmez2w9vK2sh9utwx9s7rcOtq/goEW9' +
  'b4dJD/3SDRQSPqxd+XJGFBL+ILQXK+aoiSkf3rvY7A+LNhaJbwyGeG2+ysAiSbtVICQMEKIRnWRGgBBt4E47SRhHs7bDZZtZyXudKVbqda4yU7qNNwE1kuP7' +
  'K61hJ8lhPnqIyTcdQQ1/glYwazMreIihcLWyZBW66gHOrYU2LAehYY2oRw7Kh0ld0SiWgnnoNE8QAZX/Ut66hyHcikBQYBjE+8dSR5aFbKF/ww1DmRIb8dVN' +
  'DTzRaEs5YOjTk9/Sc4NpTvccNFtR7fmxp9JO/NXTT/PX175Xx/P2HDNrMQRHM+te8kli3gyH5CNADRtYNNc9ZmZWCJv11TNC2PHnJjwN7/sxZbgQ21pOg2nZ' +
  'wAK04ToSeKbJT68FOuOFnQm4ZTmEkX5yLgcVA5zUfdpRNpwJrc7ouogwr16+/FWwJ2iw2746UKNrwr28evnz/xZsO1Vz+zFgSEbZICQ6hMRyCiHx1s5Wq96q' +
  '6wm06gg/gUghBkDIaAZ4kO8HQAhzCg1gE5qAqIFPMV8YZnhLGnS0DCQRAsHoC243GXdM+9yoqrQZyPaBAippLC4+7Yc6Sqpg7k4X6zUZLc/fTpnP6jACTnaG' +
  'v83PAsiPIRofhfgzaXQgN61ndPp6im9rLDXB45x6qOUlM9ThRW4SvIgZxjgF9YTzW18C7MQdsB/DRCbxxNfPaIJu1Wp2Rjcajrwmqoa2CNZkVNUVSyUzo5uJ' +
  'E2LndNM9Uz10WYKGOEkJib6HqWfsd0PbDZcNjdBDT7OAjgXMIbwO0kwtS9KcmKQ5xa5I/JBgycyAYKnEj615qTQSuHzyDIJdi8tLyin6KSZ+kpzdoqTFIIxt' +
  'QWSSYEn0Fq9wE5W+XyTTT2syUJWWLkdP9Otma3WzvrNtUZdEZkd/4CcyySSfwvjTtyLSkc9davPsAgL1zBG04aEZ71eSKEoOfJI9CG9IuE7YCA2J6OoNjZIl' +
  '02COrk6sHJwjU3sZce6zyxIrH/hRTlpFF/JIyc22cxSAHFmStibDpykX85AjWdJjxNtklnzkMhoMhmPnNAL54/RCCuLt/lBzThlVxd/ehHWePJKQMED/EFaw' +
  '9dls7O2DTbjVJBY3GmAIL9XJoysVla/w8aT1VeYhwJdkEmwXlWYU0s9xoSnmIG20N2uqBaiU0Yp8JZEufNVHveFk+HAce6rLV071+tKyqi/m1JBJXWuEbU8Q' +
  'C4UaX7hqv8zGKs5Nj4JBGe7Z8MV3FhhKIT0pcrtwrgn8PbOmbk1p6u4/3Nzb3QIX/53dvbtXi6cEurwzHp7SChdHfcd1WuJLTwvvQBdg08OxeTm9HzekjYza' +
  'gUG5cYfmyNPAQ/N505fbTdk24MOKifzmBJVSvAsT7JQ9vThatDA8Pu53+jB6aVmA5vb5qWxQ98sYdh2HGpxNeGF7zk+daZW5B2p/D7R4j0aUyC6hfyjLdpKR' +
  'z06aenPIWeLQ77K/FjB406ocR+LwkkEs2byQVXe7hTJWwlKPjTxscEmM7Mx3ojQc07yEeFLHYsYaY4Ktc2CieUedV+UQSrib5A5TJuSnmH8vjDutpydFnkyj' +
  'hJCKxghUD1nDzpLJIf7tANUbbxvB4CyOnVa22FLBTa6vYzFEflzbaq20doiVxrcb68GtmgUKmb5apVeUCZzwIu/urIr/VAbiFFrkAYwLPsB2bj6M0J+CHf3F' +
  '1leFVQo2sMknmS/UTDhfK+QRNEQ6keCXWRu8xIArkLdZkduFvvFXNXWrKOl3pjGWCboJFDHnSxl8hVF4Mw4vakLbw3NT3I/bMTHVWFWTdrUyojmVC90jD1OI' +
  'm0U4+KwYsomWfp0VKZZEsWpIFDl6FeP+zlOr3ParVW7dTNUq+NsUfeq1t121CgtPGp7u7c361s5Na8S9lQz8XkO75FEqfSj2Xv/4QppWNF2T9unSs1scVDGm' +
  '/jFgStwJ5M9NkCAP33+3uIyJaPqiqf1BfIGPi0mJBYXeijZgMZmKl7qTlXh+wSeekVTyN+bCyLYcTV9pzqvd0eboplLXmB9H2x+/IYG9JT5EDwHRhTv8HOCO' +
  '72DCZM+gV3SZcnO7fndJ1xihSBsLalfhvbFUrTsaLdE+dz3aKGSPxPhMufYn4363Cf9XESsvnkwisdzx2ekgaYyjURROisvlpWMhiks83ykHBM50Udp6kkKZ' +
  'leBSryQLPBhOxMk9RCNfGag4/I1/kgBptXcQTsi5ia8KGcGt9BwWADISaDGub//jn5FLFfeNwjFbMiJ1ELPkhz8vpEPje9TpTN8v9hqnpNqPmG3O1lTlpqNh' +
  'NJups54iI4jq1ctffhrQaPBe5E/NhEXWLkkAPabdRbcMREMtBku1mi3M64cSeqq0w7GJ9ExkzWjqbUngRINv64jh3lHoND3r3PZW/RN924QQl4rgVy9/9pkW' +
  'pAPd6tsTQfQENVp904emaIziDg8K8p2ep5em4PyETPhkfcEvznxQgM85r5J174NCaeE1KeDg6jmOh88aPcToagppOxE7aTTs8+2gz5hxo6XjkB4t42NxOa6U' +
  'rn4T+a/jc8vMYd24p+E5mxpwI8Kf+sY07lnUK6W7Ufs0Hf0+G+QcUcNdk4Dqcbl6UxSw59Sk8OeGzcIeR7b14bboyrlq8swR56454twwR+jaPed0lqofij1Q' +
  'hNluTL238fTQoWkgIVtuule5YTYA66QyEnvMBzn0+dKE4tsv/40dDJlMWPeOh1AUnatJPlCqnOUaJTEeE0QPvIUs9chCIMrZWVS61CT6ZizL6oJeon/+38++' +
  'xP//2DuDzRlUrZeUx6+hZXXUF4ZrEz/zKj0cLYWuqnw9aorZxON5TfjSvSFpp0ldQo44r6lltOSHmdK0IdFpguhE3LVK49na3tz/h+BBJCb4sDccebUuc1cV' +
  'nVyWYAZJR7spgPcNx5UTeCu6KS6t1LvRSZlZvPJbm6v1ldpaeoP0B8gtX/IiSQ8SmnhcwWpnc3NneRVZiE++0MnLmxOwPCJVOVVG2JLULFLNqB/HJIkVXr38' +
  'yU8CeWyCQ9gfBWwdvxt+IuuwXF8qL60tlVcgq0u95MoZN64h5pifbe3WTTZRqDF2+yd9kCGk81KAxQpKELJH9drYuBk1GoxOc5ijzLB5UeOOna2Xg9YDTBvl' +
  '6yNLSCp4b69ChuykyUs+JmDuzbDmb4Axv/EXNvwvbPj/azZ8zmCHXzMP/D3lgGdhep/PaI9crlUZcOy9/e3W3mxWSI2ZNWCEFMMqgwZmApOC8Agdn+haTbIR' +
  'Mm2SvBh00Je0ScCLQWx1Yqa7w84ZZAKq/uNZNL4gnJDhuBXHxULVxruRblaQHWYjiLJQ0VXEAFYnC8DgpJSHLZEzire0jw+q0BJFh6vRtGEwbS0YQewfQQBU' +
  'MEJJ2UTxoyFcLS0riE5aUOygWU3ay0vV4N7+g92d3S1xU+/fC7bu3hNbanbMOiFZgF/DveFEHCnpxK+l0KUXnEFXFC7Q2wE+BvkL0A0x8gqNRyQgwIi27h7t' +
  'bu3fO0SwKUqYLI7fccjJlgULSFcUPhPMRwV2NIQKhuMBPeyIY0tq02MhLoYxPUXoxFF8hnrei0Scdi6Ni1gO0BWXWxVD6g3HA8SxopHt3X3/7t7R1v7e/gGN' +
  'jF0dGqmFrkwJlDVjXDlgf7VGyh+XMfUKPKCcg9iH2t00PVsc81vkPY5xsloEA8+EMojLB01PWZwsrSj+nXiLwgwWgKTrD+Ukak1gOQqBowehYDgwC60GFngS' +
  'TSCWbrdLSIXkZ8QV/vZw/14VAx4AVy2Mgc0PTyJIgQRUGLKYh90jmovkyOd0g9f4o8cFOzhW9gCu98917EJx0zyhLQmjKqL7gYYsqo+2KUFCVZoVURrbJpd9' +
  'MFMGxriTWcddpk9P0AAqGJjiGN1UxEB9flowXiFkIJZlYuoO2NH9ryi6uBNV8IlEeJnXutUxFi8dEfToJB62xXeiq8FI7JvhQP4F0Bjsg6BKTMbsm8D/djrw' +
  '72y+CXLWqMfCFJ8EN4qE61++4uhs3OmFSdQ9wk+6fANGUvfLV0eL0wGcsiv0nQjaN7lqZXGLCBrc3QpPR6FgsZ0WPO4abbzftVglXvvUTaPG5TOS3ova7TC2' +
  'i2hzgEgRVpN2ce2rwZ1iWnH7O2HPd/zOJeJA9TAut9JW6+mNixKvTT8WhuSRijr66LQVOpijdkmUzGtR938YPvPgG8AlCvk1tbA5GZcYM5JcEbwuS7oreZIb' +
  'Pac6tOLniJYMEDdkgIBqKSlJHfYH1eh81B9fwH0OrhnG3++sw2f4K87TNVNS1424SOAOLjjF4uhpFEM5/AEFMd1dWg4mhIjzoGQ79j5PYwtTaqZFj/G8aS81' +
  'dAqd5nnq6K/l4i0uBjgBAAGOFCUorgTd8CIJIOlwCfNchGeTId/1aeCjJKh65KN6dsnQR5o5lHbnY21B7JXg2mJggNCpr1wFFs4IoYRCG0EN1hh/i7VdCf46' +
  'uH1ztQb/ldzABfjo9eC9cNITwtZ5calMvztRP6bmFtPaJd9qUrb2ghgW3aYybbu4asSOEW+IkQMUSdgZDeCEkOFC+BEhI4OS6JOvJEDNH1Dm+k+JbfaZePRH' +
  'fPQ/5JFKaPbgjlqA3C/oTQqiX3vDUCfErnP9wjuL7Y1ApVwhMJ4fod3jBT1y+kYXeJghQvpk8ByF+fnvFGioIY5+Bmhrn+LLj/Hvr9Go8qkDA0qXc0PyeoIf' +
  'BmcpiMcQV7JgUcSvluCpreXW11Lzik+DT+XulhxhQMnOAMig0+MELvbGlnYBCpdXO0FI4EU/9VdxNH5qr0fUACUch88OtgyTghzd1vBsJDqnzLAGkHynRcm2' +
  'TFxLbAk8+ahJG7mSXpekEQXDODs8EGzRwq40ztdEpm/Di3N3MCl2qvTMCG3lYuJ80YRtrAfpo/lizoUm3me/fQRgmI9L+vl0TlhnNKATVgUmlQ+XYv3T4yUd' +
  'vNPj9erljwm1A7bf57CDzwYgUXkyOH+Bft76yUJgkM8pn4/EwOVPvgFvATIskNG3v9cACX/7I2m0+3UGyrI01YFZjwFGXpjjxM7xGHmgdNUZ4gvdPDpwNWce' +
  'EUcyhtnmnRIdj6OkR6/I4iH3EGW8Ium4n6hkndk2UMkxE0oO2isdMXLcRY3WQAidCcg3ugwhcTN0yfYRX7GP4djoL6p9hMVXKfnEP6KqLq4/olsca6IMHaHM' +
  'rwexDapqCvUgNu2xE8RWiAaVdzcR5kTQSrEcyxW0t8AuEgxUD7akkNTh797wbGwW6A/OMOJWPhJLpGLipOiqq/VYlOqIaVsw1eu0LqxTH/h06qQXh0utkjo0' +
  'dZQX0XAUdvqTC8r+TmsBpo1qvY6+REuc533BsirMFC1224rExdKI7uYGkWk56NNRsB0MRoLv7ZzzrIk1vf9WmrZfO7SKG8PUraOGd4y1OK5tsW/aFb2RsFKX' +
  'O5+O0/CwI4X9WmrCXTNNCub8u6ZdmqXeGE65JzZWd8vzWRfFqAnL6E6WKy4XYFNDGE/WFxYCBiFaX4jDf7qwPG8d4wNGNWc428pPWXNsR7dg/AFnVVpfgJSz' +
  'puZy/QNUc36A2MipI1t2cLEWW0yGGlR9lxx3UNc58JkYa+XZWGzStjjiTyrwN5sYBipcx2O5zQo09AzuZj2Nre7SwgDlRoj1b3/4q8Dnlnmz1qrvtFBH/xle' +
  'Dr9QaLbZAOuQS823Kyh+Ubl8a1TYpekG+TVgZJj24AmuqHepQkc+0Rn4FMJqF509DCXWHDFI2CA5gmiXkmRjBsjGOArbdVbZoi7Q0UjCa7sOqaihL0+UdEr1' +
  'tShp66GWdhNb+e7jv7/RQfSlM9JAU7FNDwVnrdkAphxyyeJI9amc58VIVYcoN5fM1fJWzampBY5T32i6wlruRY/hGZrtSs4r1lOzOpcZJZ3lToPGXiH9wW0j' +
  'j9HqrdXbm/pFcctn3WSChe4VogkIShOLw24c9bL8X3WpJGOqdVeMb794kWLWEvv3O1w/gpP9PZ1UfPdHOKVF5HOMIF/5ndOmzrL6SdTAvLhgKxJXN3qkFiuF' +
  'ZuUxjUwgRjfffsSkQZRMZrMfOWBWbdCstyaCpWqLg1EsdMNJWBEf1S7QaYYBMqady4Xq5gkf/6rRtGxSZJ2cHGqUdYRk2rYZdOAqpwz2tkHp2fGlpXlTJdbW' +
  '4L5YW7sBlJ2eNrlGJkY7Y1dklGJkTbU/wP4glpO/+ICmwbCTzjCL9rTxBhik2RKyZk+RF1KSVdGGQRLMd2XJoA7kPvLIOVm7S7dXBq9e/vKnwd7u+3chxHZ/' +
  'JxACxt/pZkkwP3pMJeCTuxNFXcvDEvIVqKMlZvNuHMHPzYvdbrEAIKWV40jCDPLkD9H/cXqlCpTU01kNMTn0PDzOs7mMI8u/svhu6/Do4cEeyDiUb1gwF/f3' +
  'Dx+ATIO66KQhXhV421YeCCmrIIrAVl4U260/aHZ6oFeYrJ9Njiu3C5DYDdwmG/YSfRSEHYL3LYjPklOGYtHzkj/Xnhht9cNkOCga6fMQoLYKIqCKB8RPr+Ls' +
  'pT+1W7ydjf9voa0YEuZHytgLG6NQlsnG8cFPvwJT7gittq9e/vhT8RfQbvrrY5DYzxLgROHvn/06tbziX4ERTioGAiqhc44N1CNa0hWHS9sKd4mPK312XIMR' +
  'PzqvPhHnnYRg7MaM8UHpAPx3IDFn6olkYlBxJiS68Hki4dYSYzQvpwB3q3MriRbxcgoCcbKSKDyNBaMtTslwBIdHVaPVCAd9Spa3fTYmLkhX2N4uB0XN2DMG' +
  'XVxE1teVZQqaS3jU3gVWXsmmIiNvM2h+1/rBBjWK9mdzTsuPqL9QOQ2BkgH7Avpws8Aa6pubc7pHDBElgyTLCHUxia9e/vbzoLW4iSD2wGn8idBqGykzGYBv' +
  'D3uTfyO9fZRS6ncK3fYXWPxrlSrqa/IO+g09+BNXhtJfyt8vKO33N1JN9oKW0SYsRwMM8jWVT6j9LPlib/scdcsPJK9JR/wI088dDaph++BMsPyIOzsZC+ma' +
  'Gt4nlwtBUOB9Q5WE+NpxPxxM8BH/Jt9uIDNV3AQyn+VzV8WVMtkDH5cgP+JcppLuqzTSRi5B19jfzFS9SROTkBnJf8C5o0wRAJyd6LUEXFBjjimTBDUm245t' +
  'rH1WyhfQpYC34NEgfNo/EfLQg6EqMArJoO8kArVzelIPhB9cobzK5WC5LpEjUxxKHF7qP1KR6dzZSUtwsL3uOHxW6fXBhfliRrDYv8fGfkB1EDNWtTttALLH' +
  '73wEacOZQ9AgZSV+ZQ6crmcZcqByyxCpOLVrRpa9dr/czpROpR675N1z0mzNm24udcVLqWOmdx+z39MWy3e0PG4ujmvhNXtPnQtT7CA4julAIEUaM46+8Ri0' +
  'dra0ArozinSnKBvY4EBJonAsl9Zyi1OmBdddzrr3jMGWg3pN+l9kUFf7WrTqw+WJTTyfE0wJ5oPYEL+AnYR/ga/YmPs/FYTKKGAFBAA=';
var ADMIN_HTML_GZ = '' +
  'H4sIANwEGWsC/+y9a5ccx3Ug+B2/Itg02VViVXVV9QPd1UBL/YIEGy+jG6JnaQ6dVZXdnURVZSkzqxstGOeQPmNidGibM6IozVDchSlTIExRFAaeY1G7c8hz' +
  '9pfgcH+A+RP2PiIiI/JRldXdIOU9a1ONylfEjYgb9x33Xnhu6/rm7n+4sS0Oon5v7dwF/Ef0nMH+xRl3MIM3XKcL//TdyBGdAycI3ejizK3dS9XlGXV74PTd' +
  'izOHnns09INoRnT8QeQO4LUjrxsdXOy6h17HrdJFRXgDL/KcXjXsOD33YqNWx2YiL+q5a+tbG9f/Quy6PVfsHPhD8dUbPxPr3b43EJvQYuD3xA1n4PYuzPHr' +
  'Vu+B3/aj0Oh74HuDrnunMvD3/F7PP8Juet7gtgjc3sUZD96bEQeBu3dxputETsvrO/vuXHi4/9Kdfq/ywvwm/BTwcxBenD2IomFrbu7o6Kh2NF/zg/25Zr1e' +
  'x5dnBY56w79zcbYu6mJpAf6bfWF+G74P3E4keAJm4aY4cL39g4h/B/B+A/7d83q9i7MvNOeX5peWLjVm5/jToRMdiO7F2avzTdGo9xrL8PewsdCpi0azuiya' +
  '9Srcai5UG/Uq/Fmuwl3421z4YbN+hT75sWr66MCL3FnhD52OFx0DkLWVxaxems3eglgWK6JRXaotiiXRqC2J5dp5bG6hWYPe5msrYmGxdl40F+GF+fOisSLm' +
  'G72VakMsVJd/nDsWnCX4hbMfRse4aq3A96O754SoVtv7refrlxrnm+urcDXExW0939hursxv6BtNuLPUbBh35uGjjUazWV+lRmBR3dbzzc357UVqBq/ho/n5' +
  'hcbiIr8SuXei1vPbze3lS3V8pT+K3G7r+ZWF9fmNZbyx53gDeGNp4fzC8gZ/A9jj7ftwj4azqu9A08uN5c1Ly/Gtatfrt4L9tlNaWak06s1Kc6FRqTWWytzS' +
  'vt+Dzi4trmzXaRB4HX/SXFisNBaXKw38ZEF9ErjuAAZe31hZpr7pRvxRY6nSWIbvmivGRwGOafvSAvzfKl8avcyvVJaW8b/4/XZvBBMHM9C8tLQqr+MvFmEo' +
  '83UYypL85N6579ztO8G+N2jVV4dOt+sN9uFX279TDb0f40XbD7puUIU7984hHam0/e7xXUb8VqNef2F1D3YnTHbf6x23Zi/DTg1mK+FxGLn96sirVJ3hsOdW' +
  '+UYldAZhNXQDb2+17XRu7wf+aNBtHTpBCRGnvNrxe34gr3GBy6vVI7d924MOsJewD2h2gGA5AyQ4nhO63XvnWi31VtgBitJrO8Fd2qWtpeGdVQkr/LyX8WI1' +
  'Ohj123cNaBSWyZEHTtcbha0F+PzcubnviK9+9gb8J674DjxVV9+ZO/e8g1St2qP7d4d+CCTRH7T2vDtud9UbAImFie164bDnHLf2eu6d1ddHYeTtHVcleWt1' +
  'XJy8VRjW/qAKe7wfqluZc/XjKhHD1gr8371ztXDoDQauGvjCQjxy+s2jwWGI0O95XcEN4cYqq6FG/rBqrgDvhHJiJhZhzZ0B0FYaH3YrasuhwJacAFjBHnID' +
  '99657912j/cCIOShwJfuRv7dKID13/MDQEc/ciK3NL9U77r75XuJqQV8zJpZuD1pYgf+wD3ZxOLogIXt47/wsNTxgg4wLScSMGCgzy9UJBUT+JMpnDhff8Fa' +
  'iGW9iZp1RJgaAV3tOEFXLgxtmb5zpyrXqV7HxUmuL9FENfGtxrhFk6uC/enO53GZ56ll3MkHTtc/atWBzMPtJbgtiBrUK/j/tcWyhhP++mrnGAhEvxWZEM4o' +
  '8kVjwQabVz+evcb8IixsRVLaiiSvSaAbuD+tPZGxRjmraY1sGcbUXFADMyn2gj06AaxLjnDeGCH9Rm7Xen5vb89aN3HQuIukqEqgqd6ZHHk/dluN2vxi4Pb5' +
  'zhE3t1yvr/bcCF6shsimYUmqtfkEQohaOGpnNG3uQGJqZaO32nITO5OLgSOGZWVU2/PcXldSc6DXUeT3W435+BFIgG23d1dNd7vnd26bLZ9PDWMJhpEBjd3F' +
  'EvXgDYYmgitEbDQBQgQiufCNmCTlYHfmlpjPYhHGGFZodvxRRAIEEQOTPXmDA+A90SrRISYjtWbI4Lf2/M4ovCvhzCCD8JobBD7xwrsWvUnBKtl0xgZOMu6F' +
  'RTWi5y9tri+uL1prjYNRU7mCM9lIz2Rd70296E1aknY00GB6A5yQ6pRbbN8ZtpYNsoJ9yZ3P4+LRp+Exkeg8IJE5pvM4qM4oCGHMQ5Dn9W5KrJGcFdiO1nI1' +
  'FsNVkoBpZ+EaHwXOkIfbcjqRd+gabIYUklJtZal8j16A+XDaPbd7V0rPrRowegnMwMeNCFoFihT4tlz4u6nljfmiQYIW5NykSdA8UVhskCS+dHt0myFE1Lmb' +
  'hU/yMcqZGQ3AXY1HjUvApc6rHg/8MDI/oLkZOgGs8PgNmNpnZoutA/8QZI3sTdpUr4b9uwp1lhT2mgRnCVHBRp9lhbpVok8GTbFEhPXhUIQHbq+XFhNA3rR3' +
  'ZyyrHh6sIth7sMatA6/bdQf3zj0fel0XBcaEYNFz91CuAJGI5GHaWPVVBqe52Mxl2vMxj+NuMyfX4nn4B8gFKpfYP0z8qD/QUgWopeYG0Lgtak2QulyQgHHC' +
  '4G737iROivuZFkFvaOSb/Cfe1ZqMZEGu+jJFhYW6IWvWz0QuaJxcLqDZDA8Cb3C7VbfANXh/sxmDTL9N3k9fINs3mPwUHJ4/D/tAS4wWakvEXtN8pVlOkctE' +
  'wzgZJCbEdG00HLpBh9d+4BzexUG3Ghq7q8ctlNISbJjFBHgdNDBCNQu8ZnKI5xPcn/Tpci4kKahrzRTrQDCWNBQmg5qIslnChWrTZkfZtC5DjslgXFl8yeRb' +
  'SekoU7iIJTokIinupQlN4PYc5FfxdEwgq5k0WX5ak7wvh1mxOJKFfakmWq22C0vr3lUba2YmhtlpA0mA6WP6WKVJQxq5TKtAdGNZr1Za7pvPopuxfCUBEZ7a' +
  'pnWF+jnCd20Fd5XxJf9wuvuukoQJUNoNmWzVlDPGbgfc8Vq5A8Q7nxocQYssyKAxKeBRU2eOU91Dm1mseuewCnMPw8fM5DoH3rDY3jHVwmVJBbIwfwwrl3z1' +
  '0Im0XWXeMKzQ77SJoAATYPNZ5fmtlfPn60vlE1P8xCqZu9YgulIwSjGIeEYBe/p3k/J3kiQmJAheYX0TRBJvGHpZMqqh9Tfm64nFFLVgArdgosUaJCg4VbR2' +
  'j8XxE0l6kjTKVTa45HwztcrLKYJpQyepmdl8YNDd5P1YFqPpBESw5bgcy49pwjGsGkuxXaaxAst87vm+g3Pt96xJY1EuU0RUTHSyrAaQw/61hEhA1M7tYyk+' +
  'akDq9dVCm9binPNo20gInGwwXqw05ysLzUpteZkV5m7gD6sgykBDoN+PghJu7XJBue7A6bdHwT6sWJ5ye3LdYbUQ2VjJQKjnh86+WyXnkCmP1epZRhf1OhpW' +
  'TEUjdy/xsrGont5MRQksoj0wzuoQhMhCVHkpi+Bqd0Ce2cB0ECxoxjW/sDW/smLxruVxvGsx245AzCsteKqhdYFV8Rqej5fw/CTCr5wdsbm4Te46kA3DbEsx' +
  'Pb9bf6GCkp7W0hv3Fo2rWnPxHsDVIQXRXObl7HXmqYA7ngP/DkZ9ENM6rchpj3qw9nAdmmyacGGVzCWKLIAGr/oT7bsZQtg5pC13TdMv7ViytZpkf5GsvZYh' +
  '2DCqaoaAOGxtQuuJkvRsQ148xXtO170FDGVeaYfG9PKzu3uB39fTKdVLkubpF0il7n9g0nEv8uNFMN4joCyNfNMJuqF4UfzZjcuhoZTXbg89wGwvVk7xYhX/' +
  'wOT1h9hXlaloCALx0HWi0kKlsReUeXctpK1bbCKAdu+egdmcLNCa1JKVArE6JaOnDQcIQavl7EXE4sZIymwHqDaVqMy/GAmWDdV5uZ65nTTW11fMrQV0Eunw' +
  'JiIjAyNortnIm6IGebvCEGyKKna15QLKuaRyJmSHTm9k0/BMu7ncEsts2lYWo3G71+ykMOXHl6V9TxLS9cWNhUub9yTGoqHOorDyAdrftMF2Cx7xfTTbWXZc' +
  'vo3uV3V/ZX5z8dIWbJoaoenZY+9y3l6hhqsY9HF3rAOSpNVq242OYPRjNYpEN+Q9QckI5dyWNMjGvYqD5t2kzpZa9yIYlRyOtLKM95icb5KKiLQKeH1IAS8R' +
  '0Sa8zOfXNCB30NUcW7GDRUOnIsWNER0FCRQvpS2mgIkvZ5SLlhpZ56ZN74qNBEtsVMG9IpoTrG/L6G6t2AYA67Jcpq6VjIYkyzBfzGdbLwA8Kesr2ZNo3sAN' +
  'wxKwejZ/Axy9tkWZFlOUiU1M8m2gFxYdK2o+s9jSLpr7LYYU4R1C1Lta0r/D8p7mxtWG6faoC95H9GXGOgBQPWcYui31I+XDiVfz/BLJi9HB3aSZKG3VGo/W' +
  'TNcLE+3zKftuM5PAZPlWoq6WbVByNG1uY5WKVZhf0IOcnhxnH1hnDxAmClo9J4xQ8e11BbRut8USTyRxip7nGycsmXuCm0ttLnMWl8bJyvPZBpMsWVkafxGc' +
  'sW4e0xCnZPfJ4j67kLjxXA+Q1TQzpzwHpBGfZDSd53tKNExuyomeTaNd4oLpGBYZmqRbZgaZ07IZumTORuAcF7OXWkbfPCUYKUfk+xgYxMSCf9tMQnPBDBSz' +
  'uWAGn0T7H9DkzgG5kdNypuQehhmxbisR8wv1RCvCu5tjn6WNihwKBclMKb+6iBEsGWb+ZMhBosfBcBTdHWeTp30jMpR8Yz+dqeufTX2TXP8Zwyji+Ge+VgUO' +
  'EKZxYSlL+tmDd+9ahteFTHtH0ZmY4MtIqcEpT85kj3sWFVXjS6O6HOMEv0OmtU89ik3vsjFR6wwsb7Vp0YNdH6NZpgG+0cwg7rypEe9D2tKkejaLqKOghQr4' +
  'nzbJ3ZMfz0/xcbKBvRGwK/qCX2w15qoNvF+dFJ3TPFF0ziL1Gvn7+yD0BP7R3Wlt7LZOMMHnXUxpqWf5BXFjHnlR5yCDJko3c9Jnm8GUM8I4E4hvh/6YnkMN' +
  'QSGtHqnqPIkBeywnS2JoKgoTHSMqWjkVj8SA1PwxwSL6FQUu27MTHjbeXLgD+n7X6VGcBP2qUsR2jk1dGawX64nIyinC8xKbuFlZQmt17XyOpXoJDdWWKpuw' +
  'w8OsMODIN0+gOzdTeLhs8dXFpZRt7o7Sg1aaGX4BK/oHHTrifDK0cqls2OUI+ssDAQpRhmVOPs03zalQpoWyMK10zclWOjlvZ6D/W4ayZr2gFpDtFMlbQu0s' +
  'yVgujlWpi7o1KHEwb5kXlk9nXuCG7yhPp2Ghm69n+sDOiIXnxh40WPyScFleNXJb5/rT9IbpHt+1Qn5kxCg/Jje0fryQWNl8x/RYVLKMJ+wjYdka9D4iQvQr' +
  'SX+UZrqkCGuO3PoXLLdaG4EIiOV74DMnOauTlkFWLR23WZ8oXrDEqfAV2XG8b+UqVt1DmI2QiadF5RdDg/asNF/ICHOwCAyL0wsZsds8lbXwALh7FhVIzpr+' +
  'gqJZ7+Ziz7kayDTRcUaEslaPFS5lG3Hoc1BO4ikzYpc1ycDP42hMtMweTkOlUkEO55FCZNClrhMeuDYGJ8w01LdhmbhrCwe3DwV0jaga6DeynYp4ogSDH8ce' +
  'xTCVAL/9utsBedwD9om7O1fOok078O+a4vvIq+I9mpbKVXfQ8yv62pIgFyjcMk+CGx/bsjSBzllGt5tuOPQB1Q9dw/D2vb7b9RxRMtxhpNqW78Y+orFuoSa5' +
  'hYCfZbRUx+D/Mh5A0/Gc2RugUV98QXmjm0upExL19PGIJRhb3GzNH7qD7Lbr1osqhoE/sMR6ei0zGqGOjzIc8aRnwC/Ae1sFg7elSjJWC6EX2V9quxWzJnNp' +
  'oS7n0vJqNnSAM5swYQwq6MGKMlzgh5MW1dKN6vE3eb6iBgd6qQE3KxMHTi+zq8UcA902jMCG0XfBNvrKl7MjEPioAc7ghTl5CNI4ijoMXCBXA9jU6kAqnjcN' +
  'W3Nz2EJY2/d9UMicoRfWOn5/ZrpvwwgEyg59KDqBH4LU4MEQVCOT+5vrhGHzu0w+LtKJvdYRUKfvLQALQ5EfWRnaDEBuelHiy8XwyBnOMIA0XCCmbmQDbtxP' +
  'ANHpDl4PEQFH3b0eCEAEhPO6c2eu57VDgrHqHLmh33fnlmqLtSZCOOf0erW+N6jBbzpq2gm8YSTCoBM3HLk9dx8EaDrA+3qor/GYH0aC116HT2GB6NOcNvAI' +
  'sDGnc0DfYQOHLjS3XGvUaw1951m0OIoOzrhJPPqMP5LNzslT3ygOrp07d6HrHQqve3HGPLcIH+DtDjDBEBaUjxRiK3BX/oUvn6tWxVfv/Zfx/4kr179/+VqB' +
  '96rVtTQwgM+w5kKY4MRHp+hR1kOMPgNw8Zy3OsQ9ow9xwwN5PnoGz0cv9ZqwyRuHjUU8hD1fXa4timazCjebS5vNOlwtLohGUyws4t/55g8bdHR66cczczit' +
  'h/tqQgiUg4Y86n4BhQRBe+HiTJa/amaNzr9DE/AitAFfchNDPe+j9szaNu7LYeCFrn1Snk/QA9rArv8xCDQ3XFAbBvjg+qB3fGFumJ4bfWxphuaYp4puzlhj' +
  'oGMF8Rt4KWfabo+Ok8GnZLLi0YhtYBa9C3N86wIZVkV0PIQ5cPGJ1TPfkI3BqzOCeNuB3wMUlDjwPfeOAzTdZTIXuD8aAX53KU4G7sCDCJoehW6AqQKsYYyD' +
  '9QbcOwIxJhPQoXxowhrfywX3qzd+Nea/XNhlAEfcQ2IM7RGIrgMJGmBE34s0EBjpHB9QEvq4jAk53JxRaGjGEqaip1ehZ09Pl4NBQiAQ4bRVD5zeoUuQeWti' +
  'xwWQXbEDioC4DOjLAErUmUNkMTBPdlw4RFly4QafaFzIVClWk4EdMXKae056UJQRLivUjsV/oo60B+nv04d/+/Thr58+/PTpwy/MBydvV05NvMHkmiZWMbV0' +
  '0X7BlTPV3WZzZXtrxdRn7XVt47oq/iiXdFdeiqcPHz59+OXTh797+vB/Pf34Plz/6unHbz59+B79fZRYbEWsFbTVfhhDnLJZSwFXnRKwI+uWsiwhNlUaqpbH' +
  'H5VN4wh7yI3uySBr938+C/tpPXiGLpGyF3l9V4RuNBq2QOICZcQV0YEriFAJJEIC/r0kGTCSa9CPQPd566dEqAFWr0M2wMqFdrCGN+DTrvCiUNy6vCUiX9zc' +
  '3dqQWCxBQRVuZo16COde7EWrI6/74n60KlFLXMx6PQpGruYrxAjkRE7Jutc3N7d3dsTW9rXL21tTs/BOxw3DatcdeEA7kpRgXCi3cZD+fHbOg+L253yrBaqK' +
  'q1q4kEiWRAFc1CooduFBBmLPJ0NRgrTjhXCNkUgKCE3VkP3iMr23TpMmtmjSQCZoJpG/yDlsaOfpw3eePrwvYA1g5qIqXT6WiDp0g74XhjDvsL8fwTaHN5/+' +
  '+qNYZBjXWTKkBbt66+nDT7Clh19gJ4DKrQykJJxgZKgCDs/YfSin/4QjcLVFOZsxbqd4jZFUYcFkKWirppwF9dTRrJkkty3EX+Elr1/tOyFCiGw2TUFALTsa' +
  'SBIilwTZy8d/TyT2CySs+PcntA5w8wGR2vviKjUqEyQxK1ITnCDCBhm24MkjxYsFSLGmu7oHNwJRLUwgLpHShcknYIt5A62zDk21NRVfH/Wh02ONM/nH8/JP' +
  'Lz6/ubG1uN0gjP3MWIJHxNuI4+HlE0HY/JDe+Pjpw4+AIYoSEWZJ0MuAfgyPAeEwl+/l7liObQV4NMdATnGhvXbTdXrEarakCkcP8ALWfo0uYKMR2A8QW3IZ' +
  'hmISjDuCxBpGuif0XXvtJWrx6cP3iQx8wjyfEe0zLQ08mtwDw/SRJAFPH/6W2vuIwDQ6wtduu8fAtYBKVASZdyayMKBNwhTKaCYEjV0v4qeym6/e/ow6udzH' +
  'dGXiT3euX5MjTAo2j+iax40Qw757++nDD3m3fS4xw6CKvMog+Bp07PXQj4VrUwiTOaymwP9kfoWUkKsDz8npaMUq04YF0AxAs+kYndkXfCTfIsgdf3g8k7G9' +
  'JfNKkTV8nakazjDNHm6aL1O0aU6SDksGPjcRxH5UnZ8R/qDT8zq3QZRA60gI5Pr6KCqVayg5lUrli2tAi0meqgUu2i1K5fJMHo3KUm5QhsBDarDblG6DSg10' +
  'Yo7jhKLT1tXL18T6jRsns3w4wyGLJg7akemBNChn2DzopHmmhh4fev9WrCFStDqdUeQCBXevJdIE8k1TPzB+Dhw9A/Bzxpy+Kt7ImirjPPzM2nXYbDhVmaq4' +
  '8QFiLQc+zQi0t9HBHMw6GB60fTJQpbBu3xntA7cF5sQ4t6XezeTrmcCBAEdoHxYAz4KLKE6YAVTb2Qdd3x8OgfwwWNfpVYsw6yPVPKH0syqbzBTvZ9bqeiET' +
  'Y5sM6zDwu6NOlAmtf6eK7hSG9IZ8Ubzo9Ier4ofOqBedoD+U9LM6U/ehp1v48wRNd11SdLJa3/N6LiD/oY9ZNLsYNx5ItJDfTF4B3frZr8GRFx10A+coC3Jg' +
  '0+5xtY3Bt+wGcyXkL6uPJoMetz8t7Hl746oT3HYjsstNuzlCt9fLRoEw8gOXB7fDL00emmrt7BcFNDr0qmbAiWE1rmRlm/zWCdof+NCOm7nvRr3egR/IfXeN' +
  '3ztBD+FoSMlk0z2gayJUQ9jh1wrMtWzvrJBoh5JUTos/HWZQWevCYZf+QC0Nc7JNskecZP5AKQZCnYmqIGVqerUj3ztBF86o62UtEAhkQ+JWIMSGcp3W8V3M' +
  '1niijthCkdEV6Anc/tVjsc5vJY3N0GBaGjLTamRy+jjbgqlipl7gRBczplDGd9bWLdRQQo6JTX3zM/ZMSLkm+WrQM19llwjrVt/76o2HlsPNAjWtbS5ln6Iy' +
  'lX1Sq6k7PjvXHnnoFDnUPWX2YW6nmRQw9hIbaR+0JRtv0LKT7/ziDAnZcLOQSJ6hUaQkvgtzJCVrP6Ep7snwC9Okod9RsRdKpEbqgzZceMQhDXl2IR2ZwWM0' +
  'LvF4KodwgzjtDkaZspban1kEaU1DF4cbzJhCYvodchPuII8SvpRbpSz0oxFwBBJQtbCY6yAzUyDk7IuONIi3pbkJrsgkPrNWrbboP9S10bbNNDt+CzY8vPXV' +
  'Gz/TpDiNbQqDVAaFmTWL8qv0A9r6d+XyD7ft0ZiowWspr3Ch9XxhEIH6opgut7W+84ON6+s3i5rAldGK+YlNVRCCmXjtDE0hczZU9IzxOPWC0CeVbbe9Pgae' +
  'tdEcXBVD3tz1u86xuIlxiiM3TaZ0MA7DzkedD4GodHFv0cJmfYKomf6gKkl+XQwdrytYhcgkddljZWWx+GDppC9ZXdRYI6d3grHCVxPGurbe6wnl2z3ByPD4' +
  'XvFxHfhAdfAOOmj3pDbkDtCGJK6bXY8f3JA/UarchBEmCb43uM3UXVtr+ETCDUDv0iy3OVueGaf0mwZkI5Uo/8639Z7PTFUXZy+fWYMlRmI48I/QKKjJ7RQL' +
  'gocTiy+IoSsyjkmNscAiyE+L7SR6uTpwj2bWrsH4aFO1RPzts9hEGDZi6dvFcEtr8eOx6jIgFAhXIC08s92Sq2qrLaNV7iIDi3X6s9wuqtV/vxsmcKdYklwb' +
  'glqS2JZQZE0Mc8VZLopu9t/vqkwrHcQGD7USyvBRZB20JeUsV0E2+u9hDWzvqb0ipHjlSnNxShOYnoNmnijD0c0z4w3puHpSxqFYwSt45KaxILac45AiC7Rh' +
  '3RZXMD4ANPTjDBt7hoMBlRkW9AmygDuc+QanpO33osypoGzYPA9/TorQulKEsJnMUWWFq+nYtMSZfgviCaEDBk6j4Vqy0Kt47qpUztiAw94orHLlCWlj6XaF' +
  '/CqpNY73+CGLnCCaZRisghGoB3ARZQuV0wBAlGcit8vCdJdUlFFbz8EQpIlD1+DT08CBfsUcOKTFMxOMoQPbAdbDGWgL8KAr2PZ5ZgBIk272Wkw26p64X2VI' +
  'zOx431UCUp4dMaF0P+N9Hrgd1xvmbHU6DK1oHgZ6aVzFpop4wyfskR8i9Xcw0XyK+ucMKD5bAnDRBfxDsfcXogB/wuf4B/6nd7a83hgdo2FYXq332fYpL6+6' +
  '0YHf1Zc7kRONQn255UQuX8xhL3OqR4z2Z4+/Ex7QXAKv0/5AAqgLmmsPTSsXZ5Z0iDEd3ptZwzJHgAJkKIy6unE6QwD/8ugyUUFdSGvItLaX6ze3tm/unL3h' +
  'RQ09E1NlupdcXDXSgHCTHMph3h67NynHheU33gOwmMjOaGprmb86g0h21anqN/M8G7mdxr1pI8WMIQDk9mi8fYo+AxePN2IjN+Wv/B7jd0/RoYNWRDTJ5HZD' +
  'b4zrYewWj1PIZAnR9FBaevl8QYwq8qF9gmCHbgqpM4s50UY6AP/uBncub8Hem5lSbMnO2CJdAO1R73Y1ieVThA7R9+zaymXf4Y9GjtIkxAZ8ML3skO6z66It' +
  'OMhz92VLMzoI80OK+HpC0V+/5Xi1qYDCExwpkBhbC0PUduKg0McEyQcE1XscBFoMD4uuE1M6AHEvcMODDGi4BpsE6Ca/lgZhjMn+WXG6G85x3zWuWfyZzPmw' +
  'JSXqj+GEcmLoRgYPXDk1Dzwx07tx8/rWrc3dZ8D2YnvciRjfSQie7LIIyQtzaBzo/lhx1WytA6u97wfHkuna57LkNuQocE7pqPOoNSgonLxI1GqBPXVyHU5u' +
  'qgnaW+GtrKbp293Mu5jXQO+0XfRQxltULoux4UlRUnvUCzvWFt8BPNAXKGPH+1kGck2xofX0/BFu6Vs7z0SMlW6Db2wz83mYMTsZgx1AYlEnMuEnHm2a00fM' +
  'xkgxecI19WnJ1kXEaSX7xcraOEkROPIAhc0N+rfYN7JHQs1Dd4xSWHR7s1vnW93b6LAy+O0gcgxm/TLMqRtf/qnv0Vxls+MiG5YHnLdbl7693bq1feP6zuVn' +
  'wYBjv9HZaJ6yven3R0F1sztO3Ry/PdhcB5tKGu66+V3E707XR2GNsjtWozyNEtnNUyJPTgcUjvwRkYKk0QlQwnhK+mmeFH9aMV3PRh6dWP726MTLl3d/sHVz' +
  '/eVnQCgMZ+bZUArV4DMjFUcnJhUYBgStYzBQftP0zjMiD0fPjDwcnT150Jjxx0sfdLzusyEJ8Qzk0YTz3x5N2Nm+cuWZyPrarX6u0H7n1+WNzCPnjQX7mG0B' +
  'O3Ukc5DQ8XEAZSe+yNkAYUF7df4mgz5BtxhwxDvHIYhteWPqloajds/DDIBAb9RP0T6O4xtOtkfMGUdPVtWapewNxF3mmsYmqdLmpjmB7G0A+Ax3UfEJ00uc' +
  'Z0QtNIeSQcXooSbI6bnx1RVvz6UD1shyppo1BWXulC1+g1MW4/JUc5ZEtBQemmhmG2imN8koEP8YtbzN67duXL/2DCi1PqL1LPzgMiBgQsQLLHLfFzpgIN8L' +
  'nmnc5O8K2TYxAFUZ5s/GLb7pd2P82z0eugb+9UbxFQgg5pbuezFqbt8ZegblPAF5lEv4DJWOsazllDhy4Ay64YFz2y0UI7bnBoHTE5tOH4Ts/ROgi2qiOMLI' +
  'rsagTMEkNOeN5E6t6hKlDZPpQyj4WiDFFtcw1QSWkJGAhoJy5YuOhIOzOeG2xuQRgAzHYjSgOo+Y34lxQZQowQrjOrcHLDgU0MshGkW9rluuWekipkd8atrG' +
  'fxiZGwk1wzESb1L+qem4lxp+LlYv/NHEfVy7vnt5c/sZ0GZ9vPVc5mG3ZL2ClZVKo96sNBcalVojryKr+dJ8s1ihCwuJlzISYjeTwvnXD36K6Uk+f/rwD08f' +
  'fkCJStBd/Bh92jKR0OfsQK4IlcKE/cr/+vThI7z3hO7Bjd9S+hR0PL+nU7a8K5Rb/G/gdlVlHXqgckQ9pkbx1wP11uec1OjnlCKmbcaJrQnOJsMQwMUvKL3K' +
  'L1XGnbcFpY36Jb7y64+MQZqJWQRCjlluPoa/2MGtATr+Q6BVGwEgZscJI+qrZCdV+lB59jmp0ueY1gUjYBX8v6AEQPd10qWKWJ/bqFBv2PWH9PcnMBtlE7bJ' +
  'oW0cD9BpVotTbzviIJPd+0eYXkqNtwBBz5wllUls+jAPGE9BOwMl6fnQzLOjl6B4aI3qE5PcppWBuIpiHIirIl0y989YWYRTSCdXIS9rqL6p4ubV7nmPcfUT' +
  'uvhHnY8Id0WJ6XdZJRq1erI92zjoiN62nNnJT+Ajf0hUjqLuga+AYv31g3f/h5nF8T7h7wcqvIU/mNjS8Mihpp6IGy+vcyuPNE3hzFgna/jIbWPDf/df7B0N' +
  'NMfAlE9P3DwZ2L5+8F9/zWSP6db9wp9TlFWILfzy74WiIY85YdZ7nACLAPwlr2nhdrW95usH73yiic+TaQdHebYIug//7fN3RIrUfcYgFh+udHV+/eD932gm' +
  'IlOh8YgfU+bTgs3RKbSvH7z1HpPujzhTaHItgUR//Ns4oVi5cPMdBxNFwOB/KjSzkghJm+4xTerPNZOR65TXvo76SNGF6Tb+77jD9+08cvdlYjUzK1nezh97' +
  '3GAhIR+QkJsoNbuaRRoY3mnjAe38xxS6p7NEI1nqHFAuWnrgdu3wmlSlq5k4n2zO2J8lnJg4qzig9mb6hPNhvq0knH/NW7ucg1fjoxrGIxSLHo+pd5V/r0Sx' +
  'NeVEkmrNKyg1gBX31Hfu9NzBfnRwcabRrCcCNL5+8A8/gQH+Z9iEzKl/o0U/psmYUfC5icEZ44fxqbFDMRsgyV2aMf1g9+oV8ZK4exdDQ+7dE3Pws+30nEEH' +
  'rjIn+wKm6nRA1dHDJs3FGnXgH4VkeDOGP9+sJ8dPAunfq4BLZDsakApLox9I/iHiVyknoGLymup8DFjy8AWh5Fl44X899+Lzjfoq/UkmRLVp7BNTLGqZE4BT' +
  'r4Y7YRVQAJKVbzKzfI7NO2lnnLWnW2bA5vSNj21RDtb2SUtc6IB6uqZm7sIcXeq7xmraD1RAUMYTr6tvmgmzLZjiLa5SB8wJXOP0B89W4PslTcOX4tbNK6h1' +
  '/BfFAn7JylTeXvX6pITm5o5X5R28mtdu1zr+HCjcovb6cH/mtIwq1uiy4JVqkUUEmYH9nEjCE+ZhecPCI5tjRnVE8UKwUjLSVvqB4IYab040WAEKdC6DnaRH' +
  'zxKsVnsfCVOrxQnRJIHSvJqvwrBbQm3XnyMp+2sNNtU6+b9/nzFzqU+AH7XmeCLKRSkcaUqhObGCUygzpZvP3PJU1SlF8kmi/Ve9qkrMk3ARufr6wU8fG6J4' +
  'TKMe2ODLl9/9P7Rx4RMij1IcM6YnqvXdOacLrDnO9BVTtm9srya1+TEb4Ody2IADF2ObBiBCObNCBBr+0H+EGeIdQ+8PQfDojhJc+fQ7GBeDKfITDU5Ccey5' +
  'h25vrN6YkKu9wZ4/s/bVf/oD6hSX4UJLzEktZkQpyeHdD/5W7PBFrnSdUPvYWQafvv+P2M3LfJ3Xk6xE8vWDn/1PsRl4VDE+fjdXcE/fQAsjtPIHMdkslGcS' +
  'MqyKVgZsvdLuPhdSsRzrrYXY/vzMk2IXTYxtHGg3E2UvxDJCnBk7sZ6nnUSbdeOcMfu26JeEb8GGLzd39ky2kJBOyZ1DT7ISBNeztKnpxN4cAY+V1s9IHmQJ' +
  '8vdIiUEb/pds0jIY9dsqrxhOGCj/GyxTJUR9b3BxJiniLoLQm0Vuzm4wnyt6/ynRfqal708zHudO8fGwnk3z90is4P+dwfBgPT4yUptTkvfHzB7fU6NlueHL' +
  'QiPyBhwhg3kVMsbUSIzp/BkMIWcVMsb2FhtFBBliYqNsoYG9TvHdmILFG3yDg4tBzjC+fTeLASKwB054XaYitnivzWLk5H2ax4KO0TGE/pV4B7yZ9y5mqWcl' +
  'rwCTmnYSPmMzBIsmj/Xino6Q7KAAXmDbNepnQkfYNBdbGTLgLwo5uT/DAqDPnwHczN9+TwubjWxAv/ZPhWftQWws+RvWOnKlogHWgNvHKJpCeJYnbY63Ndoe' +
  'lTzXZK7l8RnY84i0hhyblDjR11g0LHmLypJnORYStvZsM96zAvrGkTMtxDdeXv9moQR6ubtfAErDqfSWMq1/k3AO/GnBlBWNspXtjM0xjSMUIRoGlApqjCCZ' +
  'nRewil/tYWWrQPtL3yPDwwfMq9mR84QdbQ+VX+PNjJI/We5SgAxz6uaaBvLNgaoMULYlRtXvSCtYH3+CfnMuxHJf+wknaU5Ou7jiRMEVjfmVygoGVyxVavXl' +
  'vBAM8635xW9NkVrYwCpWqMTmzA7bGx7SurL/iviiZTaqsH3+sSxBRJkBqulbeTrPaUoRWeEXGxZUZDT7wpAuS2RW+UQx+seEwh//DePvbxSwn/F3ONr1si7l' +
  'Yw0k5Sxcz5oBAueTuNoPz+R7hliLDf23pw//STmsv+APHjM4zAx+k9he99kk+KUhIL+hPfqfqnJJX6ovHmf7+ZOFgqYTOTbkWDJ8QBmGV9hA5PqptseYXkFz' +
  '/zVzGADv9/GiPSc9HYR8GW6MU1qr1EhSbqCS9vnQWn9kCNgP2fLKvt0PtAfatjtbRlIiId3j5AQo6+hYN8pJRnMCoz+ASDb/sYs03gqeIPDQYuCGo14UjuM8' +
  'BQn4OIFw+bSp7mKWNOgWyaiW2FKPTpLeTDtF3TDKYcCckkZ3+cjOu3I/SalPA4WyA+dVBTQKi2aYqeUOGMf5C0EhBZUcINxjc/pjx+hvGZDTdNwdDfNGHhcO' +
  '08RJk+on7G3N6dkUEzGV74zhXNuv8h0sOTqMYKvh1pv7Tt6xiBMMCfvIHhK79tSYFKlQPuAxYxof/jYM/P0A7e6ZYzB3fpY0kx3QmmWHVhLSykosVONPXW7u' +
  'wOt23cHqzJoFHp48taXy+gtaJq/Db6NbtGw7QXUfewKpv7RS77r7lecXLi0sbS9Wnl/eWNy8tFRepQzAXA6WWhS1+XB1Ji/Lbc50VZHyn1QIXsyloWMWqueP' +
  'qXk8WejGaqVq3pp1Y+Krx5y5ZkLOr1QtTl5VugaZDrP9ubaLwQwjmoQ8FnNIVtjFoqyuCkPIUu4mhhug3B0F/mA/YwKXm1xe9qt3HmcQSVWpMScAGkRjajfV' +
  '3TTK3o9G7sgtGPuaQ7QmYC31MBnjUpHHVgh9rPvqcF9R2rqK5aRdwKVjLkx9dODDJDsBnoHGMw2wKGWRFUSfGdicfXw0taIninK2C5InygJzNfNkmfKziWvm' +
  'EOMpD1GLjEJEk8lEIpo5WbB2YqiO3Kc6n/bpYyMotEyU2KDo9HJiE8xwj6kDzkzvTUtIjcQKEbWC0N5RVjs0Ms08i3iQq8AggFnnFadudxLuyfFl5c8zfarP' +
  'zS/W44PNBSI8qn2Go0AU22JGFNvnGaHSsXqq9giW/LbiUDGiqITl8br+0aAlvtOGBr9TEa95EVDuzmvl6WI0nl2ibLVhQHngbPBqz0CjrYaZyG05x9qWVjBi' +
  'wng2sjWpGTny4B5cxcL9W4T+X2SrGEUUn7FU5cyERCmBLE+OW7DkxbSQmOV2kcCaIqMpKWrxcbLIuDS/tHSpASJjY3nz0vIEkXEKTlxAfFycLM4tTS8+nkZ6' +
  'pK1ml24/n9n/sEiEaLpYXEb7S8kVloE9CeeLdYLiU1WkvI3HcIMoVXBc+3ZFKUG8krHZKibR+Kasq44/NCp54/Uvk4H4VihylfjNY20H4NC3z+yzaELENipu' +
  '/K/Ikj/3Yi9aHXndF/ej1TkluVzu/lXsfJAmsKy50GLrEzZYvqfspwhwZdJwYML+7unDN5XJ7lOjYLsFul22fMzJtYwou6LyX311THDexCPKJpWefKYNc1T7' +
  'oasT72dVcJjGtMfHsrL8u3w+NPMkVsIzu9/z205PHmzCDEB84Lj0fbpfznPoIgrRcaWPxM7Q7Xh7XkdwLp0i3t3UCE2gyczFuSJyEkJkz8YlmGyCQZQy8zdm' +
  'WTjNLlVCyFxLJ57iR4WEX0R7p0DlVqUVvzjj7+0ZFgaz7TFGT5PgWvYhZkfpqRlhCqkJs5oZdjoNal3BUMwxmJURqvlMYjO/lWDMKXchosWcuNzB5BH5WxHe' +
  'GjtfdESOTi7+SqwPBiBBdFxOHJ09NhJk5Hk/ChrKnzMMfMY3f/pYqOyX2a+qo/XyIKI6r5+7chzXwEcDVQKWU0R3FJtuTtWbt5Wn1e+YFnNV17EujELASeUs' +
  '2+MjIRyjOC3YwNbrOdCi40gCezZOoit4FkDr0SRkuLX9WuLMQ0UkzgCkp3/CYYot1x0KOnhw2yWbTld4A0w6QeYcPPa2Vjy6gZkr/WyTM8IERKteRVSrCeVw' +
  'xqruz064wOLU0t9TsFwMM22hi5oXLRsTz1s4ralwnE7CsoVKVsHFtuOJ0ibjxTyTsTFZGZk8ihxfnGB03Nn8wfbWrSvbW2LzB+vXrm1fETeu75gJc6czKZLC' +
  'sXQm9kTDxZa19g4GF5YV9kpHXVdsHuCx6J64AYsbnsKsSK6/UxiNC6pvS9OYDRMqzS8Mtepztklo798vpDkOtLUo8Pb33UBPkZyZtuUw5GNTH4Pi9xsdwcQa' +
  '1QN1QpqPRKv8G/gOnb2kLCZPtFaTfdqSbYQPOF9I7mFrPocUG1X+IPW5fI3oTE8a6XxqGcGihA0yL/2EiFGeoXFT8anSBMl8SsbgE6kMeQNRe4AStn9PqQAZ' +
  'HIuH1eHXx/CsKvDhRnN+YXHp/PJKXSnF36OjYerr04GssFPseilI889qMfxUuvzsTmrddIeuMwYLuo7XOx6LA3tOL3QxBusd0vo/TWSKSOb9CEb0srUXjegs' +
  '6q98ogNUk8JDprfo8hQ43e743GB6Oc/CTitJ8Wgwk1M0Uhlp4+N+YmvkMoVkQ9PbpzPRMgQJ5m37aydXykzwXcouK3a3b17dEaXta7BTN67RwfryHwvvpULL' +
  '6CQOnM7kcn1S+xG7btAP9YjKGSx4UqWrmRN7e8MIOwcK4cA2dfcwyyXuLHY3U+igIsEPjMC2z5igfT4uaml6IELn0M10K/jD4XEVBq6cCzvOoVvQ7Xy2QkXG' +
  'aTlK7GCdfLYsr6V2RbSDihj1KqDCVIQDUqiMBbUC9ZNJw+KTGPzmm+T2ej+2mhqRnKqzVfs479OHv1ZBnFJaeJfts1bbT6jt9+KQzrMWHbKD5ZMs5OsH9z+F' +
  '/30s5IEPtSloe+fF3VuKcuhGMk80fVpFK1jOMfJGPd/zkOcMLGqAKDzcj+F//ywSR2FOP+z2IMtGkDPixSlHPD2/zDz4cO40VEIdQhgX13eD38mhEfporqI7' +
  'lCN1qtCprKO4Y5ihBbl1CCDXbVl/JgepE9mVKAQj6egylOz5YnFZZ5U9fnf38rXvP4v08SoXw7fmB0pu4czMtfBm6BZJcyh2eEAg+mNC5AylfYptxUmVw2cS' +
  '7TWOMkxmrXaSQAXnmKp3MlBicuJAzNyLRPjBr8R1+Fk8JVvPDzmB3M9+KjbpYrpUfYmzkXkp2pL3Y/1TzcJEvxNpz6hJg1CZCJmZMF/jjHOq+6mtclMlunl2' +
  '1tGO30f3SDhZNt89AHbYHetupdMO3X41olerbG3MjefM5CKK/b+pz6m8R3KbEZrPGvEDluh05tovtT/9vvaQP5I2KDyRUwTiQkHiBdJvFQh25VbSd7NnEhNi' +
  'ZWbKWK7XV3tuhNU+MASXWBp0JyMmV+Y3+Qhapm8ur7O+GzlTBaLktp93uyglNmcAaUsGKTaOTxD5yVW9cr2TqdGTXynM2szzS1mbOZ2PtusFzIRbMFuj/sAw' +
  'luTDUYA15CcosUiiMRq6OZYo/kSdwPqIlS5OEiYPm1KgYCq+kPahHT3zrqXklYswoMmGImMcRc8PTbH8BZ0euTJcseIPgyjwe2OLP3BhM8/ZP9NU0SBhR7Cf' +
  'Ov4wGVLzfKO+sbLckJvm6wf//H+yMf7LOL0vRerqwKz3CrtADFeirl+HA8u2uyGaa7vb+/rU5nhjX0HzxfgTHq26qAvej99f3xGYIRtWshJHZT0gSUGmgIkz' +
  'qFMitFs3r1SyPRCV1OFV+vBvaDvJl6Xz4x01Vhn99aXmbjKk1zrznT5SqikXzW/eYe9lpc2OtyqeqNZEkWzlWA++6g8KCPCXXNA4A1ds8oYRm6QZf6OGv07U' +
  'q7p3YIhdrtKWGo8zgOGEVYyZnkBspukycNHUeCIlY5p9iF0VNidqLGSL3G+/FdNipr/yHWXQe5SUCn+nLt7WRQV+I4+vazem2se/1lstvvhUpbb6eE59g5ZA' +
  '6eR8T8dt/i596py1isQxP+sotaQeZOWMO8owSNqcVoV9ZuTklJbLvyXy8q+m2TJO06qhLeYBVWiCBpZhmHfWTL3VD/fzac7E08gFwlBP5pk4ayWp8ImkDT8S' +
  'L4p1EAj7VD1moqKEkxg54e1xhQ2mEyRTTZ8mCwit25EfdKttkMBut+gvUsY/IuU1CjwiykC34QHP+6RiWNsYzCiu+PunshG5QdDz988yyke2mGdHyDY8ppO+' +
  'Th/L8+x3HtcbajudDAl3yhXnEOMDjnaeKFXsuk4fNuVNH/i2KN3cWN8sn2rVaQxnsOYnEFkTZsF0XnEOE8Gk3O0Y1r4rDwoCE6McxdYJB07SojmLGfvzns7y' +
  'GOeAYfZlcdhP1PufGhk+Ho1ltTFD1c7T3zF//X/e+JvsxCl6OFnec3tennVAd17FDYyMzwiOIagx0jzteLPU8IUf/Hk42hjUo3a3mxc+O3XCvbdzcgQzFvvJ' +
  '1MQTTcRHA4xSvo7/oFFAiogqgR/OBB5XKV7Oo+/D2J0IQ8uvqp/Y8AMlE32RlKGkYFq8C+3nUP6BUuJ4kmU+LN4u2gVjW+XDOKfOiWqNnDJUl9YT/STjyaUS' +
  '7SVmxNJ9kQAbaxsCow28O5lsojn23Ns3LiBQaE8WnwhcJQ9cgg8OBNaEzZXYzoJcf652ilFyIi3+054q6QNjKsiPU2ZpLaQ8sSiFsW10Wn9JbD9M6BYPObkU' +
  'm/A+N6jyb/WLKl9nWqMYm+jqDIitMYwXJuYHxdO2B9WhG6BbPTtBLQhUF2dWyPXvDtMpa5tnkeo0zrP1B7vqz8RQRB6AO+iGk0MRT5dH3qKB7zBy5WOUGQNX' +
  'SiXIlxQ5v7KRsTYc/JppW2/MZwm40/j1zdKKy1lFFU8yk9KIFfhHHEm/NiZLiZTAY4oibEuCzEMiY+5tEh8eeRG6L+PJUrXWkVPHzx1QeaqyppGOEp2oYBT0' +
  'LSxPYUAzDfUM8FTmpTF2pSLxnLJHAHomy/ZNt7mr2NwyfV4W7iXP0rF0mlSa0xlkTxWlOXVshen2vQG7rnMsbqBLDA9lYzAWaBI3Au/Qgfvw86a7Nxp0y6c4' +
  'JzGkPoqEXMZBhVMFAmfYQ2Wfp46wfJZlS3i2X3T6w1U0jHcpu0EyFs4OfpPDovCqrLC3pTH1Ys7sGJxCDok7BeAd8hffGsSMw1MAHNAH3xq8l3wQcqo7o3bY' +
  'Cby2m+2OEqXvyYMVWScN0Ua4R81MPrvBpzRGQypyXTCiM4NkMTVUqlg2zHP6UBIrJJ/kgC41u8LAG9WHnr3bN5TFj02/b7GQv68fvPWz3LKeibQ+U4UF5nqe' +
  'Q+dM/c5A8NpOdz/ldL60cL65saSdzsVHeZrzd47O8zmhVvHEDNtn53bWGmEy/c9n6hpj3tGV/CHnD9HB66w5WoW2KjpK/i1yHD1IzOoTs0hqfO7u01jqf4t6' +
  'YFb7UTJNClv87ivY7rPZgBv9RTLjyLM7VJc0duoNENvcpgmoWZoYQAOIE+173TFERZ9kmzlFeFOI52OQi9CxeQzGkeEHlmOTsfJNfRBCBrVlIHXf2R94e8eY' +
  '0HEfHxQJiTmlIqnLkxZLhQwjxmOEYyZ2nfM3nEGg/SkyjyVXKUdKtJMIT2FNmwJB0kmMbY+k6n0sNTk9GPtOmEdKzUgjhgZjasji9KmC6NcqW/zkQgZTABW6' +
  'vb2cJM+HntOrdrygg8fPrGX6hNLSM0n8J6FMHbrc4S/sOudfUvjTVOf8nDOvvXA2ATuZ7HrfNTKx5TvSdiKfg3P2vP1RYPi3w77T662hctTFnD43d7c2MlIq' +
  'rnXoS50Ykb96lqoTA3wt58gynhDCF645Z3rqV0m2cwKDAX7gDLq93O75VX7nFMLrVEe6R0HgDkC/2Tnut/1eDmQd+Ra/NC509ON/OSuANv2uOwGcTYqAzgVm' +
  'Y2v3tDlnvIHYcod+6EUFKlFFWIlKvp5Ziur0wGCxtW7gHBWFRr3/DMCRx3Jv9JwIVMa+uOS6Bezx8UE89SF8l123i+zyjbo2zNdri6cEeYsiZwCz+n0vxOjO' +
  'ggBzxE382TcF7xVvj/wB00Pck19+8zDf2tnaFTdBj6LSc2IIKPInjXIhoEdhN8IvM900p6zUAbT31ph8FdB724/UG2NoCpPeA38Ir4tSV+dcmhPS6CBg+0fl' +
  'U4KLWYb2jjHnTCQyYwgQ4AG9hO9c7k6dY+N8fUXePCWoGNz2QzdAcJFAoYcjLLTajv4QvqPPihQwPVto1/uYz7lwkcQE0Px1sbKrRamtErtI1OH4vhaJTk0U' +
  'AUlGypLMpNCYTOBqH1pd1KdSKFAgre9+9e5/wzCdmGi0KDBHUnok8Dq6IV3/6IE+hZ84r69EafQLSAq8c+CAJHZR1/jQknZ82ORvMg55vcXOaBVJ9Fhm9Ccj' +
  'iA4hkrVZqbEXsE9NRVXOPeo4o/ikDOa1wm2pr9+qElC/V2aUj+Kgpd/xV6oWqTKAfKRAuNAOcuYZkVEwNrVkYypyKMT9IF4y7jiMqqo0GB9GuG/oLqS4/MGI' +
  'GjDX4RB78UAe1w5oUdoNRqA+7XRQKH6JUjQ9LEtzULJsF7l7yc4zNlA5JwzKrKUjVKXyx8qRY4UxxOWyktWbc7SDAupChtF5ISfb9Qn8uzI5gNwjxpLGrl1A' +
  'AFZ/im9clvZ2JBasq7UvtNZ26aL7eu21ppXraRb+ICmlxQRzvNOZkw3l+5xPO70H/pEwEPaUk5uZVkQHOvxGnevh6f34YZV3B/wnlBmAIx4fZ+QXmXaaYWQ0' +
  'MBrXtzrJSlkAXRCkwf4p53i914M1o3zYaAUI3B+NXFi+I9lJOOU8qe8Ytu2B0+653dNN16kn7CrmRHcHWKxcXCV19VQzdn3QOxbkOwpFB76FuVO5OydPlqH2' +
  'xVBdJQX5VMEihYsLoQV9bDkgsr26gy4KMgUSgkl3GdlZc0spZHnkQV7hT/MGNSGDliIO71FVoUetcXWEBIfIPeJq3ER2/zWRZqtABIdZeFSorF/ZFrvsgEgZ' +
  'YZkZ7Tjq9Q78IHkEQpZI0L63d/9p2mEatr4i9QOMw/yfE+/6YGyHFJjOkYfMx3Ap+O4TRZ5/a8bqciY8U0xIrnpRZ+u7nHZqMoxz6eKtZ+J8bZ+p8zU/j759' +
  '6LfYmBkREoUQT+6MbVfxrGohB8LE88jfiIM2Fq1yzvvGlR2siAUdymspLcnsgVL8Tp4X/sCoYSvF6S+0yMzhT++qVKrKR/ssPa8s/Pw61uwya97muWHNxJft' +
  '6tGBG0x56AAPsFB5hGT5nJIt+sZO4eJB/J0DJ5KZ4gvHohRsmkQhmf49u0oTR3nnbL3yiY4RZJeDgHnHgZ6kFETmrMwl5kSUvkfFIeReQBMUZvQ7uWPeNH0x' +
  '7OP8I/3jOHnsFKSI/O5Te9CLZcueNhQ7Vei5sDe9nZWnP1H7+R9+wkvzIW/e/0Yd/R4rYz/8YmbtVKAnfMxZ4XIhl2fOLs6cLhEnEzByBhIVj8Ih1I8mZuqf' +
  '8mDBtGWcQ1nG+cRFnJ99pWUA8SwLLY9xcrdP4+ReyYmKNlrHbT8mAWFBj/nU8uA/vCl2bn3/+9s7u5evX9uRLJptYx8yDzfKFM6ltIG5hHXhMzwxcTaC4tlm' +
  'hznCLBeAzF4H00YFt3tumArY29yaX9gyBTJbPi+Qx0RmTDF3MR+EOLkQWfTIdbK6ZDpH7GlD/RankCR/AaCIpx//Nj4nqM2tbOd+knFCay4tHHJE4INEME1s' +
  'nX+kGPXbSbQ1w/yUBZ6C+35nNvkJEUA2+j6Mk+fTWhtnerMWNRn2tKaffqLk1vvW9plLbp6EtveHdBqLOCTx57qSGleD0yGJT2R5uUTjrPBIsEhOoXesY1Cf' +
  'q5lAj4R+NSebXHb2DEBPu7hrOqNDTN6VxFPsHLPZh3UMWnWBkn5cdvPMKOIvfyquXP7htrhx8/r1S2L38uafbd88G5LW2ztTkpZx1DOp9I6zJqRIEksO40TV' +
  'jEy+WUfOTB8j2eIo262cASNfhaxkuhTXXpdHfBLEMyVXPwPV19rnTHtiPxHvFS2uUnTyzBU6q2ao7Pqo6yeSVeRTOg52joObP2AnY0U394n2Llk+QsvVZF0A' +
  '4f/PWu1WVKwUC9hKlZQG/tgn2BIz64G3J35Qmyk/Y81aOxd4pp4I5hMIcym2S7KPjCZrstsaECocum43K6qiaZx+lVrqfHPmDOJ/DR3c2GKPiorVAHNnFALp' +
  'G5ul0KweTaj0gVD0/yOuOfOxycV0XgmeOvnKwxesk9GnjjLm5NE2VU9RALm9QEwV6bPsJyIyE2kKVRtL0pVFg64sKrqS3InZNaufCZRdDp4rBmcGdfgGQQ2H' +
  '3qAYnBa5+kYns+8XnEjeRyQh2pvVSHGohLQ3dRqOR7bMSfsOE30WYkffVKQ+LtW3FKmPVKyHsdQZgkng+30z/PxNolyPUmtA6/KmLuo0nUaO0pSsA/AMQs+/' +
  'Xb8WV0O0Rbv55Y0tw6f1s18ko4ne1VrRA5rMk3qw8EjOXF7BMTugQFZdeqCs/UYlsjhH4Xg4dRkZGV5wBj4umppPTVFuXP9nI9rfPlPRfuL6Fx/fKWwPOKgC' +
  'lTYMdPiSwsng70++IY/VWeLqO3Hpcp66RCksS96OcTYn3UxlnKexYpX2SxnQZNsq8afh88phMqmkIcF+2yktLlUayyuV5sJypTa/WDZriaSe15fHVw2pI5Fr' +
  'ppX3jJylExh+siQM8cIwcoIoVZbEzPu+VK9nZOoYIyMA8o7aWEdokr5pcIRmdgUKjE6hOueZeqK1+T6RdhtlGtQs9+2x/q85fRIyAzGTQVjldOEZ3FxZspeB' +
  'I0Xy2ssttoSiO/x/E7lasjZMan4ScZOso/xcx+8l0ufZo5uz9lvCjEq+Civ/rBTLeMcZtiyybX1KMjJZsd7lOxlkAV9IBmAKXRBL7vQP1Va8rwWVR4k0s3YQ' +
  'adpUiHcB/NgA91BPiKQz2hzzPv34A8H6yDTtfWHaEaVLNReDdBDxp2Ym7li+tbD0N8oFFwcepwt/TazpkoNRz1/a2LjUXLD0QIVMyb1J1kO3eP60NL3rOuGB' +
  'Kwlec3Gxov5Xa5yCopkjm0/Hmp9PS+zoVf8f8TltsxpsNZHOmF1wG350yYkOADrACMaKBzpemHe8DDUoU/x0KtL6ApbIUNPZ9wbeKIiFU06DR57zFmawTZJ+' +
  'a6aQ9qtpmYdZQaJoz5wZ/uYNaDI4yl6u8YLU9SnzJsJ1colDjqTa8YfHScG55+5F2meeKusyPB5bn8hAn0zBNxnG/savcFm/S5xpNLxomtKJeTPF+12G6viJ' +
  'sdqPVbK5L3X5RO0TUab7hfqCuHZ997VL129d25L9vMVKWwapo+mdk9Osjft8l4Ip1YOHsfU+I0r/jV+JbJKVVhcNehLXL5ZU7B8No/IjRcm/UJKUnIdPySQp' +
  'W/lD7NaAsV91ByOxQeuFI49ra3DNm/sI0USy9CzP1eZMEooDWba920A2InesZc+qz5jklrZ5Ec+V85KMnctTGzXzlImvH3z08+xRArUsEBYQ1frunHmq7NSQ' +
  'Zmf9wXiccjaghdPlAIBnU5XZYMlvm+dMpCk+B2siPxibJWJr4/pfEH8ROwf+8CxWPJa61Lrr+qU6b4pE/BwcQMo9HtuzpOakS/obGcunY0cxHptxF8Qat3Ec' +
  '6psDP1OSzRvN2KJw+dF/px7Ib+ThLeOs27SukdvVPd9P1fYb5xr5GKD/ZI5DDT5X9SLetlMAfW8CCfr/gBPkNp3eLGQRt2xvsRVCF3N+9xsz49+mA0KYC6/j' +
  'FgL9ofZmmjrxNw4wHmAsBG/septTQpKOZbGYwTcGeURJtAs7dh6wvvitzjaQtGK+qNx8vons+x+aEUQPsv1W36JP5/a359O5XTj7kh2bns7GNDHUclo7tN/3' +
  'Z8YcAFJwcbmkR+kEz59lGKCmdDjZ1WWSlWOK1oz+phIdHYHeXyDdrUzpIm44x1gWVVzFoyldridcDGn9QafndW5j+oiubIUbuekflcqZZfBGMs5crHe7sscx' +
  'h/SGBQ8aGoWYWlUySQhpn75FBzVDl44chq7wBnT2UHrkRd/vOr2a2L7j9Ic9tyXaf4b5rDnOpCI2PD4Eeevy1ldvPMyLhBvyyLGWKM4fh6ytFT5guHD6A4a0' +
  'qjOZwEyV9DdGgbEnDE9Z6nv91tbl3bOv8+2Mul5ele/I93tt9FjnbCkuqEy12TPObHG1ZbYwGZVHsT9ditkSVC9RlWrhMNBzgG2R4/VyIuULF4il/gqGBN/k' +
  '19JkboyTO8Kzx3x2Zu0CXcA/SGbgnwB/ru16mGYGfuAFZS+MrzqcKE1ebtGI+XIOv55TLeERCWM8dD0je+gK2Ofo4Lg4s6D1AK6svHbFd9BMSfsw6upW8XP8' +
  'l8E9G/zc3Lx+69qzwNBOhzKrrBXKfg4iBUk8XFX75Nzgtns8qU7Y5oEz2HeBEYQhVkHLLg4yba6zyGgvI5ZvKB9K5O50ZPqzhDqOuk3HR+IcIfz8SlV/fBow' +
  'r7lHGkRRgvUSy5jtKAjLBQEeuEfjgIXHMaAYmdhzB/vRwcWZ5VOBTZkJg74wwS86w/zp2QGdQ7v8ntkpIVfOUXdETqZYtyjjtjGiKSjXs9o6MqmmN9jzM7dQ' +
  'uzdyVdZIlzILTd46tw9nOIfCGpXR4vwHqSySevawoBY7V4xMCROb3u4T9TUaV+25+OQELe6ABud2BVL8jFZDD8Sk8a1mo0rgdvNrK+nme/4+yN85KBSibomP' +
  'nV6kZBm4Ja7DRtg+dINjOoo7AZ+SzOLCHKabWNNvKWldC30kOALPNaxK+lnkO4YEeAHz1g+jtXOzmPgijAKvE82unpv7ThFWZNt+yaRFfJd+bWKKo8mNfGfu' +
  'HGx8kCZg77ttJ3Q5t6m4KO7CWJ2h92fuMcaCX/6xs3O8GW773uvRa97KtfXl9l+cHwznvfad7fN/1hk69dHS1tWZCn40ig62fJwi+JBMbKiwD6vL7nxnvqb6' +
  'cYbDGlAW+gI2t4P3bt28Ap8oL0HyU1USoxpE3bZux/N1M6ANvg4Ldbmb0S+9gNZ04LUbo85tN8oCDoAKh36kW+zDxnUA7/Z3QMR2A2p5fmG50Zg/v7zcqC/z' +
  'eIdDetBomY9aR2671V7odJYX5leWFvYaC/N77uJKe2lpZebcvVU5699f33kNPTkX42EzRtT2fX+/5yIkgG2dwA/nwrn1P9s77rTv3Lz0p5udre359RtR5/LS' +
  'nzdffm17dOyF148bx7fqt/fcwY8Xjm4PD7fd/fWb/9uPz19avvNy+/vVneuD9ZWjaOGOf3XOveN2ZhjNfvYG/CcueUEYYXlysT9yAhiNIbIKTlqbyn21F3gw' +
  'K71jUKCiEShjHVQ0ElahR6oDwLPS3mjAchB98H3sqFQmPAOKiavXxvxof7pz/VoNd8JgHxSdko2XZfGSmP3rWfgrZ25Vfk3J2waIt3M31nd2t1/76/9w/dbN' +
  '127cvP6n25u7c14NLRgl6qOM33h7ovSc/KgsAgAoGOD9V2ZZOsMaLG4wWxGz8tertT0/2HY6B/EwSl4XwKfuXUyw1vU7I9SvavtutN1z8efG8eUuvrZKHbq9' +
  'MrxZI5JWk2odfDeLp89nV8W9shpN12wN5hWYn2ywNAt0Y5Ze7MqGOmG4696JsCHSWzGH3Z53x+2uegOY6VZ99ceom7t3Wiv0f6bX//n6pcb55roK0dhubi9f' +
  'qtsaZ4Z9LqmEytsqWIBCOlQBK6M+657T93rHrZCyGQHzqlRh6wAL5RuV0BmASop5t1ZneXzeYOAGWIMEx2aryJqLL1B5Xjb/1esvWINrbDdX5jfStbOen59f' +
  'aCwuJuNAlo04ECzCJZpon8Rz1lWaBDVOJhpOFwZXFyhFiCX8QxEU9Qr+f20RjTqzxC1eskGPLRMLC6koEw49/ur9//5vn7/DHCJu46CRbqJRmzeMGxhOw2EQ' +
  'l+SmkVuT7MqPzUNeDaPhhB3l+ZWF9fmN5dVU7qdksIsZeLkgAy/jEmr36YCCNGsr89vHbwsF2hxsYHbrP05WIP+drOAtT6zoE5DsBee4BaseKzXxsTpkaUVn' +
  'xkXoYnNoC4018fh9bZ82lhpjStSu2NzYWtxuWBOSEf2zkpoQiUscn9Jkk1Pcbc+Ll8kIR/1AnXeSFlN9oNWIM7vpgjiD2R23JOMUwQiz5snoKWuwosRBIIrH' +
  '1ujV2ushyqP0BDUazwZML6SdFo5bsimybEQtJb9SUFyIg1Lu0zEK7Xp8yFEQdtQDHdYKTZfUozTk68DBxQ6xUDXyfSecw6zZNcyOxSNGE1/PPzbOQ/OrkqlY' +
  'UTS5Xf0QCyz25jZAAN3X8VpGpF2ijzfTjcz5vTH7cGnh/MLyxmoqnE6hmYp01vmBPlKhRV/yvvmFWrwPW8Dhhn6VFkima7u5vb51dbvW7xrl+MxdwdSH6LBi' +
  'RGhOQREJuP7mgdfrlrrEh6KDwD8SoBsKKilemt3Z3r1147Wb239+6/LN7a2WteVNwSIUAz9CyPBWF5navXIJ/ioEA/oP3Az2449dWNakJKBEKBQ3gT/oj/Aa' +
  'W5mbE8T1agdRv2dSGnVyv0A0Unxi84nCyy+sQ/RWYOUTmvL7iXBNI0L1XBQcg8CAENaAMt+AKfCA9YF6VLLAr63jH+Nx7cr1zfUrIEXcEx0HswSWXJA87skZ' +
  '6LbN8auNjnMgX/gTeE7CysW1sUKKfN0NO/hBSO/vkCRWCsXFi2Iw6vXEd8XsrGiJsFyTK1eae+XFC2szs6/O7VdEB78p3Z19cbY1SwXbZiuzF/B3L8Kfa/hz' +
  'n37O4M8fjXy8mJmdgYvn51dWZ++90nm1rEHZvHUTQSFISq919vZrdlp+8dd/LWaffvwvs/qLvT5KQqUBfQKfl1BkHDpB6F4CSS4qDfCTerkW+Vew4Kgrxzfr' +
  'Dqq3dkDeu4t2Da8/6l8K2ES75e17UdgSzQqeG818QpKb7n4LTRUAQsQTGIUwZbg78D7ezOr6+xvUdReELjHbrHaxZbgD6j7INWIWVJQAr49dJ4DLAawgaIpw' +
  '48AfBfYX3mAUucYtgA1WaxYQGTbzuZ4bCZxG1O9ACcFLknfREyJ4gfnua6pE6SaIvK79iJI6Zdzn85b2A9QxSOVFDUBLznSn1A8BYbyQqAbrATyHuIB/Upql' +
  'l1jUjWrImjdZ3ISn8CXfJm0fq1eghIhuYVQNSrJNRFXh4i9E2FluCvYdWqr9UVRitLqbbAYl8YqYX6jXkSLRCEihFwdub4hUyxwJ9nkVn5aQzJijQPWfBxKb' +
  'AxgE/JUh22oTD75N3gYcDDabIMj0fUqJQGE9fiy9b4iHrhwmaSC1CLgHLNZF2M74Yhm69UOXh4AEBoesR2c+gxYSY8lVZJLvWWPF6T13BKTZP6rF7cOT+ALQ' +
  'JgaBzZJbwAf8/RKleapIvRx++LevoG2zAjtnAEyY55+1OdpzNwIflDy3FLgg+R+6NBHE4uJ1k0aejDVQxr/5hF2JcIw7RBRDP3jgwSWoMu4deK9PdWEI52I7' +
  'IWWCxdukwiYshokW49Lc1IhdiEY2QMYs/A6oNU9LmdEEwbXtaTyaO4ZL1lzXmbUXUZYMVxOOvVk5MS9loyc5ZrTIkjwNYkvOjMly0RjKYZFe9tiCNrEIbqdb' +
  '7aAvFg3g9G88lPS3ibmWhkaa6NiLrVZJtu7fntFzLVGOOI80t8/Kqc+YP9rwAneEBhI2hLE75ea0d6FE1xJlquVdGbfi356iBcwHrBq4p+kZyF2u6NKWEiXM' +
  'MixUNrGyRd3wPXvn9Xi7GVLcN7YJv21kz/a4KKjoUkKVlQBu0K3idZEEcKpJ0waH2Bbv/ETutzPZRINnuokG+ZtoZ9Tug6BSZA8NTrCHUA6xttAgfwsR4z5k' +
  'ri0XDF4kxbMGNL6P7Wb3cpjeZOTDFrjFYEs54fGgI/TGomclFiMrMgSA9w2pCASqc+R4KNyDnL1XmqUvXoPWQoBoOAoPSnflqo+8biuW4mpwWRHkyTHv0o2K' +
  '/IL7bSnZni+BncN0uKV6RTSa9bKCSr/FlxIR43cXQUxS7eLWapGcWxtgkA/dZqumpbjQRPsgOhw5wUAODWRXIlRy8lBV7OAh9fTcgT6vZ27oHKN91pS7vO6u' +
  'f9sdwCLyBMZzAHLPZX5YIphQaIX1q4iIrackPcXzD490I3suAF+S5oGKUFPPgTSA9Deu7+zOqmlAkgVyYgsGOitl1uru8dCdhRcRpeZgY3uDVXInu9HFUbRX' +
  'XQY5XX0OiutX7//jv33+jhodmRb+iof8VykzfMmMfEZnROAfunOBi66QspnO6wt9ruQn5rmOOBXQr8ycQg+lGYE14I/k6R0JEWu+v5AZgdm48cBqS56ClENC' +
  'CtpKWvavtxHEGtAUb39QuqsX7p5eVkS2u/dQMZLRMvfKJk4JuXC8RLBcpCWUbHwbgJobSJ6kudJd4FktQdy1whoCLI2KeIepetcsz6JTI/FBp8+1nSrOXPxI' +
  'RcV+oVJayOOV1okGUSKyyRDVlDgEY1QwAgEEiY/JyDlChK8f/Ox/CpSc5xLmBWlhZdsq4QHNLim6ut7If8f7M7cG7p0hzDRVJryNsWDJ1ZXmWbVscdWX97Rt' +
  '4x168FjvMsRxmHpJG3AdJGFgMhnTh4V67G+hj+A9/LeG6L8elepl0kVmL8yqNZIdeKTpzcm4mPAvpUfsL8klJv050G8Z+Q9SCza3UXwb7peZlw98cQDSOjQA' +
  'M90S64Njf6BSc93X4b/SMqdYaEvMITp6g78GUusNVEcIse7JMvtspa18ooThF4dovgGyKufYzncCVGROHRd8k9AK0xDMCg2F7Mj6ao7WFW3bqnGdAPuXsbHK' +
  'SPeo3sqAcXa1wH743NgAv5XjRTTTiB2b5blWPCPK5zpZIKYOI1mBVlMjtkljqf8Yd2lJUwyD3kUUmvuP//Z/fTkXLz4yEzaqZbYUm6jouwpiqGVFa6IZjWA6' +
  'wVyYKeE+UhZYWf/pQyYf+px6PFMtmhAEzuK3anaY/VH9UMPewHvixvq17Suvbdy6fGUL+dVhs95cqjaa1XqjGu0vwJLyVGgTn9Ptbh/CjytkRnSD0uzW9auS' +
  'I2HIHEhslZivlpQzsz3GlznLcTHtkddDiy0tSrss2gkDjQEp+TWThks5IGj8OsbQAg0nHl8aOtGBJYzFLFgKQvQGym5uaZYEs1mSwmjpQhTVpBWDP8dw2+t7' +
  'KOLBE2oY/oV9LHkPABt4bkgPa31nWCq9crsiDl+lN5P86bXbGApxG/nTYRmNaq+8qrpBeQzr13XcXV+a0uSASBrDkCtQndxDVJKSJgxM6lJWOhE3B8ITtBDL' +
  'UYgZtjRIJrg5RCToAPnG3IC6TwiHKBmiQ/s1fBNbhTfp91WYxVrgDLo+EuvIl3R8fklR7mZFnJdyXRJgHE2L/hLNJ/lqVg6vxf/QA4yMmuXxtbhgILEI2SiZ' +
  'oXapqVnEcn/g9NB+qSQqEGTgkn3f3fWoheDDfrwz9ILjXZIzeTzzdfEdsby0UMf/U/L3aoxfuBzSshcviZ5v3jD88kijmkTLxDTHeDYCDCqNMAQljKhtGNio' +
  'NpKVFPGqNHt5q6W+Q1yxbiS2g2rWeIUEYbaeoj1fcBBCSJWE4FO0sGqqgM9uSGttPMo9P+iYlr/nEhZdAFK+kjL18qYpJeZCvUUUVEJsf2ruO4DpOpmDx0Fk' +
  'GowNeGw7cjY0/I4Fi/FZAhKO8x8DiGHRNuCw7NzZYNArFhTxRwkgdGBVBhT8VieNgBx6gyROWu07LBPH/cFt6qhgzNit3R+IS1euv1wsNAzUYBKDqli0FkhL' +
  'mqGErLxX1KhcvbXcGmaJgpe3OGyLyZj0MKE2ymo2t083kqq2fl3FnJpfqHvqo/httE8YL8LlrNl1EGz4d6y+yUNAr/DDPLs2vACN4X0qxAUP0Lq2Sjdtc34q' +
  'DHFIz9VPGYnINeaA7tZqtYTuKVVXchQC97lMRY0pcHN90FVhsCVW6vX0JOSmWOuRw7JZ9OxX//vfsR0HX61R2hApw3uDTm/UBb44e4SeYWOuibblv+4NYC2w' +
  'iGfgdqEXD0g6Sc0EOR8r/bVMTaHXVAu1ICuiAYmaN5Qj1VtZ6nx5a0SZR6RYm1gmEuYKrdMBRldXD5zeodtV8aJuZxS4HDZ6eTArpbRy0R339YN/+I2ZAOZh' +
  'ImNQbv1IQ92b2AsOWvdx1Rt4Yn04jH3erA1+pL3WP5cTzoojetkxkCQJHPvHf6WCcez042h2+ESV9Umryx/meMDLMmmH0p/um2K0TmL0hZnuPQtkPdYruIPF' +
  'y14XfVrplFiofphkLNrPJGJkB4xpWEIa64f7JrmI9qtwxyQpCYITWQ+9wS5+/txzJenz0rC/+KJI3Kq97LZh4fKf1NRaxTo1tq/2OcBlI7i0I2UmsXsgs7+n' +
  '8CZOuJKFO2wS+CCOgpABWYYNOrG4yWzVCqNUWRMrofZ9I8EWltiZgGPZ0RuxmluxiU6crUFlxuFzSircR1VcoW+RHplastJes3jAuYzJL8gFDNrA2+v9RH1Y' +
  'TIzw1RsPExxCOpljkcEB+qvO42L8CAUUKHxpTUIobVIjpApq/m0UTNMIJXkG2vCDGnFODsFIwa5Xhhfr1yjDZJNlObtSC5f9eyGFspdjU2sKlF/+TCG2MYUm' +
  'OX1PUZJHOppuXLVeQi8VXfgWoZ6qqXwLJHPcK/HQUe3CgWNchfJcrJEFZlYfIoC7qiyj+Oqtn1rVJ7RN9YmRKUnmUPodHUb+xThERvtAVe4gRmWuoTmHcTYA' +
  'G8bYXETMzMr7JLFajF8PNrTm0JUP/nZy6eN/pcfvW5ZGvfdNpC4q7igvhghqOSJPPiE08Na1pIs8tJySzV/FoPObYn3r6uVrYvPK+uWrogRCI+i5w3IxWRu6' +
  'odDMlug7wJiC14B4eH2RKM7B+a8+jZOJWk/tgEnE0bTAYSSRMY1TlqH/MZPkpPdAp2W+L0u2zl2APtYI0VSwpE4XaOQ+JYfFx/9ghrn+mt0EcSLg2LQdV8WW' +
  '/VeZonxm7peKMLkGlwf4SWIG3psgYZm1YiQv+kQN35BZpBCR8ELR6lyllSJKVTJ9UFoioLeqvKCsiVRiecJ6mJApyBiB+0GeakQVVvP8kXli4UxVEhVQ/Xvt' +
  '0DDY0Mf31Y5N7a8Ec5qbw0IDZZ3Q5FOV1UyGhRslLXURQAuzdXLLz5TB9dNyhlPU3CnolHSj0l32h44sP+iIKYc0QAknMr2UxPpisB+Vs9CI8V0G+cZRwboi' +
  'dmraSjKoGdv5jDbo32t0z8XIdHF57SDAjqTXhmdCxpLaTmLelWREwgngKVExIAkTrB7xP5eTsgc9Q/eof9skiKpTugsSbcJYkeo9p1PEYZIv8lh7Rhnp55e2' +
  't89vYIZN5j2aP39p+K94OxqH4Oyki3G10iecDIYDfVX6KUJveURRs8hUuCBomRTeBROOVp0SbOiVer2s3reZZzzHn5TjtIlcTVOCwplrSTp43yBwZsknFsAV' +
  'oXsjQ7WyEvEY4iGzkIsiuVKJfUNLJMdH4RJlaWUymoIpdWOHH31ZY0vqRX2XV301kwXj93KOvpu9wlxojc6/SK3FFsIyicl7pjbwB0N3/aV0TuukbH/PfjF5' +
  'VMI6k5LwsyU0GhLkvn7wX3+CEqA+soFLdhObUuqS7XpLn9rNPoFB2CZuZBzcqGRw45QalwxBV5XGlAKj0Dn2K2bP/Pri+iLOPIhJiSymTJYfqKJ/Y6XrtxRi' +
  '35cyTHLNlMrIMkQpY5LMSbdwTRNwjXpEzb9rxqLML0hRnAZd1sL8u6rm2ljok4KSYfmAhWfiJtOwWvosLQpoCDmSu7EKBYXVAkuU1K7YqZgUbWkyMg9LfWaT' +
  'xTcN5foJi0EPOXO3LMQ0WdNODvPcya1wncA/slI3TVo8uRQW+U+UApylqKxMiWyMQSgp5AFtgya67sBzu5RaeOzXsSFp4Bx6+07kBzV4Nmz7TtCtHQVe5OLB' +
  'zVLcJNIEjKGIDbVwceAOJG3msHmgRe++rfzw73GVnQzih14JVmBIjvQHaBTYwTQwnNGjW1L+sBBjNiWkLF+GrrYd/0nJPhFbHmMdt97e9wZZL+swdeNl9PWN' +
  'b9e2wJhHFkZSMAYuS7cFpUOT0V3SimDKMCzBxA/GizEyoC5DkpluZthUZ9s0Js9VYmIpkKXKqDJ5aiVKAfQ2Rsk5w2GtKvkkoXHGIWA/Z3pg0+2EVmgJH2wX' +
  'tpW8WLvLUOQMYVaSflt0GSu5KKkLp5c/ePFFg0HARVpeec6QV/Ty6s5FtmJWhEAr6eU//QGll6uKAeZqAWnOSNOZ3MctMZZNCmnVmMAs7Ygsk00yg/jcqEx6' +
  'Ui4Zs8LqdMp32kxr8ytJ66ZkQSSCC7eHid0y8eMZrPoEmfUtI1LrppRDk4WwbB0wKRneLyrx6RlgVSRJvEwSkeY66TQMd6UG3BKldMCQz8fJhP+K2lGvakuE' +
  '9FP7GAaEunaFNIyKaJazKHsRMqep4hQEdBKriZ2H+k3lks4gnfTIehnjPlLvluKXSVYl6o+9D3sesPHvzZZfqb9qQ3cIOkKQbijVEn2qftYi/9Zw6Aab8tSn' +
  'spLEUQcldfRtNLzmHMorrGCwieOW10ceYMgNEB4BMZzwgKQUeWCNE8ZtON19N9RtXcZkCBhwZT2uiCWMxFGyB3vFZIKe4s63pEX4+gjjB9LKNyfNKGaivXn9' +
  '1m6hmr1GvN33t1+7ur27LtPh6GlpiVdmt/QcVcTsDuZpF5jzAutiiRfFj0Z4tIDDlsPZVzHoieNT8FOOjMHv1jlcG4Pte94hHqbhwG1ooe8MUJCXgS6vygQ3' +
  'FG2DbeiInxfFDzG8AlvbBOyB2a4ITJ2M2VBeVO0eUwCWbIZCVLANiovBD69yX1x/FO5VRNvp4UELbL7tqBGoUpU0fPnbGAXAqsBXKTQDl869ye8xeqkbOEfU' +
  'wMvqwmxh6BwDroRGSxTxhDlEMLvhaNDllkK315OD2OGftAoYjEKptmAErhMMyPXyIsbBenseow5/3/FHQ39A32/yT/weDyr5Ah0m+BX05waB0wPS2R86gIRy' +
  'FDLSDr+9JoPu4NuNABCygwddI1/gwQWaZRyII8Kh20EA6J4cwGg49IOIBsA/sZFdDzMTCW/Q9u/wyEcDD2aQYVKgD6LA7zHo9FNsUl4SbEAXBPqNZKDMJq4P' +
  '5q7v7ckicFb1Z6vYN1yq6WW3Fc8v/47RnIOSRgHNJ2Gqh5QK8YU/pwMd+O06HYG54vPXlHBLSunqAEcUODBkuaoy1hu/vHos1vmKFkYFi7wIoNECz76K8XF2' +
  'RiEibbxRVfQqzF1wvEMFb/xgvdcrzT4fel237QRAsg9FDf5IwqSy+5DpXh1QQ111on5nUk5SeWEXAjw1TOuozgvtcKeKYKkTDEAdD5x+exTsk/4wuSv4QMKP' +
  'ZjuUCPFdYAD7+z2Mihu6GOxkvFZFmgRMLv/1Sl6jiGiwsqFqVsOe2fo4JTqegHL6eLGemvzhBW4fOio8vOTrRo/GUlFxkFNjCy5LO2NqEb8PXRh928IHspZS' +
  'z4avp+9GDsVMS27zCr5A3B3IPIZb4xaYVZICZQulmNyUnIANxSIFvRiO2tmvNV5dHT/0Wpym1BjwEAc8zJhsOeCyFba3727LMD8ChqKQcfBKJeY3lBzOV0bb' +
  'gFNxw6YxmjVu5MomT8a7mitXNL+NY1FvUPxyzEXNyFl+JlmjDhrluzHfoy7kFT8zeBo+1FyNn2o+hc8kp+InmgOxlEYX/ETzF3wiOYxsTTENao0vVGuSKUiZ' +
  'Dy8UBIqUMwh8xc8kncYHRKnlXUWFJdG5J+4xRsYBIjz/ZbkO8sTVOX2sP95lsETxhXms35Q+zdQP1oFMY8U5JF6n0TCOVWMbVTx5mMJz+Ebn2kAnjp1vI9kE' +
  'Zhgd2wR2nE7ZceS6tzlth0rSMWUSD8UQyDjlkTRuSdd4ryIadZWOIuGHTsjmiTOkPHn+zsAZJg9S6BDqGv3YOOacPrNYem+Et0F0c3q7Puxdd4B5rGaTxy60' +
  'l1C+oAO+66vcpaYavJ7Way+9JBuAsRLwpdk2/iOrtsM8Wa8rF630jquA7sxobNN5ZYCn9i0CqFvX+9W6K3cqDYWakWdBOAUVaWNhTBNHMbJmOegzvq9JivKa' +
  'ko8Z5LjJII5OD9BmEdR4WfisnF6Q5NBeemlVB3KlO1Wk6qx61XM3vlsOEY/crj4tcMp+5epM6JVeogPTZ9/dvRzc7cZKUWJlcj44MpSg5KzmfBJqfceGb+Ix' +
  'a/o8NM5Zm9Izd4EhE4OyPpDgMvPW+SufwwwHKlzP7SVppVgTKyvo3V1ZeQkjufmlpK0FX6vjW2bFSMocoNJgniwZLgZeoQi1Q9Y1LQeAyCHpUiHFX2r+jBA3' +
  'vF4vzoRlRAQTNcVZ4szYeF5pCO9yrYV4ZfRtv4dWAtZo47cDOn8nT2yn23C81D2WhZJ321iezmqVuYk6VmTZj/EddhbCKF4J2Ygkm0M5mlNMzNpW5TCOdbSN' +
  'TaYhedY4eEVEfL2PcgROoM/0P87C5dfcOzCYG1ji6dqoL57TycWST3T+Ab/mcHsISn3WTD/2H+vVlRqlH8PznZTgazVeyCC6vrdFqFeKrPM2XVOiiADHuxgu' +
  '8wN/FIRoJ5f/xWd7ungYEgUJecQwyYot+TOHFb/C7E1KmrEwCiLc3v6rmqXJlCk1ByTxV2IBlkN5KrF8at5Qkqx5T5r/6M6rlggd+V2ak3iCSnFIlMHbA/dw' +
  'V75ar/BVROma4Ira2JSLHHPPmG3yYDXh9ZOM0rcor95Os6ZlXnf50kUTrQCnVvU72BY0RqldIqc/RBTwa9L2hccHOembWLvIMPOhOzmwdLvGwIjqp50J/niW' +
  'AV9ZfAInEjBNTyTfJRRISBHU+qj2uu8NKI8csCfjKoZftaa4kpJlbw89oACHVXotJc7u9aOSGncs/1rfVNnokvzSWGrY8USceNaIlJiIABPSUEkCZ8PZrG4i' +
  'p5cPGjy0v5FzWtXyqv2hfGx9IgXBDNt9WOOaBenXsWJD6pNZPMlPo+MICzXtNoD6ZGQSNPlA93mWImkW9vz/0uY3Im3esxFUS305qKnmy/oolvxyvtLjtT5T' +
  '0l/ORxLYOJ61sVBFmtN2AipfEhkcAO4jOr0i9XqYHlDs0foMNxvzIPEhuQFVzqtWywnnfNfWxZlx0gXxSL4tqsLLZ6qyPQRCnljn3GIt+GC8xj1ev4bFqTBT' +
  'a5kMG5kVUJYWiJ56FadjUc8lWZSt4cWpK1OMJ8GY6vYnYY/yRNJE7HmDbqlLoT44+ZjhHQaCSBqJC/ryJX3e3QqAwIbK1FwtGscw71lyQN/Bw7CUDwB+Ynrf' +
  '3nGJXbQEEmZFIIi63GoZ7cKgZJReabxaNmwoiFxVOvCLtgHLc263Y2PSgdF5ab4iExNg+vZSSfYoMD7lTll8B5C5Xk5E2toZz9BS2/F7M5yzgDOpdWucuA3Y' +
  'FtNw5DRqMFLaNSM9k+0BZWF5WMPD+kt8eZGsM3DLAD6GHZ6V6R9snBSd9GuUImBWHSQyU7plgaSTR8qEi5RgBd8b3plZm/x5tdeWIzKmhj8zkowinpDgUaLE' +
  'qYqeBC4mwZe7xjyIxvcvqv3E0SblWgh7slRyQEnhHL7txF5AKlFykjeNaJXlGMfQ1FvljmJhwEQ0fia5LayHvEbUw32tkwxyPbE1lQpbKTuw1yXP2EX0MXSe' +
  'rNgZlTQbGjLz7+GlSnJHKSFUggi+upw6Npb9PSKpvXnzXi9YBZFS+BsJ+GpDsyZjMaBirViTxbODSmZONsX4uHGq6CazAWqspHDmZG24pWRtuGu+xElx7EZG' +
  'Y9nBuMpk4nIq867h5HdV0jGOwowtDJSqbM/xeqSEZ8ThVgQfwTAS/HBZlMz/xPWbW9s3d8a+8p05SrlMA5MFBQ3ZJekYjb0fBfyjXBNjjxqtRk47FLU9+Cft' +
  '9CoS+CoSIMbesD2ezNNBcgf7uTPO/XaHpLp2WUcbYR0fno9dDEyWvouycmxyn1y4MdOrSUXUyJiTaMlqIVS1GAt4dW3/FOvqZOrPMC8Y78n8IXEWmzjoRxoL' +
  '+I3VzEEnLIUSp6WlrDBC22bEjH4Mo9mP0ACTnmES3BPJ41D+OzLjmWRIKCWCI8ubNrDVK6YVrm4a2eDC6bHEh22Y+WES4p5sGa0tKOZTtCDdeUWRuVeVhaos' +
  'kk9ixQAH16nG3hJbQpd9KHVVvm0IlNnv6xfiHtQQ8z5Rz1UfMKy8Vx3K0c46KWa4gSf2PNHm42mydjIKw9guczZDgTLe0m7eH5VV4/iP1egrNs+tiJhp4u8o' +
  'uHO5W9G8E3+x4/RW6NKVxcVelaxBzCZwKE5R8iPe6QTHCWUTmrB4o1OV0YQgQs1rMYSuLCGE2FZcayNml1zIqMlVfHKKoEv2xvuoPerdrnbaM5Qmqupjqt2Y' +
  'xWPGMjvduKrshKb21dyi6QY/l9z/JKLSUlJUagdrGTG0LBvsYQyRJRssLbNs8HzCFi2HJTuqLo2xSKfHkS2aGZKPhtEquJgqvFRbatrylAbOEPJmrZS6EyAz' +
  'ZzhX+EsLnTb6pESrzGLjRWTAktx7dFgvc1KMZuhNyxVgqjNZa1Ay93F8IND0UZBPAotomj3FH6W6m4BaZgHKcZAVkHFPOudjJdxManDgRW4VQO64sGOx+LJR' +
  'QQqpSJHy0DoPOkamEnPm5NV/OZtBKP5ytqyV5x/C+xklNd1jWUda5+oWMUg5hnGtjX43H2iqHpgCWppSpoFbxZK+KLb444xBgPjSuQ2YEaqqoPLV5JhilSa3' +
  'RGkaZua/BPJkaG/Syxkgtp1BYp5jkGh3xaWaTAVpgnq0klSPUv1S8KnsGTZ+rD55AxEdeKFAPLL0KNBoZOCPjWJo1ddnBaiRy1ambjw2UEomAXzl1TKbwaRs' +
  'j5MWCxaXtSvaNw1w0l19JwocMsAhEd7GKyqMiDnLjHuX+yDHhmhUS92UPJun9rvJmoNxBdq6USmQLoyqg3EB7WrX65fT1QepTmBzYbHSWFyuNBqV2kI5WYmQ' +
  'KxNLlpBbn9uqSMfsKLWaOEAUSSWa01jF5cGeL/YCvy82RseI9Ir3aBW+lJzD75oFyv5f9t69yY3jyhf8X5+i2LINwALQDz5EokVy+kWZ13xtd1OauxSHATSq' +
  'u3GJBiAUQLJHywjJuxav19ejGUuUdiTdpTVDkbQkyxzODVna2JAi5pMo9AXGH2HzPDLzZFYWUOhuypqNO+GhGlVZ+TyZeZ6/I6YCOBXZjbl0YryjzpXjVFvS' +
  'yUAKgqT99sevl79UTv7KrTr3Uv3ABPY1PEjFGCjrInQx3QCwbWhbKbxQj7aVUGf5qyGzVgRlenLqWqNd71yfUmTZPjnV6YL3KZ09O2oJ+xvpDx2e79gRy4bh' +
  '3100bCjxd1DbAC9Xj0ag0ynSIuKA6Vd3jjqQUItxcgq2reuHcfIV9LZ4BbNJ1NWFaE8Nq4L01sTRTNYY88NL4TFBFh1FnKCfa/UGwfTZOt0NES4eKlGKFeQj' +
  'YQwveLBJQkakCAkWsGmy2UDvJMlOZ57sAwnY3S+5NcFx+wyhSKw9phd6y5s+jGWKo3wccUrD6LDCDvObv7fEATvdnYxTzt8UccEZMzNSW5q/jXXFKWcndvdZ' +
  '6r23Qw7FGWMRnPeeGyBDY3aK+gBz7JMHmTL3M8o1ZDVTo8xm4fNXfQlzUqaqzmbhA1UXXUvg6ay2lnWhEc2JigINOgwheEqB6/4FSPKU2SjFv0OZDCoxdeRo' +
  'TysHT488dKLzVCyjQa5kXHPI5T0TuJL2nP0o4xJYgl8e8/1cloQzTrLJaGV+pHyjWWYWGfYgxhR8UUFPF6Gka7491QsDU/09MfDT01FPMVcg92PY2w0IaSTQ' +
  'eFVYvUrU4ct6Sl3QgR0TuZvCuOXXsMpp4vL4menMDeAub1QJit/WT08C0A/74nrEogVZeyAXZnt4OcmD9QfNyPyA2JUfFHuxCYDSUyEZkvKBZ2SVW9Zhu+dg' +
  'C0xHkL86ytRwQabIqVM/Nb2h/HNCoyQT0fFeBynhegU1zHly0i331Ue4IcHE0ozjHYxJLUcJ5tr+7vUH9mrnDaR1WzpXXWam60zrsEh3bYTNwCnYq/dAyFXS' +
  'F2umSKy1IBROdnnxY/3FaPm86hHhAnDglUGB/J2B+LMJoRFgoZda8Kd5C43NxSfuGLm+nDgVAhYDc4bmBJ6tlMIscFxoA1eg9okgtU0EH9D1SVmjpcdAHgCO' +
  'q6ED2pgrl2Vwu4W4PVQw9kkXW9gD5wyOZf5gATW5i4pFsGi3abAbD8YZWa9lcSej3xvfnwYrYPeczaxy2/EEY/xmPzG7BGzWNwtZeS2SDiUmJNvWNW6oUNZt' +
  'ozQIyHesw0/ZgArWP4vXCOAaDYN7iHYm7jR1MjartmE3rWLIJj4fwqGIwoZsk9sgy3C9Z2yyUfumQIR222WuhDr4+2ardOwkJiQnAhMpXQuke440ianf9QT6' +
  'BOwNJOmOGrBaJXgVV7eqEUqv0U4r2YEZpy+cGoybC3SFmj2p7ea2V2NAzJH6sUaS71ziJ+ZbcbXGCl6OjKhSo7ECJa7y66jBkAOFEMT5qC1yxtkazsagtv19' +
  'AeDfmOBP98HsBuleYTwUsKyxG6YVDNlG7MLNuhKdB5RbA9ulBxFBZHAiVtN67s20t61EmYpSjkbzBxHGJVBOKIlPviAu1VYL9LfRsIe+LDdadcSSgZwkG5BQ' +
  'CvOLqt17azcqnt3ZWlyMYDsp2tpNItUO3AoQ+V+yWDCKo4nXu4tqJY4dgf0JvwkwVWQ41imOtRuKE27UZ6fpM+rL1ZgDp6O+Oh/qzYUEQPgvr56jeuFxt4Nd' +
  '18HQOtEsEwx8liiBxqAJlQsl8MilL4mIT3IvyD/FO3haO1uNxmWcHh6LSKG6Q6HbnPtUjJy790zG1qXpRtU5pR/YoYj2OuTrgk+rmCDrtk1fMX4bnpULKa8r' +
  'dgDuV4f9NhihqEdLC+srL15cPasI6CSglyB7CkfVy3EDTmyEu+k2VDX612IX318+G/0c/ckLLwKYE8DpgNM6/iWgSC4qKuoDGMM4L75LqxeXLy+t5/LjQ9lU' +
  'Z5qC0OWA65cEKkg5f8kIMx33MCKazISKUT06Mowkaaczo4RpE2ntHRz+aJj7UjI+7L2trmqFXIBEr5NYA0VQCxVdlP3/XPwH9RL8wBb6/fpuFQxZRaCdtXhQ' +
  'NCE3YLjRYBVcVUl7Hi12u+243imVTIht27v2uz2cd2RDT05NnVpot3XnWwD5S+9R4oG+YGsbZCZyP9Uy0YYXWLnB0pGuSPpaW0dFvU7SVTF0RptjcjLPPTHd' +
  'uT0enS4RHmrmkoXkAsQezVHbpB6UzvbQPpS+b6I3nwHvxNR8TOKfWB+MoWGbqkw43BXTmfmI2UNaRRouHnoVH/eqnIyxV1V8AB5tlAablenkNtdD5jCfMxwo' +
  'voqHoOeqfrtVkG9TP0Z6y5nkjNJbznuo5UazqhO4y/V8oRFgzeBMEYHEPXUPbg3b9T4GDIs4Yu9FTT2gz7Fb8jBRYsCGXyk8gxP/UviT7XqCoGuEH2vPuys8' +
  '9ahOTD0l/eK8e+qpVVuvQ8hszxpETvs2N88hSvuOkBFGhxlOnVpbOXduZdXxwXLS/Aq3Q9cbS9HV9nCn0QF8QVBkg8mam8YX6N/i2LDFF2zNrrcH6qQMGp27' +
  'vfpGa7B7sjo3xb5aQkNiGtDahnEhBTv1WxXtJ+k4SljvRN4nKS+8Y374BpqLzCJMGsogVF5254yNpPAVjEiW+aJKikirEH+kCAz/foE3xWkKa1KPSvt1hvNJ' +
  'Q/GdzSUdeT8zrjS4ACV5i5t9lO0BSJqttAILt5dO0beynvYETNXUh5R+58+urZ298OK4sY/0wJvM7S4GYCXaob6Bpxd2CVtRX4TUnHEn7Hg3sYNaMwaPcu7U' +
  '+P4sY/Gg+amebHt9Sk2mDbbZt2tao3ur0rXTQN5pJswXlRK+Yxrcs9dgCZTQdElbfSK6Jea1hgbqlEvkOK4Bm+UXOLvTa2OQJAFBcDX+SjvVINxwuCLKCJxi' +
  '+rPK4pUYGhMBevNVib8hTDGLuwiokqDyGk8NsSi4y86RrrZgkMxpLBPb3XCcskbX7oaHtW9sQ9nBsFcXkd8B1t+KeaN57w28nOhsgsZ8Fgfv2gTDjozaBD45' +
  'ZT7O4tH3ZQM0lDze9Yn7DllUmyTLwbRiVxeaTfP7B+HrRNauLKMWqYkntGJxEARYNno7hHvo2qsUO0Cs48mp2aMzU77g1UNekNgBs7qecQuVm5f68U5ruBOt' +
  'QEzOTqzk4oiUB1OjpmSr32pWDqsiuWdhienPDJCoT49Qk6czSC1oavonXgG/G298zOrIKvHHEfG4xW8f/msp+qk37RR70lEcWtyf0l2UjLW3Fi11js8AUcc9' +
  '9Ud1Zja4HpNz7SI+emrvI15mrl4MuRzNnARPyFKegTtSwV5HHhAt1OBmnLHteYTrho2/vHouYwvpIu4AwtvGVIeHc+YG2h4MeklteprMwE63s1xywX/VM+2i' +
  '/2NFMVw7SW0DIY39IChQIU45A6nQIwCN7yn5AxWO0z+dmiw4IxdD57RK6sgp7hZ9HrKytrvDZqWuBKKb6hPmVknpas9bPA+d2snGERzEXPYgpC/C3reIVSsY' +
  '8nHcB2Ab2DIZrgPiTJ6bmZkRchKSlajAJyzhL7CPMex00XEivAGa6jW8zUH/umhO8ofiuAX23PWRYg75YEiPkCJJT2ApQVOduuPbu+WoE4NptwepI5Q4eDBu' +
  'IzBx0H565mjV57w5+Vmr2Yw7Lv686jZI4p2EAM0tWRimcP8+I57LyBFUELzE7mQ34iSqD0IJVVxuFbLoUhJdnaENphgMNaA4NCbFBOe7+oP0CCEm0hxbSf1G' +
  'nOEKstnu9nq7cLlpw7ZlOdfUZxHli0qQ/pdQvedznZnuIt6BuSdXkU1WqsoTv4D60ThhtGs2Jm0KlThY2cjb5xud8/auSWJjc8aM8RVJBl7jGh13PgK0ARcr' +
  'jA72tKuHrKBDSUVIq6xlJscWF6wavCiogJJSTBeFISDwSdBuy520hjTjsaDXS1PKyLWCQkwDIagC8TqcF9dpZ17APwObbmacQc59ZyCNOCMYRUd9S1/L97oS' +
  '8bnLhgW+dwpIQ8CMrEUfiabT5kmg40ikA/KHZJUsUyuJRgEPJi1xJxfqF4pySCgvO3PwwkngIt16cQP8jjJt6dKsMcxuzJ2aU5HbrNuAYamdyiuYCsrmxbXp' +
  'otCJ7sEXJmWdl3fZJF12OqXxyhAmn44GtoNoaanGs69/68kvs/rbDoCSo8Q176EzZvrK7Nda1gbmpaXigqnRH4hH3idWJQ38kamBuA37Of32vtVg4Qfqp6YO' +
  'enFwWZsy0ENK12Th4FxEca1pQm1P+qvqsNdEjDi1kI6/mtkzpXCFQocUqJWyPrdx4kxNZfYYAEuUTPYMz6ETzUVFMyaPIGaLu+07wenW6QtFkGmlm/T7oY0d' +
  'cH/j4rrlgnFcQzhRBzhczIS5yYh5aRoH3KCj41792dKXv3fD+/dihPtQGAUQIxCfCdW/fWiMWqhAlM/Qc/uksVHpijm4IipoYGT9lbUsnhQL6oLpKapJ4dwL' +
  'eE4EGnTIbxy9qcdVgpuYlMro+QRkRuND0zi2ORlx8exEP0E2t+BgHKZ9K9PW8r37f4VJT6SDcMwNARfIluP92BtlEg8rre0dgZnJaU3Zq1f7OpIRw5B1GUJ3' +
  '+jv1jmJv2rsRdTHyDYmu8rDVdK10lPDws28f/MKmahaRK6fpPWbJHKqJcLI8/pHTApoL79uP70OnqJv+jXwInKRCDpQjzl/I+cjJWbQL4xhaD3zhUmhTd67l' +
  'eTymlKweVFrMEEcHT3zkfDjGFevyWk48NQgosXBqgG/kQ6mZrDA5kNQw9v7AgNScvk2Eoza2H3uEUcO5CKKoYYu5XYpsPfL7SR2A7MqMRFCzxTIA1FLOcgS0' +
  'TqXLEl+tdNWAqzlTQTarNDGTB+u+wNVkOwHvJXfec7kuOY5IOO8hLyQBL40A5YmLBEYZCAqEVi7xcvmFkRpMGuZwPUxvTj0nc9TzqnlxZai63E8G5Ak1xBCx' +
  'Dv89ULtiq1/fATdy++uyKAGXCvwXM23mcqBy/GuQBTfidIbXlAFzF05T7jN3F0zgMDX0VSc0bQB9HppN6YnUIWYM4SnsDEJ/7ByS/iCxzpgj3Ioydf8BJT+Y' +
  'AzTkiVCUyZSoHljGYQGWgX+n9PwCkAXgMOp9SG/RbKkGi7OHjzbjrfKzxw4fO3Zmtvzs8dnjS2eOl1ir/uzm5qYIUx83G5iINYg6gWp4/EcwFfjhAYCi/ZXB' +
  'EknRcaCXFsnh3/4U7QfebOhgrwGsmZdLOm2DGOFckx85qyg3L+gl11+ks9OdgrPov4AvJ/LAGlYpfmKRkp5Kx6Vsh6y943/ZhA6jvaN4956WgAb2JKw5j036' +
  'vafv0ARiHhCb7800PBgYsVHeTAB7lO5QvflfhsngZVzCnJ1awE84bCZkuFMLlEzWP3fJCiYqE9Xm7IrFuzA1AuK3FusoJY7vvdfU5Y76G5tRNRgjuTMk7wsA' +
  'huqYvEsENmat6wfizXVsrDcXXW9J2/qQkUMXJXcLenMJmDFDgY6X1dCVJYeZXE1AkBzaPFfDdBBdVye3y4jMEzipGvhGV7p/EPSj+/c4gj7l9DYKMAF87f+w' +
  '8JQuj4DSGQ9AM2w1J4YL0HesAxgg7uKhcweHbuY9wgZxTfsZrrxB99wROmRH4iXkuUzzN7jKSbjTKD8wIsidgCUS2wwl+gBOh0slPcX1pUrh00l68p/UaTcC' +
  'oid1qe8bxqgYZNr3xA4E+7J9xIWlqM0qTjqaiY57kH4ZPA1Clg369U6iROOd2hAY4A3FAM+rtQdNA/AYgI9YJXi9VUoQQaKzOkOOCEQdShlh5Bn+rRGTs6Zt' +
  'FBZxRs6G1NKF0D2i/BhS3h3Yy8fEMw+PBulfM8IE9gNVgWAf0zgTIeSepw10NIL1ygIxGsmAtUYBGAk+K2KeTB8xIZ8CEVWfavNg+YD9Xrc0sEzoThqyM2Kj' +
  'TcVZA1/BjDu4Ftmr64dyFS8N+33Y3nzoj74gaGyhW6I2+VWRDbAzMwpgh3NTggYKfDfVIQv5r5pxozUoR+gPXDk6M94pVFFhhdJSuj5R0g007Wo8OzOjNjy0' +
  'MLUf910Ea9i7OzX0vY+VZDpUz83MhPp/vt4Zqg3X6Op5g/TjMchTZE92RzQR2k/gjEi2YR4q2/X2DYjgwbNCw/g8RpeeP9DfFf1UnaAfYYS/tpRq/wPMbmXR' +
  'fFT3iAqvtePmFiIGvRW1u1spvJ8fEtIPnsOG9mBA+SB+2rsj/LScuvbkpVXXyV5dRxq7QRwfHGuvRSI+qftAvzMBgMgNhupDBxjd6smA78uFbqfyt3G/qwuF' +
  'HV40DgE27FfBeyzrS8+pyZvEMJLQBAhAdC/QJYFwCkPIz0yjKeupmxj554yH+CNxerqduBpByssGHcs2YVq/qmrjw7o0ArTHs8J8D5g9AcQdR50SMDgfBHfg' +
  'K9gzbRbjcXg8TQ4inWh1Dv3QOZ6hDMJ6Fikmqd4uYUGmUziKQZMji6udH6uzmhzkOcQJD/Ez9esxIfo45R1lkm79EL0/GGgfqFMg+yBRa1Qf2w9tCqqZiQzj' +
  '/OwT1odozzaLjpZANcOOFrhUD/587/1P6bGWtyyyjk/xB4GjI6zMBwKjY/LMKqnYppdVP3RW2dywOpvtupLuOqSkU1L0sDHoxzEkBxh0I870ih7h8IG37/jb' +
  'Vc4HW9xEnsLZiQnp2GwqK5HlWrh+dm/azKWZeXA5M6y6xQCzozi8Qu1d9fPBFq+ofoNNsH+15Gf/VL2DxshxiCtUd2xrq1N8Lbo2hAzt2mp4DWsBv0Ks7JoG' +
  'p4QSYw1q0W3VfMlJ0En/Yut7TlRkQXK6kEd2fOq55ZVLF9fO5gOt4bS36fRzZf1q1a6T60Wh6TGnIwVXd3C+FH7XJ3KnyNObPXpU6HkJOlXoNMMT+kU4cz3S' +
  'NSKwKvY8d5eUkaG8DV3wE00Xxo4udFKa02pfrhJea+KUycgjp/0NR6eRE/PgZ5R2s8hRW+CP5iaYNm6NeMuZHzV12DjlLEzcafmjJlJUz+tkdNfdLHTNibLQ' +
  'qdKmG1lp4vi9Lj9RBrrm+Ax0FhUUHVGcOSbLCk6xt21lDjpn7pxyqe0zgUNFPzNhWwpzpF81J35W2rO92dyh4lZzlM09I3vUGHH7uNtaX+2skZlgufJxVoc5' +
  'v9oEd+MFVJoceOXBNAnjUqv1qywRjrTzh3OC9SfOCTaXyyegfyA5wYr9Uem3Jk6+pTb9hjpu+SQVSl2mSdLrlp3nyP7YN3xyZGh/rYYilHhrQlSTA+gtnVvh' +
  'zt7aqfevZ2TkGo+4Mz+SjG2+BiDlphLDHdPcHnN9Hd9Dri8+JTUrn3gWeBaw3akOS9hlzQnX8Zm8gEmheZLfONdigWVW+rumcVxzSNEmlbmWdgrlzAZGyNAW' +
  '/BaOc8S+Vf+Plbv1MQbswcjE3GVfLHZm8CnKv1nzRODNtMiaB4h+ArEGzZbmRpYNxWiewMrGad4zrRAKiXlP0Rf85bPrP1teXXg5l4hzk2XlkIyj32UKOUbQ' +
  'zinl6AoPTsxJdX8iOSdXf/Yo6Ji5CUo6uuVJRR13xkfKOqHFsRvVW9sMaUeXyhB3gmMMEbbVyOxL4PHbGy/x9OqtMdKOnIi9iTvQBp4l9MdBijk3JxJzoDR0' +
  'IauoeqfLTSTe3JxYvHEnVcg3/n7NFHDcgult8z9FnO9VxKkTPHROOSTbWFv5nxLK3iQUffTtV0TRDrbnFauPp+MYs+olVeTgJJd9jcKKLm5m4egnasHmAf2+' +
  'W6H0AIEx9btqTeJKO94c/IeScJ7fg4SjT8l8Io5ekwOXcZDEVB8v8bWoU2n8JFrFVcor8WQLOZcoowR9rrihWxF0OIfQo23MkmjUefA9iUJ6xn+IshAsmtrA' +
  'atk0N1P47s3fRybXyE9MBg6YS52lw8pDAQb1Ly4QEWh0LnFIIyU3QBJKho2dVpIAHiEAwuCrTFmI7Yw5JSGq7AAEINlhK/sMxss+o3owscijWDOuTx1a6mYU' +
  'E1dy0zKrbooun/RmGcNKTNQGoBYWgg3E9X5HXao5ajcl81aNmGLJNrLGY+q2RTMrh12a1aMSSzUr/ECVkJ5AmY3p7y7pJ+bD25nCoKTOEZk1sqzT9Mm8oLhV' +
  'aaAeYaJOG6mruOBKzmwaCIS0vVqVwVRIrr2aJ6Yk+pDLbo211SKuNNtuXaBpAhwUDeqhawHzdWLdgm47hmw5KfsxZRuACOIZDcVJMSqBSpMgi1li4cfSdbb4' +
  'qOVGIc2v2Y0oSDGTRjOJMHSQay+MScT/fWRr2cv+8XOgprQP/vwgWcIs2+dBsVSsoRFOxTMQUZP8ImrytETUZK8iqshWcDgjW0GSka3g6NHSGNlvb3JwMj5Z' +
  'QYblLKn62GCYicB//EKUuDi+p1NFan6RHJLu3mXXZJzs6gvRSS4h+oCCae3W8YMnkgzxTz3H43rfwbbqiEmehkBuhzT5aMIiuUm2iOIsn1ffl01xn8PJks0n' +
  'tzI+NTk5Uaxv7MjJ4uCOdiEgJyQlB8jXj8MpRzwbVjZO/Ltb+NkCRBb72cLRcosnE59RRRyjm0jBcl+xOjT28bGxdqBK4oOR/wXib+AoS6XqcTLzJKnMPA50' +
  'xuzMzI/n4VJi+IzZ43ArdZFFrGy2BrUNtcv68w0MSKsAZsYwoWTV9Kg227sVJd22Wh6aI4DXKGnI3UZXDWqHk1sHcwGxvHDyFRQEXilMpXLUhyNgYd+MTDjO' +
  't+jeQ00tMH8g2Xj2nTlJLKsA3A9GI464E3O34oLcp6NKQ3f46dDtjkfJngYqALgDrWtMbaDeerTdjzcl8erXTLsDRVfx4OTUtUa7DsDT/bh9cqrThdwZY+LZ' +
  '1VV8UZWKvnvzvRem60RlexoNcecZVJFiN59WPvg0LLtA2BFoNzQJIKy3D5dG71lvj8M50Ks30TqIP2TIKvJZ8Jk5N6rHnGPkKB4j6ujYbHdvVnZroDt0eE4f' +
  '9F2sxf4Q6y0qenGrGyegeRsH8K1RvVVXmNUoOdMakhFuqtmqNPpx/XoN/wWrn5kvinEWgzW4wDzUiBNPRWOG/b2F+Y7h/0ZwfpBHKyMQeBS7FOaVshilkZwR' +
  'K1zHhsph6rCn1NW8jm2Ry7iyWG2Xwefq3Ghn1xghGJAMcwQrcdLmiCwbwhgXrMg2KY0U4ukYJyu1GYnTG+tuRcW0lWFcv36iZ1I6iT1FqwQxfHQVOKPXAUxy' +
  '4v9C1okF66Fl9Dk4s9vd3iGcJ0FAIXctqQcdZZww6YMPxD7hEXJApRaIEEqF600aHQT2DD7sFnYQsLisfxsIY/KQ4dfzMqgIw1NRXYtTdk1tpZSetu0HEx1y' +
  'qE4/bYe1ldZVB9p/zomrbTvuAfNOv9FDhqtHfOlAG+gGY8Y2sm5HjwtViU4B5whZY7meUxiCa7TOuDGsmrmTIxTKKJhtI+6i2AUZFyPVqIqOVqK6+InfTE/r' +
  'c0mxLC3FYTTBv2srYURMtZEwvwSn49bKVvHYU7UyHegCGamxb5NOVBs5ggrRvqMK7WslaN8PuDb9Pmm6dQURpjH7rPeoqkuPB25MOf10UspU2tWmA9nJOzFb' +
  'beB6bPU32rG8JV9aWT175uzKspO7lhrdt29RXr1tHj8dBu+wfjqCrHJlcDVf0CGDSET1dlxMSnvIPMtdoC3xPSD/kaGTdulLvPqOs4pgnFIkguHauLBw+tPi' +
  'WoXYOlZtiboBF04u0kkT4+UO/trFxl6iP91ENQLKz1lDFoYn1HkqmVQxM7G+sjJmJMQnKlqOdysN2Co36zdiw91ifUEe0df95YHiOzpW+yfhDln7R4ejPqmy' +
  'NYAhmsjiTnfq12NdxjexuuDk3nGK8OS4jzmFxGuGUmrRoUOy3rJ540Py6+fZkPwMd86N6/LqPhpqwPM3f4vk5gxEsmfyhWbL1tx7xlJlS90MxPHsUPDdSJvi' +
  'PlgsXiqPTscDI2Sj6TOJRrou4NoR7f4OU47NAPPltw8+MzZbQ0/fPnibYVkAsIXyM90DSBaKLXAQWKIlavw0tMItF8Zj449i5rEOWhgxBGRZDoJLx3XnVpoC' +
  'QwOh6QhkrEi3wYZzDSSlFLIA8djVwXbcKaYoI4yvsR9m3GPDXSuwzNKgnRNGJGtAi3wP+Bab294kmtIVB3kgXaHlg8wT4IV6mQbhCayuvT1bXUXWd5HJBDhh' +
  'O8xsKyOmfA/bUXspO2rPt6P2UnZUzpAazLY+SSJ3WdY6FVyhnODIU6afYubm8cnbDy4/u+bQnlIG9jxJ173e5LTAHdtbcnPte2XEeb0PfGTcAKzCfDAMaT7g' +
  'kLcXjJEf8v9gcS5fOKuEirWFc9Hi6sWF5aWFtXWEQtFpAJ/gxcPAYIi7yLkB1YsPKWEaVPMfeh7AbzMXXsyf7/3dG9Ha5RdfXFlbP3vxwlo+PBgQlNdevHZ2' +
  'feX8Gitc6HKAh0sXL2C8UXdzM+4jhM7fvaGu2E53gNnX1O933gFJv9/d6RLCzuvgRrqbDOIdsNS8/4///uVbBYhCMnVeWj2LVW63trZVkWdnZxZPHJ9VX+2A' +
  'oqHw7JmjJ1ZmFsFFuXsTfh9bfH7u+EyqjvW/XpfVIKPyLibhueOkhjQVa4C5JwDUiQzN50Q5pilMYMfZ6yjHTyqvHVQYBdRdqHcbbqnLG1N7u+kSu7cIWSzZ' +
  'qkDATkHbvtULyfOon16aL2Ebkt4yx7KzB+dLE/ftg4+YVcMsRg/wx7s0VsLe+1An+HuE2f7gEaY3gkyAaod9oLbWd68/YD13DoYtobm5CGSEPFqAPXtt9Axw' +
  'YoczSwtHF47Op+Zj6pTmjUhks6ydNNSkEqEJyu9XMZ+FVUQ66UMp4oXVg9b7cAtziSYe53OFpbwrakd88Ftkqx/+wQLQ0Uz/UgMffkTkBRtnUCXY3Ofxcr9a' +
  'FvX89nFGPW8aMkbz70AxGzfizjCmOkpOJW/eJR7/EdL2G7S+aqV/hcel7UWHoNlD/fiHj6mKzxH29l74e2SRKVNOqoIPfgNnQpn2G4z/MdZEs8DZXakWviYt' +
  't+PWQxMLW9VgSN6jKXlsKBpo9eEdSFJU3aj3B6JLWNNV5ESLV1rqDFCyJbniujEyPhj3QVhpjwsjLcA1W8Njy2AXYxR8LXqhgc9vsObjlOGpDKdCxOjvHU3Y' +
  'NMBb5aiFY0u2lur9Jv0OVZH2or8CDvcVRegIinh1cif+ZAtxK4vPWd99flSO5CPF1cWlUr6+0AW0p86sdxf76rTeAHnK6dIFrJN74EpfB3Mw+UKbcyyJTHve' +
  'ZQJRn+4TKeHJBXVihdtEBOqqvHILhAtETDPXqTW0bNcTGrkqf+hQ8VaV5hZKqx+EtYouXPgnv3VgyQrjnRjm8m0PCF2rHTYlYNJgIGqeQq5Mxs1hlraPY28P' +
  'ZS0CCM7W5m5lg1zEa6hGrTTiwU0l4GACI9iIMrcRfAYnfH+Q1QCu901ynzg+M+O4Wxy1uuwic1NqLRRh0VogM2XByuHeuuW4P7leBM6hpPpVm1HyJjpoSP05' +
  '0pzfKSJROZ3cq1tVJYb2hdg5/e3Dh98+VBzBgxFeMKM9eJ9dWlw+ujLLzmS1YwBHLzT6t6o3t3fTF/PYxYPlOQb+LLAkoPiuofY7NfYAY+S6tR33qEXOq6De' +
  '/lajXpw9crw8e+xwefb4kXJ1ds4/x48JKlQUGR0z53jRcKly97nRktp3A2Yk7lgB/CD78t1b/xLJmY87ThccvwVVoN9Krj+djnz74L8jw/EGXtjf1ESvoNGR' +
  'vWoMm1vxAD0RnkrfFHP1peiPbS67Vx7Zqq8w1Q32L7xFjokUDM+eOLx09MyyR5gnuDNv/5+iM1it3CgBP8sJtosk/LD6hTzvjP7Fuf3Jxa9FTn36zY66t9Xn' +
  '3cF2MCZ543o88PC+7xhG7X0tkr3hCG1p/yZ7S40w7DiKo7wdV5c/ZIMOCU/qDlLsoun8F9i5h9TZL7UEpRjxX6ScvJ874E7SrRvSN8XtdriDj4g/xw5+keGp' +
  'tI9ppR7JLo9Qu1EO3Y+wL/fMSlvR+nckYY72pzLS5u2U+K1ZTMXGw3xJRuiW4IWvtK6y6H0rnRoKvLFyMj/wGtyPdOZN4BXU1/9p7eKFKjphFPHPBG3XiuEo' +
  '3ioZQwf0j4NCifDQSQRq4OZAqXFdbcKaeFiFB/QVdQG9hTAGM0qVA/cKdWY4z/GJ7nYE0WPwrqP5PhwMSsRuF7mxzB7qAlYj1IHKdUWH/BGoqTzk90pYN9j2' +
  'lFZCaNWE2HI2y4pNny5Fe2yf7V3FwnevfwiEyuwV0NR3r//3XOcRma8ePDqNtzpOzSG5ejAmvLtf6bzS8Xbdtw/e9kmclE+0UR9TMzqNAdqSip0qOUsjv4CQ' +
  'NMggkrJGi7nvGUtbCTJOc7bmCQxorI/BXYMmsxYq7ODfcrSxPYT86HMzUVBL45uiXF1LcDEci5o3y18J/S3I6jYfdb8KCBPaEsVpXCEjVEl6u0mtm+0tJPno' +
  'bkaNjbk1VNsgOevzQs2pfrFPW5sW2fgAgogY+osi9qfynXtTrNP+VK/v51ToMyRQkflC6+rgN7snRprafkXKnHATSGA/nZZio5SDW9/niYnVdWR1PyoW1HpU' +
  'cG+ajMfqVJK2PVGOTY22GDywpaB+XSNuJUig5T2QbbjbzauhHd+I26IC/i2+xyf4eauz2fW/b+0ouhHf82/xPT5xe68mr1Hi7cvf1RtgWlIfgnHJyULBjakC' +
  'OFuVBrcmH5jmoGaa1UXbpKwDplJWoX+7NcBTpwLeMn++9/CTaGF6kQj1DTrM/4Ak/Uc+vgQ5G3sNnZOf6eOYD0n/YCA11W1LB6hZAKPvRr/bbp/tDLoQOFl8' +
  'LWrE2/UbrS4YLJKdrmJMITcCQBfAAxDmtROvuXfCOy+7L7xhH+CIWAFJxZ6YCh6YH85mL5Tm5bkhtiGeHuI3o37ksPu8+Q7qk+08f4TWjW/0Hfk40rkH89mE' +
  'fPaqvgSeWsUwoIJ3tezs6rYy9fygOK9XusOBpzYPgRNpvdp4/T5Jaf7Fg/j/Tm5h7cxLvRhsIZqcJm9ZVPr3kgMlnGz0GfziXWJ+iUrgwbzTTs7RHltZeX7x' +
  'eRgt3pSKCH8Ba/rwDa0av18TkyCH9Zzp5GntmOJ5fpakQ6aeLs7kgk7Gr+2lx2eWlg8fWYYev/+7f//yrcha4nDnOH23TBtuIE0omLHphcapv6o31SEHju5K' +
  'mgRld4RK/Dd4I6kS07h9+RWxEZ+QyFiOwKTBZwzY8dS2eOc3filv2KmrX47cBZPIZAeID0hvmTMQD2sBFMLzmdde967WnXxojG95zG5gblzaBvvUD2Erap+j' +
  '1g3wN+pXN7bZoCYcjTZASb9RBfaN3dxV8fogLkjndfWIfYrG7GYoCZndW013M3r7VRfz2I39bl469q2HXKQZd7hB7DZ2WhduZbbzuHl1tBvdPLzHjFT0B9fo' +
  '/TS2dWA4f7TuF2BS/IY79xnLU7Rbrb0yKt6MG9vd7nVfBviYbX+0z3nj0rX6ocPTghG6TBft18Y8/yblioP2TVOl73Gnr9VvuECtA4h+D1CkyISGm3D6byqn' +
  'r8xUTlx97Wj59o+mq5B9r6g+Lu1vZ6Y0VXCHvGu4A7keeD7fQWbhUTQ7d/jI0WPPHz9RCu/g/R9jHq1mHGXT09G3Dx+WIlYHnF2uwHEOTp1EZaQZcE/Fh3em' +
  'haOCIzI9IYWBatOSkkx557mWDgcYubzosDGRvWlrsLw6EiZ9nPAau6Jz/cBO23ru0xZn8VGJ9sfnhkW1Ewi/izhpxPre18UeZTKTJe8NbdFfWUYeanV4ec0p' +
  '06svjX8WnV9fW35AV/mZuzo7/oXWuX7+gFZmf3yZJuSgZHB2WSyYy6QJ1qxeNTFTHEjhWIZQQbujKId0szqAZmS/3sRj+pFZ7fAyTrSKemCO72dGb9KXhktu' +
  'Y9uVpHPfOCR9rikHvrMX507mXpBRFqqr9rpULOSf7739LwGC/Fz/Vv9+GGIwC/NP8w5Zh6P/oLhFKW86Dlu5XLXiTnO9C1wjbq+b23EfPP12QMuLLAr6+b2Z' +
  '2tQgY3ebu+hHl0F2RggVgs2vFVMUYWe/oRP6Tb2PPvxlYexeBTZWgByN2yCOwOGtucOdGfme/Yik7DASSzcnj6yebLcUpfDO/vO9334kCsOrUlhWOygCnP6p' +
  'YrN+//9wft1f6r3+G+LFapFJaw4RLxhqjNvhCU1POfrZ+YUluF8quGBGK/2GnlTrifsIWY6Hv+cpfaI17n8Q86s4t5DW4cV6IhUP+90Yaqw2oMUfsuzNyN0i' +
  '4kY3Y7UURVXttcur52Cu+U/Vu2Z86+JmsXBareCpqDILC/0TPDpP05o2W/Wtk7MFBxJxcGtgqlbN4IpqnTam6tOWGpt9Fp8Ju5OqohSIVmU2BDHTDzWJGdmb' +
  'UCCIm0jnS73J/1/JWupTxzDtOoFlu7sb2u2n8UbZ6DZj8J4wOF8iAhQmxw/ymJ0zYaD4qcvzR06Y9m036PYiBEVx1c2qpnHen6fU8G/Mzcwdq8zOVWZmFWtF' +
  '7BRfBY+1cuPh78eTP+k/3jMX4PtGgW8mx3pi3iUZBiaMeLifRt/94e9pmtREP6Hr8Rt9Mz2upU1W5EqpqqYdCp/d16fxN8Y5WgpWeplE48AXjhnXe3Q80KI/' +
  'ohGVYBfbad6GOW5Wt3fqGz+Pd6XnLL9XL3Adtq8DlwPivlVrZ9Alr6zj9+AC2pwgDxwuWKS1Pg131r1/4jSw7/wPtqoBCfPaG09LoDmXIk6buNNgxVhpNHq7' +
  'vPn3PvUcctd+SdFvFSPqPvEYEy38QkJnexazBOdG2Kg9JDrI05sxdCSPoriR/8jsAh7PJTMdopoMyjH2OrWMjV0lw8KkHZ7TdsvPjIkVu6Dd8P9R/RucV9se' +
  '5hlRldLdeTrPJOsF1F+l/a2y/28vq2i3XPlg1zO0oGor1ZPF7mC9e53cxULrunhx/dr6xZ+vXGDs2dRH5szl5dBW9OwW6xvq0+YldcECelJmwwtLqtXla5cW' +
  '1tZevri67LSfrmKybnDo1FqLXMBC7Utjvi/1f8KiJT/9wvTNq1eeptyvz/Sh9zDUNdWB//b3btPq/lebR19lfJwkqoHL/bYjqni3XUFEUzgX+DP7u6b11N5z' +
  'g3XpbL9LovhjvEt0d4NuyoIF1RmI/8Db4Re6tn+OtBu/aeY93BVfajsf3vqe6v8P+Pi+1kF8o5eMXSR+Tev3cVTEIwuCt0nDyH+Okii5yBPsB1xf+GB5sRRk' +
  'N9fi9qaQw/zoHZ7+cKhOftHMH5aOOnpdW0n+RHeqoyFTF/LDTyvom/upUT/cFVfyR6Wnya0mamZAOfkX41gRKSKxXGt6AcZvg18JIntM0/6Rp5h/wvzPtx/f' +
  'dxjSsYzosUkZUZid7cFO2w8m8HgZ6D3XgqWf84qnPZul6/exGe14XWyyHil0copjarijagx4Z3OuBV4HE3SxIcGRdAeLGyPaEkzWhsSkaTh8P5/7G9VmPGCI' +
  '1CgzcY2JftOMCFVOnwY8eM0p7sIijZpfgHaEyR2J0M3Yj8BTjuEjxZTaVuVTn7yhVPhe2MtGeBr3AXuQqEMyqd9Ay7iV2OnJiNAcMqGUhOuM+mqrniC1WSu7' +
  'fTKyLq018OrTZ5itzz4Z3Te+FjTogfoSsI7HfAXmX/FFno7bXrPpaHzfuF+3c3uKvH2fuJWviI3/jAPw4CSky1Mzqrn8RKCfjQqqCMMd3a53tmInnQt9AqZf' +
  '9EoPZCBxK2UbLZiC4aNwGhLYw6n7vLEWGws8XVdYZ7iFeWG8AyOwLuT4pAn7HVsnki1TUnqlpQqSk5cu6jiB+UZBqBP9ZKGQVvI19sj6+RrOd5m9ffBNyGzE' +
  'XeBpgilH4L1CSRjmgPWCa3M08aCqz5WULndacBjW25F1eNJyj1WHPNQqd/eHdIXz3QTx93yGc6Cazfks3zv87TjA5fMZNH6Ce/FEc1TawWX97v/4imwniLnj' +
  'hdcS1+fp+O8bVdI3WsH0GG7awJSzZSOXp6njqveBNe+/bWx3aLrXrCi0mHboT9lRwGFZ4tfRFWL57UHH7BMwRUC0vHoG5wMkRG0K38fsjfEXNJTgf8CHuj4A' +
  'i6Q97rz9bowp+B9tO1HkWia6rPGZIe3I5LQz0XkQdEn53WjXRobHIlsEDSRkb37GgFPu/YT6Pgwk++vZKOYHeXmPOBEgLxij0gCWAL2xhD2DaCP5YTqGZXXu' +
  'abmGcWZdxzNMHpah3qhGlPTjx925ctERDqy7/y6rDlC7+Ve2m6pcyQbY+2F2aIjPSLy7QYAB+4s41hGJhzFUliMWdRIGEw0diG88WjIBfTKaVYhYxqVtw4C0' +
  'siAmF7GrutUa7Naqx6ZOFcXHu73YcUxIaVLzxrkZFKcfFV/RK/mKPhFPWiQnlrE3qugEhXhO8/wJHqzyG6pjXtSIHOUrPkupiiLD+EoBw1BJH/2BF2jIq24h' +
  'EZ4RauGRrg7uqYS0boyndMK+LzRU9yJf1ak1vlmHlyb6/TkYNJZb9a0isTJuGhd1OOKFq9/hCPShCZ1Sf+zxcCJW5O4Yd6/gAQX20cyzKd2jp3UiAWCgOmO6' +
  '103G1BsA/efveXcDs8qFlCDoxlDD9RLqFkqCIAE+BPWrJmxuBf9coulIz8BTzyMxJdyS1LQgomE5KggTGqKs8N8lp2xfGiHUR8ZIgZ/kNVA4VR46hMf2ZT7U' +
  'yqyrv4c1ihdQ418RSqN8WuOLY8WQg2go3RLr77EVV9eP7fHr9HcgAHdi+k4eA9TUE8KloTKl0OymwXX6VQJPJ5PHh8CE/9ufPM+aryIaMJYE5Djz2n7lItGG' +
  'LQ9IZhOdOzqsBY8biGfBPxy8ksY5JYoABwTWbQsBBE4Yn1tDtD6h+fcTc4Z8Ix0KrGihQ23u64BN8g+FL94nq7TWBBnBv/SUdBF2EmCkOAnwh5oEKdWMUuug' +
  '5kIdfFR+vLLJcpbmIzw/S+PhcOheMOc9fQ8fV/rDzgQV4Ce6irzKqHfes87ipJN3rHZvG+vxPTTd7CFyCSJEwZt3DdY1X/ySugTNFxk3kFTnUx3ki9bW30lf' +
  'B6a79vUKnBJMduaXUSqcqwLA5Zq1E55zjYbzQv/CBknfcZ5mTLuKgJGHjF5a9GYHS/0Na1Vs/9RxaLuHP0Tv4PCkvhQL24NBL6lNTysWOJ7mUF15uNLtWvLH' +
  'zwedbcM8EO3ws0B0IswZ5HgTU0g/xdf4xKS6TX2P7KizCvaJqaWoBotMockFAQWyK3SnTT8YUR3IK5m1bWy7lcHvEXWNnC5IMxT3bX36t5gwehT+HFzh7cf0' +
  'iyxAKOmeq8KjRe4PBMWz7Cvsg1hssB3vZG2J7e7NCiLfilUVz0Rzgyq8ILxcrzGvPsBg9qqjR6na1tTjcZUNusYG4T1LVwfPx9Sn1jTxqqNHqdoyZlYdAurk' +
  '/G0kXReMayUfnnzcoZurPkUKBUfZo08KcObUkXP8kFw0H5Bh9FPGWbW8y3sGo4Edy7xhcsfsIM0Dh3hk/70hOqjVEKYfFx2z806r01J1bLTjeodPzGLgUIWz' +
  'St3OCM9e7fZbW62OPpTQ/dX33DjJLo3SZ/1OzUyg1J6LWF/hVdok/0Z18lZojoxHKU4uO8fZmYJxDPviQDQPPK6riCNW49Em+75qqb4RF6evnH72avWnP5ou' +
  '44mLCF5pPi6Q6NmdXLwP8YJzVgyxLXEr+aH/XVbSytVV3FDWetekzjZdvyPKdDvPsDs32I+dUDfh6qgDzTIsENPsIoJX36+tA4qAOL2TyXfYQBTQVT/DSgAw' +
  'Yju9ERcx9caJuuLm346CjP+4hsEB05UzjKcZXd9Q7wea9/3M+tmWtHo9PNHE36KEjFMN0/zs4SPLh0+cQB722TPHn599flaysQ4LxViE5rfk7J3tOCSaUocV' +
  'h4IYEeRm3LhW7/V4l7xFxoivNTDY1xGiPkbF0xg7OOydLKXiA4/MHLGnl4UhZOl5qL0zSM8ut8pPrj7HO8U+fWVaP5uXu8Swcpfqu20WWGxTxD6KE6w28WYg' +
  'JFM+W2rjzrJSma39AyydYtG0UYEOSeIJamEuyylq+KVaiKVyihKnUAuyEk5BwRXUgrwDj0UXeQ1noZbBkBlziRptLcxkmSLewF32yYR/UfPIlNSM84rhLWoj' +
  'uJBypJmGWjZzURY1IkNQG8E6UI3ebAWYAhvEGjQt1ClN5QRSjvMJ2q8MxddCxH9wSEDZlzvjLCDunoMXNCbajpQd+J0wSuWsQabqEHO4P1Qgf4F6fUw8aOsH' +
  'HcD5ONdK8beXAGIdhH38Uh0vr6nju727ABhAdKKo/tayjTmKrr4/wA0zvMyW+1VVZrDexaHwIo0MyctpvCx6IV5OBBcBYJjYRDdY0lxQZ5cjGZYKGgjrVW1h' +
  'yIQi35+C7OnOr6XNp4gdYfTS0JYel1vTW3VbnQDa71koqZ0BCkQB0l3/258ix4wm6lokK1xa343fvP1PYUbIqWKJhdlQNRJvkzN+JfWdXjsG+GPf/CezpKn9' +
  'U/GRYgmulica8zYHVeI87cb9Txp7bOPVjXqPErW6IJ3QoVMjMM49MBSkx/e0c0f2NzZmUuJlkvUqh0pX0ua+TEq9bjLAQ+kCJOayEoTB3PNSMryFHb5HwtOo' +
  'AUo8948y2efpEcHNjsEtDIaGiH6TIOYBC6PPYAN/uBnX1eeYXGyz2wfmgQ7iktHWfe52/g2ZLks1QE4+MhtFOhDeen44V9okrhzsx8F2jpAhohS6OkP3erBh' +
  'HwfEXv77u0aZHxrvPyqYGdVmLl3ECG/FNIviVMpSemWj29tNye78dKziXKCFGFHaiP9GeggqBDQnW2OdXad+o7VVV4x7VTXRa3ThTLrZVyfgOrjjDzjtGDVr' +
  'gNreptglWM1vAqRD5/KgVKri4rlfyw/JKhMCg9G4nCXyzxyjB0/PV6vTGw6c+dqD5mScXKU1JrfJ8gEUQvxWjiVMcXWowiqZmsb672ZUo2dN9wcOnVHVyJN4' +
  'AuvLB7+Nzp19aSVaP7v085XVFL7qXs0tZ+K4ubS5NYGx5UYM3/i2Fhj9ZgXAOmmN6W+hQlRnYidL2bqpLn+o03zLPwVEGz6hUEX/22a807Wf0i+nYXiU3bSh' +
  'IF2DJSnPcwmTXDMAlgkmOVxCz6Jbxsvg1Hev/5PMEKAIvESY49iP0yO9eXSuH0jXUgoEQvh+L3zIOxhujjeLCeB/JDngkMpRKJCYKFh9xL/mg4IsvwSuQg20' +
  'Xw/TUY8kU1Uh5/KuJ0lrq1PU8jwE9KapRl0VsOo1mSo7RB8UwKoleZjlWpAYSHy/iCl7THv4K6wP0KndbG30O6Vi6LU6phC41KRUAeUIJ4fNQD4FbgwTJQKo' +
  'xSS8QvHE0YXYeCqezioVgwxGrzGOTgGOcdVWbVRF0e2r6Sj7gMaB1xbOLGrw6eALc6ChQcEZL/2np64UHC+wyQWrMDBn3T75HDRHvPOV6ep76Xh7Qk7lVFEO' +
  'lC9AGcdbO+pqcPOOdYawkEVIBgv3Jz+N28huqKfzGg1BPUChK267i4r8hVZ53iC/h4IOzBY76AYMw9oGknjLJFw39ppFjATcAa/pLbisF+vtegd0awQvjCUQ' +
  'V1sRrSpStUXAiV/9ELXVb7m1qd9ebVDCqc0UgdrUDxGZ0alvDGR1+EDdScv13URXiM+oKvkaYgjgp60NTtG4KaujJ+CE0+rIKuk51emXUd/TIydLDx0z7JSi' +
  'ajaPNL/oPWSKpVWEJs07alVWaf52Fm0NEv56C4fPxLLhb7Nm+gv9p1PdarxJrcn66KGokB6YGs1H5m9bp1rRLTsf8EtOBf1OzQI8ptr5c/iPDBUDGkgos6Y5' +
  'Qd2H+ihmiuDnIjLBqerSzbpXDz7xK1EPwzWotVnfcmrgJ24N+DBcQ6frVUAPwt8bloY3vno3z7JYslXhRMUj+VEPlp052c3xchy7FLlMQMl8D7x8P49ohWMX' +
  'egjnPjCmNx/IwWFsOPbmcyzzgasz8Dr4GgoZ/TPIWBj5H0PSODwIpjyPWEHckC8fmoiYVFWjImN04f2Ex3yF80a6w8/otwX2yR0lg1fTJe4zIvahp3EtHF8F' +
  'Gm66zGrezZal2R410oNQb9+2ihEBmqRbxSzOAV2asUtgAp+YMs9P8zNMjyhdOLX26onlTObTbY3RKLshPzIQ/PmZmfmQdhjYpXQvqU/BSDNH36MN1ToTpDe2' +
  'kquydZS2WuhxBZ3MREagfB0dSjFZ0ETKX1tEnqeCKG6ZOHUQvrZQ3gIQQStFqec9dXrziycBmO1A/SND2XWK8VvVBvEtRpVOaUxIyODV8hOJupnb/CyPQShc' +
  'l8Im0Atnxj+xIkJkBPhUH7HwR4byYKGxGifDttrv/WHHjVMwQBycDqFPBbOy6Y45lho6IHKhgXlAQOsHLaJhDf+q8YOUVU30TFQ/7KBmAP4rPN2kjk+9os2R' +
  'hErA5Y889dnOoDjANA/JtQVMzFeOZmfAAB4qsWhLuPXdpCP9JFSsOOEGGlVefwcxlerRKXqwgKS6WDDfjkx0+XTiCgIJM934ooxki1lnGlIcKSXVeVWLnDz1' +
  'O91OV1hxaCXtPk2fWKPPJRxAqBPZI4DEjbPzftq650+Un58pz82doPMpO1ss/A3bs4JZKmsbaovGfcj83Di1gFEiCHf6Lp7ITwxaaj1tQcvbs9nDJ8on5spz' +
  'R47to2uL2V1rpBJ8ZXUwlMVR4+F9qOX61+FCsm0Qp5dGGIKIacQ4GxXVxVvIjb/JEfrmZdAzsW918NNvJdtFG+9mKfCVQpke21ZfKZQCSdUG/W5ve9fwaKnx' +
  'a595iqJ4INjdYKY1ZzwyxMgDjzfxUAmdc0ZzmXV0QAkbMIm/4LZ/Vd32ps39Bk7Ks+OIMOlOyAYcTbEB5pIOnhvsafZq9dq16/GugwNUCl/7hqlYoJtUfSuv' +
  'gpJz3pu7fnFk4UVbeP9xme7lawlUjzGbHuPdmIgxZyxlRgLZI5lJ7bOV0cRXPDZYBKyNdsk4mMx5L0FNzhSxJtv8TuuyzW7HPV7mfR02lKcPMfckKOVKo+Rs' +
  'fWNaJpn2bl4zOABTdTc3kxgmRpH01hD8K/DPhGZrBord3G4pLr6Ib597LnohmpuZKeVkuGheUBSUnJaeohr/t8z9qPF/DyoxXaMf169rsQ7H9BwaY/BP3FLS' +
  'HQ1S0MnKWWKi79LCUuA4fmKcwPNZ7Qt+H81y9KsdRbcX6Sd4t/Ob59SUmORYITZauPNqsoTV4T+lE69irl2PVx1zpKOwtJsW+Wt8qUH2yHMeYUUcn4d7NRnj' +
  'd58IU2haTrJniPFRwhA/8n4moeYz3O+kd3gfMHdJn1N6xruTNH4L+5VKWw5itfXaLbV+r4A1CO6hNkidbW0I0elnFrtdMBg71jirb9SxNyftdQY8rgVBo2JX' +
  'OFSYFBtX4ahQpXQP/reCEHvVv463siRrihEG/DuqSO9SgagH5ab/pt7r1aZbnD2EipqyV15j6w336WbcgOLcN+sGzZWgI7Sx5mTUMQQXZE6bR0VvpybQTlq9' +
  'scirI9LJsS4ylWDOGKZO84yqu6BVR2XQFb5FXtPAKSE4IOEtDHAqAUwgA68SAgWyn2uPXMqXWvbb9jPu6ZtZkJzoQ2qYphNFrgh/ZlSU7g725ipebDVDDY5r' +
  'eoYOjR20GzVYFfaDHj+Z7HqeNaFEieMnlaxmrc51Uwx+hBvT4+U/LB+ptyCNm4cwUp8oXeLR23ywZYpubFcGW9L4invDvlQ/heWfyQATPtaCCSGzHLRtttE8' +
  'ThHmqsRvXprLHYXK6CnJgNFTXLjtje1WDw2C6qeBM1B/IdNVsmx5ZoJ1uPcodERdfJ4geOKEkASPKH46JdvPifTnK3Mrx8/MOJ6s0Ks0PIJBoe5IZrfhAWxq' +
  'BdYgBQ+jhRc1dHB6+oePCzqE/zPwGxtU620Izkfx4MSJ8uwMSLqzSjo4XgIFnvf52/8Cn4vsM6qCwZb+/vCR8uzR4+W52eczv4eA/8Kllxfo097Nuv529piS' +
  'So6WZ1EBEPz2v/09df1twS3wGNSZbupxRJxgRR/8hiq6q10w71D4H9XVGO7G/URXN3fkKI5pNnNK3vpEzyg5ZmqYAlVVglYxU5ejSAj37KN///Itqi7s2slL' +
  'Bi7vtouq2mPH4X8Ztb7/aYHBIYTXIw8WDoVmqKY5WVMxAW3bAIBSTptq37mre8rszT104P0VQVCYL8zoZ2bULKpVVo1UsfZaVAiAvmi3R6DnPLY2fbKwulUv' +
  '6x+Freuu7h5rQ1Igyc+RdHEnJVd8RsALX2l27YmNSCPwR3EX5PHfs2mDA/cIn/HCfBU2rXTYknJYSRyFQGk3xK0TnYoOz8zMYKAbmX5Q5yllzIJVVwte9Rut' +
  'N/qVk8KKAvbe06W+FqgVJpGaG/iZyr0MPDaZwxx/DTicJfst0SPBMNvjVMGer7sGC56DA1ec1opLM1BO/ClhOUWkmZve6N6I+yH1rKto45gDCYs1L22TyHv3' +
  'ZFy6NuwgeM4p4JXxZ0NfMVlK5fQpfCygW06VOjxSK/l8UCuZUjrzxbT0/PLcmZV5Aft71PH7bxjvu7TnnGtoCRgt2t2tLPjwg9ayz0kt+5xdUxiR1FA/h7T1' +
  'HCwgIYWdzla4H5+ZkfN2/CjMW1D5bajOprRMo6o9l6kLOg4VB0M49CotLh9dmXVagpPEaeg5pM0xLR1LaZ026wAtOO/hPhO2dPhw+Lc/ReZ01flSbKBNT+cX' +
  'F+Y71V3Nj7I9cf3FSFgTxWsIlD3tX4ifpPw3hcYLaItgSNe7PdLW3Oaj7SN0ZviEA/rJJYIifUz8svr1p7CWwg/GelNrBR6n4ES9s255qATfDRtn7nO/bUp9' +
  'LTDhIWi/vTbo9tWZVQVQskG8g1voGpRlH1Xg/wuuvJxYGdl4qr8pk+84jqz+iLQvqwhdyMSchbbS6WLDELRY1k1RH2VB0mJZLyN8FBKXdFl4FuqCpwTRvaDH' +
  'EBeQ3W/QwwNDgtd5sRPfjOgvvtC1jsKNJLC040/rEwryyU7onuU2KT81zBuR2ceFkeGWajCrw06xlSA89pgrFmmHDhCjffCJ6DOxve+TIo82EAcWSprh+uQO' +
  'Bzhnd1Onm/il5sfuU55sJ1wqELETeUiGsgvSb4gmgbzikJIxKCGqWas/uvOlDfmeL1Gv391S3GgSAMliDCxRGG8694orhJTL5CviKJfVwy36L5x9+Ic6k6lL' +
  'Uh3t2vhHqaPHSdkoYHte5LfLUQ/005ka6LKMvuU5vl0qyZTxvo+SPynPhd13cvsn0ZHvqoqjiNW81/CoXGissl9CHf4icMd0Cd1rvRzaiUcVxj/mM9TksFT2' +
  '4fqWfgwrZ58vqF/8gleS3vEPoXE32xQ9cqkPp6Pz9cE2eIKiDEW/kD0qFrEr01SwFP00UgVKQNrqv573VAMdB4lwb7aaA1B/QytqIn/se1ppSq8Aq5f2hgnc' +
  'jo5BgHy8rIcXoPO9SM+29APvPicbPUxaVORZOa0L+icfluVCRoTUJMeEqKZUGy6IOnRQRG5DQiSCuQ/Jc9TkYFcUJWgbNZy3CmSa1IeHZ4oIUCaRsyVe5+JP' +
  'Uhd/mZiEBM2vrc3dYsauFddcLetGVJvVTF192ATNvDkRrt2AI8Fn3XCF9VKX7J7JZRfKZ/cJGd7NPYtuLX6MfK6Y+HQa3rv66rhTyvQLc1iPfZxdQQRtG52c' +
  '6UIGWuzBemsn7g4HRe3Zm+M2IhzGUTu/MPNj8OssR3NHZ2ZK80LlMhabkfrBDIaM97N3a96vdZgfMedf6PiOb1A380RoWCDrSXMIhoZBZw/+w9l6hZvbsXQt' +
  '5mZkSgzc/1AszbD4HTa05cQyPzCaO59BOjCGa5wDMg/LpEDIvu1h9RfUkQE87zIILDhykECADNEFOYXGb1nWtx6HljFs34WVMB36X4bxECBHpKdxPlv2fqKO' +
  'AilTQr3KY7AANHT3O2mycK20feCGyX+o5CG8AxG+il+XJvQk2q8f0YF7Np4I+gWm/F2yoTzUh3ha1cBKMsoFMmVR4VMXnIa0fPqqED+FafuISVrmQmsETvaM' +
  'lFfVY8d5GOSvjJvm1SrtI8dlmXyJtCFbv7BoHq+i1WqYUJQZ3KIFCwyTuuRQsUkNGbYTK1WcFvFf/NLwnsZVWrBdCAfjNkyMFTWNImhK8ERQkrf+NdKa/zsy' +
  'bR/t9IBmJmugECOl6KVAeS7GOmzBOV5pxu2pqFkf1CvX492TUzBa9tKCZoMeg/Vk2/PR8vMbBAKBtbMWVxbv9Aa7Uz7iOWuHPdVK4BQM+WY1uxtDsExXEfNt' +
  'LW6rQ7nbX2i3i4Uqj1R1SCeba+DdOcH1ZxhY4WkV6FkwxkcaV6Nx18lrkeppDBhmjSosjOJbqrAct30u8c/33vsH0SJyhp8ay9kkdwWnrgsbkORZmjtiy23C' +
  'MjUcbTSW+bBWDfttc9jL853REBpu6APypDIgTVoTBK5GZ3e2FhcjxQHe2sUcliV8ShCJn+oomt9wFmyd5f2O4KdaO1tje0VUJD7YbBHIG7wvCp5PvBuBKMKk' +
  'GXus2SaE3vKpCB40cQK3o/vkysxVwzVtSsKEJ5tVOIejU9ERFH/n9H/SHJWZ0YefnF/UgKVIZL8mSeIrk0fqK9oKWRolfxbDUWj4cA9hZ8GYssaxI4bjAOYM' +
  '0C5aSVwsKsoGuJb/4ux5y6NA2TNqElfjurqpi2Y7AnQEwwfQQqt6tFev4k1QYDUuY+VC6crsVedb4sVOQsvzwMyo6hcSdfnVFRUWN0tuYskgy6QoXrV/FtW/' +
  'cICw/4waaJkD7zcx7CiV/wkIRP0xJCzuPp43NleZr082BYtUkpgv+AtelKQSOAfyj7sXA5djmDHt94Osab/vMKeqlGBPM4TCHFSFU2Dc4zMOEmHyHY9zsnj5' +
  '3M+ji6vLK6trIEuTZpa8FT+mHfNLfb/dDYRjlfJBqYButDFsXz/fbcZWCNaOh+3rdD1ScLki67UYM+0KS4sqs4rARYuKWXMip+p93rZDQMUEgVjHTNX78kTR' +
  'RdRtBonjAsK16aCiI9kpOoYUE9PqYAZb4L1lUgRbt9oy6ounUvWgu7XV9oUHU+3pAK0MlFiXyFAKDeiLDGa6F2A+J2w3vyb0Easkrw7rfU18i+pzBNJ9xvA5' +
  'I+6b2EE50leAcx0o8QOZRmewOg+spZxD+u95dwQYpazPwFGsF8dQQCsbDcGAbTQYSKKRvXh2nfzEGPCZxdDh7axPN494Oa0s0PeouTPZRf17FXpq5s3cnuop' +
  'eNOqflC0a5Ieq3+/2j6X3MlUvYGXmtvrIp4GHqFOMeILUyWfCYzYBIy7O3BSbQ8aBE8Ce6T49WLBRLL7p5JR13yoqf6PkcYKeqIN3F+blCsWp3pa8/of2cNQ' +
  'cA2lWsFqeaAz/pQabjy4vYzJy+9vuHMGgCzMu/tsizO1mdHz45AAwegDm5uBNkjj3L6+gOewonfdQjlC6jrbTGrRQr9f361uqlVxxq2uPC69ew49Y3H5bjsm' +
  '1n7VZJLiEGtQ7TuTFZ6ZlDBBNzrJuFahYmR0/xWJzEEJmMTDTO0Umb7s1k6dQembLrUhUCihKb6kbvT9YeyMDFNOXU2T7jmAHnb23GOhbr9roOel6l2V+GfY' +
  'P38vE4+ql7B9cBqBwCLu0f63TqBDe9g6eoKe2s7hBvJtHJj1Gs39xBsmMB+F/x9RdC62dnVxYQnwkus70U+i1a4SNXNyqrS2qxfPrVw7t7C4cm4N4J6i7k2M' +
  '3QIv63+ILsIPtY47akL6AE2JL9DBNzqvn4Gf7LDX6/YH+PbvHkZr9LMAXvTUyqWV1fOylR21krs1XsmvOWVAUWt0KNnDh/g35ID4FXqrfowHJDhulQrmvK2x' +
  '826OSwZsgf1uc7gB8RSFEeC1BQgQwKRrtVDqNnX9D5SESS8dsEX1EzQhWgNTs/7KgdwWzrRpQYRG/thsbQN58w19oRVUBT1VT/gVTHXIDrDaqG/k0/7jrkb6' +
  'GZVMtq/qq4ChIAeCCZsRpbpc6JnH+EOkoLix5Z04ZckXBHxFiaK7MISrJFTTD5OEcd6pKjAI1R/ySpfur/UfsH3iuI7QGG2kOJY2UqSior21O3F46egZmReV' +
  '1Sr16lBxviJU+ggZH757/YEXvRwGSNFOn779g5NtysWsV/t6KenPAMRDKjgZ1noCdbeT68UAybOe4QO6UY2uW+dt8kIjhTMpR1NGnpspgRWYO4tQDYQzI5kd' +
  'Pjc20nsIHfhEpkpCJZCSd/qtWzIkyOwLfOORM5tHr8e7SXFH+3JD8hdBz/FA8YpJNjbD0yBZnxSHO6rdXUMnw36iCKWn1tV38cbTIwflGLqRVEOtjAHddyHi' +
  '5QSKG4ymshf3d1wQBAp3mvx4QJf2SmsQ7yQhx3aMuMqGOnKAjkQvr0AHr2bCCqAXaASpodWUg2zc6N5iexTMGhmkkFzAGkUvoEZ6gYPHFzj5OzTl3KRB1AXu' +
  'jeVu4ets0P3RMDoLh5UOfjjGMQo4k6bDwpglDXJEuj4y0v5gynEz5TW1wN1KFgT8LIn3InQMQR1k9rH65UVSzosAaUzcZHrZDfh4QG2gG+5yQjxS2vhmhMuY' +
  'GyPg0zERixChS+VrMIIa/FPGZmvU+O2UxtuLvjcH4Thg19DckCeqYHD+8k4XgCYIfTmPJ7EbEaR2RWKwVEeo7J4VZ3mEG/SK2ZBXhQZPvfKD1Zk41BujooJH' +
  'tATYAT4VTzq/xFUiHl+R1dCepqp5M1Os+OQEA1W1EsgrrZhnmpU0lTg0Mu6iHUc73xM9TKrezNQNG43mGFIopehtEpHxzLmFtZ9FawvnVvYOD6/Yq21IoeVQ' +
  '+gZigxMBQKklUHRsFT37I5hLVcnqpq7DkqHa6/gUrhq4CsWG36zyM2vtMqUJyxftuorrg7mvkmK9WMB85ptVKoGKd9Ob9OeK3hcGaj4bw4H6FDALKvr+yqqE' +
  'zLdxp5ksDFzkFG3iQW8agbNsS1fse+Oe9rfqwCaP3iL4Qh+bmZmZsUEs1F/4XsxMUw327NpF5tBdHCPtm8knEcu/IOvwNo0HFzuqdEG/Atoyy8FftVjbT0qc' +
  'VoL/VePgb842E0B6kL+RQ6IOgYqRGSnscOJ8qIESRHmXDky3QqytooZ+S9WoS1E9xStwGfWulmykYjZrpmWzABPm81yjeKbNXqtJrFGryYwRB60VafpU95vx' +
  'rYubWpBSUlQJr+jKbC426ahgkyiY0ZGuGPYNYkE3292bte1Ws6lYSwyZNA/jdrvVS1qJE5XX6WJMng0lFDF/sDotD1qPeTMv1cB4mUsjveVIpCS8i9J7lLGu' +
  '4ETQB1JRb7zBdisJnwFaswgFRu5yrwrg2OutTkKV0HbSnsbUsbFwyGPggGUtuTWycAK8VG/LGuShMO8VXQBFif7mtD11+JH0ja1FM/LrVjMxGx+1t6PYF3fL' +
  'ymsLtsfVmp7lEu3TFsxIyzAaUGaUrwUyE+beAYZCu3UhadRGXgfuOmogGL5R/EQS4SsIHRD1lzSrNf6v0SyirlvNmeM5YmrcSbZS+fNIxx3SlDAAMMH7jmJ0' +
  'ZDqQg4BK9hgyDqvAIVxLaOoL+i5mg5NeFX1Hl4IZy+QsHBQ4rd1BSnafaB/6PoXpFNlfmGl/4voVjLa54GYdTbmENS5wxo33+Vd+S1m+hIIDo0nahyyTi2tc' +
  'W/rZyvLlcyvL0dLPFi5cWDkXXbq4tr6mql9bOXduZTVaX1k9vzaJ7WF55czC5XPr1/DDaysXIGHJM3Bdbx85xWD8C1v9OIbz5oVp9RA184UXeqdmq9F/7g6j' +
  'nSEksb7ZgTSwUR8ux0QNPYrBEKu3ZLSrCibDxk5rUI2Wur1dLKfoSBG/opl23IkUmx2rW6AdtRK1jDvqvmxGrZ2duNlSL9q7Ub3ThFr66qRBeAr1wW7UiCMC' +
  'Hqm+MN2zPZurRuuqM4rBGChxbSe6Hse9BPv3QkMP6pJ+eSaOAQYngpM1ipVoF8H+mqfhQAiY6tBGX/UD+qsGhp24WVeVDNxWD1ejZTZA06Rs13sQwnUTk1FE' +
  'c0eibfVpEnU31WAgRq2Pg0Q1XTVajXtxHZpoxm3IW6FaHG7E1Np6H6pb2+j2Y5yHDThehgkmiMACgA+j7neefrdbR6DuzWGiquZvN2AGuOEkqqtKtTNJYxeH' +
  'jXtFdKlRb1ZeHSrubLBLq0jyI36qOqFeJP4SHCXigBJqEnuqdEsdHJDaT1uNoL/xLXVNtKlRTSpNdTIqvkBVGL3c76pC5MzZBefG6zFa9ZNI7VxcjL4amTr9' +
  'AZRKyW5qhFtwwSC9uf05VnVmEda03t4YtnF8uPTcLTMxZT1VmPQ+ocnDDDaKesg7N6lGZ5E+INFQB3KA42pgYryNiEB7YFwwArc7zxOFYopopGSSUKPNmIaq' +
  'JgSEZhTPgX7ANqsECnWdJ61mTIvU61Gdz1wVyrfgrl50drWHMEQx0W9oFvA+W/8Y4/exu+e/ffiw6mvp/zg+0SbnPdDoQymDeURqdxH0BF+qGn+hDXH/TMb4' +
  'h146IjfvrMhu7vrffvvxfZuiT4PN3LE4n2YOHvuZ+O5i7fc8bFDVxX80ABXh34+9OELoRlkaJOhC+bX2GrrjhVSkoIU82CU1JIeivn34qJpp7/jS5PocdQJa' +
  'QAup8BGIFAYh9l07HomQfI/mzF+Ut2WmTrbV4nht/lW7Tt6gfl8Ne2E40Sea8t4wvJlsUhV/qCYRQj7/L0VIHoTT52h6+o0h40y3rQcG7dqnKx1hJ1A8HhgM' +
  'KCqMUy8PIJwyhjt6W6wQJQzUO+ZLHRfzyKRwtb7ln1jvs9S0fVI1nhmf6gCND6ddSKtHkrFy5mz8lDs5YunR+7Sp3K2dNT/v6kcYs73Hw+MJzcMXwqJ/38x4' +
  'mJw+rVJ/+FCRVOp4IdsUIoQfwVhUmd2kge+Bdv6AVPuE4i0YGsweSp8aT2jrNGiq496ZVf7akImxawrHjtBZ+dCiGd/Vu/3rUdP3WTVzlOVoBHW9HXmOFzij' +
  'jkOVxgBy+uXumEAOHQyNJUvvW5nnzyeagBipx1tIO/E0FRJwzIsDT03IH6qRHRO6jfCF6EVxOYG8nxJR8Bp/YYJzqas0HZ+JkN1HhuJTO7+cPgrvkA7n19px' +
  '5QtDMCzCRNqR5lHgitJDdJmKgPJ5jYO3mpe6iZctb5wG+kcc+lVhGBehRgWVNLA6m7tL2/UBgWzAMy5JD0jxPD1tVakJqkD2qWJNOJ8fd45LktZKvfNcbbqY' +
  'qDzCjp+c8lGtQueYgzEDRPvCNFUi7dwpbSoqAjQkcPGK1qlGPbBZ9HQEJNoZSd/IbhgpLWyqz0JR6uOMOTpH3Ulp4xU+0og45U+zDu1rXoOMuqHZ5iBmb9hQ' +
  'XamadPuDYrFejhrY8WLjyuzVqqkSlGQciVpRDWe8cykt4GiUEQpdvHI93qVEwFdLvoUPxwqv9LwDNerAU6k2UxLTFtAzfOBE4aZygki00mOleVfvpK3vNVOR' +
  'iKr1q5Kgm7YmVjwVZOKA1JcSm1R+ihk8Cg6C9V79rwK6fZP25eBx+mbAKWsu5ZSVdnzJHyguAPXyBo4jpfBOXtf7Sj7U59n42PFUoHggmFz4z8y56IHQpHeE' +
  'OiHlOt6cSFtuJhvWTC9bybKiwF3t6/7ne++8ETXhiQTdw1ogZHxgwXf8wPNaoGH8pJSByPdMvjxCx8J2JHhfSbb7EBkwE/LDC8zzYd/pB52x0ljNGOCEG96c' +
  'pckg4PSTL5NIRCdWIDRdh6UT0PjJqWV0RM0ZpZ5CN7w9cXz6kT3Gp492uKia8e4vQD1HeLrjrjtGgawj1ZuNaj/eTN1o07joMkS9VCW1ZdEH9cM4db/pLI2y' +
  'z1bRShlgHZqr3JlDncrITYpqUN/tx14mKpn3ua6zzSAXZY1iGkJdH0cnMxnClPsVBBmuDfryE3iUcsEyXUkHb+fm0FI4O6bHfqVL9CLK8ujCr7nr6Q6Nw/jJ' +
  'aY2clOeV31HADZa5Yqbuaros1m4Ml3pE1nApy8JhBYxP7xritWGCRfyTUOfqnWZXLW110GVb/OFj2mlirhwdK+XdgpQ0Kh6YbPWm/zX7pzENrlOGBvglIUfL' +
  'BuecV7hm/yxHzn1YU0PRxfkurFlipJvQiDPAsMF6mQaIa6xZnrEMpgXQQYMdE2ZVST83IWsGP15UtaM2/nIS99Vlav4GF3C8KB0rJ5sJ3YkqCMsoXvqA8YAJ' +
  'CAxBz6cTv+dDXzLp24Pn1lOKMONDcNjZ/xGGlWRa/A8SdyEDSovmS0Z7pAOvckHT1bRfnQWVtGFa2QFZZ0ie8MKyJl7RC4rL7/avR1hx4UDABxrd9sDEk+u0' +
  'ZQ/uRMtD0AW9R3ozmgtneiQewTuvq/9FrO9eR2sKGPLU2PlV2LGOPsDye3CtG7AeI7G1OM516rSqiHcVENmNAgREYce5zi/dcEs3vNJoMqrQOZOy8Bd17fBd' +
  'yZIXB1A5ho83daArUM77v4NoMy97XOgrTZVkGyKdiG9tchGuaX4CMP+knyoYzodGBtOueMXN+rCdBx/wNZm9PWvamc1AbGE3k5xRwX3OifFWOlttyPjlwpR/' +
  '7gMRfaR1sk8kb/HliFxx4+jCN9PnoQ7fCIjHkmY7Al30h2S6nIWGCeu7Vr8RR1r7/wmzTiIGn9ctT8721FmtEf/dOggeVTNWCNLuQigIn3tGdEiXkUjL6SwC' +
  'xdFTK2T27b5JNkCCoZTLSU9BYjkqKCITKjN6vRnM9RmDYBocAaN2eDO9X184p5rcznBgSA9qAnFDbQVZT42YmT0R5aiRUcauRohTpEanxQcF5hJVo+AwBhXX' +
  '1P+Xo2Gvmea/UgwVVnQNZwY8r1YukA9XR8T3L0bT0SI9bzjPC9YFbfTxXBjnZOaoTGxv0+ybc+ON8c//SwZO/5D/B3O6dPHC+urFc9HSygV1iJr7DK1PZFd9' +
  '31xrHDCIKYC+RFPdu8YwMx1I9ZiOW46KRLfVTcX7D5WEj8q3/9CTaP3MzqwsrF9eXbl2fuESO6O8Fm1hsPr9d+muuWcNhZ9La6bacJDRrAbK70q/2+iCREPK' +
  'Pc5keKWgHr4cN7a73esyrVgknpkmnKQK0+nmIh2R+ogZkeK02q/9QTmaJseg715/UCpcLXPLGzvNKr6HRqhkeAwFbSgkLcN7ZPBzUzw8R4LXJ06eULetrsZ7' +
  'KHB3Mlt7343buSNTSzz8NBPiwm2OHN2wOfpzkuakw8oT4cfwpdvGdtzuYQvwx4jJw23nvzS27vvcjHYQcttQ14KSTeptbEf/yGyLIH0+FfA+T1wb/HNmMq2b' +
  'iW2QYJvW4np/A3LzFs7i74geRMW/UtRK1vLXPU8V6kOJOhEwIwfmeJQ+i5K3v0H2Xts9Nfy17Xo/Xhx0Rg3XH59LlHJLOZ4E1nFWe5WFQNttb7bUPXYhvglK' +
  'jYRqfYSG7jfI8O0gP0QmJZBtH+o3++4RiSGOg4TdUNwv2/Zmt78Rrw0b5HEIdZ6BJxXnUTBniLGj28zRtnnHPeWfeBp8470j5UAG0quYFFOfih/81vcs0N7R' +
  'j41PmHMyoi9h+mRMDBXatMCc/1f745hZ/5r4ft9bYA8kRvZqXk+JJGodr96ORGZiXs8H3Idpg/kv00ShjnQ6kgQiNjkfwRYVSNQbwBl8Sxd8KJxC2Dvsj3Kv' +
  'gMhxabs76CZ6swh3FbOqDI4YzgfpgCf6s+u7vzi+Qg6x2F71btY5/aWaj7PqelVHs55rPi7ukAx/h1wYhfcMZSPE93e0mw4tzBPbQBtsm+vb8Q7ugHPwKzI/' +
  'zfWKpRCYxn7Z3dJInIWLL0b4t+rjmfoNoFTqY+BgcXbMl3z9QrceaBeeVLawwJ75LRe9o+9V6zv5dtgP0dlB5q7ztlAz7nWT1gDmuT9ELRGTgp+Mmxr92ODl' +
  'uvNr0xzexUMJz9DGz+vJ9vSF+la9SYT9ueYRHuMl85DTlJn55c4sdjtD7kUAryfSub5pU39pdvg3emMQlf3JzM8vtQfrXXOhkqLiC9eH8cepqi1Rkk57sd4G' +
  'v2kzQ9Z7kZ0bpz2fJcqXeUevyWfaAy6Ld0gnSSVSZxPKm/rxA30XuIol22EQwzCuQXJn9zRT7lJQcWntJb6XdW+45keRPhXRWdfAoppmBv1by8PeErjY4+7p' +
  '30JDUXYKObxwYOPKwwuc4W6xhQk+vCPdKd/EHt8NjBGcx5v9+s0zMa+Ij+PEkkyYoP3C5lwKuQumGz3f6qzcGvTrmS2zDyn+S2zY5+am0inrzWv4+SgK1mOp' +
  'l06FctQZ4g6ebAJ0tJn6PmsQgR6HulT89uG/IrkgyJaeGf1/7i6+xK3q1Lp2b0U/TvVKfqh6Fvoo3Em/R1cj5+h865MonXnYYy4qgMcV4jBA2fBiv97bTsKb' +
  'U6Z4/VTf9A//q+7iXdv0tNnJ5hh637nODY0BItxlRH6GCtXuRJDYyD4ajy6cDT5mz7T6bnc4WI1fHcbJQB5pnJ84EmAIvxYd/1JyH/50yAxCd5yz6z5bNcZc' +
  '/6zXahkOy2/hnuUxDIe32O92/jaeXmu1b8T96Re77SbrM+4SDeMmEIfWEBKRxPXrze7NDp1b0hf3M8Hi3JUHoDxL7xqXWJJ1/iC1+18Z8036hE7d7G//syAj' +
  'qPTjiDCgLG3cldoUh3gVqbS3u/1OmnTbCGbe6Nb7zfGC30diMQxAHAuM91DGgDCDB5Ffiyccgp3w5e04bsuZ+sQ403+lT/cn+rYxevkH30xrcgtIjYL5FlGO' +
  'OWIq72n/58+lOPAlrhidJPcdD2azM39pxuiy4avxDgTa9wPsuNkvn+tGHzm6B/ji4SM/UoMdoyPNeALmPq3+I3MdPfbY6geG0bWdqw8HXZlsgmAL7xEVjgIJ' +
  'LBjPDKz84cNI3r6j5CP57nNqyG5/V3QuejrFac2CcT+mpeAzLacf54vCl7BS+6MUkiw/ImNeZjzH25HlFcmqw8FgnNteXAvbrbjdrGzX1ZnSTG8vwE8x+wpw' +
  'hip6SHeQVf0oGpGevoDAl2qbG5DLAHPnA7e598OCZdbxcqDf+S4HXy027YNQmpZ2hu1Ba4GiUg2T8LUQeL+pjA3t+ojjp/g4/cIcpIb5c0gft8ioKsWGTG6s' +
  '3EIkUL4m7a/xg5xOc7tiN/UsU3um1Y8b9SSOIEuQebpw6WxUbyiuwWNRMbOPuyvrG9eHvfCWNCOEuA7DHn5iKBLPTCvS630J+Q2j4nK/dSOGSRMqW3RSONfd' +
  'MjP8mPaQoqz36JkzCea8syU/yVII2avMxEUFb7Tv3v9H2oSPtV/g1+Jw/Uw6CxJvavfcVn24FVe2leid3nA36/0dmsYXF9ail9WvCv3cgOteK8keUFylE1Vi' +
  'Z4fCL1bjQX9Xi402mORTIah8QafFY026hsW7Y7hSN93mmMzXUkXo8zv9G62N+OVu/zrdKmv0ILJPcFQmCvC+yHj8nLmpnpg7x2g3n/DKPHPVhM6uL6z9fI1N' +
  'FNC0NCzwn2nnB+0xCAvUaw+3qO9qQeiDs53Nbup7KWxqIR3SH7T6G+240oJPuJYUmzKKIREhYZZF+4Ir79c715WMDhbIvq59f1e24dCfsPsNj0JVqq6Hbq8H' +
  'bm7cUh+I6gLQVytOMolkb/SGtiEQ6CsYBK+bbIiDRTgRZZ4tqhrw6YWzzKyh2VS8oSLNr/2CvwBXJV2a0IGDNGNcRASxQDh7JQGGTVEiECGYWK5pAyAD1oV8' +
  'lMBs3O+2Cf16Ah8lWTcCgOmfxjzfR5xtrv/FfnfYY+8verFeT67zA6h/hQ/Tog646XXbrY3dyoCt7toZpQiN4btWbBCnBto5yjgw8dc9dWzXN3bHfc/FQjUQ' +
  'MsC4CqiU8/3GoF1Bu0BGeBq+0y6//oeMJp3xKb8VHxfF45/VO8229P2QGCYOzKKbpCxd0IUl8VOa2Tw3qscv1dtF8KEVFHRD9dZQCURDXaXFR7fl4g30r1GT' +
  'Fm+2OpRzmh51lJQFPmVF7XbEFt81rAIj1OxXp6NwKUJjgYCEG+j45aIZ6LKwLcD5wBh96bNytLHT1H8Kw6zziO2nzjNW/DrP0CjJTyDc0zEi6pLS0KefCeua' +
  'fiRNXDVykihHru1JP8ZYQ1kdW1LMCOuAVa5bsrYJ/ax3s67/tDp8/YR183ZUAc22LisVTaFnlzRs01H3+XnI4j47MzMD9bsqYV2N0bvqB0JDqh8JtV0NktX7' +
  '2jh4SHGZRvekP7WaITMpUotjemGVKLYfUulhp0ncv+ZrLcXb9dSbTi6Vvlf1M0cCFWsOkpLs/4K7GFLEMNVrxt7U3dNTyD2yjLUuojlfOzS63Mwngvmz8ySY' +
  'L3r4zG2ZLSt4X+AG5UNxC5954ZfCH4TiLrf6PbVTWqU0qioGiqrXVeR2ZZQm4uCVETLmaiBvXRecx+Qhp1EjMazYe06e+iY1nYx2ZMdkgrJTbMZNExsViDTz' +
  'caFlEB8BBHqBhmrvAcxNINZwzkXqx9FqmDD8yGuq0T8VwB7Lk3AWqodZLGViVZu6Q4D1slY/OHGz3gIsMmqHQ9hcAHm3HSdALlH7fmMb3dDUQwgmVPK7DRCc' +
  'iggnm4pNRRJHkGLm1FcWOxsuNTeUzo+PK+h8gw6etUlOM0QMYSDVKv4tUhS4FDnstAYuRYYIahO0J6oPhIypH1bwZ3jZXVDuNIq46lUj7k/putQrMXT10gsk' +
  'FJHgRbkfTPjAVKSI9eTUDKx03OOSMDidc5dME7AyM9WjuDKzvDRjZtTOB8Pfc5fNgcGw5lut6IXoMDTQVbdJAJvTjfDFoN+Djyee2wtivogQlrv6qN0hOhOD' +
  'H8MJI8cDb0PTrztYFHEw1FXuNHXTtLa6c6V5DkNh+oGKtkR64igz4PVYRmCxHM0RhPsvmh7ikWy9XUlwK5kNnh/yn/NBEOT9zSQUEV3ETXfa3URb/VazMjc1' +
  'MokAfmcrDCRs1kD2XmTsuODVZ+39Fl0xG03ihKNftT4GwF02j/+7LjsKRtW55NzCLtDmvKhwJOxqt2PKWv4fPXw1OiiMTbXW7ci0rPTvxJOk1iQTTx1wztPz' +
  'hAednSfRSYmVruuGoEaLKAolBITovOj77RQvwyKu5GEG8MhjYVBTxIc/vDenP2xbiXw8LugbQxH4oIaK6JyFv5zN7wMsUEw7iDjzPkKBRRIupE8Wc6pQdFXo' +
  'ntGpzd1Te9wa4yTxEsPfe9wHoeTjTOvDAYUD6NYq6olL4YFYBfg/VW4voXyk3XpCzvLfvf7A8Ic2/mEM8P6wA9SEeKPQ4VokNxQusU1tTt30YrbcFGw6jg/W' +
  'CTTcSsSF8FlFFsW+QB0/YgDLdWh8qlm8wKVmEXZGuBQr0UppxZNuw40gSI9iDLZsYPE4lMA9ZigUDBUt+4xysXVkhrhw1p9ky36BsLnwTv2xR3JyYjF0vkJL' +
  'W3mSOazFgzN88iFd6WOwJpR7gcwf/tGO0MdS/Wfe6FVNjzIPRHIwOsKJdRgd5FLMiHLBlMEuQLIJ0NE9v0bhPGpaZN4gM7CSzMepBPatRB8eHGeVa8RjsZx1' +
  'UK2P6Ozukr235e0hp5kc8dNAyf0Y/WTGIUiIzU7wEfBtfEs11ayAz+kk4XyqPCRKGIEEYvgECStR7+wutbuJSH6AGOiqNgCK2omLTWjmULMK8gF+p16Zawdf' +
  '0jvYSboukaoDFdhqsFsZwcBWwS1TA3e3ArFuSAHX1Lv8eFfdrQy4q/rAw7jSD5xTXivdVcuqqslgrspRLJkUwZU/lYRj6fR4kkkZnbkwlWqMdsHN7bgfZyAo' +
  'hSs18pauBPaSOuGpDpm1Y6aUr0pHySGFqSNWu6IPs1gtYhrYyMuftw8sHmugZgieSJ3JRgy//YwllLwIMpr4ea9cQtuK4qu31I2RghC/dPHc2aWzRj2Pxp2a' +
  'xhz+QkRTazTGh68jujAgKULf7xgUzjse4O1neE1IX3Ht3+4kC/ycXUO0wT7cZiR8e+8YVxd7FRO4rnHK+NBA25K7lI0SiLSl/q7xTk95IThwxmw5fST8qfWI' +
  'H5pUxmS9/lQDyN43MLmm0UdpNEo2hJnZ/kSaR7WLtWrpGzvhNF+PNQilyMEYwH59ezw6sWMFNo5/Tkr0LOzj14UDJDjjcHGDNfwN+EZxfErZuMJEgG2Y7m2p' +
  'GoAAdeq9/+3D/x3/te1+Yl2J3OTSH5igJn+dU6AHHMsjl4XMi2ZVAlCt1PYTjWwq1sehM4aJJa8vaZ7/I3VEUtQEYMcSBzQbTtZilT7WoQa/0Y5BX6ZDLWj/' +
  'OWjCDuRt2OPLzPuX+PsBh5DZbtynA+J9dF75SDs/6ncatvQ2sThsBN4jWoREgXjXhBXSlD6W2CPGUTeApvBEugKNQX/ARjNs54xOURphW/cPYLKrByr2zOqB' +
  'qtOG91TlXCRQvWtzD9SeMsqnKqcSllflD/cr7jnV5AA1CMIJaOeBgos4xfdcxvKU7dmcOctlc1BkTZWOHwiiFbgQUIGeq1roQ9Nn6cRQG+n1wKtoEKwcF4ba' +
  'GL8H/tjpoIApYHbiuSgYYpkDuMDIfzRpVvor4BpM8zxP68n8y2aJX1g+f/ZCdGnhRcUiIXTK5UuXLq6uR+tnl36+sp4zawv6Bw0gndkgWVISDuwicL0oR9fq' +
  'zZ11fLHUberHGeDNtFyow8FVL9mzz61czQIX8BtNQf5SnbqYIwKxWpXekNYIczi/y3mYdcZlm2ddXgcOlAIhbYJHp9nlLNy5Ce6c7pY0gPIAzgdM9zhwoJM3' +
  'UCosaP2AFdsadH5QozxEAT4DJNTwdF3QHXXEpPBasJunI44OJ6UvKvQIxyW6HdJE6ykThxoNhfrFg6zQszTK4qtuMQ4GdndnddA9170Z95fqSSzBFkle9wTW' +
  'FHWAF5VBp95QhKe2zFUflnNgYA+FWg+zNtJYcA1AnwArUzRLc1IuDRbSHzhvsio/9KpFWzSqYO3HBF1FNRBu+0EVYpvOoR1WwOPyu2SIk8BvvAlT0vZGe9hU' +
  'c/Mq6ynDAr05uj253ntOJiexZgGZHhQcRqSHHyTRB2af8xt3+pAvB/DC6M8z3f4CaBJTac9Skn8fdCUsPG9ubs77ln4tkAK40bEwPC4L/u14c8Bi/4WVl2W+' +
  'NAc5e0PreoJUEICi1s4ZOF3knIEGCJgNMqTopZ7KMNYevLl4Nog8LQyZ2CUYmHdoA6x3GkfKGHal60MuROTRmNw676Zn2R7tj6IuIDVpmLgSxlo9aqzQz544' +
  'vHT0zDIrPXjWmfZCTiujsJeFkZy8E4gs1PxIyzTOBz2AHGWdEs2NBtmyH/353ju/ZdLCb/58794/4YFcKGX6o2QjcD9/PG3CF3bnIw74tn98TAT1neVNM6K1' +
  '4EHm4XwP3FNnUDUopBndmwA2Og1H3epAjlaCo270faWVc+1Pjh5t970wNqpf9gxUP8ZKfkAKeCKubwO5QgXGDgaEXJImKI+h8r/F8th2iiODVxn80I/QuFMZ' +
  'YB0VnEqQMzIw37zyoZIW386tGvqQgh7THXOLMivs270Lo7DxA+4jAZIIWscElflmsMF4hnNaHzou1Jw/okE9BIs5atOE+ZExp4o96sEUSgqrs00Nh7/+IsG1' +
  'Ou9q+p3dBK772U6yleDFqNdFVecyvfZVmgmpOyaFhrUnqIavXA1PVnD5oRvIceykDfRgmiHOQpVDQw1NGtotw86VjidlErc36cC3Nak5Q08HtWdwlq3bA5/2' +
  'O/Vb7E95/PiP5W0u/eTcCjHtxYkT5dmZufLcEUh7cZwuE0rKceR4efbY4fLs8SPqzRF9q6TYgQnqP5JV/WG39iA/cUJnswhvNp14QmaU7vXjipNT2uaV3kHy' +
  'l7dRxuWT++7JnAYbbGpV9bxT/uF+lHVnIcxAKXhx7QQtKCkXQ5sOe5JTyruY/GC1dGLsFFBpcPPME3rnRr/bbq93e+CtZX7/DA1bVJeSiJlZwsS0RozxmXaQ' +
  'OQ0kesYZCFM07X7GWiuUkUpV1IEUWV8GyW+hJUe4Q3Hiqif300NfijCozrcDpwiej94REjxRmYpOB5wp4CqrwMHKbhSrMZ6yJjtO+AsujBbfwvyIrumbXncq' +
  'yjzxjQ+qkEdSKZYnvEElLfY9H2125rLRjOmIOU2PpD8QgmMeGx8RgK8SQp0X2ftTCoZAXZi6tFB2uRr3c6N4yPbq879+xp3JJO7sJWUFCVoeJ6aEZDgB/S1L' +
  'PUnnnmCTQBP1HYfgU6m79zTNqS7nhtD1XH36ca+9S32mbNWqA7WIZHwmqxqNQ/r6EIp7Sq0Zhnw3QYEReb+8NmpCgGwVlbHClRb2GnYSshgA3zUvQtBS5KRf' +
  'BrllOjkODF3eWA8Ce/1ACEgkjdNHRq6TBaZfnByGsFK2IG2AyjiG0lLTqMTocF55sdbvaqCZEdnTs0mTFn+NUIx92tQ5LrjrB0icwnKA32VOzujc7eHpsHro' +
  'tKmh5JN9oodutIg6pwa9+Qtshb2bIZa6Q8jPDazWBcwyjX+uxYOB4j3x7wUYPP7BuddzWSpsBobg/6Kli5cvXbywNrIMGzw2sIur5EIFwkowIBqH4ds0fFJW' +
  'Z5klZgtSjt9acUs0Bx+c9tXg6mHJ0bpy/BkXU5yIkmaKr0XX7M6IbqtSjrRlm0lrjK1GRqiL/YcmlIYC8HAM63AUFh1joAgDp4mRn61yTKv4Lkh8mkqgsoiy' +
  'ENbGmcxup4MEZR+Nfz09rQwa3eauxymJOTIab/EMlmAjpe4mBfIGiBXNxV27eugMqh8bX9BaNCOZ+XZrpzXQwQNnOwP1gRIwLyfkIwu+YTOOVB7f6rX63CD9' +
  'nSyghUlUYJ7j19ELwngrq2olEPd5AzVF1Tr9CVYPvNUwPYVuDMwkh6inqlM44Beo506FTYgKw9h3uCRx767DEzhpN1u30KwiA7kAuNNTsQ/6jiJw0MwXBjgi' +
  'TyLra7vtZkkoLjeq1+gmFM6sqMOtthJNo1pFHjld6LXa7Qj+qTQUmzJ1anXlzMrq6sI5x8TA9arue6PBRmieVM2X7DzAZ2d4jjK+fUErtGUdNBg93Qs78C/W' +
  '8GOoUgmyqbcYjWqeaa2M1JhndRwXftTAiERORTOqY/Q3BBD81/87c0whbfecp4vXRGiU8X1XFc+6eVcVL/bGaZv2MWuLoG75QnwDRI6RAzRbxliyUlSBloGp' +
  'UwtL62dfWhFEIceR8al6O3Vq5a8vnV1dWZbklNVSF8I5l8+uLSyeW1mePnP5nCHC0rgJl8obdTCQ6iZHusipqNtBDlbHJ9MZW3ylENpZrxTKvBx8vJw0x8tp' +
  'joBGFRs8oZkvmQUMfZGSu0H7rMMPQ3J5r65olgu4sUbR+DSZsFipURPgyphRl3JnyfQWaBrOv5DdQz2H1VPbAhb45NTxqXFmEOIdrR3kQpdvsiTajQfYsm7u' +
  '9jM3W51m9yb6rdPQznebyLmYG9XxCWjGmytAzbsyQZ/IZ/JcdHgm+ml0/NiRGfg/mbURDcMYm8WZ+Dqlqnq4BgpWyMVXmJHe+O3uRr29vA53SrNEvvWKizoz' +
  'bLf/sxLxsaVCBdZAVVHEd+fVSbKNL2YDb7GjtDnWnRc/6w77Cb+puRW2OuqASTjvSbLdvYlzUxR+7OZyUs8r24q3VrO+fThzSUKaGLyfaLEuqAmlRXhhGmpx' +
  'iZMauSUoEmUR6pOq4SeQJzGZ9wPNHY9ypyrggqbCBUYHjOP1mAkAAIf01KmfGlMnhZJz9HirqQr30DbkBo8r1ofYpJNTc0emIrW9N+JtNTVxXxF6dauqpInF' +
  'i399dMbMIWgkYGt1EsVr7tSU7KOuVCUDz0+NGjkH8Z7KP9hlfV0CQ2NGQ4ng9XDgRnaGc8pLgY480NQpvOYJIdekO/dKWgZp6pRlEqLij8UX09T6qHGOHtNL' +
  '0Ja3Mm5cPw8MO+UtlBOnP1OdmQ2tllqoU+msyvtejPP1W9GL7W5DnVDIKBdnIkD7QY5DkV2eISlCUzdDEh4UL8LM1N7nlo/HYqNd71zHU1IxF+GegWUcNm0F' +
  'DzvTQ2QXdt0OCgAFPhmL5ih2YBD8fvfyYXQ8zxAgaQOqRN5kRbcin5bqO1AtgLaAk0YLpE/qeDnaohUaoqy2Ue+hX3+ijvw2QjtHcQfFQ7C0Ry8urDHK6ldu' +
  'tMEzrktA9jG22e0ORnMwmUfmEqAFte2JGa6DvGLM8oBvb0U9D0xWrz1MtDEAJejAYayN8KKmibSFnr6QamJbu+dtdxnORHYeAwWq2qTF6St/s1D5X2cqJ65V' +
  'rk5vlSMPeYTlOKoVfrjZz4xqA9W0IuydPsAX+gvXpMySrRB36RPejk5GuplCWPjdfQk5E/qQnrjdcxTo8F8ter8QHU4lU4ZiOi+PE5YRffvw9xEHQDDq6+ND' +
  'BUdRCA21kgv1C0UaKqKTYf9fOAlKlEDu5d8xBDkVMzi/gYppDTxpGSRx+vRUdCLVgrgpTsz8uEIRWn5qBQi/8JqT0eV6ohUFJpmaK+v8oG3s0GP6KD1sjLXa' +
  'oIl+k1LqOFDEBpYc1J9e19Ie5l4HHN/4KJJ6hxrScTlyxd9axE7wTIw1/YcFzTfCYU1Q3GnL6ZqHIhl1xBBh3GkUXjSmFWmAatFrtydKwAxJl3XAe8mLQKZ5' +
  'uEafSc0w+nkA6egfchc67vDEY0bShqu7IUA/xEk5n1J8ioXau587ujnNaxFESpVAf67mtcgGqfr1mARxoXUdSyk6KMGszqFDtiLohje51JWQ2l20P89jFTUp' +
  'QZX7H3fQUoSyKT/S1qNC5nTipOxtMu00SjE1YxqlQNe9bvY624KWW/9fe9fSG8dxhO/6FSMHxu7GJEVJphEsbdkSSdlE9IpIJQfFIYazS+5CuzPrmV3RhCHA' +
  '1wDJzUkAX5wcYgtBEhjOJT/HyC/IT0jXo7urHzM7S9qODj7Y4k6/X9VV1VVfpZPitNvZxYp4syCoM9UplVEoAAttGqUk1IfggYicFr8wcX+/bna99LCNrdsb' +
  'dIZ6J0kGEn949vGel5buDsX5FM8RwtLdBQPdBL+XOApqHuP3tprwqGHCx2XpdJaOT3P0hfVU3Z5eHZcWnjLAnBuk5yMAalWXB/xrgCW5tz0CFjOzR27v4wr/' +
  '7UINSi7milwDMExjTkZXGtWrQ0arUcdfWpfOcjQpOJZpe1trd33lrtC0CH0e5Z2npSLjZACkR9GtekGRljz0VuiJnQUWr35vVldBGS017wqhjGLNSrYxHvQu' +
  'opEivRBwqc1KqDd9JRTomPQmrdcw6Z7X6ZgupWMZpfmgGiliHFWzaNN2q2nRnUn0PL7qShckO8i2dqcLzar1LqGIKbOIImapeiUi7T/eu7t1GZkZEFNRQ46S' +
  'pVmZ6oJjC+V+NVI66xGx/7qRrm++dlnx2bK5dIeY8B0vvaghLzkIRlfAAqAjmn7+1K5pDNHvsM09fE7X5831ql/kYJFG4rRwjabuaMGA5kIJ73MLcwA+0zuT' +
  'dEyRHwDW36nXtIb0bGzropAp1Ht2k3fvdPSBN+R1nUQCUKjJpl9hkV/tne9I5Bc1XVLk55PbKPI7Yj0tuCt9m0Nh3YON1B1YDHlic730SmKxvlnB6YPafhvU' +
  '8m5ddNo5va7OUETNZvmK8ulVVSQcCB5Qujs1n//rjsQ0wahVVm79uwAxeLmytGpkEPeZmSRFIeZdgHczw7wA/4ZNAlc2W1Qj6B1YW8BhP4KuO4IqGTTiatVI' +
  's1JajTm2e0NgS2GnL8yC65xHmu5IYYz68A5hF+I+iwm5DsH6v0q2cbYtIpwprm0l0czOTcfUWid77QG3oJhDoF+KZxmYN0Ejd11a0rpy4f178d3L6biF2T04' +
  'E2+MyAmjbQt/AMa4HsBg+Q6t259WWhwPXAACb2UaJMZLgAawxNhk4vbg4eH+zt5SMzh1MeRonWcvhwZTbA2RakuBUwV6hER8xSJ1sy4ZtJ3ojoGeqYHHOhl5' +
  'yxZaGHrHX7DBU30+GletXNONw4VsuhxWi8m8st75H1k18w101C8+dq3w1RD4qJBSAOsejVHP2j2CSq2fO+B880ZewNw+XaifZTV/kE5BoYguLDn/rZ26nohv' +
  'RxDfgqW3pNPgQy5QyN7Cofjdhg6isI796LSyEdFGJugldX1z8/XtBjBZ13MZ/HvZpXoxZlR1kGlpSPqRy+e/YDo8fFkxYfic8KTS1j318kQEV41dIt6z1eqp' +
  'R1O4YPIdt1sWS+LwtjDRoYfpUz10B80Wpv64JZazt09VVcKm/tjYiKvvRKCCfSo5bd/aLZh5xHOmqadxaENNmCynNQF39yapJf7z6ZeOqy/DJNoBgEvDynyy' +
  'Nm7kF+Jl9IaeKTv2tBsu2VTxrsmV9BumV1Qxnk+GbsvwJeLswe9iTM9lCf5W5yBCTYCHCGf0OdtDzABvrrr2OG+NtZmhgtWn5trd+mCDG7ysb7QU+ns/KplT' +
  't+esEqxq3FkFP14E7vaA4r+sBm6bD8gMHTwLNP/I3C3OsXF/WTOs+XOGIuLx4AcrPc3x6UksvXg/NXWM82dOFep3DQQScOQag64v96RBDZPBGgk7z49th6xf' +
  'F2WXvxB0nIaAs2HhAvi830qZ3sLgmXgySxATYTP0UHGI5nsOKJP0zhiB9zw8rSH4Y9Q7w+G5aMaO0NtpDQTN2CGVKl0Q4FBIgNUMUaFo9ZMKAkv0tj0K6hxb' +
  'vsNrj2iQLleVEpcTaLcGl9Pw2QlifdVysCOFBcn+jlGnWpzIWTpTXVUcXj4Up5Fnt0OEvZW/yOHevb33H9++n9x5/PD27s7tg8N2/h+eFHWcgcOQhjJaQgqO' +
  '9Z7GMkAJXrh2B3yNHGfAs8yN54bYx5+oTLUo5NFN7TCD4HXkzfBxjENBd0AOW6FEFsUcwEqxZestc4RjoJJ/+/ar3337JYYE1KCZ7staHVBKyCG9dqtL8YWJ' +
  '+jvxSxPq27yYpxMMQaYdq7XqBLzIOBM69tohcPf9wMtKCn25rtEgP9f60G969VjXzlKtgg0fwm2ofaT2cXdQnj9e5FKCMEjtqqX6uzrgB1TuOl4Ad5Oq1juy' +
  '9831TUT7jyaiIx/bUKgwNy7MgrltwQ+1mt8RafCbb+Lw6HPmeqz6WVnYKYAfilBV0MxxWprv6m/4NLMusCIzbmdInoiaENB6G1Fmi9NaoBEoEqGHqjkugsIH' +
  'fN98XeXG9v2doFXbXxMQbQQhn19Ri5OTCllCxbzixj6gGvRPOtPiA/zpsiBnI5UlIRHf02TWESP0dTS+t2pjMEfS14wJdavP/64l2WgBbMWNLaGBc0hUdBaW' +
  'UKljCFBn4ybo4fEJ3xbz8QZ8hXt025kV/EwuXG4omVkG7VOF7yb30/loA4E0uqonuerjQ5r1a5Sll/wUAv0BQ6H+MTE4gvWGWtH9RWepWXrJIzEtDGIDEJUS' +
  'fQEidY24Cey2IW3/JjhWm0QzYimfF3fW5LvrTAzFT4DJwigJihu3v1i90PN2/huwhJ//GXAv7go/OQoSYMqS4LmWaM+Q49IGNaBGB0WOhNAZ79vv8Obq8T7Q' +
  '8U30gZC5WV3KXIl3Ok24hgCdmhTs+jZx59a7z1xA4XCuOTsFuG+1xAIkTe5ZxUyu+WvELQRLSXy1BRBXVPoP1zRG7zfGZdoaszQhW/eE/9hGJ2BWJfMdmUuP' +
  'VZaUxJmoa+4saw65a4RKCBYhcf97ljMOrzvLtfqXm5NCEeuD63jz2s2tzc3wEr9Se3ZrL/ArSYyFjdxj2m8fvfadO3KFABPtGAB7qbvidJubPYIPzfFOfF7I' +
  'Z8L4CHiMFIPe+0gzMWnRddBnJojAXIySxmEgVlbQXH767Ktci4kMGSPB/CzHzED82C/0xLHWw59I8VCOXu9HOx/cPjza3103wN106IECXbnM/V/PR0JYtck5' +
  'uvl7b4o0cTK8UzigNndiF/UmitdI57CtejZIVB0P8b3hIPubZ2kMtytJIy2Kb0Ybw0dTKts2ihitoG9YHu3FEZIdAd6TWI0kK17C1ccb+msYoFtngprNjfGL' +
  'xXAxXJr9YHF6qs4FRANemvfucDjYOTldmu/eOH92ADxaY0446WpSK1YpAwGqUowwvLQYaNiKk6Q6vgdoAajV1bOrblL6XFOJhSxAWdW1l4iCN5BmpjpiZZOD' +
  '/qdd+iOPlQjhwC86d4piMkzz3kVxGOzVfNP1j0BN5H6GJr9qavKTAr1r17NxmU2G6/BBbcVqkakBVE4SzfkaBGjOAQMO0xRJSdFdZ/hxNkmnaPDT4bDOTumP' +
  'p2n5rJO8CPqyA6oD2RnSIsBbQs/piYOqKrshDDxF09IR3CIv0pKs8wrFoIxr7FBzbYf6fUQmCiK7eiFkNwNI3Dp4XQ2gK8NAi4e0WFjXrtkST/MN/PtDgmNw' +
  'N0XPBSy2zvd2Fd3ych01LKLB6aPwteh0XROHtW1I6i03ZnS+QUpcF63gQqi5N1UfERh9RCbF1ze2nIbMq4pF/6vBLdxaDlz4lgHN1RbBuWsRrH6DslgDdv73' +
  'i8/+lNi+QFJP4kpYF7/Q3W91wNzj4WSyXk2sMTB5i7P/Hp8mchoXWISKI6oU1RgsUHeHARASPB6ViUpEMUj+SqwPQ8oJ0i0wi7iiwaOiWnKniUKq28PyEBqO' +
  'lohyHBpyaDVcGaOQr1qHshI3em+5VcbB3uHh/oP3l5plEGnl3Ed39/fu7UL8q6edal6UQ3jrBrmVYRo/SPMB+q90skVZDvPs/OB8elxM5BcwPoPf6kTuDmdF' +
  'NZ7zr1+N56NBmZ5hfTjTjybpHKyA1bUPHwfjUl1vO8V0Oq4quhg6k/EJurK6XxfVYP4Y3JQ+RLapGs7V4afaD87V3E332E2maU4dMw4y3agJV0yJjaGHveJu' +
  'AOOesTSBnk7hMA9zsBe9T7aWr1Afn2IXaXluL+bFL4fl+OSclkx9HxVnh+Wimh9kanN0PjTmBHWmZvzMAaZLJHhBgF4rBQ4nr9LY4b9YrBEGEouy0mw5enJq' +
  '2DoBViVM/njt7aGy+gywYTPfydjDLeOcPa+cTIuU9Y6pW9hNxNLffvWveAU7wirYK77DfrGdO7uHbmFBAtyiNiG5SmFe4PXZTej7Y5EkJKhOp4T1mZSgwpAI' +
  'eZPrp3uVh+lBEwFJc1vwk70GguSg/gh5dFsIM3htRDIErRhy69atP3s1ms9BPYo/1UZNXlUiJbKL4aY8Od8ZpfP9gVdQJkVKpoaE3R/nB+lkWHnlwwzeaCIZ' +
  '+slWfSPkEtzUCmNmNTTDOVQ7m/pdwtmygjD34jRxTWxQm9tisXlUySXrzXU6eetqrLuNGyqOFqmrP7xDG2r2MqM4L0gzuTs+Ss8BN+L+cD4qBlXXtRmGWmZO' +
  'hh6vm/uVxWjCSKxXUhloykthEXo9nuqOfRJamXIv1zkPy7Ex20w6P5zPXO8IlK9uaqfJx8VZd9oTOlUupB+VGq0Aa6LCklgTmgQquXysLqO0HDgCBY9L91dE' +
  'imUL+UifHffA6YrThTGzfCvLbmeDw130auaTMa7U8EX8aBLX9iaIV9JV3O9zakP9QbsZ+QFAa5hidBCdRo+TWVUd0gN4R0v0AHuzjdg36gCpL/MhBOFZTPOq' +
  'f/2kTPC/jTfV/4HYGNE/DPMjlQGA/jAst03jnskOusVZz7dEdRVouOfLhwPpokff8c+VUNhzcGcQ0h8eJqcbnrmr9GeMNsWeeG5j+DG5luzv1jZDWdo3NFCF' +
  'vWb21YqWC95GBKCUTmoHBhXUtLfcTZfcDilfS6dbs17+Rm33JAUltfe6IRPpbKbozs5oPBl0VQbyRImclguGuuTijI/bGDPnJ7EDmmzwOamJokOt5HSmIDyO' +
  'PzW8dyNPRkzgIFVKL5ZOso8TmcrT7urXtoHJwSML7JDaMpDoleBXGPp/HI+AYn46twT7nei7wiATcK4jTuisJS41x0ddvUKwwGjIISNhupTY5rkEWIERmfGy' +
  'vJiLo/dIF6nsu7YYTp8Lg2HedIspOGSMB+zUwm8BPtKRStcIR/ptkrGAgNvYVEzF823STXteUSk8PIJO/MW2fiTRn7qBOyPFU9WPDDG1mJRpPTzoF2tctTVt' +
  'NqJrv1bI1VsWCCDC7eEzcnIwKmYdLy4rSbL9RtnXM2d2xdh+s+gruwLCrl8JuU42CL+yAhB4dQVWcu3DeocC8FoihFE3jxVrzWz4oqUoEBFbAZHIFRVF/lAG' +
  'tTbjvuwnisVESwAeIuFOZLTSIUzK9Rtbunoh1PUbREDtKmWQxH7z3jXED9P1SBmv3yQTehsjFN1Er2OSYbSgxniKl9TinrtwVuTqt5LcXHWUqcsRtfotpLWa' +
  'erBpLXT0I2e6S4d6w83J0VHBZsC0uXov1BX144b4cUNEN0RU5u+3VyLEh+fJ+/02SgO3pjYByYGPUnekax+n+QsRyBtvQ3KtOTVskW+FZ2bYyRBTJf/wfhgn' +
  'k2I2O1fXSPXM8jhD0+WOiCDe8NR0+8nu/mGbUBk4k82RMjCcR4M6PmplgfUeTQrVY8fCQrZ3IQMLuCSlbYX97ZhVbDrqJhzCspAVFLbkUkoi2Y7nrAy2MTh4' +
  'L6o2y6lLPJjZJMXMnp6oEmbl6kfocVwi5HqRryWlkoDV+ZrAX8Mp/wEuqa0cinVgT+zsCmBgpQ8GtiQ4gIPCE8Wzlw/uJa50HH0r1pBnecATARPVxblQPWcs' +
  'AfwpNg+E3CDnVjKN+/SzEI4/FtvCd7W1TdO64EpjbU24Zi0tIWT1tNiO4/JlQMBCfeBkPDsu0nKAkr+jEsRNknCYmwgufbjpl0V0s0eIBFIq3vbV3tCqNjRy' +
  'Z+fhkweHLZAU0ixbJ6yEC0rESrThmF9QE8o5Aq4nP7OJ+fDMJmQnohTZEEtfZVCT5GcWteBnIXTrS7RcBVtaJfxW1VlRDmrRcv/ZiJZLjeELQXbiNwRAbLr+' +
  'SnEEQFstLhRiYzX5Ffvz2zoGXkaRdNTEDI8VIYN3ndHGHhx0xemNHpXF87HaUqD7HagZH6eTrgVnZcKoVsPhPGyGcgjVQTl1WQxBatyx9WQYejFajpiRRzwd' +
  'atJcpkXP05FB3+gYi1z1e5AUZ7mZTOHRGtk61jzf2zpugrd1hO+po1Li7cGhvju9uEW/zwOp61FDNXc64iLpnIFx17odCMKqUv/lXvwHhZa7SiFW3KtWhnVb' +
  'akkMI1X8RrFY0aBdrx9sHeDIHy7mBCiUob2k2gYTbX6qGjIXvrqAJxzfbD8/KWx4KugHuQS7xskOLPC2zYv7sCE3pov8lZriMCK32NgQtBpgG0AXHn7dmICb' +
  'rBrnfn6IF6rARV6eG9mGTIlrfHd2hvn6+3foZoGrDWg+Hc2johyfHiihIhs9ImgEfiSqzDeDrFTJbPa5iDTAn/hV0XeycCEFM4aMztgmPFwZVOPBbTDOAYQJ' +
  'IFrUvVaUinwUVaW26Cm4j8P9hFyxtSUOwt5ioiIrg0U2r01/CNaj0dQr6tLPyvFsfkv9BYwV/DuaTye3rvwP9KLYHFhBBAA=';
/* ================= EMBEDDED-HTML-END ================= */
