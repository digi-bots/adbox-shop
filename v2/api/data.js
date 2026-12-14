/* ══════════════════════════════════════════════════════════════════════════
   ADBOX Tele SHOP v2 — সব ডেটা অপারেশন এক জায়গায় (Vercel + Firebase)
   body: { action, idToken, ... }
   ══════════════════════════════════════════════════════════════════════════ */
const L = require('./_lib');
const AP = require('./autopost');
const db = L.db;

/* ───────── helpers ───────── */
const money = (n) => Math.round((parseFloat(n) || 0) * 100) / 100;
const num = (n) => parseFloat(n) || 0;
const clean = (s, n) => String(s == null ? '' : s).slice(0, n || 500);
const listOf = (val) => (val ? Object.entries(val).map(([k, v]) => Object.assign({ _key: k }, v || {})) : []);
const priceOf = (p) => {
  const reg = num(p.regularPrice || p.price);
  const dis = num(p.discountPrice || p.salePrice);
  return (dis > 0 && dis < reg) ? dis : reg;
};
const now = () => Date.now();

/* ═════════ ২৫) 🧩 ডিজিটাল প্রোডাক্টের ধরন ═════════
   ভিসিসি · এআই টুল · এআই অ্যাপ · সাবস্ক্রিপশন · গিফট কার্ড · সিভি — সবগুলোই
   একই প্রোডাক্ট স্ট্রাকচারে চলে, শুধু serviceType দিয়ে চেনা যায় (ব্যাজ/আইকন/ফিল্টার)। */
const SERVICE_TYPES = ['script', 'subscription', 'vcc', 'giftcard', 'aitool', 'aiapp', 'cv', 'course', 'ebook',
  'account', 'game', 'license', 'vpn', 'hosting', 'design', 'video', 'photo', 'writing', 'social', 'panel',
  'topup', 'software', 'plugin', 'support',
  /* 🤖 টেলিগ্রাম বট ও অ্যাপ বিল্ডিং */
  'tgbot', 'tgapp', 'bothost', 'tgtemplate',
  'other'];
const SERVICE_LABELS = {
  script: 'স্ক্রিপ্ট', subscription: 'সাবস্ক্রিপশন', vcc: 'ভিসিসি / কার্ড',
  giftcard: 'গিফট কার্ড', aitool: 'এআই টুল', aiapp: 'এআই অ্যাপ', cv: 'সিভি / ই-সিভি',
  course: 'কোর্স', ebook: 'ইবুক / টেমপ্লেট', account: 'অ্যাকাউন্ট', game: 'গেম টপ-আপ',
  license: 'লাইসেন্স কি', vpn: 'VPN / সিকিউরিটি', hosting: 'হোস্টিং / ডোমেইন', design: 'ডিজাইন সার্ভিস',
  video: 'ভিডিও / এডিটিং', photo: 'ফটো এডিট', writing: 'লেখা / কনটেন্ট', social: 'সোশ্যাল সার্ভিস',
  panel: 'প্যানেল / টুল এক্সেস', topup: 'মোবাইল রিচার্জ', software: 'সফটওয়্যার', plugin: 'প্লাগইন / এক্সটেনশন',
  support: 'সেটআপ সাপোর্ট', other: 'অন্যান্য',
  /* 🤖 টেলিগ্রাম বট ও অ্যাপ */
  tgbot: 'টেলিগ্রাম বট বানানো', tgapp: 'টেলিগ্রাম মিনি-অ্যাপ / অ্যাপ', bothost: 'বট হোস্টিং সার্ভিস', tgtemplate: 'বট টেমপ্লেট / সোর্স কোড',
};
/* ক্যাটালগ গ্রুপ — অ্যাডমিন এক চাপে একটা গোটা ধরন চালু/বন্ধ করতে পারবেন */
const TYPE_GROUPS = {
  ai: ['aitool', 'aiapp'],
  design: ['design', 'video', 'photo', 'cv'],
  subs: ['subscription', 'account'],
  card: ['vcc', 'giftcard'],
  game: ['game', 'topup'],
  learn: ['course', 'ebook'],
  biz: ['hosting', 'license', 'software', 'plugin', 'panel'],
  svc: ['writing', 'social', 'support', 'script'],
  sec: ['vpn'],
  telegram: ['tgbot', 'tgapp', 'bothost', 'tgtemplate'],
};
const groupOfType = (t) => {
  const k = Object.keys(TYPE_GROUPS).find(g => TYPE_GROUPS[g].indexOf(String(t)) !== -1);
  return k || 'other';
};
const svcType = (v) => (SERVICE_TYPES.indexOf(String(v || '')) !== -1 ? String(v) : 'other');

/* ═════════ ২৭) 🎛 ক্যাটালগ কন্ট্রোল — কোন ধরন/গ্রুপ চালু, কোনটা নিষিদ্ধ ═════════
   config.catalogOff = { vcc: true, group_ai: true }   → বন্ধ
   config.catalogBlocked = { vcc: true }               → পুরো নিষিদ্ধ (অ্যাডমিনও নতুন প্রোডাক্ট বানাতে পারবে না)
   পুরোনো ফ্ল্যাগ: config.hideTypes = [...] (কম্প্যাটিবল) */
function catalogState(cfg) {
  cfg = cfg || {};
  const off = {};
  const blocked = {};
  const addAll = (obj, target) => {
    if (!obj) return;
    if (Array.isArray(obj)) { obj.forEach(k => { target[k] = true; }); return; }
    Object.keys(obj).forEach(k => { if (obj[k]) target[k] = true; });
  };
  addAll(cfg.catalogOff, off);
  addAll(cfg.catalogBlocked, blocked);
  addAll(cfg.hideTypes, off);
  return { off, blocked };
}
const typeEnabled = (cfg, t) => {
  const st = catalogState(cfg);
  const k = svcType(t);
  if (st.blocked[k] || st.blocked[groupOfType(k)]) return false;
  if (st.off[k] || st.off[groupOfType(k)]) return false;
  return true;
};

async function cfgGet() { return (await db.get('config').catch(() => null)) || {}; }

/* ভিতরের HTML strip — ডেসক্রিপশনে স্ক্রিপ্ট ঢুকতে না পারে */
function safeHtml(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/ on\w+\s*=\s*"[^"]*"/gi, '')
    .replace(/ on\w+\s*=\s*'[^']*'/gi, '')
    .replace(/javascript:/gi, '');
}

/* ───────────────────── PUBLIC STORE ───────────────────── */
/* ───── ব্র্যান্ডিং নরমালাইজ: ভুল/অসম্পূর্ণ ইনপুট থেকেও স্টোর ক্র্যাশ করবে না ───── */
const BOT_USER_RE = /^[A-Za-z][A-Za-z0-9_]{3,30}bot$/i;
function normBrand(v) {
  const o = v && typeof v === 'object' ? Object.assign({}, v) : {};
  const str = (x, d) => (x == null ? d : String(x));
  const trim = (x) => str(x, '').trim();

  /* নাম / টাইটেল / ট্যাগলাইন / লোগো */
  let storeName = trim(o.storeName) || 'ADBOX Tele SHOP';
  let storeTitle = trim(o.storeTitle) || storeName;
  let storeTagline = trim(o.storeTagline) || 'সব ডিজিটাল প্রোডাক্ট এক জায়গায়';
  if (storeTagline.length > 120) storeTagline = storeTagline.slice(0, 120);

  let logo = trim(o.storeLogo) || '/logo.svg';
  if (!/^(https?:\/\/|\/)/i.test(logo)) logo = '/' + logo.replace(/^\.?\/?/, '');   /* sha5.png → /sha5.png */

  let dashboardTitle = trim(o.dashboardTitle) || (storeName + ' — অ্যাডমিন প্যানেল');

  /* কারেন্সি: শুধু চিহ্নটা রাখি (সর্বোচ্চ ৩ অক্ষর), কোড আলাদা */
  let currencySymbol = trim(o.currencySymbol) || '৳';
  currencySymbol = currencySymbol.slice(0, 3);
  let currencyCode = trim(o.currencyCode).toUpperCase() || 'BDT';
  if (!/^[A-Z]{3}$/.test(currencyCode)) currencyCode = 'BDT';

  /* বট ইউজারনেম: @, স্পেস, t.me/ লিংক — সবই সাফ */
  let bot = trim(o.botUsername).replace(/^(https?:\/\/)?(t\.me\/|telegram\.me\/)/i, '').replace(/^@+/, '').split(/[\s/?]/)[0];
  if (!bot || !/^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(bot)) bot = trim(process.env.BOT_USERNAME).replace(/^@+/, '') || 'adboxshopbot';
  /* শেষে bot না থাকলে জুড়ে দিই (Telegram বটের নাম সবসময় bot-এ শেষ হয়) */
  if (!/bot$/i.test(bot) && bot.length <= 28) bot = bot + 'bot';

  /* সাপোর্ট লিংক: @handle → https://t.me/handle ; t.me/… ঠিক থাকে ; খালি হলে বটের DM */
  let support = trim(o.supportLink);
  if (/^@[A-Za-z0-9_]{4,}$/.test(support)) support = 'https://t.me/' + support.slice(1);
  else if (/^(t\.me|telegram\.me)\//i.test(support)) support = 'https://' + support.replace(/^https?:\/\//i, '');
  else if (/^[A-Za-z0-9_]{4,32}$/.test(support) && !/^https?:/i.test(support)) support = 'https://t.me/' + support;
  /* সাপোর্ট অবশ্যই Telegram-এর লিংক হবে (অ্যাপের ভেতরেই খোলার শর্ত) — নাহলে বটের DM */
  if (!/^https:\/\/(t\.me|telegram\.me)\//i.test(support)) support = 'https://t.me/' + bot;

  /* স্বাগতম ছবি: সম্পূর্ণ URL বা বটের নিজের ফাইল-আইডি দুটোই চলে; অন্য কিছু হলে বাদ */
  let welcome = trim(o.welcomeImage);
  if (welcome && !/^https:\/\//i.test(welcome) && !/^[A-Za-z0-9_-]{20,}$/.test(welcome)) welcome = '';

  /* স্বাগতম লেখা: Telegram-এ যাবে বলে <b><i><code><a> ছাড়া বাকি HTML বাদ */
  const tgSafe = (t) => String(t || '').slice(0, 1200)
    .replace(/<(?!\/?(?:b|i|u|s|code|a(?:\s+href="[^"]*")?)\s*\/?>)[^>]*>/gi, '');
  const welcomeText = tgSafe(trim(o.welcomeText));
  const welcomeTextNew = tgSafe(trim(o.welcomeTextNew));
  const welcomeTextOld = tgSafe(trim(o.welcomeTextOld));

  return { storeName, storeTitle, storeTagline, storeLogo: logo, dashboardTitle,
    currencySymbol, currencyCode, botUsername: bot, supportLink: support, welcomeImage: welcome,
    welcomeText, welcomeTextNew, welcomeTextOld,
    marquee: trim(o.marquee) || '🏷️ অর্ডারের আগে নিয়ম ও শর্তাবলী পড়ে নিন — এখানে ক্লিক করুন।' };
}
/* খালি/ফাঁকা স্ট্রিং সেভ করলে ডিফল্টই থাকে (স্টোর কখনো ফাঁকা নাম নিয়ে ভাঙবে না) */
function brandPatch(cfg, body) {
  const merged = Object.assign({}, cfg || {});
  const keys = ['storeName', 'storeTitle', 'storeTagline', 'storeLogo', 'dashboardTitle',
    'currencySymbol', 'currencyCode', 'botUsername', 'supportLink', 'marquee', 'welcomeImage',
    'welcomeText', 'welcomeTextNew', 'welcomeTextOld'];
  keys.forEach(k => {
    if (!body || body[k] === undefined) return;
    /* স্বাগতম ছবিতে খালি মান = ছবি বন্ধ (ইচ্ছাকৃত), তাই খালি মানও সেভ হয় */
    if (k === 'welcomeImage' || k === 'welcomeText' || k === 'welcomeTextNew' || k === 'welcomeTextOld') { merged[k] = String(body[k]).trim(); return; }
    if (String(body[k]).trim() !== '') merged[k] = body[k];
  });
  const n = normBrand(merged);
  const out = {};
  keys.forEach(k => { if (body && body[k] !== undefined) out[k] = n[k]; });
  return out;
}

async function publicBranding() {
  const n = normBrand(await cfgGet());
  return {
    storeName: n.storeName, storeTitle: n.storeTitle, storeTagline: n.storeTagline,
    storeLogo: n.storeLogo, dashboardTitle: n.dashboardTitle,
    botUsername: n.botUsername, supportLink: n.supportLink,
    currency: n.currencySymbol,
  };
}

async function publicStore() {
  const [products, cfg, feed] = await Promise.all([
    db.get('products').catch(() => null),
    cfgGet(),
    db.get('feed').catch(() => null),
  ]);
  /* 🎛 বন্ধ/নিষিদ্ধ ধরনের প্রোডাক্ট পাবলিক স্টোরে দেখায় না (ডেটা মুছে যায় না — আবার চালু করলেই ফিরে আসে) */
  const st = catalogState(cfg);
  const list = listOf(products).filter(p => p.status !== 'hidden' && p.status !== 'draft' && p.status !== 'tgOnly')
    .filter(p => {
      const k = svcType(p.serviceType);
      return !(st.off[k] || st.off[groupOfType(k)] || st.blocked[k] || st.blocked[groupOfType(k)]);
    });
  const nb = normBrand(cfg);   /* 🆕 ভুল/খালি ব্র্যান্ডিং ঠিক করে দেয় */
  const cats = cfg.categories
    ? (Array.isArray(cfg.categories) ? cfg.categories : Object.values(cfg.categories)).filter(Boolean)
    : [];

  return {
    storeName: nb.storeName,
    storeTitle: nb.storeTitle,
    storeTagline: nb.storeTagline,
    storeLogo: nb.storeLogo,
    dashboardTitle: nb.dashboardTitle,
    currency: nb.currencySymbol,
    currencyCode: nb.currencyCode,
    botUsername: nb.botUsername,
    supportLink: nb.supportLink,
    marquee: nb.marquee,
    categories: cats,
    terms: cfg.terms || {},
    sellerTerms: cfg.sellerTerms || {},
    paymentMethods: cfg.paymentMethods || [],
    withdrawMethods: cfg.withdrawMethodsList || cfg.withdrawMethods || [],
    minWithdraw: num(cfg.minWithdraw || 0),
    withdrawEnabled: cfg.withdrawSystemEnabled !== false,
    depositEnabled: cfg.depositEnabled !== false,
    sellerEnabled: cfg.sellerEnabled !== false,
    support: cfg.supportLink || '',
    sellerFeePct: num(cfg.sellerPlatformFee || 20),
    directCommission: num(cfg.directCommission || 0),
    lifetimeCommission: num(cfg.lifetimeCommission || 0),
    referralCoupons: cfg.referralCoupons || [],
    flashSale: cfg.flashSale || null,
    smmEnabled: cfg.smmEnabled !== false,
    catalog: {
      types: SERVICE_TYPES, labels: SERVICE_LABELS, groups: TYPE_GROUPS,
      off: catalogState(cfg).off, blocked: catalogState(cfg).blocked,
      enabled: SERVICE_TYPES.filter(t => typeEnabled(cfg, t)),
    },
    smmIntro: safeHtml(clean(cfg.smmIntro, 800)),
    smmNotice: clean(cfg.smmNotice, 200),
    features: cfg.features || {},
    products: list.map(p => ({
      id: p._key,
      status: p.status || 'active',
      badges: badgeList(p.badges),
      promoBadge: promoOne(p.promoBadge),
      badgeView: badgeView(p),
      sourceHost: p.sourceHost || '',
      title: p.title || p.name || 'Untitled',
      regularPrice: num(p.regularPrice || p.price),
      discountPrice: num(p.discountPrice || p.salePrice),
      price: priceOf(p),
      thumb: p.thumbnail || p.thumb || p.image || '',
      description: p.description || '',
      category: p.category || 'all',
      stock: parseInt(p.stock || 0, 10),
      soldCount: parseInt(p.soldCount || 0, 10),
      demoLink: p.demoLink || '',
      sellerId: p.sellerId || '',
      sellerName: p.sellerName || '',
      extraInfoRequired: safeHtml(p.extraInfoRequired || ''),
      /* 🆕 ডিজিটাল ধরন + প্ল্যান + স্টক */
      serviceType: svcType(p.serviceType),
      typeGroup: groupOfType(svcType(p.serviceType)),
      serviceLabel: SERVICE_LABELS[svcType(p.serviceType)],
      planLabel: clean(p.planLabel, 40),
      warrantyLabel: clean(p.warrantyLabel, 40),
      stockTracked: p.stockTracked === true,
      reviewTwoStep: p.reviewTwoStep === true,
      topProduct: p.topProduct === true,
      topProductAt: num(p.topProductAt || 0),
      inStock: p.stockTracked === true ? (parseInt(p.stock || 0, 10) > 0) : true,
      deliveryNoteShort: clean(p.deliveryNoteShort, 120),
      seedSource: p.seedSource || '',
      catalogCategory: p.catalogCategory || '',
      catalogKey: p.catalogKey || '',
    })),
    liveFeed: listOf(feed).slice(-15).reverse().map(f => ({ kind: f.kind || '', text: f.text || '', at: f.at || 0 })),
  };
}

/* ───────────────────── USER ───────────────────── */
async function getUser(uid) {
  const u = await db.get('users/' + uid).catch(() => null);
  const out = Object.assign({}, u || {}, { uid });
  out.wishlist = u && u.wishlist ? (Array.isArray(u.wishlist) ? u.wishlist : Object.values(u.wishlist)) : [];
  return out;
}

async function updateProfile(uid, body) {
  const patch = {};
  ['firstName', 'username', 'phone', 'address', 'bio'].forEach(k => {
    if (body[k] !== undefined) patch[k] = clean(body[k], 160);
  });
  if (!Object.keys(patch).length) return { error: 'কিছু দেওয়া হয়নি' };
  await db.update('users/' + uid, patch);
  return { saved: Object.keys(patch) };
}

async function toggleWishlist(uid, body) {
  const pid = clean(body.productId, 80);
  if (!pid) return { error: 'প্রোডাক্ট আইডি নেই' };
  const u = await db.get('users/' + uid).catch(() => null) || {};
  let list = u.wishlist ? (Array.isArray(u.wishlist) ? u.wishlist.slice() : Object.values(u.wishlist)) : [];
  const has = list.indexOf(pid) !== -1;
  list = has ? list.filter(x => x !== pid) : list.concat([pid]);
  await db.set('users/' + uid + '/wishlist', list.length ? list : null);
  return { added: !has, wishlist: list };
}

async function me(uid) {
  const [u, orders, notices, admins] = await Promise.all([
    getUser(uid),
    db.get('orders').catch(() => null),
    db.get('notices/' + uid).catch(() => null),
    db.get('admins').catch(() => null),
  ]);
  const mine = listOf(orders).filter(o => String(o.userId) === String(uid));
  const nArr = notices ? Object.values(notices) : [];
  const ident = await L.adminIdentity(uid).catch(() => null);
  const isAdm = !!(ident && ident.isAdmin);  /* 🛡️ এক ক্যানোনিক্যাল রিজলভার */
  return {
    user: u,
    uid,
    isAdmin: isAdm,
    adminRole: (ident && ident.role) || null,
    adminSource: (ident && ident.source) || null,
    welcomed: !!(u && u.welcomedAt),
    orders: mine.map(o => ({ id: o._key, status: o.status, amount: num(o.exactPriceNum), title: o.productTitle })),
    unread: nArr.filter(n => !n.read).length,
    notices: nArr.length ? listOf(notices).map(n => Object.assign({ id: n._key }, n))
      .sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 40) : [],
  };
}

/* ───────────────────── COUPON ───────────────────── */
async function couponCheck(uid, body) {
  const code = clean(body.code, 40).toUpperCase();
  const productId = clean(body.productId, 80);
  const base = money(body.base);
  if (!code) return { error: 'কুপন কোড দিন' };
  const c = await db.get('coupons/' + code).catch(() => null);
  if (!c) return { error: 'কুপন কোড সঠিক নয়' };
  if (c.active === false) return { error: 'কুপন বন্ধ আছে' };
  if (c.usedBy && c.usedBy[uid]) return { error: 'এই কুপন আপনি আগেই ব্যবহার করেছেন' };
  if (c.ownerId && String(c.ownerId) !== String(uid)) return { error: 'এই কুপন আপনার নয়' };
  let ids = [];
  if (Array.isArray(c.productIds)) ids = c.productIds.map(String);
  else if (c.productId) ids = [String(c.productId)];
  if (ids.length && productId && ids.indexOf(String(productId)) === -1) return { error: 'এই প্রোডাক্টে কুপনটি চলে না' };
  if (c.expiresAt && num(c.expiresAt) < now()) return { error: 'কুপনের মেয়াদ শেষ' };

  const v = num(c.discountAmount || c.percent || c.value);
  const isPct = (c.discountType === 'percentage') || !!c.percent;
  const off = isPct ? money(base * v / 100) : money(Math.min(v, base));
  return { code, percent: isPct ? v : 0, discount: off, final: money(Math.max(0, base - off)) };
}

/* ───────────────────── ORDERS / BUY ───────────────────── */
async function listOrders(uid) {
  const all = listOf(await db.get('orders').catch(() => null))
    .filter(o => String(o.userId) === String(uid))
    .map(o => ({
      id: o._key, productId: o.productId, productTitle: o.productTitle, productLogo: o.productLogo || '',
      amount: num(o.exactPriceNum) || num(String(o.amount || '0').replace(/[^\d.]/g, '')),
      status: o.status || 'pending', paymentMethod: o.paymentMethod || '', trxId: o.trxId || '',
      timestamp: o.timestamp || 0, deliveredData: o.deliveredData || '',
      extraRequired: !!o.extraInfoRequired, extraGiven: !!o.userExtraText,
    }))
    .sort((a, b) => b.timestamp - a.timestamp);
  return { orders: all };
}

async function buy(uid, body) {
  /* 🚧 মেইনটেন্যান্স চললে অর্ডার নয় (অ্যাডমিন বাদে) */
  const _mt = await maintenanceState();
  if (_mt.active && _mt.on && !(await L.isAdmin(uid))) {
    return { error: 'সাইটে এখন রক্ষণাবেক্ষণ চলছে — অর্ডার নেওয়া বন্ধ। শিগগিরই চালু হবে।', maintenance: true };
  }
  const productId = clean(body.productId, 80);
  const product = await db.get('products/' + productId).catch(() => null);
  if (!product) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };

  /* 🎛 বন্ধ/নিষিদ্ধ ধরনে নতুন অর্ডার হয় না */
  const _bcfg = await cfgGet();
  if (!typeEnabled(_bcfg, product.serviceType)) {
    return { error: 'এই ধরনের প্রোডাক্ট এখন বন্ধ আছে — শিগগিরই চালু হবে', typeDisabled: true };
  }
  /* 🆕 যেসব পোস্ট শুধু চ্যানেলে প্রচারিত (সাইটে নেই) — সাইট থেকে অর্ডার হবে না */
  if (product.status === 'tgOnly') {
    return { error: 'এই পোস্টটি শুধু চ্যানেলে প্রচারিত — অর্ডার করতে অ্যাডমিনকে টেলিগ্রামে লিখুন', tgOnly: true };
  }
  if (product.status === 'draft' || product.status === 'hidden') {
    return { error: 'এই পোস্টটি এখনো পাবলিশ হয়নি', notPublished: true };
  }

  /* 🤖 বট/অ্যাপ বিল্ড অর্ডারে ব্রিফ ছাড়া অর্ডার নয় */
  if (isTgType(product.serviceType)) {
    const br = tgBriefFromBody(body, product);
    if (!br || !br.purpose || br.purpose.length < 10) {
      return { error: 'কী বানাতে হবে বিস্তারিত লিখুন (অন্তত ১০ অক্ষর) — টেমপ্লেট ও ফিচারও বাছুন', needTgBrief: true };
    }
    if (!br.template) return { error: 'কোন ধরনের বট/অ্যাপ বানাতে হবে — টেমপ্লেট বাছুন', needTgBrief: true };
  }

  /* 🆕 স্টক ট্র্যাক করা প্রোডাক্ট (ভিসিসি/গিফট কার্ড) — স্টক শেষ হলে অর্ডার নয় */
  const stockTracked = product.stockTracked === true;
  const stockLeft = parseInt(product.stock, 10) || 0;
  if (stockTracked && stockLeft <= 0) {
    return { error: 'স্টক শেষ — "' + (product.title || '') + '" এখন পাওয়া যাচ্ছে না। স্টক এলে জানিয়ে দেওয়া হবে।', outOfStock: true };
  }

  /* ⛔ ব্যান/সাসপেন্ড গার্ড */
  const blocked = await assertAllowed(uid, 'order');
  if (blocked && blocked.error) return blocked;

  const cfg = await cfgGet();
  const user = await getUser(uid);
  const cur = cfg.currencySymbol || '৳';
  const payType = body.paymentType === 'wallet' ? 'wallet' : 'manual';

  /* ফ্ল্যাশ সেল */
  let base = priceOf(product), flashPct = 0;
  const fs = cfg.flashSale || {};
  if (fs.active === true && num(fs.endsAt) > now() && num(fs.percent) > 0) {
    let inScope = true;
    if (Array.isArray(fs.productIds) && fs.productIds.length) inScope = fs.productIds.map(String).indexOf(String(productId)) !== -1;
    if (inScope) { flashPct = num(fs.percent); base = money(base * (100 - flashPct) / 100); }
  }

  /* কুপন */
  let price = base, couponCode = '';
  if (body.couponCode) {
    const c = await couponCheck(uid, { code: body.couponCode, productId, base });
    if (!c.error) { price = c.final; couponCode = c.code; }
    else if (body.requireCoupon) return { error: c.error };
  }

  /* ওয়ালেট */
  let instant = false, deliveredData = '';
  if (payType === 'wallet') {
    const bal = num(user.walletBalance);
    if (bal < price) return { error: 'ওয়ালেটে পর্যাপ্ত টাকা নেই (দরকার ' + cur + price + ')' };
    await db.update('users/' + uid, { walletBalance: money(bal - price) });
    instant = !!(product.deliveryLink || product.deliveryType === 'auto') && !product.extraInfoRequired;
  }
  if (instant && product.deliveryLink) deliveredData = String(product.deliveryLink);
  /* 🆕 খালি ডেলিভারি লিংক → অর্ডার pending, অ্যাডমিন প্যানেলে জমা, পরে ম্যানুয়ালি পাঠানো হবে */
  const manualDelivery = !product.deliveryLink || product.deliveryType === 'manual';
  if (manualDelivery) instant = false;

  const orderId = await db.push('orders', {
    userId: uid,
    userName: user.firstName || user.username || 'User',
    productId, productTitle: product.title || product.name || '',
    productLogo: product.thumbnail || '',
    amount: price + ' BDT', exactPriceNum: price,
    paymentMethod: payType === 'wallet' ? 'Wallet Balance' : clean(body.paymentMethod, 60),
    senderNumber: payType === 'wallet' ? ('Wallet (ID: ' + uid + ')') : clean(body.senderNumber, 40),
    trxId: payType === 'wallet' ? ('WALLET_' + now().toString(36).toUpperCase()) : clean(body.trxId, 60),
    message: clean(body.message, 400),
    couponUsed: couponCode, flashSalePercent: flashPct,
    sellerId: product.sellerId || '',
    directReferrerId: clean(body.directReferrerId, 80),
    extraInfoRequired: product.extraInfoRequired ? true : false,
    tgBrief: tgBriefFromBody(body, product) || null,
    status: instant ? 'completed' : 'pending',
    deliveredData,
    timestamp: now(),
  });

  await db.update('products/' + productId, stockTracked
    ? { soldCount: parseInt(product.soldCount || 0, 10) + 1, stock: Math.max(0, stockLeft - 1) }
    : { soldCount: parseInt(product.soldCount || 0, 10) + 1 });

  /* লাইভ ফিড (৭) — নাম আধা-গোপন, প্রোডাক্টের নাম */
  await pushLiveFeed('buy', (String(user.firstName || 'একজন').slice(0, 12)) + ' ' + (product.title || '').slice(0, 40) + ' কিনেছেন');

  /* কার্ট থেকে সরাও (৫) */
  try {
    const cart = await db.get('carts/' + uid).catch(() => null);
    if (cart && cart.items) {
      const items = listOf(cart.items).filter(x => String(x.productId) !== String(productId));
      const obj = {}; items.forEach((x, n) => { obj['i' + n] = x; });
      await db.set('carts/' + uid, { items: items.length ? obj : null, updatedAt: now() });
    }
  } catch (e) {}
  if (couponCode) await db.set('coupons/' + couponCode + '/usedBy/' + uid, true).catch(() => {});

  if (instant && deliveredData) {
    await db.set('users/' + uid + '/purchased_links/' + orderId, {
      link: deliveredData, productTitle: product.title || '',
      expiryTime: now() + 30 * 86400000,
    }).catch(() => {});
  }

  /* নোটিশ */
  await db.push('notices/' + uid, {
    title: instant ? '✅ অর্ডার সম্পন্ন' : '🛒 অর্ডার জমা হয়েছে',
    message: '"' + (product.title || '') + '" — ' + cur + price,
    at: now(), read: false, link: instant ? 'orders-completed' : 'orders-pending', type: 'order', level: instant ? 'success' : 'info',
  }).catch(() => {});

  /* বটে মেসেজ */
  L.tgApi('sendMessage', {
    chat_id: String(user.telegramId || ''), parse_mode: 'HTML',
    text: (instant ? '✅ <b>ডেলিভারি প্রস্তুত!</b>' : '🛒 <b>অর্ডার জমা হয়েছে</b>') +
      '\n\n' + (product.title || '') + '\nপরিমাণ: <b>' + cur + price + '</b>' +
      (instant && deliveredData ? '\n\n🔗 <a href="' + deliveredData + '">ডাউনলোড লিংক</a>'
        : (payType !== 'wallet'
          ? '\n\n⏳ পেমেন্ট রিকোয়েস্ট জমা হয়েছে। অ্যাডমিন পেমেন্ট যাচাই/অনুমোদন করবেন; এরপর My Orders ও Telegram-এ অর্ডার/ডেলিভারির আপডেট পাবেন।'
          : (manualDelivery ? '\n\n⏳ অর্ডারটি ম্যানুয়াল ডেলিভারি কিউতে আছে। অ্যাডমিন প্রোডাক্ট/সার্ভিস প্রস্তুত করে লিংক দেবেন (সাধারণত ১০ মিনিট – ৬ ঘণ্টা; কাস্টম কাজের সময় আলাদা হতে পারে)। লিংক পেলে My Orders ও Telegram-এ দেখতে পাবেন।'
            : '\n\nঅর্ডারটি অ্যাডমিন প্রসেস করছেন — My Orders ও Telegram-এ আপডেট পাবেন।'))),
  }).catch(() => {});

  /* সেলার কমিশন লগ (pending) */
  const feePct = num(cfg.sellerPlatformFee || 20);
  if (product.sellerId && String(product.sellerId) !== String(uid) && price > 0) {
    const earn = money(price * (100 - feePct) / 100);
    const log = {
      orderId, buyerId: uid, buyerName: user.firstName || 'User', affiliateId: product.sellerId,
      type: 'Product Sale', amount: earn, productTitle: product.title || '', timestamp: now(), status: 'pending',
    };
    await db.set('users/' + product.sellerId + '/seller_logs/' + orderId, log).catch(() => {});
    await db.push('affiliate_logs', log).catch(() => {});
  }
  if (body.directReferrerId && String(body.directReferrerId) !== String(uid) && num(cfg.directCommission) > 0 && price > 0) {
    const earn = money(price * num(cfg.directCommission) / 100);
    const log = {
      orderId, buyerId: uid, buyerName: user.firstName || 'User', affiliateId: clean(body.directReferrerId, 80),
      type: 'Direct Share', amount: earn, productTitle: product.title || '', timestamp: now(), status: 'pending',
    };
    await db.set('users/' + log.affiliateId + '/seller_logs/' + orderId + '_dir', log).catch(() => {});
    await db.push('affiliate_logs', log).catch(() => {});
  }

  return { orderId, status: instant ? 'completed' : 'pending', amount: price, deliveredData,
    manualDelivery: !!manualDelivery,
    waitNote: payType !== 'wallet'
      ? 'পেমেন্ট রিকোয়েস্ট জমা হয়েছে — অ্যাডমিন যাচাই/অনুমোদনের পর My Orders-এ অর্ডার ও ডেলিভারির আপডেট দেখুন'
      : (manualDelivery ? 'ওয়ালেট থেকে টাকা কাটা হয়েছে — অ্যাডমিন প্রোডাক্ট/সার্ভিস প্রস্তুত করে ডেলিভারি দেবেন' : '') };
}

async function submitExtraInfo(uid, body) {
  const id = clean(body.orderId, 80);
  const o = await db.get('orders/' + id).catch(() => null);
  if (!o || String(o.userId) !== String(uid)) return { error: 'অর্ডার পাওয়া যায়নি' };
  await db.update('orders/' + id, {
    userExtraText: clean(body.text, 1500), userExtraImages: (body.images || []).slice(0, 4).map(x => clean(x, 500)),
  });
  return { saved: true };
}

/* ───────────────────── NOTICES ───────────────────── */
async function listNotices(uid) {
  const raw = await db.get('notices/' + uid).catch(() => null);
  const list = listOf(raw).map(x => Object.assign({ id: x._key }, x)).sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 50);
  return { notices: list, unread: list.filter(x => !x.read).length };
}
/* অ্যাপের ভেতরের গাইড একবার দেখানো হয়েছে বলে চিহ্নিত করি */
async function markWelcomed(uid) {
  await db.update('users/' + uid, { welcomedAt: now() }).catch(() => {});
  return { ok: true };
}

async function markNoticesRead(uid) {
  const raw = await db.get('notices/' + uid).catch(() => null) || {};
  const patch = {};
  Object.keys(raw).forEach(k => { if (raw[k] && !raw[k].read) patch[k + '/read'] = true; });
  if (Object.keys(patch).length) await db.update('notices/' + uid, patch);
  return { cleared: Object.keys(patch).length };
}

/* ───────────────────── REVIEWS ───────────────────── */
async function reviewsFor(body) {
  const pid = clean(body.productId, 80);
  const sid = clean(body.sellerId, 80);
  const all = listOf(await db.get('reviews').catch(() => null)).filter(r => r.hidden !== true);
  const list = all.filter(r => (pid && String(r.productId) === pid) || (sid && String(r.sellerId) === sid));
  const avg = list.length ? list.reduce((s, r) => s + num(r.rating), 0) / list.length : 0;
  return {
    reviews: list.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 30)
      .map(r => ({ id: r._key, buyerName: r.buyerName || 'User', rating: num(r.rating), comment: r.comment || '', at: r.timestamp || 0, productTitle: r.productTitle || '' })),
    avg: Math.round(avg * 10) / 10, count: list.length,
  };
}
async function submitReview(uid, body) {
  const orderId = clean(body.orderId, 80);
  const rating = Math.max(1, Math.min(5, parseInt(body.rating || 0, 10)));
  if (!orderId || !rating) return { error: 'অর্ডার ও রেটিং দিন' };
  const o = await db.get('orders/' + orderId).catch(() => null);
  if (!o || String(o.userId) !== String(uid)) return { error: 'অর্ডার পাওয়া যায়নি' };
  if (o.status !== 'completed') return { error: 'অর্ডার সম্পন্ন হলেই রিভিউ দেওয়া যাবে' };
  if (o.sellerId && String(o.sellerId) === String(uid)) return { error: 'নিজের প্রোডাক্টে রিভিউ দেওয়া যায় না' };
  const user = await getUser(uid);
  await db.set('reviews/' + orderId, {
    orderId, productId: o.productId || '', productTitle: clean(o.productTitle, 120),
    sellerId: o.sellerId || 'official', buyerId: uid,
    buyerName: clean(user.firstName || 'User', 60),
    rating, comment: clean(body.comment, 300), hidden: false, timestamp: now(),
  });
  if (o.sellerId) {
    await db.push('notices/' + o.sellerId, {
      title: '⭐ নতুন রিভিউ', message: (o.productTitle || '') + ' — ' + rating + '/5',
      at: now(), read: false, link: 'seller-sales', type: 'earn', level: 'info',
    }).catch(() => {});
  }
  return { saved: true, rating };
}

/* ───────────────────── WALLET ───────────────────── */
async function depositRequest(uid, body) {
  /* ⛔ ব্যান/সাসপেন্ড গার্ড */
  const _blk = await assertAllowed(uid, 'deposit');
  if (_blk && _blk.error) return _blk;
  /* 🎛 মাস্টার সুইচ: ডিপোজিট বন্ধ হলে কিউতে ঢুকবে না */
  const _cfgD = await cfgGet();
  if (_cfgD.depositEnabled === false && !(await L.isAdmin(uid))) return { error: 'ডিপোজিট এখন বন্ধ আছে — শিগগিরই চালু হবে', depositOff: true };

  const amount = money(body.amount), trx = clean(body.trxId, 60) || 'Not Required';
  const method = clean(body.method, 40) || 'Manual';
  const sender = clean(body.senderNumber, 80);
  if (!amount || amount <= 0) return { error: 'পরিমাণ দিন' };
  const user = await getUser(uid);
  const id = await db.push('deposits', {
    userId: uid, userName: user.firstName || 'User', amount, trxId: trx, method,
    senderNumber: sender, status: 'pending', at: now(),
  });
  await db.push('notices/' + uid, {
    title: '💰 ডিপোজিট অনুরোধ', message: money(amount) + ' — যাচাই হচ্ছে',
    at: now(), read: false, link: 'wallet-deposit', type: 'wallet', level: 'info',
  }).catch(() => {});
  await db.set('users/' + uid + '/deposit_requests/' + id, {
    amount, trxId: trx, method, senderNumber: sender, status: 'pending', at: now(),
  }).catch(() => {});
  return { depositId: id, status: 'pending' };
}

async function withdrawRequest(uid, body) {
  /* ⛔ ব্যান/সাসপেন্ড গার্ড */
  const _blk = await assertAllowed(uid, 'withdraw');
  if (_blk && _blk.error) return _blk;

  const cfg = await cfgGet();
  if (cfg.withdrawSystemEnabled === false) return { error: 'উইথড্র সিস্টেম বন্ধ আছে' };
  const amount = money(body.amount), account = clean(body.account, 120), method = clean(body.method, 40);
  const minW = num(cfg.minWithdraw || 0);
  if (!method) return { error: 'মেথড বাছুন' };
  if (!account) return { error: 'অ্যাকাউন্ট নম্বর দিন' };
  if (!amount || amount <= 0) return { error: 'সঠিক পরিমাণ দিন' };
  if (minW && amount < minW) return { error: 'সর্বনিম্ন উইথড্র ' + minW };

  const user = await getUser(uid);
  const bal = num(user.walletBalance);
  if (amount > bal) return { error: 'পর্যাপ্ত ব্যালেন্স নেই' };

  const newBal = money(bal - amount);
  await db.update('users/' + uid, { walletBalance: newBal });
  const id = await db.push('withdraw_requests', {
    userId: uid, userName: user.firstName || 'User', method, account, amount, status: 'pending', at: now(),
  });
  await db.push('notices/' + uid, {
    title: '📤 উইথড্র অনুরোধ', message: money(amount) + ' — অ্যাডমিন যাচাই করবেন',
    at: now(), read: false, link: 'wallet-withdraw', type: 'wallet', level: 'info',
  }).catch(() => {});
  return { withdrawId: id, balance: newBal };
}

async function claimReferralCoupon(uid, body) {
  const key = clean(body.campaignId, 60);
  const cfg = await cfgGet();
  const list = Array.isArray(cfg.referralCoupons) ? cfg.referralCoupons.filter(Boolean) : [];
  const c = list.find(x => String(x.id || x.code) === key || String(x.code) === key);
  if (!c) return { error: 'কুপন পাওয়া যায়নি' };
  const user = await getUser(uid);
  const avail = Math.max(0, num(user.totalRefers) - num(user.spentRefers));
  const target = parseInt(c.target || 0, 10);
  const code = String(c.code || '').toUpperCase();
  if (!code) return { error: 'কুপনের কোড নেই' };
  if (avail < target) return { error: target + ' রেফার দরকার, আপনার আছে ' + avail };
  if (user.claimedCoupons && user.claimedCoupons[code]) return { claimed: true, code, already: true };
  await db.set('users/' + uid + '/claimedCoupons/' + code, now());
  await db.update('users/' + uid, { spentRefers: num(user.spentRefers) + target });
  const existing = await db.get('coupons/' + code).catch(() => null);
  if (!existing) {
    const isPct = c.discountType === 'percentage';
    await db.set('coupons/' + code, {
      code, ownerId: uid, active: true,
      discountType: isPct ? 'percentage' : 'fixed',
      [isPct ? 'percent' : 'discountAmount']: num(c.discount),
      productIds: Array.isArray(c.productIds) ? c.productIds : (c.productId ? [c.productId] : []),
      createdAt: now(),
    }).catch(() => {});
  }
  return { claimed: true, code };
}

async function walletHistory(uid) {
  const dep = await db.get('deposits').catch(() => null);
  const wd = await db.get('withdraw_requests').catch(() => null);
  const mineD = listOf(dep).filter(d => String(d.userId) === String(uid))
    .concat(listOf(await db.get('users/' + uid + '/deposit_requests').catch(() => null))
      .map(d => Object.assign({}, d, { userId: uid, _key: d._key })))
    .filter(d => d && String(d.userId) === String(uid));
  const mineW = listOf(wd).filter(w => String(w.userId) === String(uid))
    .concat(listOf(await db.get('users/' + uid + '/withdraw_requests').catch(() => null))
      .map(w => Object.assign({}, w, { userId: uid })))
    .filter(w => w && String(w.userId) === String(uid));
  const seenD = {}, seenW = {};
  const uniqD = mineD.filter(d => (seenD[d.id] ? false : (seenD[d.id] = 1)));
  const uniqW = mineW.filter(w => (seenW[w.account + w.amount + w.at] ? false : (seenW[w.account + w.amount + w.at] = 1)));
  return {
    deposits: (mineD.length ? mineD : []).sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 50)
      .map(d => ({ id: d._key, amount: num(d.amount), method: d.method, trxId: d.trxId, status: d.status, at: d.at })),
    withdrawals: mineW.sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 50)
      .map(w => ({ id: w._key, amount: num(w.amount), method: w.method, account: w.account, status: w.status, at: w.at, note: w.adminNote || '' })),
  };
}

/* ───────────────────── SELLER ───────────────────── */
async function sellerStats(uid) {
  const [products, orders, logs, subs] = await Promise.all([
    db.get('products').catch(() => null),
    db.get('orders').catch(() => null),
    db.get('users/' + uid + '/seller_logs').catch(() => null),
    db.get('submitted_products').catch(() => null),
  ]);
  const mine = listOf(products).filter(p => String(p.sellerId || '') === String(uid));
  const sold = listOf(orders).filter(o => String(o.sellerId || '') === String(uid));
  const lg = listOf(logs).filter(l => l.type === 'Product Sale');
  const pending = lg.filter(l => l.status === 'pending').reduce((s, l) => s + num(l.amount), 0);
  const approved = lg.filter(l => l.status === 'approved').reduce((s, l) => s + num(l.amount), 0);
  const mySubs = listOf(subs).filter(s => String(s.sellerId) === String(uid));
  /* আগেই অনুরোধ করা (বাতিল নয়) টাকা বাদ দিয়ে আসল উপলব্ধ আয় */
  const reqs = listOf(await db.get('seller_payout_requests').catch(() => null));
  const requested = reqs.filter(r => String(r.uid) === String(uid) && r.status !== 'rejected')
    .reduce((a, r) => a + num(r.amount), 0);
  return {
    products: mine.length, sales: sold.length,
    pending: money(pending), approved: money(approved), earned: money(pending + approved),
    requested: money(requested), available: money(Math.max(0, approved - requested)),
    myProducts: mine.map(p => ({ id: p._key, title: p.title || '', price: priceOf(p), thumb: p.thumbnail || '', status: p.status || 'active', soldCount: parseInt(p.soldCount || 0, 10) })),
    logs: lg.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 30)
      .map(l => ({ productTitle: l.productTitle, amount: num(l.amount), status: l.status, at: l.timestamp, buyerName: l.buyerName })),
    submissions: mySubs.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 30)
      .map(s => ({ id: s._key, title: s.title, price: num(s.discountPrice || s.regularPrice), thumb: s.thumbnail, status: s.status, note: s.adminNote || '' })),
  };
}

const PRODUCT_FIELDS = ['title', 'description', 'regularPrice', 'discountPrice', 'thumb', 'category', 'stock', 'deliveryLink', 'demoLink', 'status'];

async function sellerSubmit(uid, body) {
  const p = body.product || {};
  /* 🎛 সেলার সিস্টেম বন্ধ থাকলে জমা নেওয়া হয় না */
  const _cfgS = await cfgGet();
  if (_cfgS.sellerEnabled === false) return { error: 'সেলার সিস্টেম এখন বন্ধ আছে — পরে আবার চেষ্টা করুন', sellerOff: true };
  if (!typeEnabled(_cfgS, p.serviceType || p.category)) return { error: 'এই ধরনের প্রোডাক্ট এখন বন্ধ আছে', typeDisabled: true };
  if (!clean(p.title)) return { error: 'প্রোডাক্টের নাম দিন' };
  if (!num(p.regularPrice)) return { error: 'দাম দিন' };
  if (!clean(p.deliveryLink)) return { error: 'ডেলিভারি লিংক দিন' };
  const user = await getUser(uid);
  const id = await db.push('submitted_products', {
    sellerId: uid, sellerName: clean(user.firstName || 'Seller', 60),
    title: clean(p.title, 120), description: safeHtml(clean(p.description, 2000)),
    regularPrice: money(p.regularPrice), discountPrice: money(p.discountPrice),
    thumbnail: clean(p.thumb, 500), category: clean(p.category, 60),
    demoLink: clean(p.demoLink, 300), deliveryLink: clean(p.deliveryLink, 800),
    /* 🆕 ধরন সেলারও বাছতে পারে — তবে অনুমোদনের আগে স্টোরে যায় না */
    serviceType: svcType(p.serviceType), planLabel: clean(p.planLabel, 40),
    warrantyLabel: clean(p.warrantyLabel, 40),
    status: 'pending', timestamp: now(),
  });
  return { submissionId: id, status: 'pending' };
}

async function saveProduct(uid, isAdminUser, body) {
  const p = body.product || {};
  if (!clean(p.title)) return { error: 'প্রোডাক্টের নাম দিন' };
  /* 🎛 নিষিদ্ধ ধরনে নতুন প্রোডাক্ট বানানো যায় না (পুরোনো এডিট করা যায়) */
  if (!body.id) {
    const _c = await cfgGet();
    const _st = catalogState(_c);
    const _t = svcType(p.serviceType);
    if (_st.blocked[_t] || _st.blocked[groupOfType(_t)]) {
      return { error: '"' + SERVICE_LABELS[_t] + '" ধরনটি নিষিদ্ধ করা আছে — আগে ক্যাটালগ থেকে ছাড় দিন', typeBlocked: true };
    }
  }
  const rec = {
    title: clean(p.title, 120), description: safeHtml(clean(p.description, 3000)),
    regularPrice: money(p.regularPrice), discountPrice: money(p.discountPrice),
    thumbnail: clean(p.thumb, 500), category: clean(p.category, 60) || 'all',
    stock: parseInt(p.stock || 0, 10), deliveryLink: clean(p.deliveryLink, 800),
    demoLink: clean(p.demoLink, 300),
    /* 🆕 ডেলিভারি লিংক ফাঁকা রাখা যায় → manual মোড (পেমেন্টের পর অ্যাডমিন নিজে পাঠাবেন) */
    deliveryType: p.deliveryLink ? 'auto' : 'manual',
    manualDelivery: !p.deliveryLink,
    deliveryNote: clean(p.deliveryNote, 300) || 'পেমেন্ট যাচাইয়ের পর অ্যাডমিন ডাউনলোড লিংক পাঠিয়ে দেবেন (সাধারণত ১০ মিনিট – ৬ ঘণ্টা)।',
    /* 🆕 ডিজিটাল ধরন (ভিসিসি / এআই টুল / অ্যাপ / সাবস্ক্রিপশন / গিফট কার্ড / সিভি) */
    serviceType: svcType(p.serviceType),
    planLabel: clean(p.planLabel, 40),
    warrantyLabel: clean(p.warrantyLabel, 40),
    deliveryNoteShort: clean(p.deliveryNoteShort, 120),
    stockTracked: p.stockTracked === true,
    reviewTwoStep: p.reviewTwoStep === true,   /* কাজ জমা → ইউজার অনুমোদন → তারপর টাকা */
    badges: badgeList(p.badges), promoBadge: promoOne(p.promoBadge),
    adminRating: Math.max(0, Math.min(5, num(p.adminRating))),
    adminRatingCount: Math.max(0, parseInt(p.adminRatingCount || 0, 10) || 0),
    status: p.status === 'draft' ? 'draft' : 'active', updatedAt: now(),
  };
  if (body.id) {
    const cur = await db.get('products/' + body.id).catch(() => null);
    if (!cur) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };
    if (!isAdminUser && String(cur.sellerId || '') !== String(uid)) return { error: 'এটা আপনার প্রোডাক্ট নয়' };
    await db.update('products/' + body.id, rec);
    return { id: body.id, updated: true };
  }
  rec.sellerId = uid; rec.createdAt = now(); rec.soldCount = 0;
  const id = await db.push('products', rec);
  return { id, created: true };
}
async function adminSetTopProduct(actorUid, body) {
  if (!(await L.canDo(actorUid, 'saveProduct'))) return { error: 'এই কাজের অনুমতি নেই' };
  const id = clean(body.id, 80);
  if (!id) return { error: 'প্রোডাক্ট আইডি দিন' };
  const cur = await db.get('products/' + id).catch(() => null);
  if (!cur) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };
  const topProduct = body.topProduct === true || String(body.topProduct) === 'true';
  await db.update('products/' + id, { topProduct, topProductAt: topProduct ? now() : 0, updatedAt: now() });
  await audit(actorUid, 'setTopProduct', { id, topProduct });
  return { id, topProduct, updated: true };
}

async function deleteProduct(uid, isAdminUser, body) {
  const cur = await db.get('products/' + body.id).catch(() => null);
  if (!cur) return { error: 'পাওয়া যায়নি' };
  if (!isAdminUser && String(cur.sellerId || '') !== String(uid)) return { error: 'এটা আপনার প্রোডাক্ট নয়' };
  await db.set('products/' + body.id, null);
  return { deleted: true };
}

/* ───────────────────── ADMIN ───────────────────── */
async function adminOverview() {
  const [users, orders, products, deposits, wd, cfg, subs] = await Promise.all([
    db.get('users').catch(() => null), db.get('orders').catch(() => null),
    db.get('products').catch(() => null), db.get('deposits').catch(() => null),
    db.get('withdraw_requests').catch(() => null), cfgGet(), db.get('submitted_products').catch(() => null),
  ]);
  const o = listOf(orders), u = listOf(users), d = listOf(deposits), w = listOf(wd), s = listOf(subs);
  const revenue = o.filter(x => x.status === 'completed').reduce((a, x) => a + num(x.exactPriceNum), 0);
  return {
    counts: {
      users: u.length, products: listOf(products).length, orders: o.length,
      pending: o.filter(x => x.status === 'pending').length,
      deposits: d.filter(x => x.status === 'pending').length,
      withdrawals: w.filter(x => x.status === 'pending').length,
      submissions: s.filter(x => x.status === 'pending').length,
    },
    revenue: money(revenue),
    recentOrders: o.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 20)
      .map(x => ({ id: x._key, user: x.userName || x.userId, title: x.productTitle, amount: num(x.exactPriceNum), status: x.status, at: x.timestamp })),
    config: cfg,
  };
}

async function adminOrders(body) {
  const all = listOf(await db.get('orders').catch(() => null));
  const st = clean(body.status, 20);
  return {
    orders: (st ? all.filter(o => o.status === st) : all)
      .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 100)
      .map(o => ({
        id: o._key, userId: o.userId, user: o.userName || o.userId, title: o.productTitle,
        amount: num(o.exactPriceNum), status: o.status || 'pending', trxId: o.trxId || '',
        method: o.paymentMethod || '', at: o.timestamp, extra: o.userExtraText || '',
      })),
  };
}

async function adminSetOrder(body) {
  const id = clean(body.id, 80), status = clean(body.status, 20);
  if (['pending', 'completed', 'rejected', 'processing'].indexOf(status) === -1) return { error: 'ভুল স্ট্যাটাস' };
  const o = await db.get('orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  const patch = { status, updatedAt: now() };
  let deliver = clean(body.deliver, 800);
  if (status === 'completed' && !deliver) {
    const p = await db.get('products/' + (o.productId || '')).catch(() => null);
    deliver = (p && p.deliveryLink) || '';
  }
  if (status === 'processing') {
    patch.deliveryStage = 'processing';
  }
  if (status === 'completed' && !deliver) {
    /* 🆕 লিংক ছাড়া complete করা যাবে না — অ্যাডমিনকে বাধ্য করা হলো লিংক দিতে */
    return { error: 'ডাউনলোড লিংক ছাড়া ডেলিভারি সম্পন্ন করা যাবে না — লিংক দিন' };
  }
  if (status === 'completed' && deliver) {
    patch.deliveredData = deliver;
    await db.set('users/' + o.userId + '/purchased_links/' + id, {
      link: deliver, productTitle: o.productTitle || '', expiryTime: now() + 30 * 86400000,
    }).catch(() => {});
  }
  await db.update('orders/' + id, patch);
  await db.push('notices/' + o.userId, {
    title: status === 'completed' ? '✅ অর্ডার ডেলিভারি হয়েছে' : status === 'rejected' ? '❌ অর্ডার বাতিল' : '🔄 অর্ডার আপডেট',
    message: (o.productTitle || '') + (deliver ? '<br>🔗 ' + deliver : ''),
    at: now(), read: false, link: 'orders-' + status, type: 'order',
    level: status === 'completed' ? 'success' : status === 'rejected' ? 'error' : 'info',
  }).catch(() => {});

  /* সেলার কমিশন approve */
  if (status === 'completed' && o.sellerId) {
    const log = await db.get('users/' + o.sellerId + '/seller_logs/' + id).catch(() => null);
    if (log && log.status === 'pending') {
      await db.update('users/' + o.sellerId + '/seller_logs/' + id, { status: 'approved' });
      const s = await db.get('users/' + o.sellerId).catch(() => null) || {};
      await db.update('users/' + o.sellerId, { walletBalance: money(num(s.walletBalance) + num(log.amount)) }).catch(() => {});
      await db.push('notices/' + o.sellerId, {
        title: '💰 সেলার আয় যোগ হয়েছে', message: (o.productTitle || '') + ' — ' + num(log.amount),
        at: now(), read: false, link: 'seller-sales', type: 'earn', level: 'success',
      }).catch(() => {});
    }
  }
  if (status === 'rejected' && o.sellerId) {
    await db.update('users/' + o.sellerId + '/seller_logs/' + id, { status: 'rejected' }).catch(() => {});
  }

  /* বটে মেসেজ */
  L.tgApi('sendMessage', {
    chat_id: String(o.userId).replace(/^tg/, ''), parse_mode: 'HTML',
    text: (status === 'completed' ? '✅ <b>অর্ডার ডেলিভারি হয়েছে</b>' : status === 'rejected' ? '❌ <b>অর্ডার বাতিল হয়েছে</b>' : '🔄 <b>অর্ডার আপডেট</b>') +
      '\n\n' + (o.productTitle || '') + (deliver ? '\n\n🔗 ' + deliver : ''),
  }).catch(() => {});

  return { updated: true, status, delivered: deliver };
}

async function adminUsers(body) {
  const all = listOf(await db.get('users').catch(() => null));
  const envTg = String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const claims = listOf(await db.get('config/adminRoles').catch(() => null)).map(r => String(r._key));
  const q = clean(body.q, 40).toLowerCase();
  const rows = all
    .filter(u => !q || String(u.name || '').toLowerCase().indexOf(q) !== -1 || String(u._key).toLowerCase().indexOf(q) !== -1 || String(u.telegramId || '').indexOf(q) !== -1)
    .sort((a, b) => num(b.joinDate) - num(a.joinDate))
    .slice(0, 200)
    .map(u => ({
      uid: u._key, name: u.name, tg: String(u.telegramId || '').replace(/^tg/, ''),
      balance: num(u.walletBalance), status: u.status,
      /* 🛡️ শুধু verified সূত্র থেকে — DB-র arbitrary ফিল্ড থেকে নয় */
      isAdmin: envTg.indexOf(String(u.telegramId || '').replace(/^tg/, '')) !== -1 || claims.indexOf(String(u._key)) !== -1,
      adminFixed: envTg.indexOf(String(u.telegramId || '').replace(/^tg/, '')) !== -1,
    }));
  return { users: rows, total: all.length };
}
async function adminSetUser(actorUid, body) {
  const uid = clean(body.uid, 100);
  if (!uid) return { error: 'uid নেই' };
  /* 🛡️ রোল-ভিত্তিক অনুমতি */
  if (!(await L.canDo(actorUid, 'adminSetUser'))) return { error: 'এই কাজের অনুমতি নেই' };
  const myRole = await L.adminRole(actorUid);
  const patch = {};
  if (body.balance !== undefined) patch.walletBalance = money(body.balance);
  if (body.status) patch.status = clean(body.status, 20);
  if (Object.keys(patch).length) await db.update('users/' + uid, patch);

  /* 🛡️ অ্যাডমিন বানানো/বাতিল — শুধু ফুল অ্যাডমিন, আর শুধু verified নোডে */
  if (body.isAdmin !== undefined) {
    if (myRole !== 'full') return { error: 'অ্যাডমিন বানানো/বাতিল শুধু ফুল অ্যাডমিন পারেন' };
    if (String(uid) === String(actorUid) && body.isAdmin === false) return { error: 'নিজেকে অ্যাডমিন থেকে বাদ দেওয়া যাবে না' };
    const target = await db.get('users/' + uid).catch(() => null);
    if (!target) return { error: 'এই uid-এর কোনো ইউজার নেই' };
    if (body.isAdmin) {
      const role = clean(body.role, 20) || 'full';
      if (!ROLE_PERMS[role]) return { error: 'ভুল রোল' };
      await db.set('auth/users/' + uid + '/customClaims', { admin: true, role, at: now(), by: actorUid });
      await db.set('config/adminRoles/' + uid, { role, at: now(), by: actorUid });
    } else {
      await db.set('auth/users/' + uid + '/customClaims', null).catch(() => {});
      await db.set('config/adminRoles/' + uid, null).catch(() => {});
    }
    await audit(actorUid, 'setAdminClaim', { target: uid, admin: !!body.isAdmin });
  }

  if (body.note) {
    await db.push('notices/' + uid, {
      title: '📢 অ্যাডমিন বার্তা', message: clean(body.note, 500),
      at: now(), read: false, link: '', type: 'admin', level: 'info',
    }).catch(() => {});
  }
  return { updated: true, patch };
}

async function adminDeposits() {
  const all = listOf(await db.get('deposits').catch(() => null))
    .sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 80)
    .map(d => ({ id: d._key, userId: d.userId, user: d.userName || d.userId, amount: num(d.amount), trxId: d.trxId, method: d.method, status: d.status, at: d.at }));
  return { deposits: all };
}
async function adminSetDeposit(body) {
  const id = clean(body.id, 80), st = clean(body.status, 20);
  if (['approved', 'rejected'].indexOf(st) === -1) return { error: 'ভুল স্ট্যাটাস' };
  const d = await db.get('deposits/' + id).catch(() => null);
  if (!d) return { error: 'পাওয়া যায়নি' };
  if (d.status === 'approved') return { error: 'আগেই অনুমোদিত' };
  await db.update('deposits/' + id, { status: st, updatedAt: now() });
  if (st === 'approved') {
    /* ইউজার কি users/<uid> নাকি users/<telegramId> — দুটোই সহ্য করি */
    let targetUid = String(d.userId || d.uid || '');
    let u = await db.get('users/' + targetUid).catch(() => null);
    if (!u) {
      const allUsers = listOf(await db.get('users').catch(() => null));
      const hit = allUsers.find(x => x.id !== undefined && String(x.id) === targetUid);
      if (hit) { targetUid = hit._key; u = hit; }
    }
    u = u || {};
    /* ডিপোজিট বোনাস (৬) — কনফিগার করা থাকলে % যোগ */
    let bonusInfo = { bonus: 0, pct: 0 };
    try { bonusInfo = await depositBonusCalc(num(d.amount)); } catch (e) {}
    const total = money(num(d.amount) + bonusInfo.bonus);
    const bal = money(num(u.walletBalance) + total);
    await db.update('users/' + targetUid, { walletBalance: bal, totalDeposited: money(num(u.totalDeposited) + num(d.amount)) });
    await db.push('users/' + targetUid + '/wallet_ledger', {
      type: 'deposit', amount: num(d.amount), bonus: bonusInfo.bonus, at: now(), note: 'ডিপোজিট অনুমোদিত',
    }).catch(() => {});
    await db.push('notices/' + targetUid, {
      title: '✅ ডিপোজিট অনুমোদিত',
      message: num(d.amount) + ' ওয়ালেটে যোগ হয়েছে' + (bonusInfo.bonus > 0 ? ' + 🎁 বোনাস ' + bonusInfo.bonus : ''),
      at: now(), read: false, link: 'wallet-deposit', type: 'wallet', level: 'success',
    }).catch(() => {});
    await pushLiveFeed('deposit', (String(u.firstName || 'একজন').slice(0, 12)) + ' ওয়ালেটে টাকা যোগ করেছেন');
    /* ১২) ডিপোজিট হলে চ্যানেল/গ্রুপে অটো-পোস্ট */
    await walletPublicPost('deposit', u, num(d.amount), null, bonusInfo.bonus);
  }
  return { updated: true, status: st };
}

async function adminWithdrawals() {
  const all = listOf(await db.get('withdraw_requests').catch(() => null))
    .sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 80)
    .map(w => ({ id: w._key, userId: w.userId, user: w.userName || w.userId, amount: num(w.amount), method: w.method, account: w.account, status: w.status, at: w.at }));
  return { withdrawals: all };
}
async function adminSetWithdraw(body) {
  const id = clean(body.id, 80), st = clean(body.status, 20);
  if (['approved', 'rejected'].indexOf(st) === -1) return { error: 'ভুল স্ট্যাটাস' };
  const w = await db.get('withdraw_requests/' + id).catch(() => null);
  if (!w) return { error: 'পাওয়া যায়নি' };
  if (w.status !== 'pending') return { error: 'আগেই প্রসেস হয়েছে' };
  const patch = { status: st, updatedAt: now() };
  if (body.note) patch.adminNote = clean(body.note, 300);
  await db.update('withdraw_requests/' + id, patch);
  if (st === 'rejected') {
    const u = await db.get('users/' + w.userId).catch(() => null) || {};
    await db.update('users/' + w.userId, { walletBalance: money(num(u.walletBalance) + num(w.amount)) });
  }
  if (st === 'approved') {
    /* ১২) উইথড্র সম্পন্ন হলে চ্যানেল/গ্রুপে অটো-পোস্ট */
    const wu = await db.get('users/' + w.userId).catch(() => null) || {};
    await walletPublicPost('withdraw', wu, num(w.amount), w.method, 0);
  }
  await db.push('notices/' + w.userId, {
    title: st === 'approved' ? '✅ উইথড্র অনুমোদিত' : '❌ উইথড্র বাতিল (টাকা ফেরত)',
    message: num(w.amount) + ' — ' + (w.method || ''),
    at: now(), read: false, link: 'wallet-withdraw', type: 'wallet',
    level: st === 'approved' ? 'success' : 'error',
  }).catch(() => {});
  return { updated: true, status: st };
}

async function adminSubmissions() {
  const all = listOf(await db.get('submitted_products').catch(() => null))
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 80)
    .map(s => ({
      id: s._key, sellerId: s.sellerId, seller: s.sellerName, title: s.title,
      price: num(s.discountPrice || s.regularPrice), thumb: s.thumbnail, category: s.category,
      description: s.description, demoLink: s.demoLink, deliveryLink: s.deliveryLink,
      status: s.status, at: s.timestamp,
    }));
  return { submissions: all };
}
async function adminReviewSubmission(body) {
  const id = clean(body.id, 80), st = clean(body.status, 20);
  const s = await db.get('submitted_products/' + id).catch(() => null);
  if (!s) return { error: 'পাওয়া যায়নি' };
  if (st === 'approved') {
    const pid = await db.push('products', {
      title: s.title, description: s.description, regularPrice: num(s.regularPrice),
      discountPrice: num(s.discountPrice), thumbnail: s.thumbnail, category: s.category || 'all',
      stock: 999, deliveryLink: s.deliveryLink, demoLink: s.demoLink, deliveryType: 'auto',
      sellerId: s.sellerId, sellerName: s.sellerName, status: 'active', soldCount: 0, createdAt: now(),
    });
    await db.update('submitted_products/' + id, { status: 'approved', productId: pid, at2: now() });
    await db.push('notices/' + s.sellerId, {
      title: '🟢 আপনার প্রোডাক্ট লাইভ হয়েছে', message: s.title,
      at: now(), read: false, link: 'seller-products', type: 'earn', level: 'success',
    }).catch(() => {});
    return { approved: true, productId: pid };
  }
  await db.update('submitted_products/' + id, { status: 'rejected', adminNote: clean(body.note, 300), at2: now() });
  await db.push('notices/' + s.sellerId, {
    title: '🔴 প্রোডাক্ট অনুমোদিত হয়নি', message: s.title + (body.note ? '<br>' + clean(body.note, 300) : ''),
    at: now(), read: false, link: 'seller-products', type: 'earn', level: 'error',
  }).catch(() => {});
  return { rejected: true };
}

async function adminSaveConfig(body) {
  const cfg = await cfgGet();
  const allow = ['storeName', 'storeTitle', 'storeTagline', 'storeLogo', 'dashboardTitle', 'currencySymbol', 'currencyCode', 'botUsername', 'miniAppUrl', 'notifyChatId',
    'channel', 'autoBroadcast', 'broadcastIntervalHours', 'broadcastSource', 'broadcastCustomText',
    'flashSale', 'sellerPlatformFee', 'directCommission', 'lifetimeCommission', 'withdrawSystemEnabled',
    'depositAutoPost', 'withdrawAutoPost', 'maskPublicName', 'newProductPost', 'dailyHotSales',
    'broadcastToUsers', 'newProductToUsers', 'hotSalesToUsers',
    'minWithdraw', 'depositBonus', 'supportLink', 'marquee', 'categories', 'paymentMethods', 'welcomeImage',
    'welcomeText', 'welcomeTextNew', 'welcomeTextOld', 'autoCollectEnabled', 'autoCollectMax',
    'maintenance', 'maintenanceTitle', 'maintenanceMessage', 'maintenanceEta', 'maintenanceUntil',
    'maintenanceAllowAdmin', 'maintenanceTesters', 'maintenanceAt', 'maintenanceBy',
    'withdrawMethodsList', 'referralCoupons', 'terms', 'sellerTerms', 'features', 'supportTargets', 'supportGroupId',
    'smmEnabled', 'smmIntro', 'smmNotice', 'smmMinOrder', 'smmAutoStart', 'smmSupportNote',
    'catalogOff', 'catalogBlocked', 'hideTypes'];
  const patch = {};
  allow.forEach(k => { if (body.config && body.config[k] !== undefined) patch[k] = body.config[k]; });
  if (body.config && body.config.features) patch.features = Object.assign({}, cfg.features || {}, body.config.features);
  if (!Object.keys(patch).length) return { error: 'কিছু দেওয়া হয়নি' };

  /* 🆕 ব্র্যান্ডিং ফিল্ড ভুল/খালি দিলেও ঠিক করে সেভ হয় (@adboxshopbot → adboxshopbot,
     t.me/adboxsupport → https://t.me/adboxsupport, sha5.png → /sha5.png ইত্যাদি) */
  const BRAND_KEYS = ['storeName', 'storeTitle', 'storeTagline', 'storeLogo', 'dashboardTitle',
    'currencySymbol', 'currencyCode', 'botUsername', 'supportLink', 'marquee', 'welcomeImage',
    'welcomeText', 'welcomeTextNew', 'welcomeTextOld'];
  if (BRAND_KEYS.some(k => patch[k] !== undefined)) {
    Object.assign(patch, brandPatch(cfg, patch));
  }

  await db.update('config', patch);
  return { saved: Object.keys(patch), branding: normBrand(Object.assign({}, cfg, patch)) };
}

/* ───────── অ্যাডমিন: পেমেন্ট মেথড / উইথড্র মেথড / ক্যাটাগরি (সেটিংসের ভেতরেই) ───────── */
/* অ্যাডমিনদের Telegram-এ টিকেট নোটিফিকেশন।
   ওই মেসেজে Reply করলেই ইউজারের কাছে উত্তর চলে যায় (webhook-এ টিকেট আইডি ম্যাপ করা থাকে)। */
async function notifyAdminsOfTicket(ticketId, user, text) {
  const cfg = await cfgGet();
  const admins = String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const tgId = String(user.telegramId || '');
  for (const a of admins) {
    const r = await L.tgApi('sendMessage', {
      chat_id: a, parse_mode: 'HTML',
      text: '<b>নতুন সাপোর্ট মেসেজ</b>  <code>#' + ticketId + '</code>\n\n'
        + '👤 ' + clean(user.firstName || 'ইউজার', 30) + '  (ID: ' + tgId.replace(/^tg/, '') + ')\n\n'
        + text
        + '\n\n<i>এই মেসেজে Reply করলেই উত্তর সোজা ইউজারের কাছে যাবে। প্যানেল → টিকেট থেকেও দেওয়া যাবে।</i>',
    }).catch(() => null);
    /* অ্যাডমিনের মেসেজ আইডি → টিকেট (reply ম্যাপিং) */
    if (r && r.ok && r.result && r.result.message_id) {
      await db.set('support_reply_map/' + a + '_' + r.result.message_id, { ticketId, at: now() }).catch(() => {});
    }
  }
  /* সাপোর্ট গ্রুপ থাকলে সেখানেও (গ্রুপে reply দিলেও কাজ করবে) */
  const group = String(cfg.supportGroupId || '').trim();
  if (group) {
    const rg = await L.tgApi('sendMessage', {
      chat_id: group, parse_mode: 'HTML',
      text: '<b>#</b>' + ticketId + ' — ' + clean(user.firstName || 'ইউজার', 30) + '\n\n' + text
        + '\n\n<i>Reply করলেই উত্তর ইউজারের কাছে যাবে।</i>',
    }).catch(() => null);
    if (rg && rg.ok && rg.result && rg.result.message_id) {
      await db.set('support_reply_map/' + group + '_' + rg.result.message_id, { ticketId, at: now() }).catch(() => {});
    }
  }
}

/* ───────── ১৪ক) গ্রুপ টপিক (ফোরাম) সাপোর্ট — প্রতি ইউজারের আলাদা থ্রেড ─────────
   config.supportGroupId = -100… (ফোরাম চালু করা সুপারগ্রুপ, বট অ্যাডমিন)
   প্রতি ইউজারের জন্য একবার topic তৈরি হয়, ম্যাপ থাকে support_threads/{uid} */
function groupIdOf(cfg) {
  const raw = String((cfg && cfg.supportGroupId) || '').trim();
  if (!raw) return '';
  if (/^-?\d+$/.test(raw)) return raw;
  return '';   /* @username দিয়ে topic API কাজ করে না — numeric id লাগে */
}
async function threadOf(uid) {
  const m = await db.get('support_threads/' + uid).catch(() => null);
  return m && m.threadId ? m : null;
}
async function ensureThread(uid, title) {
  const cfg = await cfgGet();
  const gid = groupIdOf(cfg);
  if (!gid) return { error: 'supportGroupId সেট করা নেই (numeric -100… id দিন)' };
  const existing = await threadOf(uid);
  if (existing) return { threadId: existing.threadId, reused: true };
  const r = await L.createForumTopic(gid, title || ('ইউজার ' + uid)).catch(() => null);
  if (!r || !r.ok) return { error: (r && r.description) || 'টপিক তৈরি হয়নি (গ্রুপে ফোরাম চালু + বট অ্যাডমিন?)' };
  const tid = r.result && r.result.message_thread_id;
  await db.set('support_threads/' + uid, { threadId: tid, chatId: gid, name: String(title || '').slice(0, 120), at: now() }).catch(() => {});
  return { threadId: tid, created: true };
}
/* ইউজারের মেসেজ → তার থ্রেডে + অ্যাডমিনদের কাছে */
async function supportThreadMessage(uid, body) {
  const text = clean(body.text, 1500).trim();
  if (!text) return { error: 'বার্তা লিখুন' };
  const user = await getUser(uid);
  const name = clean(user.firstName || 'ইউজার', 60);
  const made = await ensureThread(uid, '🆘 ' + name + ' — ' + String(user.telegramId || uid).replace(/^tg/, ''));
  if (made.error) return made;
  const cfg = await cfgGet();
  const cur = cfg.currencySymbol || '৳';
  const sent = await L.tgApi('sendMessage', {
    chat_id: made.chatId || groupIdOf(cfg), message_thread_id: made.threadId, parse_mode: 'HTML',
    text: '<b>' + name + '</b> <code>' + String(user.telegramId || uid).replace(/^tg/, '') + '</code>\n\n' + text
      + '\n\n<i>এই কথোপকথনে Reply করুন — উত্তর ইউজারের মিনি-অ্যাপে যাবে।</i>',
  }).catch(() => null);
  if (!sent || !sent.ok) return { error: (sent && sent.description) || 'গ্রুপে পাঠানো যায়নি' };
  /* থ্রেডের মেসেজ → uid ম্যাপ (অ্যাডমিন reply করলে কাকে যাবে) */
  await db.set('thread_reply_map/' + (made.chatId || groupIdOf(cfg)) + '_' + made.threadId, { uid, at: now() }).catch(() => {});
  /* অ্যাপে কথোপকথনও রাখি */
  const tid = await db.push('support_chat/' + uid, { from: 'user', text, at: now() });
  await db.push('notices/' + uid, {
    title: '💬 সাপোর্টে আপনার বার্তা পাঠানো হয়েছে', message: text.slice(0, 90),
    at: now(), read: false, link: 'support', type: 'admin', level: 'info',
  }).catch(() => {});
  await audit(uid, 'supportThread', { threadId: made.threadId });
  return { sent: true, threadId: made.threadId, chatId: made.chatId || groupIdOf(cfg), at: now(), msgId: tid };
}
/* অ্যাডমিন থ্রেডে reply করলে → ইউজারের অ্যাপে + Telegram-এ */
async function threadReplyToUser(chatId, threadId, text, adminName) {
  const map = await db.get('thread_reply_map/' + chatId + '_' + threadId).catch(() => null);
  if (!map || !map.uid) return { error: 'এই থ্রেডের ইউজার পাওয়া যায়নি' };
  const body = clean(text, 1500);
  if (!body) return { error: 'খালি' };
  await db.push('support_chat/' + map.uid, { from: 'admin', text: body, at: now(), by: clean(adminName, 40) });
  await db.push('notices/' + map.uid, {
    title: '💬 সাপোর্টের উত্তর', message: body.slice(0, 100),
    at: now(), read: false, link: 'support', type: 'admin', level: 'success',
  }).catch(() => {});
  const u = await db.get('users/' + map.uid).catch(() => null);
  const tg = String((u && u.telegramId) || '').replace(/^tg/, '');
  if (tg) await L.tgApi('sendMessage', { chat_id: tg, parse_mode: 'HTML', text: '<b>সাপোর্টের উত্তর</b>\n\n' + body }).catch(() => {});
  return { sent: true, uid: map.uid };
}

/* অ্যাডমিনের জন্য টেস্ট: গ্রুপ আছে? ফোরাম (Topics) চালু? টপিক তৈরি হয়? */
async function supportThreadTest(actorUid) {
  if (!(await L.canDo(actorUid, 'adminSaveConfig'))) return { error: 'অনুমতি নেই' };
  const cfg = await cfgGet();
  const gid = groupIdOf(cfg);
  if (!gid) return { error: 'আগে গ্রুপ ID (numeric -100…) সেভ করুন' };
  const chat = await L.tgApi('getChat', { chat_id: gid }).catch(() => null);
  if (!chat || !chat.ok) {
    return { error: 'গ্রুপ পাওয়া যায়নি — বটকে গ্রুপে অ্যাডমিন করা হয়েছে? (' + ((chat && chat.description) || 'getChat ব্যর্থ') + ')' };
  }
  const g = chat.result || {};
  const base = { group: g.title || '', isForum: !!g.is_forum, type: g.type || '' };
  if (g.is_forum === false) {
    return Object.assign(base, {
      error: 'এই গ্রুপে Topics চালু নেই (অথবা গ্রুপটা চ্যানেলের সাথে লিংকড — ওখানে Telegram নিজেই Topics দেয় না)',
    });
  }
  const t = await L.createForumTopic(gid, '✅ টেস্ট থ্রেড — চাইলে মুছে ফেলতে পারেন').catch(() => null);
  if (!t || !t.ok) return Object.assign(base, { error: (t && t.description) || 'টপিক তৈরি হয়নি' });
  return Object.assign(base, { created: true, threadId: t.result && t.result.message_thread_id, name: t.result && t.result.name });
}

/* ইউজারের নিজের কথোপকথন (অ্যাপে দেখানোর জন্য) */
async function mySupportChat(uid) {
  const rows = listOf(await db.get('support_chat/' + uid).catch(() => null))
    .sort((a, b) => num(a.at) - num(b.at)).slice(-60)
    .map(m => ({ from: m.from, text: m.text, at: m.at }));
  const th = await threadOf(uid);
  const cfg = await cfgGet();
  return { messages: rows, thread: th ? { threadId: th.threadId } : null, enabled: !!groupIdOf(cfg) };
}

/* ───────── ১৪) সাপোর্ট/যোগাযোগ — Telegram-এর ভেতরেই (কোনো এক্সটার্নাল ব্রাউজার নয়) ─────────
   config.supportTargets = [{ kind:'admin'|'group'|'channel'|'user', value:'@username'|'-100123...'|'https://t.me/x', label:'নাম' }]
   অ্যাডমিন প্যানেল থেকে যোগ/মুছে সেট করা যায়। */
function normTarget(t, i) {
  const kind = ['admin', 'group', 'channel', 'user'].indexOf(t && t.kind) !== -1 ? t.kind : 'admin';
  let value = clean(t && (t.value || t.handle || t.username), 120).trim();
  /* পুরো লিংক দিলেও username বের করে নিই */
  const m = value.match(/t\.me\/(?:joinchat\/)?\+?([A-Za-z0-9_\-]+)/i);
  if (m && value.indexOf('-100') !== 0) value = m[1];
  value = value.replace(/^https?:\/\/t\.me\//i, '').replace(/^@/, '');
  return {
    id: clean(t && t.id, 40) || 'st' + (i + 1),
    kind,
    value,
    label: clean(t && (t.label || t.name), 50) || ({ admin: 'অ্যাডমিন', group: 'সাপোর্ট গ্রুপ', channel: 'চ্যানেল', user: 'সাপোর্ট' }[kind]),
  };
}
async function supportTargets() {
  const cfg = await cfgGet();
  const list = Array.isArray(cfg.supportTargets) ? cfg.supportTargets : [];
  const out = list.map(normTarget).filter(t => t.value);
  if (!out.length) {
    /* পুরনো supportLink থাকলে সেটাও কাজে লাগাই */
    const legacy = String(cfg.supportLink || '').trim();
    if (legacy) out.push(normTarget({ kind: 'admin', value: legacy, label: 'সাপোর্ট' }, 0));
  }
  return out;
}
async function supportInfo() {
  const cfg = await cfgGet();
  const targets = await supportTargets();
  const botUser = String(cfg.botUsername || process.env.BOT_USERNAME || '').replace(/^@/, '');
  return {
    targets,
    botUsername: botUser ? '@' + botUser : '',
    channel: cfg.channel ? String(cfg.channel).replace(/^@/, '') : '',
    hasTickets: !(cfg.features && cfg.features.supportTickets === false),
    topicSupport: !!groupIdOf(cfg),   /* গ্রুপ টপিক/থ্রেড সাপোর্ট চালু */
  };
}
/* ইন-অ্যাপ সাপোর্ট মেসেজ → টিকেট হিসেবে জমা + অ্যাডমিনদের Telegram-এ সাথে সাথে যায় */
async function supportMessage(uid, body) {
  const text = clean(body.text, 1500);
  if (!text) return { error: 'বার্তা লিখুন' };
  const user = await getUser(uid);
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'supportTickets')) return { error: 'সাপোর্ট বন্ধ আছে' };
  const made = await createTicket(uid, { subject: body.subject || ('চ্যাট সাপোর্ট — ' + (user.firstName || 'ইউজার')), message: text });
  if (!made || !made.ticketId) return { error: (made && made.error) || 'টিকেট তৈরি হয়নি' };
  const ticketId = made.ticketId;
  /* অ্যাডমিনদের Telegram-এ ইনস্ট্যান্ট নোটিফিকেশন (Reply দিয়েই উত্তর দিতে পারবেন) */
  await notifyAdminsOfTicket(ticketId, user, text);
  return { ticketId, sent: true };
}

async function adminMethods(body) {
  const cfg = await cfgGet();
  const touch = { updatedAt: now() };

  if (body.paymentMethods !== undefined) {
    const list = (Array.isArray(body.paymentMethods) ? body.paymentMethods : [])
      .map(m => ({
        name: clean(m && m.name, 40),
        number: clean(m && m.number, 120),
        desc: clean(m && m.desc, 200),
        logo: clean(m && (m.logo || m.logoUrl), 500),
        active: m && m.active === false ? false : true,
      }))
      .filter(m => m.name);
    if (list.length > 30) return { error: 'সর্বোচ্চ ৩০টি মেথড' };
    await db.set('config/paymentMethods', list.length ? list : null);
  }

  if (body.withdrawMethods !== undefined) {
    const list = (Array.isArray(body.withdrawMethods) ? body.withdrawMethods : [])
      .map(m => ({ name: clean(m && m.name, 40), desc: clean(m && m.desc, 200), logo: clean(m && (m.logo || m.logoUrl), 500), active: m && m.active === false ? false : true }))
      .filter(m => m.name);
    await db.set('config/withdrawMethodsList', list.length ? list : null);
    await db.set('config/withdrawMethods', list.filter(m => m.active !== false).map(m => m.name).join(', ') || null);
  }

  if (body.categories !== undefined) {
    const list = (Array.isArray(body.categories) ? body.categories : [])
      .map((c, i) => ({
        id: clean(c && (c.id || c.name), 40).toLowerCase().replace(/\s+/g, '-') || ('cat' + (i + 1)),
        name: clean(c && c.name, 40), tag: clean(c && c.tag, 20),
      }))
      .filter(c => c.name);
    await db.set('config/categories', list.length ? list : null);
  }

  /* ১৪) সাপোর্ট টার্গেট — Telegram-এর ভেতরে খোলার গ্রুপ/চ্যানেল/অ্যাডমিন */
  if (body.supportTargets !== undefined) {
    const list = (Array.isArray(body.supportTargets) ? body.supportTargets : [])
      .map(normTarget).filter(t => t.value).slice(0, 10);
    await db.set('config/supportTargets', list.length ? list : null);
  }

  if (body.flashSale !== undefined) {
    const f = body.flashSale || {};
    await db.set('config/flashSale', {
      active: f.active === true, percent: num(f.percent),
      endsAt: f.endsAt ? num(f.endsAt) : 0,
      productIds: Array.isArray(f.productIds) ? f.productIds.map(String) : [],
    });
  }

  if (body.withdrawSystemEnabled !== undefined) await db.set('config/withdrawSystemEnabled', body.withdrawSystemEnabled === true);
  if (body.minWithdraw !== undefined) await db.set('config/minWithdraw', num(body.minWithdraw));
  await db.update('config', touch).catch(() => {});

  const fresh = await cfgGet();
  return {
    saved: true,
    paymentMethods: fresh.paymentMethods || [],
    withdrawMethods: fresh.withdrawMethodsList || [],
    categories: fresh.categories || [],
    flashSale: fresh.flashSale || null,
    withdrawSystemEnabled: fresh.withdrawSystemEnabled !== false,
    minWithdraw: num(fresh.minWithdraw || 0),
    supportTargets: Array.isArray(fresh.supportTargets) ? fresh.supportTargets : [],
  };
}

async function adminBroadcast(body) {
  const cfg = await cfgGet();
  const text = clean(body.text, 3500);
  if (!text) return { error: 'বার্তা লিখুন' };
  const target = body.target === 'chat' ? 'chat' : 'channel';
  const chatId = target === 'channel' ? (cfg.channel || '') : (cfg.notifyChatId || '');
  if (!chatId) return { error: 'চ্যানেল/চ্যাট সেট করা নেই (Settings-এ দিন)' };
  const photo = clean(body.photo, 800);
  const payload = { chat_id: chatId, parse_mode: 'HTML' };
  const r = photo
    ? await L.tgApi('sendPhoto', Object.assign({ photo, caption: text }, payload))
    : await L.tgApi('sendMessage', Object.assign({ text }, payload));
  await db.push('broadcast_log', { text, photo, target, chatId, ok: !!(r && r.ok), at: now() }).catch(() => {});
  return (r && r.ok) ? { sent: true, chatId } : { error: (r && r.description) || 'পাঠানো যায়নি' };
}

async function adminNotice(body) {
  const target = clean(body.uid, 100) || 'all';
  const title = clean(body.title, 90) || '📢 নোটিশ';
  const message = clean(body.message, 800);
  if (!message) return { error: 'বার্তা লিখুন' };
  if (target === 'all') {
    const users = listOf(await db.get('users').catch(() => null));
    let sent = 0;
    for (const u of users.slice(0, 500)) {
      await db.push('notices/' + u._key, { title, message, at: now(), read: false, link: '', type: 'admin', level: 'info' }).catch(() => {});
      sent++;
    }
    return { sent };
  }
  await db.push('notices/' + target, { title, message, at: now(), read: false, link: '', type: 'admin', level: 'info' });
  return { sent: 1 };
}

async function adminSetAdmins(actorUid, body) {
  if ((await L.adminRole(actorUid)) !== 'full') return { error: 'শুধু ফুল অ্যাডমিন' };
  const ids = (body.tgIds || []).map(x => String(x).trim()).filter(Boolean);
  await db.set('config/adminTelegramIds', ids.length ? ids : null);
  await audit(actorUid, 'setAdminTgIds', { ids });
  return { adminTelegramIds: ids };
}

/* ═══════════════════════════════════════════════════════════════════════
   ফেজ ১-৩ ফিচার (পুরনো GAS থেকে পোর্ট করা) — স্পিন · লিডারবোর্ড · টিকেট ·
   সেলার রিলিজ · কার্ট রিমাইন্ডার · ডিপোজিট বোনাস · লাইভ ফিড · রিসেন্ড ·
   ফিচার টগল · শিডিউলড ব্রডকাস্ট · সেগমেন্ট · A/B · মেম্বারশিপ গেট ·
   ইনলাইন সার্চ · ডেইলি রিপোর্ট · সেলার পেআউট · RBAC · অডিট · ব্যাকআপ · PWA
   ═══════════════════════════════════════════════════════════════════════ */

/* ───────── ফিচার টগল (৯) ───────── */
const FEATURE_LIST = ['spinWheel', 'leaderboard', 'supportTickets', 'cartReminder',
  'depositBonus', 'liveFeed', 'resendLink', 'membershipGate', 'scheduledBroadcast',
  'dailyReport', 'sellerPayout', 'inlineSearch', 'auditLog', 'boostSales', 'demoFeed',
  'newProductPost', 'dailyHotSales', 'walletAutoPost'];

async function featuresGet() {
  const cfg = await cfgGet();
  return Object.assign({}, cfg.features || {});
}
function featOn(features, key) {
  const v = features ? features[key] : undefined;
  return v !== false;   /* ডিফল্ট চালু */
}

/* ───────── অডিট লগ (১৮) ───────── */
/* ───────── ১২) ডিপোজিট/উইথড্র হলে চ্যানেল+গ্রুপে অটো-পোস্ট ─────────
   config: depositAutoPost / withdrawAutoPost (ডিফল্ট চালু), গ্রাহকের নাম গোপন রাখতে
   config.maskPublicName === true দিলে নামের বদলে "একজন গ্রাহক" যাবে। */
async function walletPublicPost(kind, user, amount, method, bonus) {
  try {
    const cfg = await cfgGet();
    const features = cfg.features || {};
    const flag = kind === 'deposit' ? cfg.depositAutoPost : cfg.withdrawAutoPost;
    if (flag === false) return { skipped: 'বন্ধ' };
    if (!featOn(features, 'walletAutoPost')) return { skipped: 'ফিচার বন্ধ' };
    const targets = [];
    if (cfg.channel) targets.push(cfg.channel);
    if (cfg.notifyChatId && String(cfg.notifyChatId) !== String(cfg.channel)) targets.push(cfg.notifyChatId);
    if (!targets.length) return { skipped: 'চ্যানেল/গ্রুপ সেট নেই' };
    const shownName = cfg.maskPublicName === true ? 'একজন গ্রাহক'
      : String((user && (user.firstName || user.telegramName)) || 'একজন গ্রাহক').slice(0, 20);
    const text = kind === 'deposit'
      ? AP.depositPost(shownName, amount, cfg, { bonus })
      : AP.withdrawPost(shownName, amount, cfg, { method });
    let okCount = 0;
    for (const t of targets) {
      const r = await AP.send(t, text, '', cfg, '', null);
      if (r && r.ok) okCount++;
    }
    await audit('system', kind + 'AutoPost', { amount, okCount });
    return { ok: okCount > 0, okCount };
  } catch (e) { return { error: e.message }; }
}

async function audit(uid, action, detail) {
  try {
    await db.push('audit_log', {
      uid: uid || '', action: String(action || '').slice(0, 40),
      detail: typeof detail === 'string' ? detail.slice(0, 300) : JSON.stringify(detail || {}).slice(0, 300),
      at: now(),
    });
    const all = await db.get('audit_log').catch(() => null) || {};
    const keys = Object.keys(all);
    if (keys.length > 400) {
      const patch = {}; keys.sort().slice(0, keys.length - 300).forEach(k => { patch[k] = null; });
      await db.update('audit_log', patch).catch(() => {});
    }
  } catch (e) {}
}

/* ───────── ১) স্পিন হুইল ───────── */
const SPIN_PRIZES = [
  { amount: 0, weight: 30 }, { amount: 5, weight: 25 }, { amount: 10, weight: 20 },
  { amount: 20, weight: 12 }, { amount: 30, weight: 8 }, { amount: 50, weight: 5 },
];
function spinPick() {
  const total = SPIN_PRIZES.reduce((a, x) => a + x.weight, 0);
  let r = Math.random() * total;
  for (const p of SPIN_PRIZES) { r -= p.weight; if (r <= 0) return p.amount; }
  return 0;
}
async function spinStatus(uid) {
  const cfg = await cfgGet();
  const features = cfg.features || {};
  const user = await getUser(uid);
  const last = num(user.lastSpin || 0);
  const hours = num((cfg.spin && cfg.spin.cooldownHours) || 24);
  const nextAt = last ? last + hours * 3600000 : 0;
  const remains = Math.max(0, nextAt - now());
  return {
    enabled: featOn(features, 'spinWheel'),
    canSpin: remains === 0,
    nextAt, remainsHours: Math.ceil(remains / 3600000),
    prizes: SPIN_PRIZES.map(p => p.amount),
  };
}
async function spinPlay(uid) {
  const cfg = await cfgGet();
  const features = cfg.features || {};
  if (!featOn(features, 'spinWheel')) return { error: 'স্পিন হুইল বন্ধ আছে' };
  const st = await spinStatus(uid);
  if (!st.canSpin) return { error: 'পরের স্পিন ' + st.remainsHours + ' ঘণ্টা পরে', nextAt: st.nextAt };

  const amount = spinPick();
  const user = await getUser(uid);
  const bal = num(user.walletBalance);
  const newBal = money(bal + amount);
  await db.update('users/' + uid, { walletBalance: newBal, lastSpin: now(), totalSpinWon: money(num(user.totalSpinWon) + amount) });
  if (amount > 0) {
    await db.push('users/' + uid + '/wallet_ledger', { type: 'spin', amount, at: now(), note: 'স্পিন হুইল বোনাস' }).catch(() => {});
    await db.push('notices/' + uid, {
      title: '🎡 স্পিন বোনাস', message: money(amount) + ' ওয়ালেটে যোগ হয়েছে',
      at: now(), read: false, link: 'wallet-deposit', type: 'wallet', level: 'success',
    }).catch(() => {});
  }
  await db.push('spin_log', { uid, amount, at: now() }).catch(() => {});
  return { won: amount, balance: newBal, nextAt: now() + 24 * 3600000 };
}

/* ───────── ২) লিডারবোর্ড ───────── */
async function leaderboard() {
  const users = listOf(await db.get('users').catch(() => null));
  const rows = users.map(u => ({
    uid: u._key,
    name: (u.firstName || u.username || 'User').slice(0, 24),
    photo: u.photoUrl || '',
    refers: parseInt(u.totalRefers || 0, 10),
    earned: money(num(u.totalEarned) + num(u.totalSpinWon)),
  })).filter(r => r.refers > 0 || r.earned > 0)
    .sort((a, b) => (b.refers - a.refers) || (b.earned - a.earned)).slice(0, 20);
  return { rows, updatedAt: now(), total: rows.length };
}

/* ───────── ৩) সাপোর্ট টিকেট ───────── */
async function createTicket(uid, body) {
  /* ⛔ ব্যান/সাসপেন্ড গার্ড */
  const _blk = await assertAllowed(uid, 'support');
  if (_blk && _blk.error) return _blk;

  const subject = clean(body.subject, 120), message = clean(body.message, 1500);
  if (!subject) return { error: 'বিষয় লিখুন' };
  if (!message) return { error: 'বার্তা লিখুন' };
  const user = await getUser(uid);
  const id = 'T' + now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5).toUpperCase();
  await db.set('support_tickets/' + id, {
    id, uid, name: clean(user.firstName || 'User', 60), telegramId: String(user.telegramId || ''),
    subject, status: 'open', createdAt: now(), updatedAt: now(),
    messages: { m1: { from: 'user', text: message, at: now() } },
  });
  await db.push('notices/' + uid, {
    title: '🎫 টিকেট তৈরি হয়েছে', message: subject + ' — #' + id,
    at: now(), read: false, link: 'ticket', type: 'admin', level: 'info',
  }).catch(() => {});
  return { ticketId: id };
}
async function myTickets(uid) {
  const all = listOf(await db.get('support_tickets').catch(() => null));
  return {
    tickets: all.filter(t => String(t.uid) === String(uid))
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 30)
      .map(t => ({ id: t.id || t._key, subject: t.subject, status: t.status, at: t.updatedAt, count: Object.keys(t.messages || {}).length })),
  };
}
async function ticketThread(uid, body) {
  const id = clean(body.ticketId, 40);
  const t = await db.get('support_tickets/' + id).catch(() => null);
  if (!t) return { error: 'টিকেট পাওয়া যায়নি' };
  if (String(t.uid) !== String(uid)) {
    const admin = await L.isAdmin(uid, null);
    if (!admin) return { error: 'এটা আপনার টিকেট নয়' };
  }
  return {
    id, subject: t.subject, status: t.status,
    messages: Object.entries(t.messages || {}).map(([k, m]) => Object.assign({ key: k }, m)).sort((a, b) => (a.at || 0) - (b.at || 0)),
  };
}
/* অ্যাডমিন Telegram-এ Reply করলে এখান দিয়ে টিকেটে জমা হয় ও ইউজারকে যায় */
async function ticketReplyFromTelegram(ticketId, text, adminName) {
  const id = clean(ticketId, 40), body = clean(text, 1500);
  if (!id || !body) return { error: 'খালি' };
  const t = await db.get('support_tickets/' + id).catch(() => null);
  if (!t) return { error: 'টিকেট নেই' };
  const key = 'm' + (Object.keys(t.messages || {}).length + 1) + '_tg' + Math.random().toString(36).slice(2, 4);
  await db.set('support_tickets/' + id + '/messages/' + key, { from: 'admin', text: body, at: now(), via: 'telegram' });
  await db.update('support_tickets/' + id, { updatedAt: now(), status: 'answered' });
  await db.push('notices/' + t.uid, {
    title: '🎫 টিকেটে উত্তর এসেছে', message: t.subject + ' — #' + id,
    at: now(), read: false, link: 'ticket', type: 'admin', level: 'success',
  }).catch(() => {});
  const chatId = String(t.telegramId || '').replace(/^tg/, '');
  if (chatId) {
    await L.tgApi('sendMessage', {
      chat_id: chatId, parse_mode: 'HTML',
      text: '<b>সাপোর্ট উত্তর</b>  <code>#' + id + '</code>\n\n' + body
        + '\n\n<i>আরও লিখতে চাইলে মিনি-অ্যাপ → প্রোফাইল → সাপোর্ট টিকেট।</i>',
    }).catch(() => {});
  }
  await audit('telegram', 'ticketReply', { ticketId: id, by: clean(adminName, 40) });
  return { saved: true };
}

async function addTicketMessage(uid, body) {
  const id = clean(body.ticketId, 40), text = clean(body.text, 1500);
  if (!text) return { error: 'বার্তা লিখুন' };
  const t = await db.get('support_tickets/' + id).catch(() => null);
  if (!t) return { error: 'টিকেট পাওয়া যায়নি' };
  const admin = await L.isAdmin(uid, null);
  if (String(t.uid) !== String(uid) && !admin) return { error: 'এটা আপনার টিকেট নয়' };
  const key = 'm' + (Object.keys(t.messages || {}).length + 1) + '_' + Math.random().toString(36).slice(2, 5);
  await db.set('support_tickets/' + id + '/messages/' + key, { from: admin ? 'admin' : 'user', text, at: now() });
  await db.update('support_tickets/' + id, { updatedAt: now(), status: admin ? 'answered' : 'open' });
  if (admin) {
    await db.push('notices/' + t.uid, {
      title: '🎫 টিকেটে উত্তর এসেছে', message: t.subject,
      at: now(), read: false, link: 'ticket', type: 'admin', level: 'success',
    }).catch(() => {});
    L.tgApi('sendMessage', { chat_id: String(t.telegramId || ''), parse_mode: 'HTML',
      text: '🎫 <b>সাপোর্ট উত্তর</b>\n\n' + text }).catch(() => {});
  }
  return { saved: true, by: admin ? 'admin' : 'user' };
}
async function adminTickets() {
  const all = listOf(await db.get('support_tickets').catch(() => null))
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 60)
    .map(t => ({ id: t.id || t._key, uid: t.uid, name: t.name, subject: t.subject, status: t.status, at: t.updatedAt }));
  return { tickets: all };
}

/* ───────── ৪) সেলার আর্নিং রিলিজ ───────── */
async function adminSellerEarnings() {
  const users = listOf(await db.get('users').catch(() => null));
  const out = [];
  for (const u of users.slice(0, 200)) {
    const logs = listOf(await db.get('users/' + u._key + '/seller_logs').catch(() => null));
    const pending = logs.filter(l => l.status === 'pending');
    if (!pending.length) continue;
    out.push({
      uid: u._key, name: u.firstName || u.username || u._key,
      pendingCount: pending.length, pendingAmount: money(pending.reduce((a, l) => a + num(l.amount), 0)),
    });
  }
  return { sellers: out.sort((a, b) => b.pendingAmount - a.pendingAmount) };
}
async function adminReleaseEarnings(uid, body) {
  const target = clean(body.uid, 100);
  if (!target) return { error: 'uid দিন' };
  const logs = listOf(await db.get('users/' + target + '/seller_logs').catch(() => null));
  const pending = logs.filter(l => l.status === 'pending');
  if (!pending.length) return { error: 'রিলিজ করার মতো আয় নেই' };
  const total = money(pending.reduce((a, l) => a + num(l.amount), 0));
  const u = await getUser(target);
  const newBal = money(num(u.walletBalance) + total);
  const patch = {}; pending.forEach(l => { patch[l._key + '/status'] = 'approved'; });
  await db.update('users/' + target + '/seller_logs', patch);
  await db.update('users/' + target, { walletBalance: newBal, totalEarned: money(num(u.totalEarned) + total) });
  await db.push('users/' + target + '/wallet_ledger', { type: 'seller_release', amount: total, at: now(), note: 'সেলার আয় রিলিজ' }).catch(() => {});
  await db.push('notices/' + target, {
    title: '💸 সেলার আয় যোগ হয়েছে', message: money(total) + ' ওয়ালেটে',
    at: now(), read: false, link: 'seller-sales', type: 'earn', level: 'success',
  }).catch(() => {});
  L.tgApi('sendMessage', { chat_id: String(u.telegramId || ''), parse_mode: 'HTML',
    text: '💸 <b>সেলার আয় রিলিজ</b>\n\n' + money(total) + ' আপনার ওয়ালেটে যোগ হয়েছে।' }).catch(() => {});
  await audit(uid, 'releaseEarnings', { target, total });
  return { released: total, balance: newBal, count: pending.length };
}

/* ───────── ৫) কার্ট + রিমাইন্ডার ───────── */
async function cartGet(uid) {
  const c = await db.get('carts/' + uid).catch(() => null) || {};
  const products = listOf(await db.get('products').catch(() => null));
  const items = listOf(c.items || {}).map(it => {
    const p = products.find(x => String(x._key) === String(it.productId)) || {};
    return { productId: it.productId, qty: parseInt(it.qty || 1, 10), title: p.title || 'প্রোডাক্ট', price: priceOf(p), thumb: p.thumbnail || p.thumb || '' };
  }).filter(x => x.productId);
  return { items, total: money(items.reduce((a, x) => a + x.price * x.qty, 0)), updatedAt: c.updatedAt || 0 };
}
async function cartSet(uid, body) {
  const pid = clean(body.productId, 80);
  if (!pid) return { error: 'প্রোডাক্ট আইডি নেই' };
  const c = await db.get('carts/' + uid).catch(() => null) || {};
  const items = listOf(c.items || {}).slice();
  const i = items.findIndex(x => String(x.productId) === String(pid));
  if (body.remove === true) { if (i !== -1) items.splice(i, 1); }
  else if (i === -1) items.push({ productId: pid, qty: 1 });
  else items[i].qty = Math.max(1, parseInt(items[i].qty || 1, 10) + (parseInt(body.qty || 1, 10) || 1));
  const obj = {};
  items.forEach((x, n) => { obj['i' + n] = x; });
  await db.set('carts/' + uid, { items: obj, updatedAt: now(), remindedAt: c.remindedAt || 0 });
  return await cartGet(uid);
}
async function cartReminderTick() {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'cartReminder')) return { skipped: 'cartReminder বন্ধ' };
  const carts = listOf(await db.get('carts').catch(() => null));
  let sent = 0;
  for (const c of carts.slice(0, 100)) {
    const uid = c._key;
    const items = listOf(c.items || {});
    if (!items.length) continue;
    if (now() - num(c.updatedAt) < 2 * 3600000) continue;
    if (num(c.remindedAt) && now() - num(c.remindedAt) < 24 * 3600000) continue;
    const u = await getUser(uid);
    if (!u.telegramId) continue;
    const products = listOf(await db.get('products').catch(() => null));
    const first = products.find(p => String(p._key) === String(items[0].productId)) || {};
    await db.set('carts/' + uid + '/remindedAt', now()).catch(() => {});
    await db.push('notices/' + uid, {
      title: '🛒 কার্টে প্রোডাক্ট আছে', message: (first.title || '') + ' — এখনই কিনুন',
      at: now(), read: false, link: '', type: 'order', level: 'info',
    }).catch(() => {});
    L.tgApi('sendMessage', { chat_id: String(u.telegramId), parse_mode: 'HTML',
      text: '🛒 <b>আপনার কার্টে প্রোডাক্ট অপেক্ষা করছে</b>\n\n' + (first.title || '') +
        '\n\nশেষ না করেই বেরিয়ে গেছেন — এখনই অর্ডার করুন।' }).catch(() => {});
    sent++;
  }
  return { sent, checked: carts.length };
}

/* ───────── ৬) ডিপোজিট বোনাস (approve-এ হুক) ───────── */
async function depositBonusCalc(amount) {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'depositBonus')) return { bonus: 0, pct: 0 };
  const d = cfg.depositBonus || {};
  const min = num(d.min || 500), pct = num(d.percent || 0), cap = num(d.max || 0);
  if (!pct || amount < min) return { bonus: 0, pct: 0 };
  let bonus = money(amount * pct / 100);
  if (cap && bonus > cap) bonus = cap;
  return { bonus, pct };
}

/* ───────── ৭) লাইভ ফিড ───────── */
async function pushLiveFeed(kind, text, extra) {
  try {
    await db.push('feed', Object.assign({ kind: kind || 'buy', text: String(text || '').slice(0, 140), at: now() }, extra || {}));
    const all = await db.get('feed').catch(() => null) || {};
    const keys = Object.keys(all);
    if (keys.length > 80) {
      const patch = {}; keys.sort().slice(0, keys.length - 50).forEach(k => { patch[k] = null; });
      await db.update('feed', patch).catch(() => {});
    }
  } catch (e) {}
}

/* ───────── ৮) ডেলিভারি লিংক রিসেন্ড ───────── */
async function resendLink(uid, body) {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'resendLink')) return { error: 'এই ফিচার বন্ধ আছে' };
  const id = clean(body.orderId, 80);
  const o = await db.get('orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  if (String(o.userId) !== String(uid)) return { error: 'এটা আপনার অর্ডার নয়' };
  if (o.status !== 'completed') return { error: 'অর্ডার এখনো সম্পন্ন হয়নি' };
  const link = o.deliveredData || (o.productId ? String(((await db.get('products/' + o.productId).catch(() => null)) || {}).deliveryLink || '') : '');
  if (!link) return { error: 'এই অর্ডারে কোনো ডেলিভারি লিংক নেই' };
  const u = await getUser(uid);
  const r = await L.tgApi('sendMessage', {
    chat_id: String(u.telegramId || ''), parse_mode: 'HTML',
    text: '🔗 <b>ডেলিভারি লিংক আবার পাঠানো হলো</b>\n\n' + (o.productTitle || '') + '\n\n<a href="' + link + '">এখানে ক্লিক করুন</a>',
  });
  await db.set('users/' + uid + '/purchased_links/' + id, { link, productTitle: o.productTitle || '', expiryTime: now() + 30 * 86400000 }).catch(() => {});
  return { sent: !!(r && r.ok), link };
}

/* ───────── ১০) শিডিউলড ব্রডকাস্ট ───────── */
async function scheduleBroadcast(uid, body) {
  if (body.delete) { await db.set('broadcast_queue/' + clean(body.delete, 60), null); return { deleted: body.delete }; }
  const at = num(body.sendAt);
  if (!at) return { error: 'সময় দিন' };
  const text = clean(body.text, 3000);
  if (!text) return { error: 'বার্তা লিখুন' };
  const id = await db.push('broadcast_queue', {
    text, photo: clean(body.photo, 800), target: body.target === 'chat' ? 'chat' : 'channel',
    sendAt: at, createdBy: uid, createdAt: now(), sent: false,
  });
  await audit(uid, 'scheduleBroadcast', { id, at });
  return { queued: id, sendAt: at };
}
async function listBroadcastQueue() {
  const all = listOf(await db.get('broadcast_queue').catch(() => null))
    .sort((a, b) => (a.sendAt || 0) - (b.sendAt || 0)).slice(0, 50)
    .map(q => ({ id: q._key, text: String(q.text || '').slice(0, 90), sendAt: q.sendAt, sent: !!q.sent, target: q.target }));
  return { queue: all };
}
async function runBroadcastQueue() {
  const cfg = await cfgGet();
  const items = listOf(await db.get('broadcast_queue').catch(() => null)).filter(q => !q.sent && num(q.sendAt) <= now());
  const ran = [];
  for (const q of items.slice(0, 5)) {
    const chatId = q.target === 'chat' ? (cfg.notifyChatId || '') : (cfg.channel || '');
    if (!chatId) { ran.push({ id: q._key, error: 'চ্যাট সেট নেই' }); continue; }
    const payload = { chat_id: chatId, parse_mode: 'HTML' };
    const r = q.photo
      ? await L.tgApi('sendPhoto', Object.assign({ photo: q.photo, caption: q.text }, payload))
      : await L.tgApi('sendMessage', Object.assign({ text: q.text }, payload));
    await db.update('broadcast_queue/' + q._key, { sent: true, sentAt: now(), ok: !!(r && r.ok) });
    ran.push({ id: q._key, ok: !!(r && r.ok) });
  }
  return { ran };
}

/* ───────── ১১) সেগমেন্ট অডিয়েন্স ───────── */
const SEGMENTS = {
  all: 'সব ইউজার', new: 'নতুন (৭ দিনের কম)', active: 'সক্রিয় (৭ দিনে অর্ডার)',
  big: 'বেশি খরচকারী (৳১০০০+)', referrers: 'রেফারার (১+ রেফার)', dormant: 'ঘুমন্ত (৩০ দিন+ নিষ্ক্রিয়)',
};
async function segmentUids(segment) {
  const users = listOf(await db.get('users').catch(() => null));
  const orders = listOf(await db.get('orders').catch(() => null));
  const d7 = 7 * 86400000, d30 = 30 * 86400000;
  const spent = {};
  orders.filter(o => o.status === 'completed').forEach(o => {
    spent[o.userId] = num(spent[o.userId]) + num(o.exactPriceNum);
  });
  const lastOrder = {};
  orders.forEach(o => { const k = o.userId; if (!lastOrder[k] || num(o.timestamp) > num(lastOrder[k])) lastOrder[k] = num(o.timestamp); });
  return users.filter(u => {
    const uid = u._key;
    if (segment === 'all') return true;
    if (segment === 'new') return now() - num(u.joinDate) < d7;
    if (segment === 'active') return lastOrder[uid] && now() - lastOrder[uid] < d7;
    if (segment === 'big') return num(spent[uid]) >= 1000;
    if (segment === 'referrers') return num(u.totalRefers) >= 1;
    if (segment === 'dormant') return (!lastOrder[uid] || now() - lastOrder[uid] > d30) && now() - num(u.joinDate) > d30;
    return true;
  }).map(u => u._key);
}
async function segmentInfo() {
  const out = [];
  for (const k of Object.keys(SEGMENTS)) out.push({ key: k, label: SEGMENTS[k], count: (await segmentUids(k)).length });
  return { segments: out };
}

/* ───────── ১২) A/B ব্রডকাস্ট ───────── */
async function startAbTest(uid, body) {
  const a = clean(body.textA, 3000), b = clean(body.textB, 3000), segment = clean(body.segment, 30) || 'all';
  if (!a || !b) return { error: 'দুটো ভ্যারিয়েন্টই লিখুন' };
  const uids = await segmentUids(segment);
  if (!uids.length) return { error: 'এই সেগমেন্টে কেউ নেই' };
  const half = Math.ceil(uids.length / 2);
  const groupA = uids.slice(0, half), groupB = uids.slice(half);
  const id = await db.push('broadcast_ab', {
    textA: a, textB: b, segment, createdAt: now(), createdBy: uid,
    auto: true, groupA: groupA.length, groupB: groupB.length,
    results: { A: { sent: 0, clicked: 0 }, B: { sent: 0, clicked: 0 } },
  });
  /* ইন-অ্যাপ নোটিশ হিসেবে দুটি ভ্যারিয়েন্টে ভাগ করা */
  const title = '📢 বিশেষ অফার';
  for (const g of [{ list: groupA, variant: 'A', text: a }, { list: groupB, variant: 'B', text: b }]) {
    for (const u of g.list.slice(0, 500)) {
      await db.push('notices/' + u, { title, message: g.text, at: now(), read: false, link: '', type: 'admin', level: 'info', ab: id, variant: g.variant }).catch(() => {});
    }
    await db.update('broadcast_ab/' + id + '/results/' + g.variant, { sent: g.list.length });
  }
  return { abId: id, groupA: groupA.length, groupB: groupB.length };
}
async function abClick(uid, body) {
  const abId = clean(body.abId, 60), variant = clean(body.variant, 1);
  if (!abId || !variant) return { ok: false };
  const cur = await db.get('broadcast_ab/' + abId + '/results/' + variant + '/clicked').catch(() => 0);
  await db.set('broadcast_ab/' + abId + '/results/' + variant + '/clicked', num(cur) + 1).catch(() => {});
  return { ok: true };
}
async function abStats() {
  const all = listOf(await db.get('broadcast_ab').catch(() => null))
    .sort((a, b) => num(b.createdAt) - num(a.createdAt)).slice(0, 10)
    .map(x => ({
      id: x._key, segment: x.segment, at: x.createdAt,
      a: x.results && x.results.A ? x.results.A : { sent: 0, clicked: 0 },
      b: x.results && x.results.B ? x.results.B : { sent: 0, clicked: 0 },
      winner: (function () {
        const A = x.results && x.results.A ? num(x.results.A.clicked) : 0;
        const B = x.results && x.results.B ? num(x.results.B.clicked) : 0;
        return A === B ? 'tie' : (A > B ? 'A' : 'B');
      })(),
    }));
  return { tests: all };
}

/* ───────── ১৩) চ্যানেল মেম্বারশিপ গেট ───────── */
async function membershipStatus(uid) {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'membershipGate')) return { required: false, joined: true };
  const channel = String(cfg.channel || '').replace(/^@/, '');
  if (!channel) return { required: false, joined: true };
  const u = await getUser(uid);
  const tgId = String(u.telegramId || '');
  if (!tgId) return { required: false, joined: true };
  const r = await L.tgApi('getChatMember', { chat_id: '@' + channel, user_id: tgId });
  const st = r && r.ok && r.result ? String(r.result.status || '') : '';
  const joined = ['creator', 'administrator', 'member', 'restricted'].indexOf(st) !== -1;
  return { required: true, joined, channel: '@' + channel, status: st || 'unknown', joinUrl: 'https://t.me/' + channel };
}
async function adminAttendance(uid, body) {
  await db.set('config/membershipGraceUntil', num(body && body.graceUntil) || 0);
  return { saved: true };
}

/* ───────── ১৪) ইনলাইন সার্চ (বট → /api/tg hook) ───────── */
async function inlineSearch(q) {
  const query = String(q || '').trim().toLowerCase();
  const products = listOf(await db.get('products').catch(() => null))
    .filter(p => p.status !== 'hidden' && p.status !== 'draft');
  const list = query ? products.filter(p => String(p.title || '').toLowerCase().indexOf(query) !== -1) : products;
  return list.slice(0, 20).map(p => ({
    id: p._key, title: p.title || '', desc: String(p.description || '').replace(/<[^>]+>/g, '').slice(0, 120),
    thumb: p.thumbnail || p.thumb || '', price: priceOf(p),
  }));
}

/* ───────── ১৫) ডেইলি রিপোর্ট ───────── */
async function dailyReport() {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'dailyReport')) return { skipped: 'dailyReport বন্ধ' };
  const dayAgo = now() - 86400000;
  const orders = listOf(await db.get('orders').catch(() => null));
  const today = orders.filter(o => num(o.timestamp) >= dayAgo);
  const completed = today.filter(o => o.status === 'completed');
  const revenue = completed.reduce((a, o) => a + num(o.exactPriceNum), 0);
  const users = listOf(await db.get('users').catch(() => null));
  const newUsers = users.filter(u => num(u.joinDate) >= dayAgo).length;
  const deposits = listOf(await db.get('deposits').catch(() => null)).filter(d => num(d.at) >= dayAgo);
  const cur = cfg.currencySymbol || '৳';
  const text = '📊 <b>দৈনিক রিপোর্ট — ADBOX Tele SHOP</b>\n\n'
    + '🛒 নতুন অর্ডার: <b>' + today.length + '</b> (সম্পন্ন ' + completed.length + ')\n'
    + '💰 আয়: <b>' + cur + money(revenue) + '</b>\n'
    + '👤 নতুন ইউজার: <b>' + newUsers + '</b>\n'
    + '💳 ডিপোজিট রিকোয়েস্ট: <b>' + deposits.length + '</b>\n'
    + '⏳ অপেক্ষমাণ অর্ডার: <b>' + orders.filter(o => o.status === 'pending').length + '</b>';
  const target = cfg.notifyChatId || '';
  if (target) await L.tgApi('sendMessage', { chat_id: target, parse_mode: 'HTML', text }).catch(() => {});
  await db.set('config/lastDailyReportAt', now()).catch(() => {});
  return { sent: !!target, orders: today.length, revenue, newUsers };
}

/* ───────── ১৬) সেলার পেআউট রিকোয়েস্ট ───────── */
async function sellerPayoutRequest(uid, body) {
  const cfg = await cfgGet();
  if (!featOn(cfg.features, 'sellerPayout')) return { error: 'এই ফিচার বন্ধ' };
  const amount = money(body.amount), method = clean(body.method, 40) || 'bKash', account = clean(body.account, 120);
  if (!amount || amount <= 0) return { error: 'পরিমাণ দিন' };
  if (!account) return { error: 'অ্যাকাউন্ট নম্বর দিন' };
  const logs = listOf(await db.get('users/' + uid + '/seller_logs').catch(() => null));
  const approved = logs.filter(l => l.status === 'approved').reduce((a, l) => a + num(l.amount), 0);
  const requested = listOf(await db.get('seller_payout_requests').catch(() => null))
    .filter(r => String(r.uid) === String(uid) && r.status !== 'rejected')
    .reduce((a, r) => a + num(r.amount), 0);
  const available = money(approved - requested);
  if (amount > available) return { error: 'উপলব্ধ সেলার আয় ' + available + ' মাত্র' };
  const id = await db.push('seller_payout_requests', { uid, amount, method, account, status: 'pending', at: now() });
  await db.push('notices/' + uid, { title: '💸 পেআউট অনুরোধ', message: money(amount) + ' — যাচাই হচ্ছে', at: now(), read: false, link: 'seller-sales', type: 'earn', level: 'info' }).catch(() => {});
  return { requestId: id, available: money(available - amount) };
}
async function adminPayouts() {
  const all = listOf(await db.get('seller_payout_requests').catch(() => null))
    .sort((a, b) => num(b.at) - num(a.at)).slice(0, 60)
    .map(r => ({ id: r._key, uid: r.uid, amount: num(r.amount), method: r.method, account: r.account, status: r.status, at: r.at }));
  return { payouts: all };
}
async function adminSetPayout(uid, body) {
  const id = clean(body.id, 60), st = clean(body.status, 20);
  if (['approved', 'rejected'].indexOf(st) === -1) return { error: 'ভুল স্ট্যাটাস' };
  const r = await db.get('seller_payout_requests/' + id).catch(() => null);
  if (!r) return { error: 'পাওয়া যায়নি' };
  if (r.status !== 'pending') return { error: 'আগেই প্রসেস হয়েছে' };
  await db.update('seller_payout_requests/' + id, { status: st, at2: now(), note: clean(body.note, 200) });
  await db.push('notices/' + r.uid, {
    title: st === 'approved' ? '✅ পেআউট অনুমোদিত' : '❌ পেআউট বাতিল',
    message: num(r.amount) + ' — ' + (r.method || ''), at: now(), read: false,
    link: 'seller-sales', type: 'earn', level: st === 'approved' ? 'success' : 'error',
  }).catch(() => {});
  await audit(uid, 'setPayout', { id, st });
  return { updated: true, status: st };
}

/* ───────── ১৭) RBAC — একাধিক অ্যাডমিন রোল ───────── */
const ROLE_PERMS = {
  full: ['*'],
  orders: ['adminOrders', 'adminSetOrder', 'adminOverview'],
  wallet: ['adminDeposits', 'adminSetDeposit', 'adminWithdrawals', 'adminSetWithdraw', 'adminUsers', 'adminSetUser', 'adminPayouts', 'adminSetPayout'],
  catalog: ['saveProduct', 'deleteProduct', 'adminSubmissions', 'adminReviewSubmission', 'adminMethods'],
  marketing: ['adminBroadcast', 'adminNotice', 'scheduleBroadcast', 'abStats', 'startAbTest', 'segmentInfo'],
  support: ['adminTickets', 'addTicketMessage'],
};
async function adminRolesList() {
  const owners = listOf(await db.get('admins').catch(() => null))
    .map(a => ({ uid: a._key, role: typeof a === 'object' ? (a.role || 'full') : 'full' }));
  return { roles: Object.keys(ROLE_PERMS), owners, perms: ROLE_PERMS };
}
async function adminSetRole(uid, body) {
  const target = clean(body.uid, 100), role = clean(body.role, 20) || 'full';
  if (!target) return { error: 'uid দিন' };
  if (!ROLE_PERMS[role]) return { error: 'ভুল রোল' };
  if ((await L.adminRole(uid)) !== 'full') return { error: 'শুধু ফুল অ্যাডমিন রোল দিতে পারেন' };
  if (String(target) === String(uid)) return { error: 'নিজের রোল বদলানো যাবে না' };
  const exists = await db.get('users/' + target).catch(() => null);
  if (!exists) return { error: 'এই uid-এর কোনো ইউজার নেই' };
  /* ⚠️ শুধু verified নোড — ব্রাউজার থেকে সরাসরি লেখা যায় না (rules-এ .write false) */
  await db.set('auth/users/' + target + '/customClaims', { admin: true, role, at: now(), by: uid });
  await db.set('config/adminRoles/' + target, { role, at: now(), by: uid });
  await audit(uid, 'setRole', { target, role });
  return { saved: true, uid: target, role };
}

/* ═══ অ্যাডমিন তালিকা — শুধু verified সূত্র (.env / Admin SDK নোড) ═══ */
async function adminAdminList(actorUid) {
  const panel = listOf(await db.get('config/adminRoles').catch(() => null))
    .map(r => ({ uid: r._key, role: (r && r.role) || 'full', source: 'panel' }));
  const envUids = String(process.env.ADMIN_UIDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const envTg = String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const envUsers = listOf(await db.get('users').catch(() => null))
    .filter(u => envTg.indexOf(String(u.telegramId || '').replace(/^tg/, '')) !== -1)
    .map(u => ({ uid: u._key, role: 'full', source: 'env-tg', fixed: true }));
  const merged = {};
  envUids.forEach(u => { merged[u] = { uid: u, role: 'full', source: 'env', fixed: true }; });
  envUsers.forEach(u => { if (!merged[u.uid]) merged[u.uid] = u; });
  panel.forEach(r => { merged[r.uid] = Object.assign({}, merged[r.uid] || {}, r); });
  return {
    admins: Object.values(merged), roles: Object.keys(ROLE_PERMS), perms: ROLE_PERMS,
    me: { uid: actorUid, role: await L.adminRole(actorUid) },
  };
}

/* ═══ নিজের রোল/অনুমতি (ক্লায়েন্ট মেনু দেখানোর জন্য) ═══ */
async function myAdminInfo(uid) {
  const id = await L.adminIdentity(uid);
  if (!id || !id.isAdmin) {
    return {
      isAdmin: false, role: null, perms: [],
      debug: {
        uid: String(uid),
        userTelegramId: String((await db.get('users/' + uid + '/telegramId').catch(() => '')) || ''),
        envAdminTgCount: String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean).length,
      },
    };
  }
  return { isAdmin: true, role: id.role, perms: L.permsOf(id.role), source: id.source, verified: true };
}

/* ───────── ২২) 🔗 অন্য সাইট থেকে পোস্ট ইমপোর্ট (ড্রাফট + ডুপ্লিকেট ডিটেকশন) ─────────
   ধাপ ১: URL দিলে পেজের title / description / image পড়ে ড্রাফট তৈরি হয় (publish নয়)
   ধাপ ২: অ্যাডমিন দাম/ক্যাটাগরি/ডেলিভারি লিংক দিয়ে "পাবলিশ" করলে তবেই সাইটে যায়
   ডুপ্লিকেট: একই URL বা একই নাম থাকলে সতর্ক করে — ইমপোর্ট হয় না */
function stripTags(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"').replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ').trim();
}
function pickMeta(html, prop) {
  const re = new RegExp('<meta[^>]+(?:property|name)=["\']' + prop + '["\'][^>]*content=["\']([^"\']+)["\']', 'i');
  const re2 = new RegExp('<meta[^>]+content=["\']([^"\']+)["\'][^>]*(?:property|name)=["\']' + prop + '["\']', 'i');
  const m = html.match(re) || html.match(re2);
  return m ? m[1] : '';
}
function normKey(t) { return String(t || '').toLowerCase().replace(/[^a-z0-9\u0980-\u09FF]+/g, ' ').trim(); }

async function importPreview(actorUid, body) {
  if (!(await L.canDo(actorUid, 'saveProduct'))) return { error: 'পোস্ট যোগ করার অনুমতি নেই' };
  const raw = String(body.url || '').trim();
  if (!/^https?:\/\//i.test(raw)) return { error: 'সঠিক URL দিন (https:// দিয়ে শুরু)' };
  let html = '';
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 9000);
    const r = await fetch(raw, { headers: { 'User-Agent': 'AdBoxImporter/1.0', 'Accept': 'text/html' }, signal: ctrl.signal });
    clearTimeout(t);
    html = await r.text();
  } catch (e) {
    return { error: 'সাইটটি পড়া যায়নি (সময় শেষ / ব্লক করেছে)। ম্যানুয়ালি তথ্য দিন।' };
  }
  if (html.length > 900000) html = html.slice(0, 900000);
  const title = pickMeta(html, 'og:title') || pickMeta(html, 'twitter:title') || stripTags((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '').slice(0, 120);
  let desc = pickMeta(html, 'og:description') || pickMeta(html, 'description') || '';
  if (!desc) {
    const bodyTxt = stripTags((html.match(/<body[\s\S]*<\/body>/i) || [html])[0]);
    desc = bodyTxt.slice(0, 1200);
  }
  let img = pickMeta(html, 'og:image') || pickMeta(html, 'twitter:image') || '';
  if (!img) {
    const m = html.match(/<img[^>]+src=["']([^"']+\.(?:png|jpe?g|webp|gif))["']/i);
    if (m) img = m[1];
  }
  if (img && img.indexOf('//') === 0) img = 'https:' + img;
  else if (img && img.indexOf('/') === 0) { try { img = new URL(img, raw).href; } catch (e) {} }
  /* দামের আভাস (৳ / $ / Tk) */
  const priceGuess = (stripTags(html).match(/(?:৳|Tk\.?|BDT|\$)\s?([0-9][0-9,]{1,7})/i) || [])[1] || '';

  /* ডুপ্লিকেট চেক */
  const products = listOf(await db.get('products').catch(() => null));
  const nk = normKey(title);
  const dupUrl = products.find(p => String(p.sourceUrl || '') === raw);
  const dupName = products.find(p => normKey(p.title) === nk && nk.length > 3);
  const similar = products.filter(p => {
    const a = normKey(p.title);
    if (!a || !nk) return false;
    const A = new Set(a.split(' ')); const B = nk.split(' ');
    const hit = B.filter(w => A.has(w)).length;
    return hit / Math.max(1, B.length) >= 0.7;
  }).slice(0, 4).map(p => ({ id: p._key, title: p.title, price: priceOf(p), status: p.status }));

  return {
    preview: {
      title: clean(title, 120), description: clean(desc, 2000), image: clean(img, 500),
      priceGuess: priceGuess ? num(String(priceGuess).replace(/,/g, '')) : 0,
      sourceUrl: raw, sourceHost: (() => { try { return new URL(raw).host; } catch (e) { return ''; } })(),
    },
    duplicate: dupUrl ? { type: 'url', id: dupUrl._key, title: dupUrl.title } : (dupName ? { type: 'name', id: dupName._key, title: dupName.title } : null),
    similar,
    alreadyImported: products.filter(p => p.sourceHost).length,
  };
}

/* ইমপোর্ট → ড্রাফট হিসেবে জমা (স্টোরে যায় না) */
async function importDraft(actorUid, body) {
  if (!(await L.canDo(actorUid, 'saveProduct'))) return { error: 'অনুমতি নেই' };
  const src = clean(body.sourceUrl, 500);
  const title = clean(body.title, 120);
  if (!title) return { error: 'নাম নেই' };
  const products = listOf(await db.get('products').catch(() => null));
  if (src && products.some(p => String(p.sourceUrl || '') === src) && !body.force) {
    return { error: 'এই URL আগেই ইমপোর্ট হয়েছে — ডুপ্লিকেট হবে', duplicate: true };
  }
  const rec = {
    title,
    description: safeHtml(clean(body.description, 3000)),
    regularPrice: money(body.regularPrice || 0),
    discountPrice: money(body.discountPrice || 0),
    thumbnail: clean(body.image, 500),
    category: clean(body.category, 60) || 'all',
    stock: parseInt(body.stock || 0, 10),
    deliveryLink: clean(body.deliveryLink, 800),        /* খালি রাখা যায় → manual ডেলিভারি */
    demoLink: clean(body.demoLink, 300),
    deliveryType: body.deliveryLink ? 'auto' : 'manual',
    manualDelivery: !body.deliveryLink,
    /* 🆕 ইমপোর্টেও ধরন বসানো যায় (না দিলে other) */
    serviceType: svcType(body.serviceType),
    planLabel: clean(body.planLabel, 40),
    warrantyLabel: clean(body.warrantyLabel, 40),
    stockTracked: body.stockTracked === true,
    sourceUrl: src, sourceHost: clean(body.sourceHost, 120),
    imported: true, importedBy: actorUid, importedAt: now(),
    status: 'draft',        /* ⛔ কখনো সরাসরি পাবলিশ হয় না */
    updatedAt: now(), createdAt: now(), soldCount: 0, sellerId: actorUid,
  };
  const id = await db.push('products', rec);
  await audit(actorUid, 'importDraft', { id, src });
  return { id, draft: true, status: 'draft' };
}


/* ═════════ ২২) 🔗 একাধিক সোর্স সাইট — অটো সংগ্রহ (অ্যাডমিনের জন্য) ═════════
   ধারণা: অ্যাডমিন কয়েকটি সাইট সেভ করে রাখে (সোর্স লিস্ট + পেজ লিংকের প্যাটার্ন)।
   ক্রন/এক চাপে বট ওই সাইটগুলো ঘুরে নতুন পোস্ট খুঁজে "হোল্ড/ড্রাফট" হিসেবে জমা করে,
   ছবি নিজের স্টোরেজে (Firebase Storage) তুলে রাখে, আর আগে থাকলে সেখানেই ডুপ্লিকেট দেখায়।
   ⛔ কখনো সরাসরি পাবলিশ হয় না। */

/* HTML → পোস্ট-লিংক বের করা (pattern দিলে সেটাই, নাহলে পেজের <a href>) */
function linksFromHtml(html, base, pattern, limit) {
  const out = [];
  const seen = new Set();
  const abs = (h) => {
    try { return new URL(h, base).href.split('#')[0]; } catch (e) { return ''; }
  };
  const push = (h) => {
    const u = abs(h);
    if (!u || !/^https?:/i.test(u)) return;
    if (seen.has(u)) return;
    seen.add(u); out.push(u);
  };
  if (pattern) {
    let re;
    try { re = new RegExp(pattern, 'gi'); } catch (e) { return []; }
    let m, guard = 0;
    while ((m = re.exec(html)) && guard++ < 400) {
      /* পুরো match-ই লিংক হলে সেটাই, নাহলে ১ম গ্রুপ */
      const cand = /^https?:\/\//i.test(m[0]) ? m[0] : (m[1] || '');
      if (cand) push(cand);
    }
  } else {
    const re = /<a[^>]+href=["']([^"']+)["']/gi;
    let m, guard = 0;
    while ((m = re.exec(html)) && guard++ < 600) push(m[1]);
  }
  return out.slice(0, limit || 20);
}

/* ছবি নিজের Firebase Storage-এ তোলা (base64 JSON আপলোড — আলাদা লাইব্রেরি লাগে না) */
async function uploadToStorage(base64, contentType, path) {
  const bucket = process.env.FB_STORAGE_BUCKET ||
    ((process.env.FIREBASE_PROJECT_ID || (JSON.parse(process.env.FB_SA_JSON || '{}').project_id || '')) + '.appspot.com');
  if (!bucket) return { error: 'FB_STORAGE_BUCKET সেট নেই' };
  const tok = await L.googleAccessToken();
  if (!tok) return { error: 'স্টোরেজ টোকেন পাওয়া যায়নি (FB_SA_JSON দেখুন)' };
  const url = 'https://firebasestorage.googleapis.com/v0/b/' + bucket + '/o?uploadType=media&name=' +
    encodeURIComponent(path) + '&access_token=' + encodeURIComponent(tok);
  const buf = Buffer.from(String(base64).split(',').pop(), 'base64');
  if (buf.length > 5 * 1024 * 1024) return { error: 'ছবি ৫ মেগাবাইটের বেশি' };
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': contentType || 'image/jpeg' }, body: buf }).catch(() => null);
  if (!r || !r.ok) {
    const d = await (r ? r.json().catch(() => ({})) : {});
    return { error: 'আপলোড ব্যর্থ: ' + ((d && d.error && d.error.message) || (r ? r.status : 'নেটওয়ার্ক')) };
  }
  const j = await r.json().catch(() => ({}));
  const dtoken = (j && (j.downloadTokens || j.downloadToken)) || '';
  return { url: 'https://firebasestorage.googleapis.com/v0/b/' + bucket + '/o/' + encodeURIComponent(path) +
    '?alt=media&token=' + dtoken, path };
}

/* 🖼 যেকোনো ছবির URL → নিজের স্টোরেজে (ব্যর্থ হলে null) */
async function fetchAndStoreImage(imgUrl, folder) {
  if (!imgUrl) return null;
  try {
    const r = await fetch(imgUrl, { headers: { 'User-Agent': 'AdBoxCollector/1.0' } }).catch(() => null);
    if (!r || !r.ok) return null;
    const ab = await r.arrayBuffer();
    if (!ab.byteLength || ab.byteLength > 5 * 1024 * 1024) return null;
    const ct = (r.headers && r.headers.get && r.headers.get('content-type')) || 'image/jpeg';
    if (String(ct).indexOf('image') === -1) return null;
    const ext = ct.indexOf('png') !== -1 ? 'png' : ct.indexOf('webp') !== -1 ? 'webp' : 'jpg';
    const up = await uploadToStorage(Buffer.from(ab).toString('base64'), ct,
      (folder || 'imported') + '/' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + ext);
    return (up && up.url) ? up : null;
  } catch (e) { return null; }
}

/* পোস্ট ফেচ + মেটা পড়া (ইমপোর্টারের মতোই, তবে ছবি নিজের স্টোরেজে) */
async function fetchPostPreview(url, opts) {
  opts = opts || {};
  let html = '';
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 9000);
    const r = await fetch(url, { headers: { 'User-Agent': 'AdBoxCollector/1.0', 'Accept': 'text/html' }, signal: ctrl.signal });
    clearTimeout(t);
    html = await r.text();
  } catch (e) { return { error: 'সাইট পড়া যায়নি (সময় শেষ / ব্লক)' }; }
  if (html.length > 900000) html = html.slice(0, 900000);
  const title = pickMeta(html, 'og:title') || pickMeta(html, 'twitter:title') ||
    stripTags((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '').slice(0, 120);
  let desc = pickMeta(html, 'og:description') || pickMeta(html, 'description') || '';
  if (!desc) desc = stripTags((html.match(/<body[\s\S]*<\/body>/i) || [html])[0]).slice(0, 1200);
  let img = pickMeta(html, 'og:image') || pickMeta(html, 'twitter:image') || '';
  if (!img) { const m = html.match(/<img[^>]+src=["']([^"']+\.(?:png|jpe?g|webp|gif))["']/i); if (m) img = m[1]; }
  if (img && img.indexOf('//') === 0) img = 'https:' + img;
  else if (img && img.indexOf('/') === 0) { try { img = new URL(img, url).href; } catch (e) {} }
  const priceGuess = (stripTags(html).match(/(?:৳|Tk\.?|BDT|\$)\s?([0-9][0-9,]{1,7})/i) || [])[1] || '';
  return { html, title: clean(title, 120), description: clean(desc, 2000), image: clean(img, 500),
    priceGuess: priceGuess ? num(String(priceGuess).replace(/,/g, '')) : 0 };
}

/* ডুপ্লিকেট যাচাই — URL / নাম / ৭০% শব্দ-মিল */
function dupCheck(products, url, title) {
  const nk = normKey(title);
  const byUrl = products.find(p => String(p.sourceUrl || '') === url);
  const byName = products.find(p => normKey(p.title) === nk && nk.length > 3);
  const similar = products.filter(p => {
    const a = normKey(p.title); if (!a || !nk) return false;
    const A = new Set(a.split(' ')); const B = nk.split(' ');
    return B.filter(w => A.has(w)).length / Math.max(1, B.length) >= 0.7;
  }).slice(0, 4).map(p => ({ id: p._key, title: p.title, status: p.status }));
  const dup = byUrl ? { type: 'url', id: byUrl._key, title: byUrl.title }
    : (byName ? { type: 'name', id: byName._key, title: byName.title } : null);
  return { dup, similar };
}

/* ── সোর্স সাইট লিস্ট / যোগ / মোছা / চালু-বন্ধ ── */
async function adminSources(actorUid, body) {
  const op = String(body.op || 'list');
  const all = await db.get('import_sources').catch(() => null);
  if (op === 'list') {
    const rows = listOf(all).map(x => ({
      id: x._key, host: x.host, label: x.label, listUrl: x.listUrl, pattern: x.pattern || '',
      enabled: x.enabled !== false, lastRun: x.lastRun || 0, lastFound: x.lastFound || 0,
      lastAdded: x.lastAdded || 0, lastError: x.lastError || '', total: x.total || 0,
    }));
    const drafts = listOf(await db.get('products').catch(() => null))
      .filter(p => p.status === 'draft' && p.imported).length;
    return { ok: true, sources: rows, draftCount: drafts };
  }
  if (op === 'add' || op === 'edit') {
    let listUrl = clean(body.listUrl, 400).trim();
    if (!/^https?:\/\//i.test(listUrl)) return { error: 'সোর্স URL দিন (https:// দিয়ে)' };
    let host = ''; try { host = new URL(listUrl).host; } catch (e) { return { error: 'URL ঠিক নেই' }; }
    if (body.pattern) { try { new RegExp(body.pattern); } catch (e) { return { error: 'pattern (regex) ভুল — যেমন: /product/([a-z0-9-]+)' }; } }
    const rec = { host, label: clean(body.label, 60) || host, listUrl,
      pattern: clean(body.pattern, 200), enabled: body.enabled !== false,
      addedAt: now(), updatedAt: now() };
    if (op === 'edit' && body.id) {
      await db.update('import_sources/' + body.id, rec);
      await audit(actorUid, 'sourceEdit', { id: body.id, host });
      return { ok: true, id: body.id };
    }
    /* একই host দুইবার নয় */
    const exists = listOf(all).find(x => x.host === host && x.listUrl === listUrl);
    if (exists) return { error: 'এই সাইট আগেই যোগ করা আছে', id: exists._key };
    const id = await db.push('import_sources', Object.assign(rec, { total: 0 }));
    await audit(actorUid, 'sourceAdd', { id, host });
    return { ok: true, id };
  }
  if (op === 'toggle') {
    if (!body.id) return { error: 'id দিন' };
    const cur = (all && all[body.id]) || {};
    await db.update('import_sources/' + body.id, { enabled: body.enabled !== false, updatedAt: now() });
    return { ok: true, enabled: body.enabled !== false, was: cur.enabled !== false };
  }
  if (op === 'delete') {
    if (!body.id) return { error: 'id দিন' };
    await db.set('import_sources/' + body.id, null);
    await audit(actorUid, 'sourceDelete', { id: body.id });
    return { ok: true, deleted: true };
  }
  return { error: 'অজানা op' };
}

/* ── অটো সংগ্রহ: সোর্স ঘুরে নতুন পোস্ট → ড্রাফট (ছবি নিজের স্টোরেজে) ── */
async function autoCollect(body) {
  const only = clean(body.sourceId, 40);
  const maxPer = Math.min(20, Math.max(1, parseInt(body.maxPer || 6, 10) || 6));
  const all = await db.get('import_sources').catch(() => null);
  const srcs = listOf(all).filter(x => x.enabled !== false && (!only || x._key === only));
  if (!srcs.length) return { ok: true, ran: 0, added: 0, skipped: 0, errors: [], note: 'কোনো চালু সোর্স নেই' };

  const products = listOf(await db.get('products').catch(() => null));
  const known = new Set(products.map(p => String(p.sourceUrl || '')).filter(Boolean));
  const report = [];
  let added = 0, skipped = 0;

  for (const src of srcs) {
    let listHtml = '';
    try {
      const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 9000);
      const r = await fetch(src.listUrl, { headers: { 'User-Agent': 'AdBoxCollector/1.0' }, signal: ctrl.signal });
      clearTimeout(t); listHtml = await r.text();
    } catch (e) {
      await db.update('import_sources/' + src._key, { lastRun: now(), lastError: 'লিস্ট পেজ পড়া যায়নি' }).catch(() => {});
      report.push({ id: src._key, host: src.host, error: 'লিস্ট পেজ পড়া যায়নি', added: 0 }); continue;
    }
    const links = linksFromHtml(listHtml, src.listUrl, src.pattern, maxPer * 3)
      .filter(u => u !== src.listUrl && !/\.(png|jpe?g|webp|gif|css|js|svg|ico|pdf)$/i.test(u))
      .slice(0, maxPer);
    let srcAdded = 0;
    for (const link of links) {
      if (known.has(link)) { skipped++; continue; }          /* 🔁 আগেই আছে → ডুপ্লিকেট */
      const pre = await fetchPostPreview(link);
      if (pre.error || !pre.title) { skipped++; continue; }
      const { dup } = dupCheck(products, link, pre.title);
      if (dup) { skipped++; continue; }

      /* 🖼 ছবি নিজের স্টোরেজে (না পারলে সোর্সের লিংকই থাকবে) */
      let finalImg = pre.image, own = false;
      if (pre.image) {
        const imgRes = await fetch(pre.image, { headers: { 'User-Agent': 'AdBoxCollector/1.0' } }).catch(() => null);
        if (imgRes && imgRes.ok) {
          try {
            const ab = await imgRes.arrayBuffer();
            if (ab.byteLength <= 5 * 1024 * 1024) {
              const ct = (imgRes.headers && imgRes.headers.get && imgRes.headers.get('content-type')) || 'image/jpeg';
              const ext = ct.indexOf('png') !== -1 ? 'png' : ct.indexOf('webp') !== -1 ? 'webp' : 'jpg';
              const up = await uploadToStorage(Buffer.from(ab).toString('base64'), ct,
                'imported/' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + ext);
              if (up && up.url) { finalImg = up.url; own = true; }
            }
          } catch (e) {}
        }
      }

      const rec = {
        title: pre.title, description: safeHtml(pre.description),
        regularPrice: money(pre.priceGuess || 0), discountPrice: 0,
        thumbnail: finalImg, thumb: finalImg,
        category: 'all', stock: 0, deliveryLink: '', deliveryType: 'manual', manualDelivery: true,
        sourceUrl: link, sourceHost: src.host, sourceId: src._key, sourceLabel: src.label,
        imageOwned: own, imported: true, autoCollected: true, collectedAt: now(),
        status: 'draft', soldCount: 0, createdAt: now(), updatedAt: now(),
      };
      const id = await db.push('products', rec);
      products.push(Object.assign({ _key: id }, rec));
      known.add(link);
      srcAdded++; added++;
    }
    await db.update('import_sources/' + src._key, {
      lastRun: now(), lastFound: links.length, lastAdded: srcAdded, lastError: '',
      total: num(src.total) + srcAdded,
    }).catch(() => {});
    report.push({ id: src._key, host: src.label || src.host, found: links.length, added: srcAdded });
  }
  await audit('system', 'autoCollect', { added, skipped, sources: srcs.length });
  return { ok: true, ran: srcs.length, added, skipped, report, note: added ? 'ড্রাফটে জমা হয়েছে — প্রোডাক্ট ট্যাব থেকে পাবলিশ করুন' : 'নতুন কিছু পাওয়া যায়নি' };
}

/* ── ডুপ্লিকেট-সম্ভাব্য ড্রাফট আলাদা করা ── */
async function adminDupScan() {
  const products = listOf(await db.get('products').catch(() => null));
  const drafts = products.filter(p => p.status === 'draft');
  const flagged = [];
  for (const d of drafts) {
    const { dup, similar } = dupCheck(products.filter(p => p._key !== d._key), String(d.sourceUrl || ''), d.title);
    if (dup || similar.length) flagged.push({ id: d._key, title: d.title, dup, similar, sourceHost: d.sourceHost || '' });
  }
  return { ok: true, drafts: drafts.length, flagged, count: flagged.length };
}

/* ── অ্যাডমিনের ছবি নিজের স্টোরেজে (base64) ── */
async function adminUploadImage(body) {
  const data = String(body.data || '');
  if (!/^data:image\//.test(data)) return { error: 'ছবি (data URL) দিন' };
  const ct = (data.match(/^data:(image\/[a-z+]+);/i) || [])[1] || 'image/jpeg';
  const ext = ct.indexOf('png') !== -1 ? 'png' : ct.indexOf('webp') !== -1 ? 'webp' : 'jpg';
  const r = await uploadToStorage(data, ct, 'products/' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + ext);
  if (r.error) return { error: r.error };
  return { ok: true, url: r.url, path: r.path };
}


/* ═════════ ২৩) 🛡️ ইউজার ম্যানেজমেন্ট — ব্যান/আনব্যান, সাসপেন্ড, বিস্তারিত, অ্যাকশন লগ ═════════ */

/* ব্যানের ধরন → কী কী আটকাবে */
function banLevels() {
  return {
    ban:      { label: 'সম্পূর্ণ ব্যান', order: false, deposit: false, withdraw: false, support: false, login: false },
    suspend:  { label: 'সাসপেন্ড (অর্ডার বন্ধ)', order: false, deposit: true, withdraw: false, support: true, login: true },
    readonly: { label: 'শুধু পড়তে পারবে', order: false, deposit: false, withdraw: false, support: true, login: true },
    warn:     { label: 'শুধু সতর্কবার্তা', order: true, deposit: true, withdraw: true, support: true, login: true },
  };
}
/* পুরনো status ফিল্ডের সাথে মিলিয়ে নিই */
function banState(u) {
  const st = String((u && u.status) || 'active').toLowerCase();
  const lvl = String((u && u.banLevel) || '').toLowerCase();
  const active = (u && u.banned === true) || st === 'banned' || st === 'blocked' || st === 'suspended';
  const level = lvl && banLevels()[lvl] ? lvl : (st === 'suspended' ? 'suspend' : 'ban');
  return {
    banned: !!active, level: active ? level : null,
    label: active ? banLevels()[level].label : 'সক্রিয়',
    reason: (u && u.banReason) || '', at: num(u && u.bannedAt), by: (u && u.bannedBy) || '',
    until: num(u && u.banUntil),
    caps: active ? banLevels()[level] : { order: true, deposit: true, withdraw: true, support: true, login: true },
  };
}
/* গার্ড: এই কাজটা ইউজার করতে পারবে কি না */
async function assertAllowed(uid, cap) {
  const u = await db.get('users/' + uid).catch(() => null);
  if (!u) return true;
  const b = banState(u);
  if (!b.banned) return true;
  if (b.until && b.until > 0 && b.until < now()) return true;      /* সময় শেষ → নিজেই খুলে গেছে */
  if (b.caps[cap]) return true;
  const msg = cap === 'order' ? 'আপনার অ্যাকাউন্ট থেকে অর্ডার করা বন্ধ আছে' +
      (b.reason ? ' — কারণ: ' + b.reason : '') : 'আপনার অ্যাকাউন্টে এই কাজটি এখন বন্ধ আছে';
  return { error: msg, banned: true, level: b.level };
}

/* ── ইউজারের সম্পূর্ণ প্রোফাইল (অর্ডার/ডিপোজিট/উইথড্র/টিকেট/কুপন/রেফারেল) ── */
async function adminUserDetail(actorUid, body) {
  const uid = clean(body.uid, 100);
  if (!uid) return { error: 'uid দিন' };
  const [u, orders, deps, wds, tickets, auditLog] = await Promise.all([
    db.get('users/' + uid).catch(() => null),
    db.get('orders').catch(() => null),
    db.get('deposits').catch(() => null),
    db.get('withdraw_requests').catch(() => null),
    db.get('support_tickets').catch(() => null),
    db.get('audit_log').catch(() => null),
  ]);
  if (!u) return { error: 'এই uid-এর কোনো ইউজার নেই' };
  const own = (x) => String(x.userId || x.uid || '') === String(uid);
  const oList = listOf(orders).filter(own);
  const spent = oList.filter(o => String(o.status) === 'completed').reduce((a, o) => a + num(o.exactPriceNum || o.amount), 0);
  const dList = listOf(deps).filter(own).sort((a, b) => num(b.at) - num(a.at)).slice(0, 10);
  const wList = listOf(wds).filter(own).sort((a, b) => num(b.at) - num(a.at)).slice(0, 10);
  const tList = listOf(tickets).filter(own).slice(0, 10);
  const b = banState(u);
  const id = await L.adminIdentity(uid);
  const acts = listOf(auditLog)
    .filter(a => String(a.target || '') === uid || (a.meta && String(a.meta.target || '') === uid))
    .sort((x, y) => num(y.at) - num(x.at)).slice(0, 15)
    .map(a => ({ action: a.action, at: a.at, by: a.by, note: (a.meta && a.meta.note) || '' }));
  return {
    ok: true,
    user: {
      uid, name: u.name || u.firstName || '', tg: String(u.telegramId || '').replace(/^tg/, ''),
      tgUser: u.telegramUsername || '', photo: u.photoUrl || '',
      balance: num(u.walletBalance), joinDate: num(u.joinDate), lastActive: num(u.lastActive),
      status: b.label, ban: b, isAdmin: !!id.isAdmin, role: id.role || null, adminSource: id.source || null,
      referral: u.referredBy || '', totalRefers: num(u.totalRefers), seller: !!u.sellerId || u.isSeller === true,
      email: u.email || '', note: u.adminNote || '',
    },
    stats: {
      orders: oList.length, completed: oList.filter(o => String(o.status) === 'completed').length,
      pending: oList.filter(o => String(o.status) === 'pending').length,
      spent: money(spent), deposits: listOf(deps).filter(own).length, withdrawals: listOf(wds).filter(own).length,
      tickets: listOf(tickets).filter(own).length,
    },
    orders: oList.sort((a, b2) => num(b2.timestamp) - num(a.timestamp)).slice(0, 15)
      .map(o => ({ id: o._key, title: o.productTitle, amount: num(o.exactPriceNum || o.amount), status: o.status, at: o.timestamp })),
    deposits: dList.map(d => ({ id: d._key, amount: num(d.amount), method: d.method, status: d.status, at: d.at, trxId: d.trxId })),
    withdrawals: wList.map(w => ({ id: w._key, amount: num(w.amount), method: w.method, status: w.status, at: w.at })),
    tickets: tList.map(t => ({ id: t._key, subject: t.subject, status: t.status, at: t.at })),
    actions: acts,
    levels: Object.entries(banLevels()).map(([k, v]) => ({ key: k, label: v.label,
      stops: Object.keys(v).filter(c => !v[c]).map(c => ({ order: 'অর্ডার', deposit: 'ডিপোজিট', withdraw: 'উইথড্র', support: 'সাপোর্ট', login: 'লগইন' }[c])) })),
  };
}

/* ── ব্যান / আনব্যান / সাসপেন্ড ── */
async function adminBanUser(actorUid, body) {
  if (!(await L.canDo(actorUid, 'adminSetUser'))) return { error: 'এই কাজের অনুমতি নেই' };
  const uid = clean(body.uid, 100);
  if (!uid) return { error: 'uid দিন' };
  const myRole = await L.adminRole(actorUid);
  const target = await db.get('users/' + uid).catch(() => null);
  if (!target) return { error: 'ইউজার পাওয়া যায়নি' };

  /* 🛡️ নিজেকে ব্যান নয়, আর অ্যাডমিনকে ব্যান করতে হলে ফুল অ্যাডমিন হতে হবে */
  if (String(uid) === String(actorUid)) return { error: 'নিজেকে ব্যান করা যাবে না' };
  const tId = await L.adminIdentity(uid);
  if (tId.isAdmin && myRole !== 'full') return { error: 'অ্যাডমিনকে শুধু ফুল অ্যাডমিন ব্যান করতে পারেন' };

  /* ⚠️ body.action হলো API-র নাম (adminBanUser) — তাই আলাদা op/mode পড়ি */
  const act = String(body.op || body.mode || '').toLowerCase();
  const unban = act === 'unban' || body.ban === false;
  if (unban) {
    await db.update('users/' + uid, {
      banned: false, status: 'active', banLevel: null, banReason: '',
      unbanAt: now(), unbanBy: actorUid, updatedAt: now(),
    });
    await db.push('notices/' + uid, { title: '✅ অ্যাকাউন্ট পুনরায় চালু', message: 'আপনার অ্যাকাউন্টের নিষেধাজ্ঞা তুলে নেওয়া হয়েছে। এখন আবার সব কিছু ব্যবহার করতে পারবেন।', at: now(), read: false, type: 'admin', level: 'success' }).catch(() => {});
    await audit(actorUid, 'unbanUser', { target: uid, note: clean(body.note, 200) });
    return { ok: true, banned: false, level: null };
  }

  const level = clean(body.level, 20) || 'ban';
  if (!banLevels()[level]) return { error: 'ভুল ব্যানের ধরন' };
  const reason = clean(body.reason, 200);
  if (!reason) return { error: 'কারণ লিখুন (কেন ব্যান করছেন)' };
  const days = Math.max(0, Math.min(3650, parseInt(body.days || 0, 10) || 0));   /* 0 = স্থায়ী */
  const until = days ? now() + days * 86400000 : 0;

  await db.update('users/' + uid, {
    banned: true, status: level === 'suspend' ? 'suspended' : 'banned',
    banLevel: level, banReason: reason, bannedAt: now(), bannedBy: actorUid, banUntil: until, updatedAt: now(),
  });
  await db.push('notices/' + uid, {
    title: '⛔ অ্যাকাউন্টে নিষেধাজ্ঞা', at: now(), read: false, type: 'admin', level: 'danger',
    message: banLevels()[level].label + '\nকারণ: ' + reason + (until ? '\nমেয়াদ: ' + Math.round(days) + ' দিন' : '\nমেয়াদ: স্থায়ী') + '\n\nআপিল করতে সাপোর্টে লিখুন।',
  }).catch(() => {});
  /* ইউজারকে টেলিগ্রামেও জানাই (থাকলে) */
  try {
    const tg = String(target.telegramId || '').replace(/^tg/, '');
    if (tg) {
      const cfg = await cfgGet();
      await L.tgApi('sendMessage', {
        chat_id: tg, parse_mode: 'HTML',
        text: '<b>⛔ অ্যাকাউন্টে নিষেধাজ্ঞা</b>\n\n' + (cfg.storeName || 'ADBOX') + '\n'
          + 'ধরন: ' + banLevels()[level].label + '\nকারণ: ' + reason
          + (until ? '\nমেয়াদ: ' + days + ' দিন' : '\nমেয়াদ: স্থায়ী')
          + '\n\nআপিল: সাপোর্টে মেসেজ দিন।',
      }).catch(() => {});
    }
  } catch (e) {}
  await audit(actorUid, 'banUser', { target: uid, level, reason, days });
  return { ok: true, banned: true, level, until };
}

/* ── অ্যাডমিন যোগ/রোল বদল/বাতিল (একই জায়গা থেকে) ── */
async function adminManageAdmin(actorUid, body) {
  const myRole = await L.adminRole(actorUid);
  if (myRole !== 'full') return { error: 'শুধু ফুল অ্যাডমিন অন্যকে অ্যাডমিন বানাতে/বাদ দিতে পারেন' };
  const uid = clean(body.uid, 100);
  const action = clean(body.op || body.mode, 20).toLowerCase() || 'grant';
  if (!uid) return { error: 'uid দিন' };
  if (String(uid) === String(actorUid) && action !== 'grant') return { error: 'নিজের অ্যাডমিন নিজে সরাতে পারবেন না' };

  const target = await db.get('users/' + uid).catch(() => null);
  if (!target) return { error: 'এই uid-এর কোনো ইউজার নেই' };

  const envTg = String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const isFixed = envTg.indexOf(String(target.telegramId || '').replace(/^tg/, '')) !== -1;

  if (action === 'revoke') {
    if (isFixed) return { error: 'এই অ্যাডমিন .env (ADMIN_TG_IDS) থেকে এসেছেন — প্যানেল থেকে সরানো যাবে না। Vercel-এর env বদলাতে হবে।' };
    await db.set('auth/users/' + uid + '/customClaims', null).catch(() => {});
    await db.set('config/adminRoles/' + uid, null).catch(() => {});
    await audit(actorUid, 'revokeAdmin', { target: uid });
    await db.push('notices/' + uid, { title: 'অ্যাডমিন অ্যাক্সেস বাতিল', message: 'আপনার অ্যাডমিন অনুমতি সরিয়ে নেওয়া হয়েছে।', at: now(), read: false, type: 'admin', level: 'warning' }).catch(() => {});
    return { ok: true, isAdmin: false };
  }

  const role = clean(body.role, 20) || 'full';
  if (!ROLE_PERMS[role]) return { error: 'ভুল রোল (roles: ' + Object.keys(ROLE_PERMS).join(', ') + ')' };
  await db.set('auth/users/' + uid + '/customClaims', { admin: true, role, at: now(), by: actorUid });
  await db.set('config/adminRoles/' + uid, { role, at: now(), by: actorUid });
  await audit(actorUid, action === 'grant' ? 'grantAdmin' : 'setRole', { target: uid, role });
  await db.push('notices/' + uid, { title: '🛡️ অ্যাডমিন অ্যাক্সেস', message: 'আপনাকে অ্যাডমিন করা হয়েছে (রোল: ' + role + ')।', at: now(), read: false, type: 'admin', level: 'success' }).catch(() => {});
  return { ok: true, isAdmin: true, role };
}

/* ── বিস্তারিত সহ ইউজার লিস্ট (ফিল্টার: সব/ব্যান/অ্যাডমিন/সেলার) ── */
async function adminUserList(actorUid, body) {
  const q = clean(body.q, 40).toLowerCase();
  const filter = clean(body.filter, 20) || 'all';
  const all = listOf(await db.get('users').catch(() => null));
  const panel = listOf(await db.get('config/adminRoles').catch(() => null)).map(r => String(r._key));
  const envTg = String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const envUids = String(process.env.ADMIN_UIDS || '').split(',').map(x => x.trim()).filter(Boolean);
  const isAdm = (u) => envTg.indexOf(String(u.telegramId || '').replace(/^tg/, '')) !== -1 ||
    envUids.indexOf(String(u._key)) !== -1 || panel.indexOf(String(u._key)) !== -1;
  const rows = all.map(u => {
    const b = banState(u);
    return {
      uid: u._key, name: u.name || u.firstName || '', tg: String(u.telegramId || '').replace(/^tg/, ''),
      tgUser: u.telegramUsername || '', photo: u.photoUrl || '', balance: num(u.walletBalance),
      joinDate: num(u.joinDate), lastActive: num(u.lastActive), status: b.label,
      banned: b.banned, level: b.level, reason: b.reason, until: b.until,
      isAdmin: isAdm(u), fixed: envTg.indexOf(String(u.telegramId || '').replace(/^tg/, '')) !== -1 || envUids.indexOf(String(u._key)) !== -1,
      seller: !!u.sellerId || u.isSeller === true,
    };
  }).filter(u => {
    if (filter === 'banned') return u.banned;
    if (filter === 'admin') return u.isAdmin;
    if (filter === 'seller') return u.seller;
    if (filter === 'active') return !u.banned;
    return true;
  }).filter(u => !q || (u.name + ' ' + u.uid + ' ' + u.tg + ' ' + u.tgUser).toLowerCase().indexOf(q) !== -1)
    .sort((a, b) => b.lastActive - a.lastActive);
  return {
    ok: true, users: rows.slice(0, 300), total: all.length, shown: Math.min(rows.length, 300),
    counts: {
      all: all.length, banned: all.filter(x => banState(x).banned).length,
      admins: all.filter(isAdm).length, sellers: all.filter(x => !!x.sellerId || x.isSeller === true).length,
    },
    levels: Object.entries(banLevels()).map(([k, v]) => ({ key: k, label: v.label })),
  };
}




/* ═════════ ২৮) 🎛 ক্যাটালগ কন্ট্রোল — অ্যাডমিন endpoints ═════════ */
async function adminCatalog() {
  const cfg = await cfgGet();
  const st = catalogState(cfg);
  const products = listOf(await db.get('products').catch(() => null));
  const perType = {};
  SERVICE_TYPES.forEach(t => { perType[t] = 0; });
  products.forEach(p => { const k = svcType(p.serviceType); perType[k] = (perType[k] || 0) + 1; });
  const groupState = {};
  Object.keys(TYPE_GROUPS).forEach(g => {
    const anyBlocked = TYPE_GROUPS[g].some(t => st.blocked[t]);
    const anyOn = TYPE_GROUPS[g].some(t => !st.off[t] && !st.blocked[t]);
    groupState[g] = { blocked: anyBlocked, enabled: anyOn && !anyBlocked, types: TYPE_GROUPS[g] };
  });
  return {
    types: SERVICE_TYPES, labels: SERVICE_LABELS, groups: TYPE_GROUPS, groupState,
    off: st.off, blocked: st.blocked, perType,
    total: products.length,
    master: {
      smmEnabled: cfg.smmEnabled !== false,
      maintenance: cfg.maintenance === true,
      withdrawEnabled: cfg.withdrawSystemEnabled !== false,
      depositEnabled: cfg.depositEnabled !== false,
      sellerEnabled: cfg.sellerEnabled !== false,
      featureFlags: cfg.features || {},
    },
  };
}

/* ধরন / গ্রুপ / মাস্টার সুইচ বদল */
async function adminCatalogSet(uid, body) {
  const cfg = await cfgGet();
  const off = Object.assign({}, catalogState(cfg).off);
  const blocked = Object.assign({}, catalogState(cfg).blocked);
  const touched = [];

  const key = clean(body.type || body.group, 40);
  const op = String(body.op || body.mode || '');   /* off | on | block | unblock | toggle | group-off | group-on */
  if (key) {
    const isGroup = !!TYPE_GROUPS[key];
    const k = isGroup ? key : svcType(key);
    const setFlag = (map, v) => { if (v) map[k] = true; else delete map[k]; };
    if (op === 'off' || op === 'toggle') {
      const cur = !!(off[k] || blocked[k]);
      setFlag(off, !cur); if (!cur) delete blocked[k];
    } else if (op === 'on') { setFlag(off, false); setFlag(blocked, false); }
    else if (op === 'block') { setFlag(blocked, true); setFlag(off, false); }
    else if (op === 'unblock') { setFlag(blocked, false); }
    else if (op === 'group-off') { setFlag(off, true); }
    else if (op === 'group-on') { setFlag(off, false); setFlag(blocked, false); }
    else return { error: 'অজানা কাজ: ' + op };
    touched.push((isGroup ? 'গ্রুপ ' : '') + (SERVICE_LABELS[k] || key));
  }

  /* মাস্টার সুইচগুলোও একই কল থেকে */
  const patch = { catalogOff: off, catalogBlocked: blocked };
  if (body.smmEnabled !== undefined) patch.smmEnabled = body.smmEnabled === true;
  if (body.withdrawEnabled !== undefined) patch.withdrawSystemEnabled = body.withdrawEnabled === true;
  if (body.depositEnabled !== undefined) patch.depositEnabled = body.depositEnabled === true;
  if (body.sellerEnabled !== undefined) patch.sellerEnabled = body.sellerEnabled === true;
  if (body.maintenance !== undefined) {
    patch.maintenance = body.maintenance === true;
    patch.maintenanceAt = now(); patch.maintenanceBy = uid;
    if (!body.maintenance) patch.maintenanceUntil = 0;
  }

  await db.update('config', patch);
  await audit(uid, 'catalogSet', { key, op, touched, master: Object.keys(patch).filter(x => x.startsWith('deposit') || x.startsWith('withdraw') || x.startsWith('seller') || x === 'smmEnabled' || x === 'maintenance') });
  return { ok: true, touched, off, blocked };
}


/* মিনি-অ্যাপ লিংক (বটের web_app বাটনের জন্য) */
function miniappUrlOf(cfg) {
  const bot = String((cfg && cfg.botUsername) || process.env.BOT_USERNAME || 'adboxshopbot').replace(/^@/, '');
  return String((cfg && (cfg.miniAppUrl || cfg.appUrl)) || '').replace(/\/+$/, '') || ('https://' + bot + '.t.me');
}

/* ═════════ ৩৪) 🗂 SMM ক্যাটালগ (techsmm থেকে কপি) — প্ল্যাটফর্ম → ক্যাটাগরি → সার্ভিস/প্যাকেজ ═════════
   ডেটা: api/smm-catalog/index.json + b00..b17.json (৫৫২১টি সার্ভিস, ৯০৬ ক্যাটাগরি)
   দাম: প্যানেলের $ রেট × config.smmRate (ডিফল্ট ১১০৳/$) × (১ + লাভ% config.smmMargin)
   অ্যাডমিন চাইলে এক ক্লিকে পুরো ক্যাটালগ "লাইভ" SMM সার্ভিসে বসিয়ে দিতে পারে (smmCatalogSync)। */

let _smmIdx = null;
const _smmBuckets = {};
function smmCatalogIndexSync() {
  if (_smmIdx) return _smmIdx;
  try {
    _smmIdx = require('./smm-catalog/index.json');
  } catch (e) { _smmIdx = null; }
  return _smmIdx;
}
function smmBucketSync(i) {
  if (_smmBuckets[i]) return _smmBuckets[i];
  try {
    _smmBuckets[i] = require('./smm-catalog/b' + (i < 10 ? '0' + i : String(i)) + '.json');
  } catch (e) { _smmBuckets[i] = []; }
  return _smmBuckets[i];
}
/* এক ক্যাটাগরির সার্ভিস */
function smmCatServices(catId) {
  const idx = smmCatalogIndexSync();
  if (!idx) return [];
  const cat = (idx.categories || []).find(c => String(c.id) === String(catId));
  if (!cat) return [];
  return smmBucketSync(cat.b).filter(x => String(x.c) === String(catId));
}
/* দাম ক্যালকুলেশন (টাকায়) */
function smmPrice(rateUsd, cfg) {
  const rate = num((cfg && cfg.smmRate) || 110) || 110;
  const margin = num((cfg && cfg.smmMargin) || 0);
  return Math.max(1, Math.round(num(rateUsd) * rate * (1 + margin / 100)));
}
function smmCatalogMeta(cfg) {
  const idx = smmCatalogIndexSync() || { total: 0, categories: [], platforms: [] };
  return {
    ok: true, source: 'techsmm.com', total: idx.total || 0,
    platformCount: (idx.platforms || []).length, categoryCount: (idx.categories || []).length,
    rate: num((cfg && cfg.smmRate) || 110) || 110, margin: num((cfg && cfg.smmMargin) || 0),
    platforms: idx.platforms || [],
  };
}
async function smmCatalogPlatforms(uid) {
  const cfg = await cfgGet();
  const meta = smmCatalogMeta(cfg);
  const idx = smmCatalogIndexSync() || { categories: [] };
  const counts = {};
  (idx.categories || []).forEach(c => { counts[c.p] = (counts[c.p] || 0) + c.n; });
  const gcount = {};
  (idx.categories || []).forEach(c => { gcount[c.g || 'other'] = (gcount[c.g || 'other'] || 0) + (c.n || 0); });
  const glist = (idx.groups && idx.groups.length ? idx.groups : Object.keys(gcount).map(k => ({ k: k })));
  return Object.assign(meta, {
    platforms: (idx.platforms || []).map(p => ({
      k: p.k, n: p.n, count: counts[p.k] || 0,
      label: (SMM_PLAT_BN[p.k] || p.k),
    })),
    groups: glist.map(g => {
      const meta2 = SMM_GROUPS[g.k] || {};
      return { k: g.k, n: g.n || meta2.n || g.k, b: g.b || meta2.b || g.k,
        icon: meta2.i || 'fa-circle', color: meta2.c || '#94A3B8', count: gcount[g.k] || 0 };
    }).sort((a, b) => b.count - a.count),
  });
}
async function smmCatalogCats(uid, body) {
  const cfg = await cfgGet();
  const idx = smmCatalogIndexSync() || { categories: [] };
  const plat = clean(body.platform, 30);
  const grp = clean(body.group, 20);
  const q = clean(body.q, 60).toLowerCase();
  let cats = (idx.categories || []).slice();
  if (plat) cats = cats.filter(c => c.p === plat);
  if (q) cats = cats.filter(c => String(c.name).toLowerCase().indexOf(q) !== -1);
  /* প্ল্যাটফর্মের ভেতরে কোন কোন কাজ আছে (Follow / Like / View ...) */
  const gmap = {};
  cats.forEach(c => {
    const k = c.g || 'other';
    if (!gmap[k]) gmap[k] = { k: k, cats: 0, count: 0 };
    gmap[k].cats += 1; gmap[k].count += c.n || 0;
  });
  const groups = Object.keys(gmap).map(k => {
    const meta2 = SMM_GROUPS[k] || {};
    return { k: k, n: meta2.n || k, b: meta2.b || k, icon: meta2.i || 'fa-circle',
      color: meta2.c || '#94A3B8', cats: gmap[k].cats, count: gmap[k].count };
  }).filter(g => g.count > 0).sort((a, b) => b.count - a.count);
  if (grp) cats = cats.filter(c => (c.g || 'other') === grp);
  cats.sort((a, b) => (b.n || 0) - (a.n || 0));
  return {
    ok: true, total: cats.length, platform: plat, group: grp, groups: groups,
    categories: cats.slice(0, 400).map(c => Object.assign({}, c, {
      label: String(c.name || '').slice(0, 90),
      group: c.g || 'other',
      groupLabel: (SMM_GROUPS[c.g || 'other'] || {}).b || '',
      groupName: (SMM_GROUPS[c.g || 'other'] || {}).n || '',
      startPrice: 0,
    })),
  };
}
async function smmCatalogList(uid, body) {
  const cfg = await cfgGet();
  const catId = clean(body.category, 40);
  const q = clean(body.q, 60).toLowerCase();
  const sort = ['cheap', 'fast', 'popular'].indexOf(String(body.sort)) !== -1 ? String(body.sort) : 'cheap';
  let rows = catId ? smmCatServices(catId) : [];
  if (!rows.length && q) {
    /* সার্চ: সব ব্যাজ ঘেঁটে (সর্বোচ্চ ৬০) */
    const idx = smmCatalogIndexSync() || { categories: [] };
    const seen = {};
    for (const c of (idx.categories || [])) {
      if (rows.length >= 60) break;
      if (seen[c.b]) continue;
      seen[c.b] = 1;
      smmBucketSync(c.b).forEach(x => {
        if (rows.length < 60 && String(x.n).toLowerCase().indexOf(q) !== -1) rows.push(x);
      });
    }
  } else if (q) {
    rows = rows.filter(x => String(x.n).toLowerCase().indexOf(q) !== -1);
  }
  const out = rows.map(x => {
    const price = smmPrice(x.r, cfg);
    return {
      id: String(x.e), name: x.n, platform: x.p, kind: x.k,
      kindLabel: SMM_KINDS[x.k] || x.k,
      rate: num(x.r), price,
      min: x.m || 10, max: x.x || 10000,
      deliveryTime: x.t || '', categoryId: String(x.c),
      group: x.k || 'other', groupLabel: (SMM_GROUPS[x.k || 'other'] || {}).b || '',
      description: x.d || '',
      image: x.im || '',
      /* প্যাকেজ: [মিন, ম্যাক্স, ৳ মোট] — দাম আগেই যাচাই করা, লাভ% বদলালে সমানুপাতিক */
      packages: (x.pk || []).map(pk => {
        const base = pk[2] || 0;
        const price = Math.max(1, Math.round(base * (1 + num((cfg && cfg.smmMargin) || 0) / 100)));
        return { qty: pk[0], min: pk[0], max: pk[1], price: price, per1000: Math.max(1, Math.round(price * 1000 / Math.max(1, pk[0]))) };
      }),
    };
  });
  /* আগে কাজ অনুযায়ী (follow → like → view …), তারপর বাছা সর্ট */
  const GORD = { follower: 0, like: 1, view: 2, story: 3, comment: 4, share: 5, member: 6, subscribe: 7,
    watchtime: 8, live: 9, reaction: 10, vote: 11, review: 12, mention: 13, traffic: 14, other: 20 };
  const gk = x => GORD[x.group] != null ? GORD[x.group] : 20;
  if (sort === 'cheap') out.sort((a, b) => gk(a) - gk(b) || a.price - b.price);
  else if (sort === 'popular') out.sort((a, b) => gk(a) - gk(b) || (b.max || 0) - (a.max || 0));
  else out.sort((a, b) => gk(a) - gk(b) || String(a.deliveryTime).length - String(b.deliveryTime).length);
  const cat = ((smmCatalogIndexSync() || {}).categories || []).find(c => String(c.id) === String(catId)) || {};
  return {
    ok: true, category: { id: String(catId), name: cat.name || '', platform: cat.p || '' },
    count: out.length, rate: num((cfg && cfg.smmRate) || 110), margin: num((cfg && cfg.smmMargin) || 0),
    services: out.slice(0, 200),
  };
}
/* ক্যাটালগ কতটা লাইভ হয়েছে (অ্যাডমিন প্রগ্রেস বার) */
async function smmCatalogStats(uid) {
  const idx = smmCatalogIndexSync() || { total: 0, categories: [] };
  const all = listOf(await db.get('smm_services').catch(() => null));
  const live = all.filter(x => x.catalogId).length;
  const byPlat = {};
  all.forEach(x => { if (x.catalogId) byPlat[x.catalogPlatform || x.platform] = (byPlat[x.catalogPlatform || x.platform] || 0) + 1; });
  return { ok: true, total: idx.total || 0, live: live, remaining: Math.max(0, (idx.total || 0) - live),
    percent: idx.total ? Math.round(live * 100 / idx.total) : 0, byPlatform: byPlat, totalServices: all.length };
}

/* অ্যাডমিন: বাছা ক্যাটাগরি (বা সব) লাইভ SMM সার্ভিসে বসানো */
async function smmCatalogSync(uid, body) {
  const cfg = await cfgGet();
  const catIds = Array.isArray(body.categories) ? body.categories.map(String) : [];
  const plat = clean(body.platform, 30);
  const all = body.all === true || String(body.all) === 'true';
  /* ⚠️ এখানে সীমা নেই — সব সার্ভিস (৫০০০+) এক চাপে বসে, তাই Math.min(max) নয় */
  const limit = all ? 20000 : Math.min(6000, Math.max(1, parseInt(body.limit || 500, 10) || 500));
  const idx = smmCatalogIndexSync();
  if (!idx) return { error: 'ক্যাটালগ ফাইল পাওয়া যায়নি (api/smm-catalog)' };

  let picked = [];
  if (catIds.length) {
    catIds.forEach(cid => { picked = picked.concat(smmCatServices(cid).slice(0, 40)); });
  } else if (all) {
    /* পুরো ক্যাটালগ — প্রতিটি সার্ভিস, প্রতিটি প্যাকেজ সহ */
    picked = (idx.categories || []).reduce((acc, c) => acc.concat(smmBucketSync(c.b).filter(x => String(x.c) === String(c.id))), []);
  } else {
    const cats = (idx.categories || []).filter(c => !plat || c.p === plat).slice(0, 400);
    for (const c of cats) {
      if (picked.length >= limit) break;
      picked = picked.concat(smmBucketSync(c.b).filter(x => String(x.c) === String(c.id)).slice(0, 6));
    }
  }
  picked = picked.slice(0, limit);
  if (!picked.length) return { error: 'কোনো সার্ভিস বাছা হয়নি' };

  const exist = listOf(await db.get('smm_services').catch(() => null));
  /* ডুপ্লিকেট চেনা: catalogId + নাম (ক্যাটালগে পুরো নাম, DB-তে ১২০ অক্ষরে কাটা — তাই শুরুটা মিলিয়ে দেখি) */
  const _key = (cid, name) => String(cid || '') + '|' + normTitle(name).slice(0, 90);
  const existKeys = new Set(exist.map(e => _key(e.catalogId, e.name)));
  const catName = {};
  (idx.categories || []).forEach(c => { catName[String(c.id)] = c.name; });
  let added = 0, skipped = 0;
  for (const x of picked) {
    const k = _key(x.e, x.n);
    if (existKeys.has(k)) { skipped++; continue; }
    /* প্যাকেজ: ক্যাটালগের নিজের ধাপ (মিন → ম্যাক্স), প্রতিটির টাকার দাম */
    let packages = (x.pk || []).map(pk => ({ qty: pk[0], max: pk[1], price: Math.max(1, Math.round((pk[2] || 0) * (1 + num((cfg && cfg.smmMargin) || 0) / 100))) }));
    if (!packages.length) packages = [{ qty: Math.max(1, x.m || 100), price: Math.max(1, Math.round(smmPrice(x.r, cfg) * Math.max(1, x.m || 100) / 1000)) }];
    await db.push('smm_services', {
      name: String(x.n).slice(0, 120), platform: x.p, kind: x.k,
      description: (x.d ? String(x.d).slice(0, 180) + ' · ' : '') + (catName[String(x.c)] || ''),
      image: x.im || '',
      packages, minQty: packages[0].qty, maxQty: x.x || packages[packages.length - 1].qty,
      pricePerUnit: Math.max(0.0001, Math.round((smmPrice(x.r, cfg) / 1000) * 10000) / 10000),
      deliveryTime: x.t || '0-24 hours', warrantyLabel: '', startCount: 0,
      isPublic: true, askTarget: true, status: 'active',
      catalogId: x.e, catalogCat: x.c, catalogGroup: x.k, catalogPlatform: x.p, rateUsd: num(x.r),
      costMultiplier: 1 + num((cfg && cfg.smmMargin) || 0) / 100, costRate: num((cfg && cfg.smmRate) || 110),
      importedFrom: 'techsmm', createdAt: now(), updatedAt: now(),
    });
    existKeys.add(k); added++;
  }
  await audit(uid, 'smmCatalogSync', { added, skipped, platform: plat || 'all', cats: catIds.length, all: all });
  const stats = await smmCatalogStats(uid);
  return { ok: true, added, skipped, total: picked.length, live: stats.live, catalogTotal: stats.total, percent: stats.percent };
}
/* ক্যাটালগের সার্ভিস থেকে সরাসরি অর্ডার (সার্ভিসটা প্রথমে নিজের SMM তালিকায় বসে, তারপর সাধারণ smmOrder) */
async function smmOrderFromCatalog(uid, body) {
  const cfg = await cfgGet();
  if (cfg.smmEnabled === false) return { error: 'SMM সার্ভিস এখন বন্ধ আছে' };
  const extId = clean(body.extId, 40);
  if (!extId) return { error: 'সার্ভিস আইডি নেই' };
  const idx = smmCatalogIndexSync();
  if (!idx) return { error: 'ক্যাটালগ পাওয়া যায়নি' };
  let found = null, catName = '';
  for (const c of (idx.categories || [])) {
    const hit = smmBucketSync(c.b).find(x => String(x.e) === extId);
    if (hit) { found = hit; catName = c.name; break; }
  }
  if (!found) return { error: 'সার্ভিসটি পাওয়া যায়নি' };

  /* আগেই বসানো আছে কি না */
  const exist = listOf(await db.get('smm_services').catch(() => null));
  let svc = exist.find(e => String(e.catalogId) === extId);
  if (!svc) {
    const price = smmPrice(found.r, cfg);
    const minQ = Math.max(1, found.m || 100);
    const id = await db.push('smm_services', {
      name: String(found.n).slice(0, 120), platform: found.p, kind: found.k,
      description: String(found.n).slice(0, 200),
      packages: (found.pk || []).map(pk => ({ qty: pk[0], max: pk[1], price: Math.max(1, Math.round((pk[2] || 0) * (1 + num((cfg && cfg.smmMargin) || 0) / 100))) })),
      image: found.im || '', minQty: minQ, maxQty: found.x || minQ * 10,
      pricePerUnit: Math.max(0.01, Math.round((price / minQ) * 10000) / 10000),
      deliveryTime: found.t || '০–২৪ ঘণ্টা', isPublic: true, askTarget: true, status: 'active',
      catalogId: extId, catalogCat: found.c, rateUsd: num(found.r),
      importedFrom: 'techsmm', createdAt: now(), updatedAt: now(),
    });
    svc = await db.get('smm_services/' + id);
    svc._key = id;
  }
  const target = (body.target && typeof body.target === 'object') ? body.target : {};
  const qty = parseInt(body.qty || svc.minQty || 1000, 10) || 0;
  const r = await smmOrder(uid, {
    serviceId: svc._key, qty, target, note: body.note || '',
    paymentType: 'wallet', catalog: true, catName,
  });
  return Object.assign({ ok: true, catalogId: extId, serviceId: svc._key, categoryName: catName }, r || {});
}

/* অ্যাডমিন: ডলার রেট ও লাভ% */
async function smmCatalogPricing(uid, body) {
  const patch = {};
  if (body.rate !== undefined) patch.smmRate = Math.max(1, Math.min(1000, num(body.rate) || 110));
  if (body.margin !== undefined) patch.smmMargin = Math.max(0, Math.min(500, num(body.margin) || 0));
  if (Object.keys(patch).length) await db.update('config', patch);
  await audit(uid, 'smmCatalogPricing', patch);
  const cfg = await cfgGet();
  return { ok: true, rate: num(cfg.smmRate || 110), margin: num(cfg.smmMargin || 0) };
}

/* ═════════ 🛍 স্টোর ক্যাটালগ — স্ক্রিপ্ট / সাবস্ক্রিপশন / ভিসিসি / এআই / গিফট কার্ড …
   প্রতিটি ক্যাটাগরিতে প্যাকেজ, বাংলাদেশের বাজারদর (২০২৬) অনুযায়ী যাচাই করা দাম, নিজস্ব ভেক্টর ছবি।
   অ্যাডমিন এক চাপে সব ক্যাটাগরির সব প্যাকেজ লাইভ করতে পারে (ডুপ্লিকেট কখনো হয় না)। */
let _storeCat = null;
function storeCatalogSync() {
  if (_storeCat) return _storeCat;
  try { _storeCat = require('./store-catalog.json'); } catch (e) { _storeCat = null; }
  return _storeCat;
}
function storeCatMeta() {
  const c = storeCatalogSync() || { categories: [], totals: {} };
  return {
    ok: true, updated: c.updated || '', currency: c.currency || 'BDT', currencySymbol: c.currencySymbol || '৳',
    note: c.note || '', totals: c.totals || {},
    categories: (c.categories || []).map(x => ({
      id: x.id, name: x.name, bn: x.bn, icon: x.icon, color: x.color, serviceType: x.serviceType,
      note: x.note || '', noteEn: x.noteEn || x.note || '', productCount: (x.products || []).length,
      packageCount: (x.products || []).reduce((a, p) => a + (p.packages || []).length, 0),
      products: (x.products || []).map(p => ({
        key: p.key, title: p.title, description: p.description, art: '/art/' + p.art + '.svg',
        titleEn: p.titleEn || p.title, descriptionEn: p.descriptionEn || p.description,
        titleBn: p.titleBn || p.title, descriptionBn: p.descriptionBn || p.description,
        serviceType: p.serviceType || x.serviceType, rating: p.adminRating || 0, sold: p.soldCount || 0,
        packages: (p.packages || []).map(k => ({ label: k.label, price: num(k.price), regularPrice: num(k.regularPrice || k.price) })),
      })),
    })),
  };
}
/* অ্যাডমিন: বাছা ক্যাটাগরির সব প্যাকেজ প্রোডাক্ট হিসেবে লাইভ করা */
async function adminStoreCatalogFull(uid) {
  const isA = await L.isAdmin(uid).catch(() => false);
  if (!isA) return { error: 'অ্যাডমিন অনুমতি নেই', ok: false };
  const meta = storeCatMeta();
  const all = listOf(await db.get('products').catch(() => null)).filter(p => p.seedKey);
  const byCat = {};
  all.forEach(p => { const k = String(p.catalogCategory || ''); byCat[k] = byCat[k] || { total: 0, live: 0 }; byCat[k].total++; if (p.status === 'active') byCat[k].live++; });
  meta.categories = meta.categories.map(c => Object.assign({}, c, { live: (byCat[c.id] || {}).live || 0, seeded: (byCat[c.id] || {}).total || 0 }));
  meta.liveTotal = all.filter(p => p.status === 'active').length;
  meta.seededTotal = all.length;
  return meta;
}

async function storeCatalogSeed(uid, body) {
  const isA = await L.isAdmin(uid).catch(() => false);
  if (!isA) return { error: 'শুধু অ্যাডমিন — স্টোর ক্যাটালগ লাইভ করতে পারবেন না', ok: false };
  const meta = storeCatMeta();
  const want = Array.isArray(body.categories) && body.categories.length ? body.categories.map(String) : null;
  const cats = meta.categories.filter(c => !want || want.indexOf(c.id) !== -1);
  if (!cats.length) return { error: 'কোনো ক্যাটাগরি বাছা হয়নি' };

  const cfg = await cfgGet();
  /* ক্যাটাগরি-চিপ নিশ্চিত করি (স্টোরে যাতে ক্যাটাগরি ধরে দেখা যায়) */
  const curCats = Array.isArray(cfg.categories) ? cfg.categories.slice() : Object.values(cfg.categories || {});
  const haveCat = new Set(curCats.map(c => String(c && c.id)));
  const addCats = [];
  cats.forEach(c => { if (!haveCat.has(c.id)) { addCats.push({ id: c.id, name: c.bn || c.name, tag: '' }); haveCat.add(c.id); } });
  if (addCats.length) await db.set('config/categories', curCats.concat(addCats)).catch(() => {});

  const exist = listOf(await db.get('products').catch(() => null));
  const have = new Set(exist.map(p => String(p.seedKey || '')));
  const c = storeCatalogSync();
  let added = 0, skipped = 0;
  for (const cat of cats) {
    const src = (c.categories || []).find(x => x.id === cat.id) || {};
    for (const prod of (src.products || [])) {
      for (const pack of (prod.packages || [])) {
        const seedKey = 'storecat:' + prod.key + '|' + String(pack.label);
        if (have.has(seedKey)) { skipped++; continue; }
        const price = num(pack.price), reg = num(pack.regularPrice || pack.price);
        await db.push('products', {
          title: String(prod.title + ' — ' + pack.label).slice(0, 120),
          description: safeHtml('<p>' + (prod.description || '') + '</p><p><b>প্যাকেজ:</b> ' + pack.label + '</p>'
            + (src.note ? '<p style="color:#9CA3AF">' + src.note + '</p>' : '')),
          regularPrice: reg > price ? reg : money(Math.round(price * 1.35)),
          discountPrice: price, price: price,
          thumbnail: '/art/' + (prod.art || cat.id) + '.svg',
          category: cat.id,
          stock: 0, deliveryLink: '', deliveryType: 'manual', manualDelivery: true,
          deliveryNote: 'পেমেন্ট যাচাইয়ের পর অ্যাডমিন ডাউনলোড লিংক/অ্যাকাউন্ট পাঠিয়ে দেবেন (সাধারণত ১০ মিনিট – ৬ ঘণ্টা)।',
          deliveryNoteShort: '১০ মিনিট – ৬ ঘণ্টায় ডেলিভারি',
          serviceType: prod.serviceType || cat.serviceType || 'other',
          planLabel: String(pack.label).slice(0, 40),
          stockTracked: false, reviewTwoStep: false,
          badges: ['professional', 'verified'], promoBadge: price <= 500 ? 'bestdeal' : '',
          adminRating: num(prod.rating || 4.7), adminRatingCount: Math.max(3, parseInt(prod.sold || 0, 10) || 0),
          soldCount: parseInt(prod.sold || 0, 10) || 0,
          seedKey: seedKey, seedSource: 'store-catalog', catalogCategory: cat.id,
          catalogKey: 'storecat:' + prod.key,
          status: body.status === 'draft' ? 'draft' : 'active',
          updatedAt: now(), createdAt: now(), sellerId: uid,
        });
        have.add(seedKey); added++;
      }
    }
  }
  await audit(uid, 'storeCatalogSeed', { added, skipped, cats: cats.length });
  const all = listOf(await db.get('products').catch(() => null));
  const live = all.filter(p => p.seedKey && p.status === 'active').length;
  return { ok: true, added, skipped, categories: cats.length, live: live,
    total: all.filter(p => p.seedKey).length, percent: added + skipped ? Math.round(live * 100 / (added + skipped)) : 100 };
}

/* ═════════ ৩৩) 🤖 টেলিগ্রাম বট/অ্যাপ বিল্ড — কাজের ব্রিফ (টেমপ্লেট, ফিচার, ডেলিভারি ফরম্যাট) ═════════
   এই ধরনের প্রোডাক্টে অর্ডারের সময় ইউজারের কাছ থেকে বাড়তি তথ্য নেওয়া লাগে:
   কী বানাতে হবে, কোন কোন ফিচার, টোকেন/হোস্ট কোথায়, ডেলিভারি কীভাবে চাই (ফাইল/সোর্স/লাইভ হোস্ট)।
   তথ্যগুলো অর্ডারে জমা থাকে, অ্যাডমিন প্যানেলে দেখা যায়, আর বিল্ডার সেগুলো দিয়েই কাজ শুরু করতে পারে। */

const TG_TYPES = ['tgbot', 'tgapp', 'bothost', 'tgtemplate'];
const isTgType = (t) => TG_TYPES.indexOf(String(t || '')) !== -1;

/* বিল্ডারে দেওয়া যায় এমন টেমপ্লেট — যা যা চাওয়া যায় তার রেডি তালিকা */
const TG_TEMPLATES = {
  bot: [
    { k: 'shopbot', t: 'শপ / অর্ডার বট', d: 'প্রোডাক্ট লিস্ট, কার্ট, অর্ডার, পেমেন্ট মেসেজ' },
    { k: 'deliverybot', t: 'অটো ডেলিভারি বট', d: 'পেমেন্টের পর লিংক/ফাইল অটো পাঠায়' },
    { k: 'supportbot', t: 'সাপোর্ট / টিকেট বট', d: 'টিকেট খোলা, অ্যাডমিন রিপ্লাই, থ্রেড' },
    { k: 'adminbot', t: 'অ্যাডমিন / ম্যানেজমেন্ট বট', d: 'ইউজার, অর্ডার, রিপোর্ট, ব্রডকাস্ট' },
    { k: 'downloadbot', t: 'ফাইল / ডাউনলোড বট', d: 'ফাইল ইনডেক্স, লিংক শেয়ার, ক্যাটাগরি' },
    { k: 'subscriptionbot', t: 'সাবস্ক্রিপশন / মেম্বারশিপ বট', d: 'রিনিউয়াল, এক্সপায়ারি রিমাইন্ডার' },
    { k: 'quizbot', t: 'কুইজ / গেম বট', d: 'স্কোর, লিডারবোর্ড, দৈনিক চ্যালেঞ্জ' },
    { k: 'smmbot', t: 'SMM অর্ডার বট', d: 'সার্ভিস, প্যাকেজ, অর্ডার স্টেটাস' },
    { k: 'aibot', t: 'এআই চ্যাট বট', d: 'এআই রিপ্লাই, প্রম্পট, লিমিট' },
    { k: 'forwardbot', t: 'অটো ফরওয়ার্ড / ব্যাকআপ বট', d: 'চ্যানেল কপি, ফিল্টার, ডুপ বাদ' },
    { k: 'custom', t: 'কাস্টম বট (নিজের আইডিয়া)', d: 'নিচে লিখে দিন কী চান' },
  ],
  app: [
    { k: 'shopapp', t: 'শপ মিনি-অ্যাপ', d: 'প্রোডাক্ট, কার্ট, ওয়ালেট, অর্ডার' },
    { k: 'walletapp', t: 'ওয়ালেট / ডিপোজিট অ্যাপ', d: 'ব্যালেন্স, ডিপোজিট, উইথড্র' },
    { k: 'bookingapp', t: 'বুকিং / অ্যাপয়েন্টমেন্ট অ্যাপ', d: 'স্লট, কনফার্ম, রিমাইন্ডার' },
    { k: 'courseapp', t: 'কোর্স / লার্নিং অ্যাপ', d: 'লেসন, কুইজ, সার্টিফিকেট' },
    { k: 'ticketapp', t: 'ইভেন্ট / টিকিট অ্যাপ', d: 'ইভেন্ট, QR টিকিট, চেক-ইন' },
    { k: 'resellerapp', t: 'রিসেলার / অ্যাফিলিয়েট অ্যাপ', d: 'রেফার, কমিশন, পেআউট' },
    { k: 'customapp', t: 'কাস্টম অ্যাপ', d: 'নিচে লিখে দিন কী চান' },
  ],
};
/* ফিচার-চেকলিস্ট (বিল্ডার/ক্লায়েন্ট দুজনেই দেখে) */
const TG_FEATURES = {
  bot: [
    { k: 'payment', t: 'পেমেন্ট (bKash/Nagad/ওয়ালেট)' },
    { k: 'autodeliver', t: 'অটো ডেলিভারি' },
    { k: 'adminpanel', t: 'অ্যাডমিন প্যানেল' },
    { k: 'broadcast', t: 'ব্রডকাস্ট / নোটিফিকেশন' },
    { k: 'referral', t: 'রেফারেল সিস্টেম' },
    { k: 'coupon', t: 'কুপন / ডিসকাউন্ট' },
    { k: 'support', t: 'সাপোর্ট টিকেট' },
    { k: 'multilang', t: 'বাংলা + ইংরেজি' },
    { k: 'database', t: 'ডেটাবেস (Firebase/MySQL)' },
    { k: 'webhook', t: 'Webhook / API ইন্টিগ্রেশন' },
  ],
  app: [
    { k: 'login', t: 'টেলিগ্রাম লগইন' },
    { k: 'wallet', t: 'ওয়ালেট' },
    { k: 'cart', t: 'কার্ট / চেকআউট' },
    { k: 'adminpanel', t: 'অ্যাডমিন প্যানেল' },
    { k: 'notify', t: 'বট নোটিফিকেশন' },
    { k: 'darkmode', t: 'ডার্ক মোড' },
    { k: 'payment', t: 'পেমেন্ট গেটওয়ে' },
    { k: 'api', t: 'নিজের API / ডেটা' },
  ],
};
/* ডেলিভারি কীভাবে চাই */
const TG_DELIVERY = {
  source: 'সোর্স কোড (ফাইল/জিপ)',
  live: 'লাইভ হোস্ট করা (কাজ করা বট/অ্যাপ)',
  hosted_month: 'হোস্টিং + সোর্স (মাসিক)',
  deploy: 'আমার সার্ভারে ডিপ্লয় করে দেওয়া',
};

/* পাবলিক: বিল্ডার ফর্মে কী কী অপশন দেখাবে */
function tgBuilderOptions() {
  return { templates: TG_TEMPLATES, features: TG_FEATURES, delivery: TG_DELIVERY, types: TG_TYPES, labels: SERVICE_LABELS };
}

/* অর্ডারের বাড়তি তথ্য (extraInfo) যাচাই — বট/অ্যাপ অর্ডারে ব্রিফ বাধ্যতামূলক */
function tgBriefFromBody(body, product) {
  const t = svcType((product && product.serviceType) || body.serviceType);
  if (!isTgType(t)) return null;
  const b = body.tgBrief || body.brief || {};
  return {
    type: t,
    template: clean(b.template, 40),
    templateLabel: (function () {
      const list = (t === 'tgapp' ? TG_TEMPLATES.app : TG_TEMPLATES.bot);
      const f = list.find(x => x.k === String(b.template));
      return f ? f.t : '';
    })(),
    features: (Array.isArray(b.features) ? b.features : []).map(String).slice(0, 20),
    botName: clean(b.botName, 60),
    botUsername: clean(b.botUsername, 40),
    purpose: clean(b.purpose || b.details, 1200),
    refLink: clean(b.refLink, 300),
    host: clean(b.host, 60),
    server: clean(b.server, 200),
    domain: clean(b.domain, 120),
    lang: clean(b.lang, 30),
    deliveryMode: TG_DELIVERY[String(b.deliveryMode)] ? String(b.deliveryMode) : '',
    deadline: clean(b.deadline, 40),
    extra: clean(b.extra, 800),
    createdAt: now(),
  };
}

/* অ্যাডমিন: সব অর্ডারের ব্রিফ এক জায়গায় */
async function adminTgBriefs(body) {
  const orders = listOf(await db.get('orders').catch(() => null));
  const q = clean(body && body.q, 60).toLowerCase();
  const rows = orders.filter(o => o && o.tgBrief && o.tgBrief.type)
    .filter(o => !q || (String(o.productTitle || '') + ' ' + String(o.tgBrief.botName || '') + ' ' + String(o.buyerName || '')).toLowerCase().indexOf(q) !== -1)
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
    .slice(0, 80)
    .map(o => ({
      orderId: o._key, productTitle: o.productTitle || '', buyerName: o.buyerName || '', buyerId: o.userId || '',
      status: o.status || 'pending', at: o.timestamp || 0, amount: num(o.amount),
      brief: o.tgBrief,
      templates: TG_TEMPLATES, features: TG_FEATURES, delivery: TG_DELIVERY,
    }));
  const counts = { total: rows.length };
  TG_TYPES.forEach(t => counts[t] = rows.filter(r => r.brief.type === t).length);
  return { ok: true, rows, counts, labels: SERVICE_LABELS };
}

/* অ্যাডমিন: বিল্ড-অগ্রগতি আপডেট (কী রেডি হলো, কী বাকি, ডেমো লিংক) */
async function adminTgBuildUpdate(uid, body) {
  const id = clean(body.orderId, 80);
  const o = await db.get('orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  const patch = { updatedAt: now() };
  const b = o.tgBrief || {};
  const nextBrief = Object.assign({}, b);
  if (body.stage !== undefined) nextBrief.stage = clean(body.stage, 40);
  if (body.done !== undefined) nextBrief.done = Math.max(0, Math.min(100, parseInt(body.done || 0, 10) || 0));
  if (body.demoLink !== undefined) nextBrief.demoLink = clean(body.demoLink, 400);
  if (body.buildNote !== undefined) nextBrief.buildNote = clean(body.buildNote, 800);
  if (body.hostInfo !== undefined) nextBrief.hostInfo = clean(body.hostInfo, 400);
  nextBrief.updatedAt = now();
  patch.tgBrief = nextBrief;
  await db.update('orders/' + id, patch);
  /* ইউজারকে জানানো */
  try {
    const u = await getUser(o.userId);
    if (u && u.telegramId) {
      const lines = ['🤖 <b>বট/অ্যাপ কাজের আপডেট</b>', '', '📌 ' + clean(o.productTitle, 80)];
      if (nextBrief.stage) lines.push('🏗 ধাপ: <b>' + nextBrief.stage + '</b>');
      if (nextBrief.done !== undefined) lines.push('📊 অগ্রগতি: <b>' + nextBrief.done + '%</b>');
      if (nextBrief.demoLink) lines.push('🔗 ডেমো: ' + nextBrief.demoLink);
      if (nextBrief.buildNote) lines.push('💬 ' + nextBrief.buildNote);
      await L.tgApi('sendMessage', { chat_id: String(u.telegramId), parse_mode: 'HTML', text: lines.join('\n') }).catch(() => {});
    }
  } catch (e) {}
  await audit(uid, 'adminTgBuildUpdate', { orderId: id, stage: nextBrief.stage, done: nextBrief.done });
  return { ok: true, orderId: id, brief: nextBrief };
}

/* ═════════ ৩২) 🏅 ব্যাজ ও রেটিং — প্রোডাক্ট কার্ডের কোণায় + অ্যাডমিনের রেটিং ═════════
   দুই ধরনের ব্যাজ:
   ১) কোয়ালিটি ব্যাজ (একাধিক): premium, hybrid, dynamic, professional, verified, exclusive, limited, new, handmade, official
   ২) প্রোমো ব্যাজ (একটাই): hot, topsale, bestdeal, trending, cheapest, flash
   অ্যাডমিন রেটিং: পণ্যের নিজের রেটিং (১–৫ + কতটি) — ইউজারের রিভিউ থেকে আলাদা। */

const BADGE_KINDS = {
  premium: { t: 'প্রিমিয়াম', c: '#A855F7', i: 'fa-crown' },
  hybrid: { t: 'হাইব্রিড', c: '#06B6D4', i: 'fa-code-branch' },
  dynamic: { t: 'ডাইনামিক', c: '#3B82F6', i: 'fa-bolt' },
  professional: { t: 'প্রফেশনাল', c: '#0EA5E9', i: 'fa-user-tie' },
  verified: { t: 'ভেরিফাইড', c: '#10B981', i: 'fa-circle-check' },
  exclusive: { t: 'এক্সক্লুসিভ', c: '#F59E0B', i: 'fa-gem' },
  limited: { t: 'লিমিটেড', c: '#EF4444', i: 'fa-hourglass-half' },
  new: { t: 'নতুন', c: '#34D399', i: 'fa-sparkles' },
  handmade: { t: 'হাতে বানানো', c: '#F472B6', i: 'fa-hand' },
  official: { t: 'অফিসিয়াল', c: '#8B5CF6', i: 'fa-shield-halved' },
};
const PROMO_BADGES = {
  hot: { t: 'হট', c: '#EF4444', i: 'fa-fire' },
  topsale: { t: 'টপ সেল', c: '#F59E0B', i: 'fa-trophy' },
  bestdeal: { t: 'বেস্ট ডিল', c: '#10B981', i: 'fa-tags' },
  trending: { t: 'ট্রেন্ডিং', c: '#EC4899', i: 'fa-arrow-trend-up' },
  cheapest: { t: 'সবচেয়ে কম দাম', c: '#22D3EE', i: 'fa-coins' },
  flash: { t: 'ফ্ল্যাশ সেল', c: '#F97316', i: 'fa-bolt-lightning' },
};
const ALL_BADGES = Object.assign({}, BADGE_KINDS, PROMO_BADGES);
const badgeList = (raw) => (Array.isArray(raw) ? raw : []).map(String).filter(k => !!ALL_BADGES[k]).slice(0, 6);
const promoOne = (v) => (PROMO_BADGES[String(v || '')] ? String(v) : '');

/* কার্ডে দেখানোর জন্য প্রস্তুত ব্যাজ (নাম/রঙ/আইকনসহ) */
function badgeView(p) {
  const kinds = badgeList(p.badges).map(k => ({ k, t: BADGE_KINDS[k].t, c: BADGE_KINDS[k].c, i: BADGE_KINDS[k].i }));
  const pr = promoOne(p.promoBadge);
  const promo = pr ? { k: pr, t: PROMO_BADGES[pr].t, c: PROMO_BADGES[pr].c, i: PROMO_BADGES[pr].i } : null;
  /* অ্যাডমিন রেটিং — না দিলে ইউজার রিভিউয়ের গড় (থাকলে) */
  const ar = num(p.adminRating);
  const rating = ar > 0
    ? { stars: Math.max(0, Math.min(5, Math.round(ar * 10) / 10)), count: parseInt(p.adminRatingCount || 0, 10) || 0, by: 'admin' }
    : (num(p.ratingAvg) > 0 ? { stars: Math.round(num(p.ratingAvg) * 10) / 10, count: parseInt(p.ratingCount || 0, 10) || 0, by: 'users' } : null);
  return { kinds, promo, rating };
}

/* অ্যাডমিন: এক বা অনেক প্রোডাক্টে ব্যাজ/রেটিং সেট */
async function adminBadgeSet(uid, body) {
  const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 60)
    : (body.id ? [String(body.id)] : []);
  if (!ids.length) return { error: 'প্রোডাক্ট বাছা হয়নি' };
  const patch = { updatedAt: now() };
  if (body.badges !== undefined) patch.badges = badgeList(body.badges);
  if (body.promoBadge !== undefined) patch.promoBadge = promoOne(body.promoBadge);
  if (body.adminRating !== undefined) {
    const r = body.adminRating === '' || body.adminRating === null ? 0 : num(body.adminRating);
    if (r < 0 || r > 5) return { error: 'রেটিং ১ থেকে ৫ এর মধ্যে দিন' };
    patch.adminRating = Math.round(r * 10) / 10;
    patch.adminRatingCount = Math.max(0, parseInt(body.adminRatingCount || 0, 10) || 0);
  }
  if (body.adminRatingCount !== undefined && body.adminRating === undefined) {
    patch.adminRatingCount = Math.max(0, parseInt(body.adminRatingCount || 0, 10) || 0);
  }
  if (body.clear === true) { patch.badges = []; patch.promoBadge = ''; patch.adminRating = 0; patch.adminRatingCount = 0; }
  let done = 0; const failed = [];
  for (const id of ids) {
    try { await db.update('products/' + id, patch); done++; }
    catch (e) { failed.push({ id, why: e.message }); }
  }
  await audit(uid, 'adminBadgeSet', { done, ids: ids.length });
  return { ok: true, done, failed, patch: { badges: patch.badges, promoBadge: patch.promoBadge, adminRating: patch.adminRating } };
}

/* অ্যাডমিন: ব্যাজের তালিকা + কতটি প্রোডাক্টে কী আছে */
async function adminBadges() {
  const products = listOf(await db.get('products').catch(() => null));
  const counts = {};
  Object.keys(ALL_BADGES).forEach(k => counts[k] = 0);
  let rated = 0, unrated = 0;
  products.forEach(p => {
    badgeList(p.badges).forEach(k => counts[k] = (counts[k] || 0) + 1);
    if (promoOne(p.promoBadge)) counts[p.promoBadge] = (counts[p.promoBadge] || 0) + 1;
    if (num(p.adminRating) > 0) rated++; else unrated++;
  });
  return {
    ok: true,
    kinds: Object.keys(BADGE_KINDS).map(k => Object.assign({ k }, BADGE_KINDS[k])),
    promos: Object.keys(PROMO_BADGES).map(k => Object.assign({ k }, PROMO_BADGES[k])),
    counts, rated, unrated,
    products: products.filter(p => p.status !== 'draft').slice(0, 300).map(p => ({
      id: p._key, title: p.title || '', thumb: p.thumbnail || p.thumb || '',
      price: priceOf(p), status: p.status || 'active',
      badges: badgeList(p.badges), promoBadge: promoOne(p.promoBadge),
      adminRating: num(p.adminRating), adminRatingCount: parseInt(p.adminRatingCount || 0, 10) || 0,
      ratingAvg: num(p.ratingAvg), ratingCount: parseInt(p.ratingCount || 0, 10) || 0,
    })),
  };
}

/* ═════════ ৩১) 📥 SMM প্যাকেজ ইমপোর্ট — অন্য SMM প্যানেলের সার্ভিস/প্যাকেজ কপি ═════════
   উৎস: www.techsmm.com (একই রকম CPanel/Perfect Panel স্টাইল প্যানেলও চলবে)।
   ⚠ নিরাপত্তা: কারো প্যানেলের ইউজারনেম/পাসওয়ার্ড কোথাও জমা রাখা হয় না —
   অ্যাডমিন নিজে প্যানেলে ঢুকে সার্ভিস লিস্ট কপি করে এখানে পেস্ট করেন। */

const SMM_PLATFORM_WORDS = [
  ['facebook', ['facebook', 'fb ']], ['instagram', ['instagram', 'insta', 'ig ']],
  ['youtube', ['youtube', 'you tube', 'yt ']], ['tiktok', ['tiktok', 'tik tok']],
  ['telegram', ['telegram', 'tg ']], ['twitter', ['twitter', ' x.com', 'x/twitter']],
  ['linkedin', ['linkedin']], ['whatsapp', ['whatsapp', 'wa ']],
  ['snapchat', ['snapchat', 'snap ']], ['reddit', ['reddit', 'upvote']], ['spotify', ['spotify']],
  ['discord', ['discord']], ['pinterest', ['pinterest']], ['threads', ['threads']],
  ['google', ['google', 'gmb', 'maps review', 'play store', 'app store']], ['twitch', ['twitch']],
  ['clubhouse', ['clubhouse']], ['quora', ['quora']],
  ['other', ['soundcloud', 'shazam', 'vimeo', 'dailymotion', 'audiomack', 'boomplay', 'deezer', 'tumblr', 'tiktok', 'website traffic', 'traffic', 'seo']],
];
const SMM_KIND_WORDS = [
  ['follower', ['follower', 'followers', 'subscriber', 'subs', 'member', 'members', 'join']],
  ['like', ['like', 'likes', 'reaction', 'reactions', 'favorite']],
  ['view', ['view', 'views', 'play', 'plays', 'impression', 'impressions', 'reach']],
  ['comment', ['comment', 'comments', 'custom comment']],
  ['share', ['share', 'shares', 'repost', 'retweet']],
  ['watchtime', ['watch time', 'watchtime', 'hours', 'retention']],
  ['subscribe', ['subscriber', 'subscribe', 'subscription']],
  ['design', ['logo', 'design', 'banner', 'thumbnail design']],
  ['video', ['video edit', 'editing', 'reels edit']],
  ['photo', ['photo edit', 'background remove']],
  ['writing', ['article', 'writing', 'content writing']],
  ['webdev', ['website', 'wordpress', 'bot', 'script', 'development']],
  ['seo', ['seo', 'backlink', 'traffic', 'ads']],
  ['custom', ['custom']],
];

function smmGuessPlatform(text) {
  const t = ' ' + String(text || '').toLowerCase() + ' ';
  for (const [k, words] of SMM_PLATFORM_WORDS) if (words.some(w => t.indexOf(w) !== -1)) return k;
  return 'other';
}
function smmGuessKind(text) {
  const t = ' ' + String(text || '').toLowerCase() + ' ';
  for (const [k, words] of SMM_KIND_WORDS) if (words.some(w => t.indexOf(w) !== -1)) return k;
  return 'follower';
}
/* "1000 followers - $2.50" / "ID 123 | Instagram Likes | 500 | 1.20" — দুই ফরম্যাটই পড়ি */
function smmParseLine(line) {
  const raw = String(line || '').trim();
  if (!raw || raw.length < 3) return null;
  if (/^(id|service|name|package|qty|price|rate)\b/i.test(raw) && !/\d/.test(raw.replace(/id/i, ''))) return null;
  /* দাম: $ ২.৫ / 2.50 / ৳20 */
  const prices = [...raw.matchAll(/(?:\$|৳|usd|bdt)\s?([0-9]+(?:[.,][0-9]{1,4})?)|([0-9]+(?:[.,][0-9]{1,2})?)\s?(?:\$|৳|usd|bdt)/gi)]
    .map(m => num(String(m[1] || m[2] || '').replace(',', '.'))).filter(v => v > 0);
  const qtys = [...raw.matchAll(/\b([0-9]{1,3}(?:[.,][0-9]{3})+|[0-9]{2,9})\b/g)]
    .map(m => parseInt(String(m[1]).replace(/[.,]/g, ''), 10)).filter(v => v >= 10);
  if (!prices.length) return null;
  const price = prices[prices.length - 1];
  const qty = qtys.length ? qtys[qtys.length - 1] : 0;
  /* নাম: সংখ্যা/দাম বাদ দিয়ে */
  let name = raw.replace(/(?:\$|৳|usd|bdt)\s?[0-9]+(?:[.,][0-9]{1,4})?/gi, ' ')
    .replace(/\b[0-9]{1,3}(?:[.,][0-9]{3})+\b/g, ' ').replace(/\b[0-9]{2,9}\b/g, ' ')
    .replace(/[|;,]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (!name) return null;
  return { name: clean(name, 110), qty, price };
}

/* প্রিভিউ: কী কী সার্ভিস/প্যাকেজ পাওয়া গেল (কিছু সেভ হয় না) */
async function smmImportPreview(body) {
  const text = String(body.text || '').slice(0, 200000);
  const src = clean(body.source || 'techsmm', 40);
  const lines = text.split(/\r?\n/).map(smmParseLine).filter(Boolean);
  if (!lines.length) return { error: 'কোনো সার্ভিস/প্যাকেজ পাওয়া গেল না — সার্ভিস লিস্ট কপি করে পেস্ট করুন', rows: [] };
  /* একই নামের লাইনগুলো এক সার্ভিসের প্যাকেজ */
  const byName = {};
  lines.forEach(l => {
    const k = normTitle(l.name);
    if (!byName[k]) byName[k] = { name: l.name, platform: smmGuessPlatform(l.name), kind: smmGuessKind(l.name), packages: [] };
    const noQty = SMM_NO_QTY.indexOf(byName[k].kind) !== -1;
    if (l.qty > 0) byName[k].packages.push({ qty: noQty ? 1 : l.qty, price: l.price });
    else if (!byName[k].packages.length) byName[k].packages.push({ qty: noQty ? 1 : 1000, price: l.price });
  });
  const rows = Object.keys(byName).map(k => {
    const r = byName[k];
    const pk = r.packages.sort((a, b) => a.qty - b.qty);
    return {
      name: r.name, platform: r.platform, platformLabel: r.platform, kind: r.kind, kindLabel: SMM_KINDS[r.kind] || r.kind,
      packages: pk.slice(0, 12), minQty: pk[0] ? pk[0].qty : 1000, maxQty: pk.length ? pk[pk.length - 1].qty : 10000,
      startPrice: pk[0] ? pk[0].price : 0, dup: false,
    };
  }).slice(0, 300);
  /* আগের সাথে মিলছে কি না */
  const exist = listOf(await db.get('smm_services').catch(() => null));
  const existKeys = new Set(exist.map(e => normTitle(e.name)));
  rows.forEach(r => { r.dup = existKeys.has(normTitle(r.name)); });
  return {
    ok: true, source: src, total: rows.length, lines: lines.length,
    dupCount: rows.filter(r => r.dup).length,
    rows: rows.slice(0, 120),
    note: rows.length > 120 ? 'প্রথম ১২০টি দেখানো হচ্ছে — সেভ করলে সবগুলো (' + rows.length + ') যাবে' : '',
  };
}

/* সেভ: বাছা সার্ভিসগুলো SMM ট্যাবে যোগ (মার্কআপ % সহ দাম) */
async function smmImportSave(uid, body) {
  const text = String(body.text || '').slice(0, 200000);
  const margin = Math.max(0, Math.min(500, num(body.margin || 0)));     /* নিজের লাভ % */
  const rate = num(body.rate || 110) || 110;                            /* $1 = কত টাকা (খরচ অনুমান) */
  const want = Array.isArray(body.names) && body.names.length ? body.names.map(n => normTitle(n)) : null;
  const skipDup = body.skipDup !== false;
  const lines = text.split(/\r?\n/).map(smmParseLine).filter(Boolean);
  if (!lines.length) return { error: 'ডেটা পাওয়া গেল না' };

  const byName = {};
  lines.forEach(l => {
    const k = normTitle(l.name);
    if (!byName[k]) byName[k] = { name: l.name, platform: smmGuessPlatform(l.name), kind: smmGuessKind(l.name), packages: [] };
    const noQty2 = SMM_NO_QTY.indexOf(byName[k].kind) !== -1;
    if (l.qty > 0) byName[k].packages.push({ qty: noQty2 ? 1 : l.qty, price: l.price });
    else if (!byName[k].packages.length) byName[k].packages.push({ qty: noQty2 ? 1 : 1000, price: l.price });
  });
  const exist = listOf(await db.get('smm_services').catch(() => null));
  const existKeys = new Set(exist.map(e => normTitle(e.name)));
  let added = 0, skipped = 0; const addedIds = [];
  for (const k of Object.keys(byName)) {
    const r = byName[k];
    if (want && want.indexOf(k) === -1) continue;
    if (skipDup && existKeys.has(k)) { skipped++; continue; }
    const pk = r.packages.sort((a, b) => a.qty - b.qty)
      .map(p => ({ qty: p.qty, price: Math.max(1, Math.round(markupPrice(p.price, margin, rate))) }))
      .slice(0, 12);
    if (!pk.length) { skipped++; continue; }
    const rec = {
      name: r.name, platform: r.platform, kind: r.kind,
      description: r.name + (body.source ? ' — ' + body.source : ''),
      packages: pk, minQty: pk[0].qty, maxQty: pk[pk.length - 1].qty,
      deliveryTime: clean(body.deliveryTime, 40) || '০–২৪ ঘণ্টা',
      warrantyLabel: clean(body.warranty, 40) || '',
      startCount: 0, isPublic: true, askTarget: true, status: 'active',
      importedFrom: clean(body.source || 'techsmm', 40), importedAt: now(),
      costMultiplier: 1 + margin / 100, costRate: rate,
      createdAt: now(), updatedAt: now(),
    };
    const id = await db.push('smm_services', rec);
    addedIds.push(id); added++; existKeys.add(k);
  }
  if (body.adminCatalogRefresh !== false) await db.update('config/smmEnabled', true).catch(() => {});
  await audit(uid, 'smmImportSave', { added, skipped, margin, rate, source: body.source || 'techsmm' });
  return { ok: true, added, skipped, ids: addedIds.slice(0, 60), margin, rate };
}
/* প্যানেলের দাম ($) → নিজের দাম (৳): (দাম × ডলার রেট) × (১ + লাভ%) */
function markupPrice(p, margin, rate) {
  const usd = num(p) * (num(rate) || 110);
  return usd * (1 + (num(margin) || 0) / 100);
}

/* ═════════ ৩০) 🙋 কাস্টম রিকোয়েস্ট — ইউজার চাইলে যা দরকার, বিস্তারিত দিয়ে অ্যাডমিনের কাছে ═════════ */

const REQ_KINDS = {
  digital: 'ডিজিটাল গুডস', product: 'প্রোডাক্ট', service: 'সার্ভিস', smm: 'SMM সার্ভিস',
  script: 'স্ক্রিপ্ট / সফটওয়্যার', subscription: 'সাবস্ক্রিপশন', design: 'ডিজাইন / ভিডিও', other: 'অন্যান্য',
};
const REQ_STATUS = {
  pending: 'নতুন (অ্যাডমিন দেখেননি)', seen: 'অ্যাডমিন দেখেছেন', quoted: 'দাম/প্রস্তাব দেওয়া হয়েছে',
  working: 'কাজ চলছে', done: 'সম্পন্ন', rejected: 'সম্ভব নয়',
};
/* অ্যাডমিনের সাজেশন/রিপ্লাই দেখানোর আগে state (যাতে ভেতরের নোট ফাঁস না হয়) */
function reqPublic(r) {
  return {
    id: r._key, kind: r.kind, kindLabel: REQ_KINDS[r.kind] || r.kind,
    title: r.title, siteUrl: r.siteUrl || '', brand: r.brand || '',
    photo: r.photo || '', details: r.details || '', configs: r.configs || '',
    comment: r.comment || '', budget: num(r.budget || 0), qty: parseInt(r.qty || 1, 10) || 1,
    contact: r.contact || '',
    status: r.status || 'pending', statusLabel: REQ_STATUS[r.status] || r.status,
    createdAt: r.createdAt || 0, updatedAt: r.updatedAt || 0,
    adminReply: r.adminReply || '', adminPrice: num(r.adminPrice || 0), adminEta: r.adminEta || '',
    offerLink: r.offerLink || '', offerProductId: r.offerProductId || '',
  };
}

/* ইউজার: নতুন রিকোয়েস্ট জমা */
async function reqCreate(uid, body) {
  const kind = REQ_KINDS[body.kind] ? String(body.kind) : 'other';
  const title = clean(body.title, 140);
  if (!title) return { error: 'যা চাইছেন তার নাম/টাইটেল লিখুন' };
  const details = clean(body.details, 2000);
  if (!details || details.length < 10) return { error: 'অন্তত ১০ অক্ষরে বিস্তারিত লিখুন — কী দরকার, কেমন হবে' };

  /* এই ২৪ ঘণ্টায় একই নামে দুবার নয় */
  const mine = listOf(await db.get('custom_requests').catch(() => null)).filter(r => String(r.userId) === String(uid));
  const dup = mine.find(r => normTitle(r.title) === normTitle(title) && now() - (r.createdAt || 0) < 86400000);
  if (dup) return { error: 'একই নামে একটি রিকোয়েস্ট ২৪ ঘণ্টার ভেতর আগেই জমা দিয়েছেন (#' + String(dup._key).slice(-6) + ')', duplicate: true };

  /* ছবি নিজের স্টোরেজে — base64 হলে আপলোড */
  let photo = clean(body.photo, 800);
  if (/^data:image\//.test(String(body.photo || ''))) {
    const up = await adminUploadImage({ data: body.photo });
    if (up && up.url) photo = up.url;
  }
  const rec = {
    userId: uid, userName: '', kind, title, siteUrl: clean(body.siteUrl, 400), brand: clean(body.brand, 120),
    photo, details, configs: clean(body.configs, 1200), comment: clean(body.comment, 800),
    budget: money(body.budget || 0), qty: Math.min(999, Math.max(1, parseInt(body.qty || 1, 10) || 1)),
    contact: clean(body.contact, 120), status: 'pending',
    adminReply: '', adminPrice: 0, adminEta: '', adminNote: '',
    createdAt: now(), updatedAt: now(),
  };
  const id = await db.push('custom_requests', rec);
  await audit(uid, 'reqCreate', { id, kind });
  /* অ্যাডমিনকে জানানো */
  try {
    const cfg = await cfgGet();
    const chat = cfg.adminChatId || (String(process.env.ADMIN_TG_IDS || '').split(',')[0] || '').trim();
    const u = await getUser(uid);
    rec.userName = (u && (u.firstName || u.username)) || '';
    if (chat) {
      await L.tgApi('sendMessage', {
        chat_id: String(chat), parse_mode: 'HTML',
        text: '🙋 <b>নতুন কাস্টম রিকোয়েস্ট</b>\n\n' +
          '👤 ' + (rec.userName || uid) + '\n🗂 ধরন: <b>' + (REQ_KINDS[kind] || kind) + '</b>\n' +
          '📌 ' + clean(title, 90) + '\n' + (rec.budget ? '💰 বাজেট: ৳' + rec.budget + '\n' : '') +
          '\nঅ্যাডমিন প্যানেল → 🙋 রিকোয়েস্ট থেকে উত্তর দিন।',
      }).catch(() => {});
    }
  } catch (e) {}
  return { ok: true, id, status: 'pending' };
}

/* ইউজার: নিজের রিকোয়েস্টের তালিকা + বিস্তারিত */
async function reqMine(uid, body) {
  const all = listOf(await db.get('custom_requests').catch(() => null))
    .filter(r => String(r.userId) === String(uid))
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  const one = clean(body.id, 60);
  if (one) {
    const r = all.find(x => x._key === one);
    if (!r) return { error: 'রিকোয়েস্ট পাওয়া যায়নি' };
    return { ok: true, request: reqPublic(r) };
  }
  return {
    ok: true, requests: all.slice(0, 40).map(reqPublic),
    kinds: REQ_KINDS, statuses: REQ_STATUS,
    counts: { pending: all.filter(r => r.status === 'pending').length, quoted: all.filter(r => r.status === 'quoted').length },
  };
}

/* ইউজার: নিজের রিকোয়েস্ট বাতিল (উত্তর পাওয়ার আগে) */
async function reqCancel(uid, body) {
  const id = clean(body.id, 60);
  const r = await db.get('custom_requests/' + id).catch(() => null);
  if (!r) return { error: 'রিকোয়েস্ট পাওয়া যায়নি' };
  if (String(r.userId) !== String(uid)) return { error: 'এটি আপনার রিকোয়েস্ট নয়' };
  if (['done', 'working'].indexOf(String(r.status)) !== -1) return { error: 'কাজ শুরু হয়ে গেছে — বাতিল করতে অ্যাডমিনকে লিখুন' };
  await db.update('custom_requests/' + id, { status: 'rejected', cancelByUser: true, updatedAt: now() });
  await audit(uid, 'reqCancel', { id });
  return { ok: true, id, status: 'rejected' };
}

/* অ্যাডমিন: সব রিকোয়েস্ট */
async function adminReqList(body) {
  const all = listOf(await db.get('custom_requests').catch(() => null))
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  const st = clean(body.status, 20);
  const q = clean(body.q, 60).toLowerCase();
  let rows = all;
  if (st) rows = rows.filter(r => String(r.status || 'pending') === st);
  if (q) rows = rows.filter(r => (String(r.title) + ' ' + String(r.details) + ' ' + String(r.userName)).toLowerCase().indexOf(q) !== -1);
  const counts = {};
  Object.keys(REQ_STATUS).forEach(k => counts[k] = all.filter(r => String(r.status || 'pending') === k).length);
  return {
    ok: true, kinds: REQ_KINDS, statuses: REQ_STATUS, counts,
    requests: rows.slice(0, 80).map(r => Object.assign(reqPublic(r), {
      userId: r.userId, userName: r.userName || '', adminNote: r.adminNote || '',
    })),
  };
}

/* অ্যাডমিন: এক রিকোয়েস্টের পূর্ণ বিবরণ */
async function adminReqGet(body) {
  const id = clean(body.id, 60);
  const r = await db.get('custom_requests/' + id).catch(() => null);
  if (!r) return { error: 'রিকোয়েস্ট পাওয়া যায়নি' };
  const u = await getUser(r.userId).catch(() => null);
  const outRow = Object.assign(reqPublic(Object.assign({ _key: id }, r)), {
    userId: r.userId, userName: r.userName || (u && (u.firstName || u.username)) || String(r.userId || ''),
    userTg: (u && u.telegramId) || '', adminNote: r.adminNote || '',
    messages: Array.isArray(r.messages) ? r.messages.slice(-20) : [],
  });
  if (r.status === 'pending') await db.update('custom_requests/' + id, { status: 'seen', updatedAt: now() }).catch(() => {});
  return { ok: true, request: outRow, kinds: REQ_KINDS, statuses: REQ_STATUS };
}

/* অ্যাডমিন: উত্তর/দাম/সময়/স্ট্যাটাস + ইউজারকে টেলিগ্রামে জানানো */
async function adminReqReply(uid, body) {
  const id = clean(body.id, 60);
  const r = await db.get('custom_requests/' + id).catch(() => null);
  if (!r) return { error: 'রিকোয়েস্ট পাওয়া যায়নি' };
  const patch = { updatedAt: now(), repliedBy: uid };
  if (body.adminReply !== undefined) patch.adminReply = clean(body.adminReply, 1500);
  if (body.adminPrice !== undefined) patch.adminPrice = money(body.adminPrice || 0);
  if (body.adminEta !== undefined) patch.adminEta = clean(body.adminEta, 60);
  if (body.adminNote !== undefined) patch.adminNote = clean(body.adminNote, 400);
  if (body.offerLink !== undefined) patch.offerLink = clean(body.offerLink, 500);
  if (body.offerProductId !== undefined) patch.offerProductId = clean(body.offerProductId, 80);
  const st = clean(body.status, 20);
  if (st && REQ_STATUS[st]) patch.status = st;
  else if (String(patch.adminReply || '').length > 0 && (!r.status || r.status === 'pending' || r.status === 'seen')) patch.status = 'quoted';
  await db.update('custom_requests/' + id, patch);

  /* ইউজারকে বটে জানানো */
  let notified = false;
  try {
    const u = await getUser(r.userId);
    if (u && u.telegramId) {
      const lines = ['🙋 <b>আপনার রিকোয়েস্টের উত্তর এসেছে</b>', '', '📌 ' + clean(r.title, 90)];
      if (patch.adminReply) lines.push('', '💬 ' + patch.adminReply);
      if (patch.adminPrice) lines.push('💰 দাম: <b>৳' + patch.adminPrice + '</b>');
      if (patch.adminEta) lines.push('⏱ সময়: ' + patch.adminEta);
      lines.push('', 'অবস্থা: <b>' + (REQ_STATUS[patch.status || r.status] || '') + '</b>');
      if (patch.offerLink || patch.offerProductId) lines.push('', '🔗 অফার লিংক শপে দেওয়া হয়েছে।');
      const rr = await L.tgApi('sendMessage', {
        chat_id: String(u.telegramId), parse_mode: 'HTML', text: lines.join('\n'),
        reply_markup: { inline_keyboard: [[{ text: '🙋 আমার রিকোয়েস্ট দেখুন', web_app: { url: miniappUrlOf(await cfgGet()) } }]] },
      }).catch(() => null);
      notified = !!(rr && rr.ok);
    }
  } catch (e) {}
  await audit(uid, 'adminReqReply', { id, status: patch.status, notified });
  return { ok: true, id, status: patch.status || r.status, notified };
}

/* ═════════ ২৯) 📝 পোস্ট রিভিউ ও অ্যাপ্রুভাল সেন্টার ═════════
   ইমপোর্ট/অটো-সংগ্রহ করা পোস্ট = ড্রাফট। কিছুই নিজে থেকে পাবলিশ হয় না।
   অ্যাডমিন এখানে পূর্ণ পোস্ট দেখে (ছবি + বিবরণ + ডুপ্লিকেট + চ্যানেল-প্রিভিউ)
   এক-এক করে বা একসাথে বেছে পাবলিশ/হোল্ড/বাতিল করতে পারবেন। */

const normTitle = (t) => String(t || '').toLowerCase().replace(/[^a-z0-9\u0980-\u09FF ]/g, ' ').replace(/\s+/g, ' ').trim();

/* ডুপ্লিকেট খোঁজা: একই sourceUrl, একই নাম, বা একই ছবি */
function findDuplicates(draft, products) {
  const out = [];
  const t = normTitle(draft.title);
  products.forEach(p => {
    if (String(p._key) === String(draft._key)) return;
    if (draft.sourceUrl && p.sourceUrl && String(p.sourceUrl) === String(draft.sourceUrl)) {
      out.push({ id: p._key, title: p.title, why: 'একই লিংক', status: p.status || 'active' }); return;
    }
    if (draft.thumbnail && p.thumbnail && String(p.thumbnail) === String(draft.thumbnail)) {
      out.push({ id: p._key, title: p.title, why: 'একই ছবি', status: p.status || 'active' }); return;
    }
    const pt = normTitle(p.title);
    if (t && pt && (pt === t || (t.length > 12 && (pt.indexOf(t) !== -1 || t.indexOf(pt) !== -1)))) {
      const why = pt === t ? 'একই নাম' : 'প্রায় একই নাম';
      out.push({ id: p._key, title: p.title, why, status: p.status || 'active' });
    }
  });
  return out.slice(0, 5);
}

function draftRow(p, products) {
  return {
    id: p._key,
    title: p.title || '',
    description: p.description || '',
    thumb: p.thumbnail || '',
    images: Array.isArray(p.images) ? p.images.slice(0, 6) : [],
    regularPrice: num(p.regularPrice), discountPrice: num(p.discountPrice),
    category: p.category || 'all', serviceType: svcType(p.serviceType),
    deliveryLink: p.deliveryLink || '', manualDelivery: !!p.manualDelivery,
    sourceHost: p.sourceHost || '', sourceLabel: p.sourceLabel || '', sourceUrl: p.sourceUrl || '',
    autoCollected: !!p.autoCollected, imported: !!p.imported, imageOwned: !!p.imageOwned,
    createdAt: p.createdAt || 0, updatedAt: p.updatedAt || 0,
    note: p.reviewNote || '',
    badges: badgeList(p.badges), promoBadge: promoOne(p.promoBadge),
    adminRating: num(p.adminRating), adminRatingCount: parseInt(p.adminRatingCount || 0, 10) || 0,
    badgeView: badgeView(p),
    dup: findDuplicates(p, products),
  };
}

/* সব ড্রাফট (ফিল্টার + সার্চ) */
async function draftsList(body) {
  const products = listOf(await db.get('products').catch(() => null));
  const q = clean(body && body.q, 60).toLowerCase();
  const src = clean(body && body.source, 120);
  let rows = products.filter(p => p.status === 'draft').map(p => draftRow(p, products));
  if (q) rows = rows.filter(r => (r.title + ' ' + r.description + ' ' + r.sourceHost).toLowerCase().indexOf(q) !== -1);
  if (src) rows = rows.filter(r => String(r.sourceHost || '') === src || String(r.sourceLabel || '') === src);
  if (body && body.dupOnly) rows = rows.filter(r => r.dup.length);
  rows.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  const hosts = {};
  products.filter(p => p.status === 'draft').forEach(p => {
    const k = p.sourceHost || p.sourceLabel || 'ম্যানুয়াল';
    hosts[k] = (hosts[k] || 0) + 1;
  });
  return {
    drafts: rows.slice(0, 200), total: rows.length,
    dupCount: rows.filter(r => r.dup.length).length,
    sources: hosts,
  };
}

/* একটা ড্রাফটের পূর্ণ রিভিউ + চ্যানেল-প্রিভিউ */
async function draftReview(uid, body) {
  const id = clean(body.id, 80);
  const p = await db.get('products/' + id).catch(() => null);
  if (!p) return { error: 'পোস্ট পাওয়া যায়নি' };
  if (p.status !== 'draft') return { error: 'এটি ড্রাফট নয় (আগেই পাবলিশ হয়েছে)', published: true };
  const products = listOf(await db.get('products').catch(() => null));
  const row = draftRow(Object.assign({ _key: id }, p), products);
  /* 🆕 সোর্স সাইটে পোস্টটি ঠিক কেমন ছিল — লাইভ আনা (না পারলে ড্রাফটের ডেটা দিয়েই) */
  row.sourceView = {
    kind: p.sourceUrl ? 'site' : 'unknown',
    url: p.sourceUrl || '', host: p.sourceHost || '', label: p.sourceLabel || '',
    title: p.sourceTitle || p.title || '',
    description: p.sourceDescription || p.description || '',
    price: num(p.sourcePrice) || num(p.regularPrice) || 0,
    image: p.sourceImage || p.thumbnail || '',
    currency: p.sourceCurrency || '', fetchedAt: 0, live: false, note: '',
  };
  if (p.sourceUrl) {
    try {
      const live = await fetchPostPreview(p.sourceUrl);
      if (!live.error && live.title) {
        row.sourceView.title = live.title || row.sourceView.title;
        row.sourceView.description = stripTags(live.description || '').slice(0, 900) || row.sourceView.description;
        row.sourceView.image = live.image || row.sourceView.image;
        row.sourceView.price = num(live.priceGuess) || row.sourceView.price;
        row.sourceView.fetchedAt = now(); row.sourceView.live = true;
        if (live.image && p.imageOwned !== true) {
          const up = await fetchAndStoreImage(live.image, 'imported');
          if (up && up.url) {
            await db.update('products/' + id, { thumbnail: up.url, thumb: up.url, imageOwned: true, sourceImage: live.image }).catch(() => {});
            p.thumbnail = up.url; p.thumb = up.url; p.imageOwned = true;
            row.thumb = up.url; row.imageOwned = true;
          }
        }
      } else {
        row.sourceView.note = 'সোর্স সাইট এখন পড়া গেল না — সংরক্ষিত তথ্য দেখানো হচ্ছে';
      }
    } catch (e) { row.sourceView.note = 'সোর্স সাইট পড়া যায়নি'; }
  } else {
    row.sourceView.note = 'এই পোস্ট কোনো সোর্স সাইট থেকে আসেনি (নিজে তৈরি)';
  }
  row.sourceCategory = p.sourceCategory || p.sourceCat || '';
  row.suggestedCategory = row.sourceCategory || p.category || 'all';
  row.rv = { publishMode: p.publishMode === 'tg' ? 'tg' : 'both' };
  /* চ্যানেল পোস্টের প্রিভিউ — ঠিক যেভাবে যাবে */
  let preview = '';
  try {
    const AP = require('./autopost');
    const cfg = await cfgGet();
    preview = AP.productCard(Object.assign({}, p, {
      title: p.title, regularPrice: p.regularPrice, discountPrice: p.discountPrice,
      category: p.category, description: p.description,
    }), cfg, { head: '<b>নতুন প্রোডাক্ট এসেছে!</b>' });
  } catch (e) { preview = ''; }
  return { draft: row, preview, categories: (await cfgGet()).categories || [] };
}

/* এক পোস্ট অ্যাপ্রুভ (পাবলিশ) */
async function draftApprove(uid, body) {
  const id = clean(body.id, 80);
  const p = await db.get('products/' + id).catch(() => null);
  if (!p) return { error: 'পোস্ট পাওয়া যায়নি' };
  if (p.status !== 'draft') return { error: 'এটি ড্রাফট নয়' };
  const price = money(body.price !== undefined && body.price !== '' ? body.price : (p.discountPrice || p.regularPrice));
  if (!price || price <= 0) return { error: 'দাম দিন — ০ টাকার পোস্ট পাবলিশ করা যাবে না', needPrice: true };
  const cfg = await cfgGet();
  if (!typeEnabled(cfg, body.serviceType || p.serviceType)) return { error: 'এই ধরন বন্ধ/নিষিদ্ধ — আগে ক্যাটালগ থেকে চালু করুন', typeBlocked: true };

  /* 🗂 ক্যাটাগরি: অ্যাডমিন যা বাছবেন → না দিলে সোর্সের ক্যাটাগরি → না থাকলে 'সব' */
  const cats = Array.isArray(cfg.categories) ? cfg.categories.map(c => String(c.id || c.name || '')) : [];
  const chooseCat = clean(body.category, 60) || String(p.sourceCategory || p.category || '');
  /* 🆕 সোর্সের ক্যাটাগরি স্টোরে না থাকলে নতুন ক্যাটাগরি বানিয়ে নিই (অ্যাডমিনের বাছা ক্যাটাগরি অবশ্যই বৈধ হতে হবে) */
  if (chooseCat && chooseCat !== 'all' && cats.length && cats.indexOf(chooseCat) === -1) {
    if (clean(body.category, 60) && clean(body.category, 60) !== String(p.sourceCategory || '')) {
      return { error: 'এই ক্যাটাগরিটি স্টোরে নেই — তালিকা থেকে বাছুন', badCategory: true };
    }
    try {
      const cur = Array.isArray(cfg.categories) ? cfg.categories.slice() : [];
      if (!cur.some(c => String(c.id || c.name) === chooseCat)) {
        cur.push({ id: chooseCat, name: chooseCat, tag: 'নতুন' });
        await db.update('config', { categories: cur });
      }
    } catch (e) {}
  }
  const mode = ['site', 'tg', 'both'].indexOf(String(body.publishMode)) !== -1 ? String(body.publishMode) : (p.publishMode === 'tg' ? 'tg' : 'both');

  const patch = {
    title: clean(body.title, 140) || p.title || '',
    description: body.description !== undefined ? safeHtml(body.description) : (p.description || ''),
    regularPrice: money(body.regularPrice || price),
    discountPrice: money(body.discountPrice !== undefined && body.discountPrice !== '' ? body.discountPrice : (num(p.discountPrice) ? num(p.discountPrice) : 0)),
    deliveryLink: body.deliveryLink !== undefined ? clean(body.deliveryLink, 800) : String(p.deliveryLink || ''),
    category: chooseCat || 'all',
    serviceType: svcType(body.serviceType || p.serviceType),
    reviewNote: clean(body.note, 300),
    publishMode: mode,
    badges: body.badges !== undefined ? badgeList(body.badges) : badgeList(p.badges),
    promoBadge: body.promoBadge !== undefined ? promoOne(body.promoBadge) : promoOne(p.promoBadge),
    adminRating: body.adminRating !== undefined ? Math.max(0, Math.min(5, num(body.adminRating))) : num(p.adminRating),
    adminRatingCount: body.adminRatingCount !== undefined ? Math.max(0, parseInt(body.adminRatingCount || 0, 10) || 0) : parseInt(p.adminRatingCount || 0, 10) || 0,
    status: mode === 'tg' ? 'tgOnly' : 'active',   /* tg-only হলে সাইটে দেখা যাবে না, চ্যানেলেই যাবে */
    publishedAt: now(), publishedBy: uid, updatedAt: now(),
  };
  patch.deliveryType = patch.deliveryLink ? 'auto' : 'manual';
  patch.manualDelivery = !patch.deliveryLink;
  await db.update('products/' + id, patch);
  await audit(uid, 'draftApprove', { id, price });
  /* স্টোর/বট লিস্টে দেখানোর জন্য */
  await pushLiveFeed('product', (patch.title || p.title || '').slice(0, 60) + ' — নতুন যোগ হয়েছে').catch(() => {});

  /* 🆕 অনুমোদনের সাথে সাথেই চ্যানেলে "নতুন প্রোডাক্ট" পোস্ট (চাইলে) */
  let posted = false, postErr = '';
  if (mode !== 'site' && (body.postToChannel === true || mode === 'tg' || mode === 'both')) {
    try {
      const AP = require('./autopost');
      const fresh = Object.assign({}, p, patch);
      const chatId = cfg.channel || cfg.notifyChatId;
      if (chatId) {
        const txt = AP.newProductPost(fresh, cfg);
        const r = await AP.send(chatId, txt, fresh.thumbnail || fresh.thumb || null, cfg).catch(() => null);
        posted = !!(r && r.ok);
        postErr = (r && r.error) || '';
        await db.push('broadcast_log', { chatId: String(chatId), ok: posted, at: now(), kind: 'newProduct' }).catch(() => {});
      } else { postErr = 'চ্যানেল সেট নেই'; }
    } catch (e) { postErr = String(e.message || e); }
  }
  return { ok: true, id, price, status: patch.status, publishMode: mode, postedToChannel: posted, postError: postErr || undefined };
}

/* একসাথে অনেক ড্রাফট: approve (দাম সহ) / hold / reject */
async function draftBulk(uid, body) {
  const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 60) : [];
  if (!ids.length) return { error: 'কোনো পোস্ট বাছা হয়নি' };
  const op = String(body.op || body.mode || 'approve');
  const done = [], failed = [];
  let postedCount = 0;
  for (const id of ids) {
    try {
      if (op === 'reject') {
        await db.set('products/' + id, null);
        done.push(id); continue;
      }
      if (op === 'hold') {
        await db.update('products/' + id, { reviewNote: clean(body.note, 300) || 'পরে দেখব', status: 'draft', updatedAt: now() });
        done.push(id); continue;
      }
      /* approve: দাম না দিলে যা আছে তা-ই, না থাকলে বাদ */
      const p = await db.get('products/' + id).catch(() => null);
      if (!p || p.status !== 'draft') { failed.push({ id, why: 'ড্রাফট নয়' }); continue; }
      const price = money(body.price || num(p.discountPrice) || num(p.regularPrice));
      if (!price) { failed.push({ id, title: p.title, why: 'দাম নেই' }); continue; }
      const patch = {
        regularPrice: money(num(p.regularPrice) || price),
        discountPrice: money(num(p.discountPrice) || 0),
        status: 'active', publishedAt: now(), publishedBy: uid, updatedAt: now(),
        deliveryType: p.deliveryLink ? 'auto' : 'manual', manualDelivery: !p.deliveryLink,
      };
      if (body.category) patch.category = clean(body.category, 60);
      if (body.serviceType) patch.serviceType = svcType(body.serviceType);
      if (body.deliveryLink) { patch.deliveryLink = clean(body.deliveryLink, 800); patch.deliveryType = 'auto'; patch.manualDelivery = false; }
      await db.update('products/' + id, patch);
      done.push(id);
      if (body.postToChannel === true) {
        try {
          const AP = require('./autopost');
          const c2 = await cfgGet();
          const chatId = c2.channel || c2.notifyChatId;
          if (chatId) {
            const fresh = Object.assign({}, p, patch);
            const r2 = await AP.send(chatId, AP.newProductPost(fresh, c2), fresh.thumbnail || fresh.thumb || null, c2).catch(() => null);
            if (r2 && r2.ok) postedCount++;
          }
        } catch (e) {}
      }
    } catch (e) { failed.push({ id, why: e.message }); }
  }
  await audit(uid, 'draftBulk', { op, count: done.length });
  return { ok: true, op, done: done.length, failed, skipped: failed.length, postedToChannel: postedCount, ids: done };
}

/* ═════════ ২৬) 📣 SMM সার্ভিস — সোশ্যাল বুস্টিং ═════════
   ভিসিসি/সাবস্ক্রিপশনের পাশাপাশি SMM: ফলোয়ার, লাইক, ভিউ, সাবস্ক্রাইবার, কমেন্ট।
   দুটো ফ্লো:
   ① ইনস্ট্যান্ট (লিংক অটো) → অর্ডার সাথে সাথে completed, ডেলিভারি রেকর্ড
   ② ম্যানুয়াল (কোনো লিংক নেই) → "প্রসেসিং-এ" কিউতে জমা, অ্যাডমিন ধাপে ধাপে আপডেট
   অ্যাডমিনের ফুল কন্ট্রোল: সার্ভিস/প্যাকেজ/দাম/স্টার্ট-কাউন্ট/পার-অর্ডার সীমা/পাবলিক অন-অফ,
   nid স্ট্যাটাস, প্রুফ ছবি, রিফান্ড, রিমার্ক, ইউজারকে সব ধাপে নোটিফিকেশন। */
const SMM_PLAT_BN = {
  instagram: 'ইনস্টাগ্রাম', facebook: 'ফেসবুক', tiktok: 'টিকটক', youtube: 'ইউটিউব', telegram: 'টেলিগ্রাম',
  twitter: 'X (টুইটার)', linkedin: 'লিঙ্কডইন', whatsapp: 'হোয়াটসঅ্যাপ', spotify: 'স্পটিফাই',
  soundcloud: 'সাউন্ডক্লাউড', google: 'গুগল / রিভিউ', discord: 'ডিসকর্ড', reddit: 'রেডিট',
  pinterest: 'পিন্টারেস্ট', twitch: 'টুইচ', snapchat: 'স্ন্যাপচ্যাট', threads: 'থ্রেডস', other: 'অন্যান্য',
};
/* সার্ভিসের কাজ অনুযায়ী গ্রুপ (followers / likes / views ...) */
const SMM_GROUPS = {
  follower: { n: 'Followers', b: 'ফলোয়ার', i: 'fa-user-plus', c: '#22D3EE' },
  like: { n: 'Likes', b: 'লাইক', i: 'fa-heart', c: '#F472B6' },
  view: { n: 'Views', b: 'ভিউ', i: 'fa-eye', c: '#38BDF8' },
  story: { n: 'Story Views', b: 'স্টোরি ভিউ', i: 'fa-circle-play', c: '#A78BFA' },
  comment: { n: 'Comments', b: 'কমেন্ট', i: 'fa-comment', c: '#34D399' },
  share: { n: 'Shares', b: 'শেয়ার', i: 'fa-share', c: '#FBBF24' },
  member: { n: 'Members', b: 'মেম্বার', i: 'fa-users', c: '#60A5FA' },
  subscribe: { n: 'Subscribers', b: 'সাবস্ক্রাইবার', i: 'fa-user-check', c: '#F87171' },
  watchtime: { n: 'Watch Time', b: 'ওয়াচটাইম', i: 'fa-clock', c: '#C084FC' },
  live: { n: 'Live Stream', b: 'লাইভ স্ট্রিম', i: 'fa-tower-broadcast', c: '#FB7185' },
  reaction: { n: 'Reactions', b: 'রিঅ্যাকশন', i: 'fa-face-smile', c: '#FDBA74' },
  vote: { n: 'Votes', b: 'ভোট', i: 'fa-check-to-slot', c: '#4ADE80' },
  review: { n: 'Reviews', b: 'রিভিউ', i: 'fa-star', c: '#FCD34D' },
  mention: { n: 'Mentions', b: 'মেনশন', i: 'fa-at', c: '#93C5FD' },
  traffic: { n: 'Traffic', b: 'ট্রাফিক', i: 'fa-arrow-trend-up', c: '#2DD4BF' },
  boost: { n: 'Engagement', b: 'এনগেজমেন্ট', i: 'fa-bolt', c: '#F59E0B' },
  other: { n: 'Other Services', b: 'অন্যান্য', i: 'fa-cubes', c: '#94A3B8' },
};
const SMM_PLATFORMS = ['facebook', 'instagram', 'youtube', 'tiktok', 'telegram', 'twitter', 'linkedin', 'whatsapp',
  'snapchat', 'reddit', 'spotify', 'discord', 'pinterest', 'threads', 'google', 'twitch', 'clubhouse', 'quora', 'other'];
const SMM_TARGET_FIELDS = {
  facebook: [{ k: 'profileUrl', l: 'পেজ / প্রোফাইল লিংক', p: 'https://facebook.com/your-page' },
             { k: 'postUrl', l: 'পোস্ট লিংক (লাইক/কমেন্ট হলে)', p: 'https://facebook.com/p/123' }],
  instagram: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: 'https://instagram.com/username' },
              { k: 'postUrl', l: 'পোস্ট / রিল লিংক', p: 'https://instagram.com/p/xyz' }],
  youtube: [{ k: 'channelUrl', l: 'চ্যানেল লিংক', p: 'https://youtube.com/@channel' },
            { k: 'videoUrl', l: 'ভিডিও লিংক', p: 'https://youtu.be/xyz' }],
  tiktok: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: 'https://tiktok.com/@user' },
           { k: 'videoUrl', l: 'ভিডিও লিংক', p: 'https://tiktok.com/@user/video/123' }],
  telegram: [{ k: 'channelUrl', l: 'চ্যানেল / গ্রুপ লিংক', p: 'https://t.me/yourchannel' },
             { k: 'postUrl', l: 'পোস্ট লিংক (রিঅ্যাকশন হলে)', p: 'https://t.me/yourchannel/12' }],
  twitter: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: 'https://x.com/username' },
            { k: 'postUrl', l: 'পোস্ট লিংক', p: 'https://x.com/username/status/123' }],
  linkedin: [{ k: 'profileUrl', l: 'প্রোফাইল / পেজ লিংক', p: 'https://linkedin.com/in/user' },
             { k: 'postUrl', l: 'পোস্ট লিংক', p: 'https://linkedin.com/posts/xyz' }],
  whatsapp: [{ k: 'channelUrl', l: 'গ্রুপ / চ্যানেল লিংক', p: '' }],
  snapchat: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: 'https://snapchat.com/add/username' }],
  reddit: [{ k: 'profileUrl', l: 'প্রোফাইল / সাব-রেডিট লিংক', p: 'https://reddit.com/r/your' }],
  spotify: [{ k: 'profileUrl', l: 'প্রোফাইল / ট্র্যাক লিংক', p: 'https://open.spotify.com/...' }],
  discord: [{ k: 'channelUrl', l: 'সার্ভার ইনভাইট লিংক', p: 'https://discord.gg/...' }],
  pinterest: [{ k: 'profileUrl', l: 'প্রোফাইল / পিন লিংক', p: '' }],
  threads: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: 'https://threads.net/@user' }],
  google: [{ k: 'profileUrl', l: 'ম্যাপ / রিভিউ লিংক', p: '' }],
  twitch: [{ k: 'channelUrl', l: 'চ্যানেল লিংক', p: '' }],
  clubhouse: [{ k: 'profileUrl', l: 'প্রোফাইল লিংক', p: '' }],
  quora: [{ k: 'profileUrl', l: 'প্রশ্ন / প্রোফাইল লিংক', p: '' }],
  other: [{ k: 'profileUrl', l: 'লিংক', p: '' }],
};
const SMM_KINDS = {
  follower: 'ফলোয়ার', like: 'লাইক', view: 'ভিউ', subscribe: 'সাবস্ক্রাইবার',
  comment: 'কমেন্ট', share: 'শেয়ার', reaction: 'রিঅ্যাকশন', member: 'মেম্বার', watchtime: 'ওয়াচটাইম',
  live: 'লাইভ স্ট্রিম', story: 'স্টোরি ভিউ', vote: 'ভোট', review: 'রিভিউ',
  traffic: 'ট্রাফিক', mention: 'মেনশন', boost: 'এনগেজমেন্ট',
  /* 🆕 প্রফেশনাল সার্ভিস (SMM-এর বাইরেও কাজে লাগে) */
  design: 'ডিজাইন (লোগো/ব্যানার)', video: 'ভিডিও এডিট', photo: 'ফটো এডিট', writing: 'লেখা / কনটেন্ট',
  webdev: 'ওয়েবসাইট / বট', seo: 'SEO / অ্যাডস', tutor: 'টিউশন / ক্লাস', consult: 'কনসালটেশন', custom: 'কাস্টম কাজ',
};
/* যেসব কাজে পরিমাণ (qty) অর্থহীন — যেমন লোগো ডিজাইন, ওয়েবসাইট */
const SMM_NO_QTY = ['design', 'video', 'photo', 'writing', 'webdev', 'seo', 'tutor', 'consult', 'custom'];
const SMM_STATUSES = ['pending', 'processing', 'inprogress', 'review', 'completed', 'partial', 'rejected', 'refunded'];
const SMM_STATUS_BN = {
  pending: 'পেন্ডিং', processing: 'প্রসেসিং', inprogress: 'চলছে', review: 'অনুমোদনের অপেক্ষায়',
  completed: 'সম্পন্ন', partial: 'আংশিক', rejected: 'বাতিল', refunded: 'রিফান্ড',
};

const smmPlatform = (v) => (SMM_PLATFORMS.indexOf(String(v || '')) !== -1 ? String(v) : 'other');
const smmKind = (v) => (Object.keys(SMM_KINDS).indexOf(String(v || '')) !== -1 ? String(v) : 'follower');
const smmStatus = (v) => (SMM_STATUSES.indexOf(String(v || '')) !== -1 ? String(v) : 'pending');
const smmPackages = (raw) => listOf(raw).map((p, i) => ({
  qty: parseInt(p.qty || p.quantity || 0, 10),
  price: money(p.price),
  label: clean(p.label, 40),
  deliveryTime: clean(p.deliveryTime, 40),
  popular: p.popular === true,
  order: i,
})).filter(p => p.qty > 0 && p.price > 0).sort((a, b) => a.qty - b.qty);

/* পাবলিক: SMM সার্ভিসের তালিকা (কোনো ইউজার ডেটা নেই) */
async function smmServices(uid) {
  const cfg = await cfgGet();
  if (cfg.smmEnabled === false) return { enabled: false, services: [], platforms: SMM_PLATFORMS, kinds: SMM_KINDS };
  const list = listOf(await db.get('smm_services').catch(() => null))
    .filter(x => x.status !== 'off')
    .map(x => ({
      id: x._key,
      name: clean(x.name, 80),
      platform: smmPlatform(x.platform),
      kind: smmKind(x.kind),
      kindLabel: SMM_KINDS[smmKind(x.kind)],
      description: safeHtml(clean(x.description, 1500)),
      packages: smmPackages(x.packages),
      minQty: parseInt(x.minQty || 0, 10),
      maxQty: parseInt(x.maxQty || 0, 10),
      startCount: parseInt(x.startCount || 0, 10),
      refill: clean(x.refill, 40),
      warrantyLabel: clean(x.warrantyLabel || x.refill, 40),
      deliveryTime: clean(x.deliveryTime, 40),
      speed: clean(x.speed, 40),
      sellerName: clean(x.sellerName, 40),
      isPublic: x.isPublic !== false,
      askTarget: x.askTarget !== false,
      requireNote: x.requireNote === true,
      jobType: x.jobType === true || SMM_NO_QTY.indexOf(smmKind(x.kind)) !== -1,
      reviewTwoStep: x.reviewTwoStep === true,
      noQtyKinds: SMM_NO_QTY,
      noteHint: clean(x.noteHint, 200),
      popular: x.popular === true,
      soldCount: parseInt(x.soldCount || 0, 10),
    }))
    .filter(x => x.isPublic)
    .sort((a, b) => (b.popular ? 1 : 0) - (a.popular ? 1 : 0) || a.name.localeCompare(b.name));
  let myActive = 0;
  if (uid) {
    const mine = listOf(await db.get('smm_orders').catch(() => null)).filter(o => String(o.userId) === String(uid));
    myActive = mine.filter(o => ['pending', 'processing', 'inprogress'].indexOf(String(o.status)) !== -1).length;
  }
  return {
    enabled: true, services: list, platforms: SMM_PLATFORMS, kinds: SMM_KINDS,
    statusLabels: SMM_STATUS_BN, targetFields: SMM_TARGET_FIELDS,
    myActive, currencySymbol: cfg.currencySymbol || '৳',
  };
}

/* নতুন SMM অর্ডার → টাকা কাটা, কিউতে জমা, অ্যাডমিন+ইউজার নোটিফিকেশন */
async function smmOrder(uid, body) {
  const cfg = await cfgGet();
  if (cfg.smmEnabled === false) return { error: 'SMM সার্ভিস এখন বন্ধ আছে' };
  const _mt = await maintenanceState();
  if (_mt.active && _mt.on && !(await L.isAdmin(uid))) return { error: 'সাইটে এখন রক্ষণাবেক্ষণ চলছে — অর্ডার নেওয়া বন্ধ।', maintenance: true };
  const blocked = await assertAllowed(uid, 'order');
  if (blocked && blocked.error) return blocked;

  const svcId = clean(body.serviceId, 80);
  const svc = await db.get('smm_services/' + svcId).catch(() => null);
  if (!svc || svc.status === 'off') return { error: 'সার্ভিসটি পাওয়া যায়নি' };

  const packages = smmPackages(svc.packages);
  const jobType = svc.jobType === true || SMM_NO_QTY.indexOf(smmKind(svc.kind)) !== -1;
  let qty = jobType ? 1 : parseInt(body.qty || 0, 10);
  let price = 0;
  const pkg = jobType ? (packages.find(p => p.qty === 1) || packages[0]) : packages.find(p => p.qty === qty);
  if (pkg) price = pkg.price;
  else {
    /* প্যাকেজে না মিললে মিন/ম্যাক্স সীমার ভেতরে আইটেম-দর × পরিমাণ */
    const min = parseInt(svc.minQty || (packages[0] || {}).qty || 0, 10);
    const max = parseInt(svc.maxQty || 0, 10);
    if (!qty || qty <= 0) qty = min;
    if (!jobType && min && qty < min) return { error: 'সর্বনিম্ন ' + min + 'টি নিতে হবে' };
    if (!jobType && max && qty > max) return { error: 'একবারে সর্বোচ্চ ' + max + 'টি' };
    const perUnit = num(svc.pricePerUnit);
    if (!perUnit) return { error: 'এই পরিমাণের দাম নেই — প্যাকেজ বাছুন' };
    price = money(perUnit * qty);
    if (num(svc.minPrice) && price < num(svc.minPrice)) price = num(svc.minPrice);
  }
  if (!price) return { error: 'দাম শূন্য — অ্যাডমিনকে জানান' };

  const target = {};
  Object.keys(body.target || {}).forEach(k => { if (SMM_TARGET_FIELDS[smmPlatform(svc.platform)].some(f => f.k === k)) target[k] = clean(body.target[k], 300); });
  const needTarget = svc.askTarget !== false;
  if (needTarget && !Object.values(target).some(v => v)) return { error: 'টার্গেট লিংক দিতে হবে' };
  const note = clean(body.note, 300);
  if (svc.requireNote === true && !note) return { error: 'নির্দেশনা লিখতে হবে (নোট বাধ্যতামূলক)' };

  const user = await getUser(uid);
  const cur = cfg.currencySymbol || '৳';
  const payType = body.paymentType === 'wallet' ? 'wallet' : 'manual';
  if (payType !== 'wallet') return { error: 'SMM অর্ডারে এখন ওয়ালেট পেমেন্টেই হবে — আগে ডিপোজিট করুন' };
  const bal = num(user.walletBalance);
  if (bal < price) return { error: 'ওয়ালেটে পর্যাপ্ত টাকা নেই (দরকার ' + cur + price + ')' };
  await db.update('users/' + uid, { walletBalance: money(bal - price) });

  const instant = !!(svc.instantLink && /^https?:\/\//i.test(clean(svc.instantLink, 800)));
  const orderId = await db.push('smm_orders', {
    userId: uid, userName: user.firstName || 'User',
    serviceId: svcId, serviceName: clean(svc.name, 80) || 'SMM সার্ভিস',
    platform: smmPlatform(svc.platform), kind: smmKind(svc.kind),
    qty, amount: price, amountText: price + ' BDT',
    target, targetUrl: clean((target.postUrl || target.videoUrl || target.channelUrl || target.profileUrl || ''), 300),
    startCount: parseInt(svc.startCount || 0, 10),
    note,
    paymentMethod: 'Wallet',
    status: instant ? 'completed' : 'pending',
    progress: instant ? qty : 0,
    delivered: instant ? qty : 0,
    instantLink: instant ? clean(svc.instantLink, 800) : '',
    timeline: [{ at: now(), status: instant ? 'completed' : 'pending', by: uid, text: instant ? 'অটো ডেলিভারি' : 'অর্ডার জমা হয়েছে' }],
    timestamp: now(), updatedAt: now(),
  });
  await db.update('smm_services/' + svcId, { soldCount: parseInt(svc.soldCount || 0, 10) + 1 }).catch(() => {});
  await db.set('smm_orders/' + orderId + '/orderRef', 'SMM-' + String(orderId).slice(-6).toUpperCase()).catch(() => {});

  /* ইউজার নোটিশ + বটে মেসেজ */
  const tgt = clean((target.postUrl || target.videoUrl || target.channelUrl || target.profileUrl || ''), 120);
  await db.push('notices/' + uid, {
    title: instant ? '✅ SMM অর্ডার সম্পন্ন' : '📣 SMM অর্ডার জমা হয়েছে',
    message: svc.name + ' — ' + qty + 'টি · ' + cur + price,
    at: now(), read: false, link: 'smm-orders', type: 'smm', level: instant ? 'success' : 'info',
  }).catch(() => {});
  L.tgApi('sendMessage', {
    chat_id: String(user.telegramId || ''), parse_mode: 'HTML',
    text: (instant ? '✅ <b>SMM অর্ডার সম্পন্ন</b>' : '📣 <b>SMM অর্ডার জমা হয়েছে</b>') +
      '\n\n' + clean(svc.name, 80) + '\nপরিমাণ: <b>' + qty + 'টি</b>\nদাম: <b>' + cur + price + '</b>' +
      (tgt ? '\nটার্গেট: ' + tgt : '') +
      (instant ? '\n\n🔗 <a href="' + clean(svc.instantLink, 800) + '">ডেলিভারি / রিপোর্ট</a>'
        : '\n\n⏳ ২৪ ঘণ্টার মধ্যে কাজ শুরু হবে। প্রতিটি ধাপে এখানে আপডেট পাবেন।'),
  }).catch(() => {});

  /* অ্যাডমিনদের কাছে অ্যালার্ট */
  try {
    const admins = await L.adminTgIds().catch(() => []);
    for (const tg of (admins || []).slice(0, 10)) {
      L.tgApi('sendMessage', {
        chat_id: String(tg), parse_mode: 'HTML',
        text: '📣 <b>নতুন SMM অর্ডার</b>\n\n' + clean(svc.name, 80) + '\nপরিমাণ: <b>' + qty + '</b> · ' + cur + price +
          '\nইউজার: ' + clean(user.firstName || uid, 40) + '\nটার্গেট: ' + (tgt || '—') +
          (note ? '\nনোট: ' + note : '') + '\n\nঅ্যাডমিন প্যানেল → SMM ট্যাবে দেখুন।',
      }).catch(() => {});
    }
  } catch (e) {}

  return { orderId, status: instant ? 'completed' : 'pending', amount: price, qty,
    instantLink: instant ? clean(svc.instantLink, 800) : '',
    waitNote: instant ? '' : 'অর্ডার জমা হয়েছে — ২৪ ঘণ্টার মধ্যে কাজ শুরু, ধাপে ধাপে আপডেট পাবেন' };
}

/* ইউজারের নিজের SMM অর্ডার */
async function mySmmOrders(uid) {
  const all = listOf(await db.get('smm_orders').catch(() => null))
    .filter(o => String(o.userId) === String(uid))
    .sort((a, b) => num(b.timestamp) - num(a.timestamp)).slice(0, 60);
  return {
    orders: all.map(o => ({
      id: o._key, ref: o.orderRef || ('SMM-' + String(o._key).slice(-6).toUpperCase()),
      serviceName: o.serviceName, platform: o.platform, kind: o.kind, kindLabel: SMM_KINDS[o.kind] || '',
      qty: parseInt(o.qty || 0, 10), amount: num(o.amount), status: smmStatus(o.status),
      statusLabel: SMM_STATUS_BN[smmStatus(o.status)],
      target: o.target || {}, note: o.note || '', progress: parseInt(o.progress || 0, 10),
      delivered: parseInt(o.delivered || 0, 10), proof: o.proof || '', adminNote: o.adminNote || '',
      instantLink: o.instantLink || '', at: o.timestamp, timeline: listOf(o.timeline || null).slice(-10),
      revision: parseInt(o.revision || 0, 10), revisionNote: o.revisionNote || '', approvedAt: o.approvedAt || 0,
    })),
    statusLabels: SMM_STATUS_BN,
  };
}


/* 🆕 ইউজার কাজ অনুমোদন (escrow থেকে টাকা ছাড়ে) অথবা রিভিশন চায় */
async function smmApprove(uid, body) {
  const id = clean(body.id, 80);
  const o = await db.get('smm_orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  if (String(o.userId) !== String(uid)) return { error: 'এটা আপনার অর্ডার নয়' };
  if (smmStatus(o.status) !== 'review') return { error: 'এই অর্ডার এখন অনুমোদনের অপেক্ষায় নেই' };
  const action = String(body.op || body.mode || 'approve');   /* action রিজার্ভড — op ব্যবহার করি */
  const tl = listOf(o.timeline || null);
  if (action === 'revision') {
    const reason = clean(body.reason, 300);
    if (!reason) return { error: 'কী বদলাতে হবে লিখুন' };
    tl.push({ at: now(), status: 'processing', by: uid, text: 'রিভিশন চেয়েছে: ' + reason });
    await db.update('smm_orders/' + id, {
      status: 'processing', revision: parseInt(o.revision || 0, 10) + 1,
      revisionNote: reason, updatedAt: now(), timeline: tl.slice(-25),
    });
    try {
      const admins = await L.adminTgIds().catch(() => []);
      for (const tg of (admins || []).slice(0, 10)) {
        L.tgApi('sendMessage', { chat_id: String(tg), parse_mode: 'HTML',
          text: '↩️ <b>রিভিশন চাওয়া হয়েছে</b>\n\n' + clean(o.serviceName, 80) + '\n' + clean(o.orderRef || id, 30) +
            '\nকারণ: ' + reason + '\n\nঅ্যাডমিন প্যানেল → SMM → অর্ডার' }).catch(() => {});
      }
    } catch (e) {}
    return { ok: true, status: 'processing', revision: parseInt(o.revision || 0, 10) + 1 };
  }

  /* অনুমোদন → সম্পন্ন + (থাকলে) সেলারের আয় ছাড়া */
  tl.push({ at: now(), status: 'completed', by: uid, text: 'ইউজার কাজ অনুমোদন করেছে' });
  await db.update('smm_orders/' + id, {
    status: 'completed', progress: parseInt(o.qty || 0, 10), delivered: parseInt(o.qty || 0, 10),
    approvedAt: now(), updatedAt: now(), timeline: tl.slice(-25),
  });
  await db.push('notices/' + uid, {
    title: '✅ কাজ অনুমোদন হয়েছে', message: (o.serviceName || '') + ' — ধন্যবাদ!',
    at: now(), read: false, link: 'smm-orders', type: 'smm', level: 'success',
  }).catch(() => {});
  try {
    const admins = await L.adminTgIds().catch(() => []);
    for (const tg of (admins || []).slice(0, 10)) {
      L.tgApi('sendMessage', { chat_id: String(tg), parse_mode: 'HTML',
        text: '✅ <b>ইউজার কাজ অনুমোদন করেছে</b>\n\n' + clean(o.serviceName, 80) + '\n' + clean(o.orderRef || id, 30) +
          '\nটাকা এখন আপনার — পেমেন্ট সম্পন্ন করুন।' }).catch(() => {});
    }
  } catch (e) {}
  await audit(uid, 'smmApproved', { id });
  return { ok: true, status: 'completed' };
}

/* অ্যাডমিন: নতুন/edit সার্ভিস + প্যাকেজ */
async function adminSaveSmmService(uid, body) {
  const svc = body.service || {};
  if (!clean(svc.name)) return { error: 'সার্ভিসের নাম দিন' };
  const rec = {
    name: clean(svc.name, 80),
    platform: smmPlatform(svc.platform),
    kind: smmKind(svc.kind),
    description: safeHtml(clean(svc.description, 1500)),
    packages: smmPackages(svc.packages),
    pricePerUnit: money(svc.pricePerUnit),
    minQty: parseInt(svc.minQty || 0, 10),
    maxQty: parseInt(svc.maxQty || 0, 10),
    minPrice: money(svc.minPrice),
    startCount: parseInt(svc.startCount || 0, 10),
    refill: clean(svc.refill, 40),
    warrantyLabel: clean(svc.warrantyLabel, 40),
    deliveryTime: clean(svc.deliveryTime, 40),
    speed: clean(svc.speed, 40),
    sellerName: clean(svc.sellerName, 40),
    instantLink: clean(svc.instantLink, 800),
    askTarget: svc.askTarget !== false,
    requireNote: svc.requireNote === true,
    /* 🆕 প্রফেশনাল কাজ: ধরন (qty ছাড়া) + দুই ধাপের রিভিউ (কাজ → ইউজার অনুমোদন) */
    jobType: svc.jobType === true,
    reviewTwoStep: svc.reviewTwoStep === true,
    noteHint: clean(svc.noteHint, 200),
    isPublic: svc.isPublic !== false,
    popular: svc.popular === true,
    status: svc.status === 'off' ? 'off' : 'active',
    updatedAt: now(),
  };
  if (!rec.packages.length && !rec.pricePerUnit) return { error: 'অন্তত একটা প্যাকেজ বা আইটেম-দর দিন' };
  if (!rec.packages.length && !rec.minQty) rec.minQty = 100;
  if (body.id) {
    const cur = await db.get('smm_services/' + body.id).catch(() => null);
    if (!cur) return { error: 'সার্ভিস পাওয়া যায়নি' };
    await db.update('smm_services/' + body.id, rec);
    await audit(uid, 'smmServiceSave', { id: body.id, name: rec.name });
    return { id: body.id, updated: true };
  }
  rec.createdAt = now(); rec.soldCount = 0; rec.createdBy = uid;
  const id = await db.push('smm_services', rec);
  await audit(uid, 'smmServiceNew', { id, name: rec.name });
  return { id, created: true };
}

async function adminSmmServices() {
  const list = listOf(await db.get('smm_services').catch(() => null))
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))
    .map(x => ({
      id: x._key, name: x.name, platform: smmPlatform(x.platform), kind: smmKind(x.kind),
      kindLabel: SMM_KINDS[smmKind(x.kind)], status: x.status || 'active',
      packages: smmPackages(x.packages), pricePerUnit: num(x.pricePerUnit),
      minQty: parseInt(x.minQty || 0, 10), maxQty: parseInt(x.maxQty || 0, 10),
      startCount: parseInt(x.startCount || 0, 10), soldCount: parseInt(x.soldCount || 0, 10),
      instantLink: x.instantLink || '', isPublic: x.isPublic !== false, popular: x.popular === true,
      askTarget: x.askTarget !== false, requireNote: x.requireNote === true, noteHint: x.noteHint || '',
      description: x.description || '', deliveryTime: x.deliveryTime || '', speed: x.speed || '',
      refill: x.refill || '', warrantyLabel: x.warrantyLabel || '', sellerName: x.sellerName || '',
      minPrice: num(x.minPrice),
    }));
  const orders = listOf(await db.get('smm_orders').catch(() => null));
  const counts = {};
  SMM_STATUSES.forEach(s => { counts[s] = orders.filter(o => String(o.status) === s).length; });
  return {
    services: list, counts,
    revenue: orders.filter(o => ['completed', 'processing', 'inprogress'].indexOf(String(o.status)) !== -1)
      .reduce((a, o) => a + num(o.amount), 0),
    total: orders.length, platforms: SMM_PLATFORMS, kinds: SMM_KINDS,
    statusLabels: SMM_STATUS_BN, targetFields: SMM_TARGET_FIELDS,
  };
}

async function adminSmmOrders(body) {
  const all = listOf(await db.get('smm_orders').catch(() => null));
  const st = clean(body.status, 20);
  const q = clean(body.q, 60).toLowerCase();
  return {
    orders: all
      .filter(o => (st ? String(o.status) === st : true))
      .filter(o => (q ? (String(o.serviceName || '') + ' ' + String(o.userName || '') + ' ' + String(o.orderRef || '')).toLowerCase().indexOf(q) !== -1 : true))
      .sort((a, b) => num(b.timestamp) - num(a.timestamp)).slice(0, 150)
      .map(o => ({
        id: o._key, ref: o.orderRef || ('SMM-' + String(o._key).slice(-6).toUpperCase()),
        userId: o.userId, user: o.userName || o.userId, serviceName: o.serviceName,
        platform: o.platform, kind: o.kind, qty: parseInt(o.qty || 0, 10), amount: num(o.amount),
        status: smmStatus(o.status), statusLabel: SMM_STATUS_BN[smmStatus(o.status)],
        target: o.target || {}, note: o.note || '', progress: parseInt(o.progress || 0, 10),
        delivered: parseInt(o.delivered || 0, 10), proof: o.proof || '', adminNote: o.adminNote || '',
        refunded: num(o.refundAmount), at: o.timestamp, updatedAt: o.updatedAt || o.timestamp,
        revision: parseInt(o.revision || 0, 10), revisionNote: o.revisionNote || '',
        timeline: listOf(o.timeline || null).slice(-12),
      })),
    counts: SMM_STATUSES.reduce((acc, s) => { acc[s] = all.filter(o => String(o.status) === s).length; return acc; }, {}),
  };
}

/* অ্যাডমিন: স্ট্যাটাস / প্রোগ্রেস / প্রুফ / রিফান্ড / রিমার্ক */
async function adminSmmUpdate(uid, body) {
  const id = clean(body.id, 80);
  const o = await db.get('smm_orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  const patch = { updatedAt: now() };
  const lines = [];

  if (body.status !== undefined) {
    const st = smmStatus(body.status);
    /* 🆕 দুই ধাপের রিভিউ: অ্যাডমিন "review" দিলে ইউজার অনুমোদন না দেওয়া পর্যন্ত টাকা আটকে থাকে */
    if (String(body.status) === 'review') {
      patch.status = 'review';
      lines.push('কাজ জমা হয়েছে — ইউজারের অনুমোদনের অপেক্ষায়');
      await db.update('smm_orders/' + id, Object.assign({}, patch, {
        timeline: listOf(o.timeline || null).concat([{ at: now(), status: 'review', by: uid, text: 'কাজ জমা — অনুমোদনের অপেক্ষায়' }]).slice(-25),
      }));
      await db.push('notices/' + o.userId, {
        title: '🔍 কাজ জমা হয়েছে — দেখে অনুমোদন দিন',
        message: (o.serviceName || '') + ' · পছন্দ হলে "অনুমোদন" চাপুন, না হলে রিভিশন চান',
        at: now(), read: false, link: 'smm-orders', type: 'smm', level: 'info',
      }).catch(() => {});
      const uu = await db.get('users/' + o.userId).catch(() => null) || {};
      L.tgApi('sendMessage', {
        chat_id: String(uu.telegramId || ''), parse_mode: 'HTML',
        text: '🔍 <b>আপনার কাজ জমা হয়েছে</b>\n\n' + clean(o.serviceName, 80) +
          (clean(body.proof || o.proof || '', 300) ? '\n🔗 ' + clean(body.proof || o.proof, 300) : '') +
          '\n\nপছন্দ হলে <b>অনুমোদন</b> দিন — টাকা অ্যাডমিনের কাছে যাবে। পছন্দ না হলে রিভিশন চাইতে পারবেন।',
      }).catch(() => {});
      await audit(uid, 'smmWorkSubmitted', { id });
      return { ok: true, id, status: 'review' };
    }
    patch.status = st;
    lines.push('স্ট্যাটাস: ' + SMM_STATUS_BN[st]);
    if (st === 'completed' && !num(o.delivered)) { patch.delivered = parseInt(o.qty || 0, 10); patch.progress = parseInt(o.qty || 0, 10); }
  }
  if (body.progress !== undefined) {
    const pr = Math.max(0, Math.min(parseInt(o.qty || 0, 10), parseInt(body.progress || 0, 10)));
    patch.progress = pr;
    if (pr > 0 && smmStatus(o.status) === 'pending' && body.status === undefined) patch.status = 'processing';
    lines.push('প্রোগ্রেস: ' + pr + '/' + parseInt(o.qty || 0, 10));
  }
  if (body.delivered !== undefined) {
    patch.delivered = Math.max(0, parseInt(body.delivered || 0, 10));
    lines.push('ডেলিভারি: ' + patch.delivered);
  }
  if (body.proof !== undefined) { patch.proof = clean(body.proof, 500); lines.push('প্রুফ আপডেট'); }
  if (body.adminNote !== undefined) { patch.adminNote = clean(body.adminNote, 300); lines.push('অ্যাডমিন নোট'); }
  if (body.target !== undefined && body.target && typeof body.target === 'object') {
    const t = Object.assign({}, o.target || {});
    Object.keys(body.target).forEach(k => { t[k] = clean(body.target[k], 300); });
    patch.target = t; lines.push('টার্গেট ঠিক করা হয়েছে');
  }

  /* রিফান্ড → ওয়ালেটে ফেরত (দ্বিগুণ রিফান্ড হবে না) */
  let refunded = 0;
  if (body.refund === true && !num(o.refundAmount)) {
    const amt = money(body.amount !== undefined ? body.amount : o.amount);
    const u = await db.get('users/' + o.userId).catch(() => null);
    if (!u) return { error: 'ইউজার পাওয়া যায়নি' };
    await db.update('users/' + o.userId, { walletBalance: money(num(u.walletBalance) + amt) }).catch(() => {});
    patch.refundAmount = amt; patch.refundedAt = now(); patch.status = 'refunded';
    refunded = amt;
    lines.push('রিফান্ড: ' + amt + ' টাকা ফেরত');
    await db.push('notices/' + o.userId, {
      title: '💰 SMM অর্ডার রিফান্ড', message: (o.serviceName || '') + ' — ' + amt + ' টাকা ওয়ালেটে ফেরত দেওয়া হয়েছে',
      at: now(), read: false, link: 'smm-orders', type: 'smm', level: 'success',
    }).catch(() => {});
  }

  const tl = listOf(o.timeline || null);
  tl.push({ at: now(), status: patch.status || smmStatus(o.status), by: uid, text: lines.join(' · ') || 'আপডেট' });
  patch.timeline = tl.slice(-25);

  await db.update('smm_orders/' + id, patch);
  await audit(uid, 'smmOrderUpdate', { id, status: patch.status || o.status, refunded });

  /* ইউজারকে নোটিশ + বটে মেসেজ */
  if (lines.length) {
    const st = patch.status || smmStatus(o.status);
    await db.push('notices/' + o.userId, {
      title: '📣 SMM আপডেট — ' + (SMM_STATUS_BN[st] || st),
      message: (o.serviceName || '') + ' · ' + lines.join(' · '),
      at: now(), read: false, link: 'smm-orders', type: 'smm',
      level: st === 'completed' ? 'success' : st === 'rejected' || st === 'refunded' ? 'error' : 'info',
    }).catch(() => {});
    const u = await db.get('users/' + o.userId).catch(() => null) || {};
    L.tgApi('sendMessage', {
      chat_id: String(u.telegramId || ''), parse_mode: 'HTML',
      text: '📣 <b>SMM আপডেট</b> — ' + (SMM_STATUS_BN[st] || st) + '\n\n' + clean(o.serviceName, 80) +
        '\n' + lines.join('\n') + (patch.proof ? '\n\n🔗 প্রুফ: ' + clean(patch.proof, 300) : '') +
        (patch.adminNote ? '\n💬 ' + clean(patch.adminNote, 200) : ''),
    }).catch(() => {});
  }
  return { ok: true, id, status: patch.status || smmStatus(o.status), refunded };
}

async function adminSmmDelete(uid, body) {
  const id = clean(body.id, 80);
  if (!id) return { error: 'আইডি নেই' };
  if (body.orders === true) {
    await db.set('smm_orders/' + id, null);
    await audit(uid, 'smmOrderDelete', { id });
    return { deleted: 'order' };
  }
  await db.set('smm_services/' + id, null);
  await audit(uid, 'smmServiceDelete', { id });
  return { deleted: 'service' };
}

/* অ্যাডমিন: বাল্ক রিমাইন্ডার — প্রসেসিং-এ ঝুলে থাকা অর্ডারের ইউজারদের */
async function adminSmmRemind(uid, body) {
  const id = clean(body.id, 80);
  const o = await db.get('smm_orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  const u = await db.get('users/' + o.userId).catch(() => null) || {};
  L.tgApi('sendMessage', {
    chat_id: String(u.telegramId || ''), parse_mode: 'HTML',
    text: '⏳ <b>আপনার SMM অর্ডার এখনো চলছে</b>\n\n' + clean(o.serviceName, 80) + '\n' +
      'প্রোগ্রেস: <b>' + parseInt(o.progress || 0, 10) + '/' + parseInt(o.qty || 0, 10) + '</b>\n' +
      'স্ট্যাটাস: ' + (SMM_STATUS_BN[smmStatus(o.status)] || '') + '\n\nদেরি হলে সাপোর্টে লিখুন।',
  }).catch(() => {});
  await audit(uid, 'smmRemind', { id });
  return { ok: true };
}

/* ═════════ ২৪) 🚧 মেইনটেন্যান্স মোড — চালু/বন্ধ + ইউজার-চ্যানেল নোটিফিকেশন ═════════ */

/* কে ঢুকতে পারবে: অ্যাডমিন সবসময়, চাইলে বাছাই করা টেস্টার */
async function maintenanceState() {
  const cfg = await cfgGet();
  const on = cfg.maintenance === true || String(cfg.maintenanceMode || '') === 'on';
  const until = num(cfg.maintenanceUntil);
  /* মেয়াদ শেষ হলে নিজেই বন্ধ ধরে নিই */
  const active = on && (!until || until > now());
  return {
    active, on, until,
    title: cfg.maintenanceTitle || 'সাময়িক বন্ধ',
    message: cfg.maintenanceMessage || 'আমরা সাইটে কাজ করছি — খুব শিগগিরই ফিরে আসছি। অর্ডার বা পেমেন্ট এই সময়ে করবেন না।',
    eta: cfg.maintenanceEta || '',
    allowAdmin: cfg.maintenanceAllowAdmin !== false,
    testers: Array.isArray(cfg.maintenanceTesters) ? cfg.maintenanceTesters.map(String) : [],
    supportLink: String(cfg.supportLink || '').trim(),
  };
}

/* পাবলিক: অ্যাপ খোলার আগেই মেইনটেন্যান্স দেখাবে */
async function publicMaintenance(actorUid) {
  const m = await maintenanceState();
  if (!m.active) return { ok: true, active: false };
  const isAdm = actorUid ? !!(await L.adminIdentity(actorUid)).isAdmin : false;
  return {
    ok: true, active: true, isAdmin: isAdm,
    show: !(isAdm && m.allowAdmin),
    title: m.title, message: m.message, eta: m.eta,
    until: m.until, supportLink: m.supportLink,
  };
}

/* অ্যাডমিন: চালু/বন্ধ + নোটিফিকেশন */
async function adminMaintenance(actorUid, body) {
  const m = await maintenanceState();
  /* ── শুধু অবস্থা জানতে চাইলে ── */
  if (!body.enable && !body.disable) {
    const all = listOf(await db.get('users').catch(() => null));
    return Object.assign({ ok: true }, m, {
      counts: { users: all.length, reachable: all.filter(u => u && u.telegramId && u.botBlocked !== true).length },
      channel: String((await cfgGet()).channel || ''),
      lastChange: num((await cfgGet()).maintenanceAt),
    });
  }

  const enable = body.enable === true;
  const patch = {
    maintenance: enable,
    maintenanceAt: now(),
    maintenanceBy: actorUid,
    maintenanceTitle: clean(body.title, 80) || m.title,
    maintenanceMessage: clean(body.message, 600) || m.message,
    maintenanceEta: clean(body.eta, 120),
    maintenanceAllowAdmin: body.allowAdmin !== false,
    maintenanceTesters: Array.isArray(body.testers) ? body.testers.map(x => clean(x, 40)).filter(Boolean).slice(0, 50) : m.testers,
  };
  /* মেয়াদ: ঘণ্টায় (0 = হাতে বন্ধ করা পর্যন্ত) */
  const hours = Math.max(0, Math.min(720, parseInt(body.hours || 0, 10) || 0));
  patch.maintenanceUntil = enable && hours ? now() + hours * 3600000 : 0;
  await db.update('config', patch);
  await audit(actorUid, enable ? 'maintenanceOn' : 'maintenanceOff', { hours, title: patch.maintenanceTitle });

  /* ── নোটিফিকেশন (ইচ্ছামতো) ── */
  const notify = body.notify !== false;
  const res = { ok: true, active: enable, until: patch.maintenanceUntil, notified: { users: 0, channel: false, failed: 0 } };
  if (!notify) return res;

  const cfg = Object.assign(await cfgGet(), patch);
  const bot = String(cfg.botUsername || 'adboxshopbot').replace(/^@/, '');
  const appUrl = (cfg.miniAppUrl || '').replace(/\/+$/, '') || ('https://' + bot + '.t.me');
  const text = enable
    ? '<b>🚧 ' + (patch.maintenanceTitle || 'সাময়িক বন্ধ') + '</b>\n━━━━━━━━━━━━━━━━━━\n\n'
      + (patch.maintenanceMessage || '') + '\n'
      + (patch.maintenanceEta ? '\n⏱ ' + patch.maintenanceEta : '')
      + (patch.maintenanceUntil ? '\n🕒 ফিরে আসব: ' + new Date(patch.maintenanceUntil + 6 * 3600000).toISOString().slice(0, 16).replace('T', ' ') + ' (BD)' : '')
      + '\n\n⚠️ এই সময়ে অর্ডার বা পেমেন্ট করবেন না — পরে তালা খুললে জানিয়ে দেব।'
    : '<b>✅ ' + (cfg.storeName || 'ADBOX') + ' আবার চালু!</b>\n━━━━━━━━━━━━━━━━━━\n\n'
      + 'আমাদের কাজ শেষ — সাইট আবার পুরোপুরি চালু হয়েছে। এখনই শপে ঢুকে অর্ডার করতে পারবেন।\n\n'
      + (patch.maintenanceMessage ? '<i>' + patch.maintenanceMessage + '</i>\n\n' : '')
      + 'কোনো সমস্যা হলে সাপোর্টে লিখুন।';
  const kb = { inline_keyboard: [[{ text: enable ? 'বিস্তারিত' : 'শপ খুলুন', web_app: { url: appUrl } }]] };

  /* ১) চ্যানেল/গ্রুপ */
  const targets = [];
  if (cfg.channel) targets.push(String(cfg.channel));
  if (cfg.notifyChatId && String(cfg.notifyChatId) !== String(cfg.channel)) targets.push(String(cfg.notifyChatId));
  for (const t of targets) {
    const r = await L.tgApi('sendMessage', { chat_id: t, parse_mode: 'HTML', text, reply_markup: kb }).catch(() => null);
    if (r && r.ok) res.notified.channel = true;
  }

  /* ২) ইউজারদের ইনবক্স (ব্যাচে, throttle সহ) */
  if (body.toUsers !== false) {
    const users = listOf(await db.get('users').catch(() => null))
      .filter(u => u && u.telegramId && u.botBlocked !== true).slice(0, 500);
    for (const u of users) {
      const chat = String(u.telegramId).replace(/^tg/, '');
      const r = await L.tgApi('sendMessage', { chat_id: chat, parse_mode: 'HTML', text, reply_markup: kb }).catch(() => null);
      if (r && r.ok) res.notified.users++; else res.notified.failed++;
      await new Promise(z => setTimeout(z, 45));           /* Telegram সীমা */
      /* অ্যাপ-নোটিশও (অ্যাপ খুললে দেখবে) */
      await db.push('notices/' + u._key, {
        title: enable ? '🚧 ' + (patch.maintenanceTitle || 'সাময়িক বন্ধ') : '✅ আবার চালু',
        message: patch.maintenanceMessage || '', at: now(), read: false,
        type: 'system', level: enable ? 'warning' : 'success',
      }).catch(() => {});
    }
  }
  await db.push('broadcast_log', { auto: true, tag: enable ? 'maintenance_on' : 'maintenance_off', targets: res.notified.users, at: now() }).catch(() => {});
  return res;
}

/* ───────── ২১) 📦 ম্যানুয়াল ডেলিভারি কিউ (লিংক ছাড়া পেইড অর্ডার) ───────── */
async function manualDeliveryList() {
  const all = listOf(await db.get('orders').catch(() => null));
  const rows = all.filter(o => !o.deliveredData && o.status !== 'rejected')
    .sort((a, b) => num(b.timestamp) - num(a.timestamp)).slice(0, 120)
    .map(o => ({
      id: o._key, user: o.userName, userId: o.userId, title: o.productTitle,
      amount: num(o.exactPriceNum), at: o.timestamp, status: o.status,
      payment: o.paymentMethod, trxId: o.trxId, seller: o.sellerId || '',
      hours: Math.max(0, Math.round((now() - num(o.timestamp)) / 3600000)),
      extra: o.userExtraText || '',
    }));
  return { pending: rows, count: rows.length };
}

/* একসাথে অনেক অর্ডারে লিংক বসানো (বাল্ক ডেলিভারি) */
async function adminBulkDeliver(uid, body) {
  const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
  const link = clean(body.link, 800);
  if (!ids.length) return { error: 'কোনো অর্ডার বাছা হয়নি' };
  if (!link) return { error: 'লিংক দিন' };
  const done = [];
  for (const id of ids) {
    const r = await adminSetOrder({ id, status: 'completed', deliver: link });
    if (r && r.updated) done.push(id);
  }
  await audit(uid, 'bulkDeliver', { count: done.length });
  return { delivered: done.length, total: ids.length };
}

/* ───────── ২০) 🧹 ডেটাবেস ক্লিনআপ — অপ্রয়োজনীয়/পুরনো নোড ─────────
   ধাপ ১: স্ক্যান (কী কী আছে, কত সাইজ, কোনটা কত পুরনো)
   ধাপ ২: ব্যাকআপ (backups/cleanup_ts — কিছু মুছলে আগে কপি)
   ধাপ ৩: মুছে ফেলা (allow-list থেকেই কেবল — ভুল করে কাজের ডেটা যাবে না) */
const KEEP_ROOTS = ['products', 'feed', 'users', 'orders', 'notices', 'config', 'admins', 'auth',
  'deposits', 'withdraw_requests', 'submitted_products', 'seller_payout_requests', 'support_tickets',
  'support_chat', 'support_threads', 'support_reply_map', 'thread_reply_map', 'coupons', 'reviews',
  'carts', 'referrals', 'affiliate_logs', 'audit_log', 'broadcast_log', 'broadcast_queue',
  'broadcast_ab', 'spin_log', 'backups', 'telegram_links', 'uid_to_telegram', 'tg_auth'];
/* এগুলো নিরাপদে মোছা যায় (কেবল সময়-সীমা দিয়ে) */
const CLEANABLE = [
  { key: 'audit_log', label: 'অডিট লগ', note: 'কে কী করল — পুরনো রেকর্ড' },
  { key: 'broadcast_log', label: 'ব্রডকাস্ট লগ', note: 'কোন পোস্ট কখন গেছে' },
  { key: 'spin_log', label: 'স্পিন লগ', note: 'স্পিন হুইল রেকর্ড' },
  { key: 'notices', label: 'পুরনো নোটিফিকেশন', note: 'ইউজারের পড়া নোটিশ (৭/৩০ দিনের পুরনো)' },
  { key: 'support_chat', label: 'পুরনো সাপোর্ট চ্যাট', note: 'বন্ধ হওয়া কথোপকথন' },
  { key: 'support_tickets', label: 'বন্ধ টিকেট', note: 'সমাধান হয়ে যাওয়া টিকেট' },
  { key: 'broadcast_ab', label: 'A/B টেস্ট ডেটা', note: 'পুরনো টেস্টের ফল' },
  { key: 'backups', label: 'পুরনো ব্যাকআপ', note: 'আগের অটো-ব্যাকআপ' },
];
const DELETE_FORBIDDEN = ['users', 'orders', 'products', 'config', 'admins', 'auth', 'deposits',
  'withdraw_requests', 'submitted_products', 'seller_payout_requests'];

function ageDays(ts) { return ts ? Math.floor((now() - num(ts)) / 86400000) : 9999; }

/* স্ক্যান: কোন নোডে কী আছে, কত কী, শেষ কত পুরনো */
async function adminCleanupScan(actorUid) {
  const role = await L.adminRole(actorUid);
  if (role !== 'full') return { error: 'শুধু ফুল অ্যাডমিন' };
  const roots = await db.get('').catch(() => null);   /* shallow নয় — পুরো ট্রি (ছোট স্টোরের জন্য ঠিক) */
  const rows = [];
  const all = Object.keys(roots || {});
  for (const k of all) {
    const v = roots[k];
    const isObj = v && typeof v === 'object';
    const cnt = isObj ? Object.keys(v).length : 0;
    let latest = 0;
    if (isObj) for (const c of Object.values(v)) { const t = num((c && (c.at || c.updatedAt || c.createdAt || c.joinDate || c.timestamp)) || 0); if (t > latest) latest = t; }
    rows.push({
      key: k, count: cnt, bytes: JSON.stringify(v || null).length,
      latestAt: latest || null, ageDays: latest ? ageDays(latest) : null,
      known: KEEP_ROOTS.indexOf(k) !== -1,
      cleanable: CLEANABLE.some(c => c.key === k),
    });
  }
  rows.sort((a, b) => b.bytes - a.bytes);
  const unknown = rows.filter(r => !r.known && !r.cleanable);
  return {
    nodes: rows, unknown: unknown.map(r => ({ key: r.key, count: r.count, bytes: r.bytes })),
    options: CLEANABLE, keep: KEEP_ROOTS, totalBytes: rows.reduce((a, r) => a + r.bytes, 0),
  };
}

/* ব্যাকআপ + որոշակի বয়সের পুরনো এন্ট্রি মুছে ফেলা */
async function adminCleanupRun(actorUid, body) {
  if ((await L.adminRole(actorUid)) !== 'full') return { error: 'শুধু ফুল অ্যাডমিন' };
  const days = Math.max(1, Math.min(365, num(body.days) || 30));
  let targets = Array.isArray(body.nodes) ? body.nodes.map(String) : [];
  if (body.unknown === true) {
    const sc = await adminCleanupScan(actorUid);
    targets = targets.concat((sc.unknown || []).map(u => u.key));
  }
  targets = targets.filter(k => DELETE_FORBIDDEN.indexOf(k) === -1);
  /* ডুপ্লিকেট সরাই — নাহলে একই নোড দুইবার প্রসেস হয়ে রিপোর্টে removed=0 দেখাত */
  const allowed = Array.from(new Set(targets.filter(k => CLEANABLE.some(c => c.key === k) || (body.unknown === true && KEEP_ROOTS.indexOf(k) === -1))));
  if (!allowed.length) return { error: 'মোছার মতো কিছু বাছা হয়নি' };
  if (body.dryRun === true) return { dryRun: true, wouldDelete: allowed, days };

  /* ১) ব্যাকআপ */
  const stamp = now();
  const backup = {};
  for (const k of allowed) backup[k] = await db.get(k).catch(() => null);
  await db.set('backups/cleanup_' + stamp, { at: stamp, by: actorUid, nodes: allowed, days, data: backup }).catch(() => {});

  /* ২) মুছে ফেলা — বয়স-ভিত্তিক */
  const cut = now() - days * 86400000;
  const report = {};
  for (const k of allowed) {
    const v = await db.get(k).catch(() => null);
    if (!v || typeof v !== 'object') { report[k] = { removed: 0 }; continue; }
    const keep = {}, removed = [];
    for (const [id, item] of Object.entries(v)) {
      const t = num((item && (item.at || item.updatedAt || item.createdAt || item.joinDate || item.timestamp)) || 0);
      if (t && t < cut) removed.push(id); else keep[id] = item;
    }
    if (removed.length) {
      await db.set(k, Object.keys(keep).length ? keep : null);
      for (const id of removed) await db.set(k + '/' + id, null).catch(() => {});
    }
    report[k] = { removed: removed.length, kept: Object.keys(keep).length };
  }
  await audit(actorUid, 'cleanup', { nodes: allowed, days, report });
  return { done: true, backupId: 'cleanup_' + stamp, days, report };
}

/* ───────── ১৯) DB ব্যাকআপ ───────── */
/* ১৫) অ্যাডমিন → ইউজার সরাসরি মেসেজ (অ্যাপের ভেতরে + Telegram-এ) */
async function adminMessageUser(uid, body) {
  const target = clean(body.uid, 100), text = clean(body.text, 1500);
  if (!target) return { error: 'ইউজার বাছুন' };
  if (!text) return { error: 'বার্তা লিখুন' };
  const u = await db.get('users/' + target).catch(() => null);
  if (!u) return { error: 'ইউজার পাওয়া যায়নি' };
  await db.push('notices/' + target, {
    title: clean(body.subject, 60) || 'অ্যাডমিনের বার্তা', message: text,
    at: now(), read: false, link: '', type: 'admin', level: 'info',
  }).catch(() => {});
  let tgOk = false;
  const chatId = String(u.telegramId || '').replace(/^tg/, '');
  if (chatId && body.viaTelegram !== false) {
    const r = await L.tgApi('sendMessage', {
      chat_id: chatId, parse_mode: 'HTML',
      text: '<b>' + (clean(body.subject, 60) || 'অ্যাডমিনের বার্তা') + '</b>\n\n' + text + '\n\n<i>— ' + (await cfgGet()).storeName + '</i>',
    }).catch(() => null);
    tgOk = !!(r && r.ok);
  }
  await audit(uid, 'messageUser', { target, tgOk });
  return { sent: true, inApp: true, telegram: tgOk };
}

/* ১৩) অ্যাডমিন চাইলে সাথে সাথে হট-সেল ডাইজেস্ট / নতুন প্রোডাক্ট পোস্ট পাঠাতে পারবে */
async function adminRunHotDigest() {
  const cfg = await cfgGet();
  const list = listOf(await db.get('products').catch(() => null))
    .filter(p => p && p.status !== 'draft' && p.status !== 'hidden' && num(p.soldCount) > 0);
  if (!list.length) return { okCount: 0, targets: 0, reason: 'বিক্রি হওয়া প্রোডাক্ট নেই' };
  const targets = [];
  if (cfg.channel) targets.push(cfg.channel);
  if (cfg.notifyChatId && String(cfg.notifyChatId) !== String(cfg.channel)) targets.push(cfg.notifyChatId);
  if (cfg.hotSalesToUsers === true) {
    const users = listOf(await db.get('users').catch(() => null));
    users.filter(u => u && u.telegramId && u.botBlocked !== true).slice(0, 500).forEach(u => targets.push(String(u.telegramId)));
  }
  if (!targets.length) return { okCount: 0, targets: 0, reason: 'চ্যানেল/গ্রুপ সেট নেই' };
  const top = list.slice().sort((a, b) => parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10))[0];
  let okCount = 0;
  for (const t of targets) {
    const r = await AP.send(t, AP.hotSalesDigest(list, cfg), AP.imgOf(top, cfg), cfg, '', null);
    if (r && r.ok) okCount++;
    await new Promise(z => setTimeout(z, 40));
  }
  await db.update('config', { lastHotDailyAt: now() }).catch(() => {});
  await audit('admin', 'runHotDigest', { okCount, targets: targets.length });
  return { okCount, targets: targets.length };
}

async function adminAuditLog() {
  const all = listOf(await db.get('audit_log').catch(() => null))
    .sort((a, b) => num(b.at) - num(a.at)).slice(0, 80)
    .map(a => ({ by: a.by || a.uid || 'admin', action: a.action, at: a.at, meta: a.meta || a.detail }));
  return { events: all };
}
async function adminBackup(uid) {
  const nodes = ['config', 'users', 'products', 'orders', 'deposits', 'withdraw_requests',
    'submitted_products', 'reviews', 'notices', 'carts', 'support_tickets', 'broadcast_queue', 'leaderboard'];
  const dump = { at: now(), version: 'v2', nodes: {} };
  for (const n of nodes) {
    dump.nodes[n] = await db.get(n).catch(() => null);
  }
  const compact = { at: dump.at, version: dump.version, counts: {} };
  Object.keys(dump.nodes).forEach(k => {
    const v = dump.nodes[k];
    compact.counts[k] = v ? Object.keys(v).length : 0;
  });
  await db.set('backups/' + Math.floor(now() / 1000), compact).catch(() => {});
  await audit(uid, 'backup', compact.counts);
  const json = JSON.stringify(dump);
  return { counts: compact.counts, sizeKb: Math.round(json.length / 1024), dump: json.length < 900000 ? json : null, tooBig: json.length >= 900000 };
}

/* ───────── ৯) ফিচার টগল (অ্যাডমিন) ───────── */
async function adminFeatures(uid, body) {
  if (!body || body.features === undefined) {
    const cfg = await cfgGet();
    return { features: Object.assign({}, cfg.features || {}), available: FEATURE_LIST };
  }
  const next = {};
  FEATURE_LIST.forEach(k => {
    if (body.features && body.features[k] !== undefined) next[k] = body.features[k] !== false;
  });
  await db.update('config', { features: Object.assign({}, (await cfgGet()).features || {}, next) });
  if (body.depositBonus !== undefined) {
    await db.set('config/depositBonus', {
      min: num(body.depositBonus.min || 500), percent: num(body.depositBonus.percent || 0), max: num(body.depositBonus.max || 0),
    });
  }
  if (body.spin !== undefined) await db.set('config/spin', { cooldownHours: num(body.spin.cooldownHours || 24) });
  await audit(uid, 'setFeatures', next);
  return { saved: true, features: next };
}

/* ───────── boostSales (পুরনো ফিচার — অটো প্রোমো + সোশ্যাল প্রুফ) ───────── */
async function boostSales(uid, body) {
  const cfg = await cfgGet();
  const kind = clean(body.kind, 30) || 'featured';
  const chatId = clean(body.chatId, 80) || cfg.channel || cfg.notifyChatId || '';
  if (!chatId) return { error: 'চ্যানেল সেট নেই' };
  const products = listOf(await db.get('products').catch(() => null)).filter(p => p.status !== 'hidden' && p.status !== 'draft');
  if (!products.length) return { error: 'কোনো প্রোডাক্ট নেই' };
  const pickOne = kind === 'top'
    ? products.slice().sort((a, b) => parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10))[0]
    : products[Math.floor(Math.random() * products.length)];
  const cur = cfg.currencySymbol || '৳';
  const price = priceOf(pickOne);
  const text = '🔥 <b>' + (pickOne.title || '') + '</b>\n\n💰 ' + cur + price + '\n\n📱 মিনি-অ্যাপে অর্ডার করুন।';
  const botUser = (cfg.botUsername || 'adboxshopbot').replace(/^@/, '');
  const markup = { inline_keyboard: [[{ text: '🛍 শপ খুলুন', web_app: { url: cfg.miniAppUrl || ('https://' + botUser + '.t.me') } }]] };
  const r = pickOne.thumbnail
    ? await L.tgApi('sendPhoto', { chat_id: chatId, photo: pickOne.thumbnail, caption: text, parse_mode: 'HTML', reply_markup: markup })
    : await L.tgApi('sendMessage', { chat_id: chatId, text, parse_mode: 'HTML', reply_markup: markup });
  /* সোশ্যাল প্রুফ বুস্ট (পুরনো ফিচার — চাইলে বন্ধ) */
  const fakeOn = !(cfg.features && cfg.features.boostSales === false);
  if (fakeOn && r && r.ok) {
    await db.update('products/' + pickOne._key, { soldCount: parseInt(pickOne.soldCount || 0, 10) + 1 + Math.floor(Math.random() * 3) }).catch(() => {});
  }
  await db.push('broadcast_log', { boost: true, chatId, ok: !!(r && r.ok), at: now() }).catch(() => {});
  await audit(uid, 'boostSales', { productId: pickOne._key, ok: !!(r && r.ok) });
  return { ok: !!(r && r.ok), product: pickOne.title, chatId, error: r && !r.ok ? r.description : undefined };
}

/* ───────────────────── ROUTER ───────────────────── */
/* এরর-এর সাথে দরকারি ফ্ল্যাগগুলোও ক্লায়েন্টে পাঠাই (স্টক শেষ / মেইনটেন্যান্স / ব্যান) */
const ERR_FLAGS = ['outOfStock', 'maintenance', 'banned', 'level', 'until', 'duplicate', 'typeDisabled', 'typeBlocked', 'depositOff', 'sellerOff', 'badCategory', 'needPrice', 'tgOnly', 'notPublished', 'published', 'needTgBrief'];
const out = (res, x) => {
  if (x && x.error) {
    const extra = {};
    ERR_FLAGS.forEach(k => { if (x[k] !== undefined) extra[k] = x[k]; });
    return L.fail(res, x.error, x.code || undefined, extra);
  }
  return L.ok(res, x);
};

module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  let body = {};
  try { body = await L.readBody(req); } catch (e) { return L.fail(res, 'bad body'); }
  const action = String(body.action || (req.query && req.query.action) || '');

  /* লগইন ছাড়া */
  if (action === 'store') { try { return L.ok(res, await publicStore()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'supportInfo') { try { return L.ok(res, await supportInfo()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'features') { try { const cfg = await cfgGet(); return L.ok(res, { features: Object.assign({}, cfg.features || {}), spin: cfg.spin || {}, depositBonus: cfg.depositBonus || {} }); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'leaderboard') { try { return L.ok(res, await leaderboard()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'inlineSearch') { try { return L.ok(res, { results: await inlineSearch((req.query && req.query.q) || body.q) }); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'branding') { try { return L.ok(res, await publicBranding()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'storeCatalogMeta') { try { return out(res, storeCatMeta()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'ping') return L.ok(res, { now: now(), v: 'v2.1' });
  if (action === 'reviewsFor') { try { return L.ok(res, await reviewsFor(body)); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'couponPreview') { try { return out(res, await couponCheck(clean(body.uid, 100) || 'guest', body)); } catch (e) { return L.fail(res, e.message, 500); } }

  try {
    const uid = await L.verifyIdToken(body.idToken);
    if (!uid) return L.fail(res, 'সেশন নেই — আবার লগইন করুন', 401);
    const isAdminUser = await L.isAdmin(uid, null);

    switch (action) {
      case 'adminStoreCatalogFull': return out(res, await adminStoreCatalogFull(uid));
      case 'adminStoreSeed': return out(res, await storeCatalogSeed(uid, body));
      case 'me': return out(res, await me(uid));
      case 'myAdminInfo': return out(res, await myAdminInfo(uid));
      case 'supportThreadTest': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return L.ok(res, await supportThreadTest(uid)); }
      case 'updateProfile': return out(res, await updateProfile(uid, body));
      case 'wishlistToggle': return out(res, await toggleWishlist(uid, body));
      case 'orders': return out(res, await listOrders(uid));
      case 'buy': return out(res, await buy(uid, body));
      case 'notices': return out(res, await listNotices(uid));
      case 'noticesRead': return out(res, await markNoticesRead(uid));
      case 'markWelcomed': return out(res, await markWelcomed(uid));
      case 'supportMessage': return out(res, await supportMessage(uid, body));
      case 'supportThreadMessage': return out(res, await supportThreadMessage(uid, body));
      case 'mySupportChat': return out(res, await mySupportChat(uid));
      case 'submitExtraInfo': return out(res, await submitExtraInfo(uid, body));
      case 'submitReview': return out(res, await submitReview(uid, body));
      case 'reviewsFor': return out(res, await reviewsFor(body));
      case 'couponCheck': return out(res, await couponCheck(uid, body));
      case 'claimReferralCoupon': return out(res, await claimReferralCoupon(uid, body));
      case 'depositRequest': return out(res, await depositRequest(uid, body));
      case 'withdrawRequest': return out(res, await withdrawRequest(uid, body));
      case 'walletHistory': return out(res, await walletHistory(uid));
      case 'sellerStats': return out(res, await sellerStats(uid));
      case 'sellerSubmit': return out(res, await sellerSubmit(uid, body));
      case 'saveProduct': return out(res, await saveProduct(uid, isAdminUser, body));
      case 'deleteProduct': return out(res, await deleteProduct(uid, isAdminUser, body));
      case 'spinStatus': return out(res, await spinStatus(uid));
      case 'spinPlay': return out(res, await spinPlay(uid));
      case 'leaderboard': return out(res, await leaderboard());
      case 'createTicket': return out(res, await createTicket(uid, body));
      case 'myTickets': return out(res, await myTickets(uid));
      case 'ticketThread': return out(res, await ticketThread(uid, body));
      case 'addTicketMessage': return out(res, await addTicketMessage(uid, body));
      case 'cartGet': return out(res, await cartGet(uid));
      case 'cartSet': return out(res, await cartSet(uid, body));
      case 'resendLink': return out(res, await resendLink(uid, body));
      case 'membershipStatus': return out(res, await membershipStatus(uid));
      case 'sellerPayoutRequest': return out(res, await sellerPayoutRequest(uid, body));
      case 'segmentsForMe': return out(res, await segmentInfo());
      case 'abClick': return out(res, await abClick(uid, body));
      case 'scheduleBroadcast': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await scheduleBroadcast(uid, body)); }
      case 'listBroadcastQueue': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await listBroadcastQueue()); }
      case 'segmentInfo': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await segmentInfo()); }
      case 'startAbTest': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await startAbTest(uid, body)); }
      case 'abStats': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await abStats()); }
      case 'boostSales': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await boostSales(uid, body)); }
      /* 🆕 রাউন্ড ৭: ম্যানুয়াল ডেলিভারি + ইমপোর্টার (নাম admin দিয়ে শুরু নয়, তাই এখানে) */
      case 'importPreview': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await importPreview(uid, body)); }
      case 'importDraft': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await importDraft(uid, body)); }
      case 'manualDeliveryList': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await manualDeliveryList()); }
      /* 📣 SMM সার্ভিস */
      case 'smmServices': return out(res, await smmServices(uid));
      case 'smmOrder': return out(res, await smmOrder(uid, body));
      case 'mySmmOrders': return out(res, await mySmmOrders(uid));
      case 'smmApprove': return out(res, await smmApprove(uid, body));
      case 'adminSmmServices': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSmmServices()); }
      case 'adminSaveSmmService': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSaveSmmService(uid, body)); }
      case 'adminSmmOrders': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSmmOrders(body)); }
      case 'adminSmmUpdate': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSmmUpdate(uid, body)); }
      case 'adminSmmDelete': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSmmDelete(uid, body)); }
      case 'adminSmmRemind': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSmmRemind(uid, body)); }
      /* 🗂 SMM ক্যাটালগ (techsmm ডেটা) */
      case 'smmCatalogPlatforms': return out(res, await smmCatalogPlatforms(uid));
      case 'smmCatalogCats': return out(res, await smmCatalogCats(uid, body));
      case 'smmCatalogList': return out(res, await smmCatalogList(uid, body));
      case 'smmOrderCatalog': return out(res, await smmOrderFromCatalog(uid, body));
      case 'smmCatalogStats': return out(res, await smmCatalogStats(uid));
      case 'adminSmmCatalogSync': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await smmCatalogSync(uid, body)); }
      case 'adminSmmPricing': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await smmCatalogPricing(uid, body)); }
      /* 🤖 টেলিগ্রাম বট/অ্যাপ বিল্ড */
      case 'tgBuilderOptions': return out(res, Object.assign({ ok: true }, tgBuilderOptions()));
      case 'adminTgBriefs': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminTgBriefs(body)); }
      case 'adminTgBuildUpdate': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminTgBuildUpdate(uid, body)); }
      /* 🏅 ব্যাজ ও রেটিং */
      case 'adminBadges': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminBadges()); }
      case 'adminBadgeSet': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminBadgeSet(uid, body)); }
      /* 📥 SMM প্যাকেজ ইমপোর্ট (techsmm স্টাইল) */
      case 'smmImportPreview': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await smmImportPreview(body)); }
      case 'smmImportSave': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await smmImportSave(uid, body)); }
      case 'adminCatalog': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminCatalog()); }
      case 'adminCatalogSet': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminCatalogSet(uid, body)); }
      /* 📝 পোস্ট রিভিউ ও অ্যাপ্রুভাল */
      case 'draftsList': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await draftsList(body)); }
      case 'draftReview': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await draftReview(uid, body)); }
      case 'draftApprove': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await draftApprove(uid, body)); }
      case 'draftBulk': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await draftBulk(uid, body)); }
      /* 🙋 কাস্টম রিকোয়েস্ট — ইউজার + অ্যাডমিন */
      case 'reqCreate': return out(res, await reqCreate(uid, body));
      case 'reqMine': return out(res, await reqMine(uid, body));
      case 'reqCancel': return out(res, await reqCancel(uid, body));
      case 'adminReqList': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminReqList(body)); }
      case 'adminReqGet': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminReqGet(body)); }
      case 'adminReqReply': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminReqReply(uid, body)); }
      /* 🖼 নিজের সাইটে ছবি (রিকোয়েস্টের ছবি) */
      case 'uploadImage': return out(res, await adminUploadImage(body));
      /* 🆕 একাধিক সোর্স সাইট + অটো সংগ্রহ */
      case 'adminSources': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSources(uid, body)); }
      case 'autoCollect': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await autoCollect(body)); }
      case 'adminDupScan': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminDupScan()); }
      case 'adminUploadImage': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminUploadImage(body)); }
      /* 🆕 ইউজার ম্যানেজমেন্ট */
      case 'adminUserList': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminUserList(uid, body)); }
      case 'adminUserDetail': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminUserDetail(uid, body)); }
      case 'adminBanUser': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminBanUser(uid, body)); }
      case 'adminManageAdmin': { if (isAdminUser && (await L.adminRole(uid)) === 'full') return out(res, await adminManageAdmin(uid, body)); return L.fail(res, 'শুধু ফুল অ্যাডমিন', 403); }
      /* 🚧 মেইনটেন্যান্স */
      case 'maintenance': return out(res, await publicMaintenance(uid));
      case 'adminMaintenance': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminMaintenance(uid, body)); }
      case 'adminBulkDeliver': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminBulkDeliver(uid, body)); }
      default: break;
    }

    if (action.indexOf('admin') === 0) {
      if (!isAdminUser) {
        return L.fail(res, 'অ্যাডমিন অনুমতি নেই', 403, {
          debug: {
            uid: String(uid),
            userTelegramId: String((await db.get('users/' + uid + '/telegramId').catch(() => '')) || ''),
            envAdminTg: String(process.env.ADMIN_TG_IDS || '').split(',').map(x => x.trim()).filter(Boolean),
            envAdminUids: String(process.env.ADMIN_UIDS || '').split(',').map(x => x.trim()).filter(Boolean),
          },
        });
      }
      switch (action) {
        case 'adminOverview': return out(res, await adminOverview());
        case 'adminOrders': return out(res, await adminOrders(body));
        case 'adminSetOrder': return out(res, await adminSetOrder(body));
        case 'adminUsers': return out(res, await adminUsers(body));
        case 'adminSetUser': return out(res, await adminSetUser(uid, body));
        case 'adminDeposits': return out(res, await adminDeposits());
        case 'adminSetDeposit': return out(res, await adminSetDeposit(body));
        case 'adminWithdrawals': return out(res, await adminWithdrawals());
        case 'adminSetWithdraw': return out(res, await adminSetWithdraw(body));
        case 'adminSubmissions': return out(res, await adminSubmissions());
        case 'adminReviewSubmission': return out(res, await adminReviewSubmission(body));
        case 'adminSetTopProduct': return out(res, await adminSetTopProduct(uid, body));
        case 'adminSaveConfig': return out(res, await adminSaveConfig(body));
      case 'adminMethods': return out(res, await adminMethods(body));
        case 'adminBroadcast': return out(res, await adminBroadcast(body));
        case 'adminNotice': return out(res, await adminNotice(body));
        case 'adminSetAdmins': return out(res, await adminSetAdmins(uid, body));
              case 'adminSellerEarnings': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSellerEarnings()); }
              case 'adminReleaseEarnings': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminReleaseEarnings(uid, body)); }
              case 'adminTickets': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminTickets()); }
              case 'adminPayouts': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminPayouts()); }
              case 'adminSetPayout': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSetPayout(uid, body)); }
              case 'adminRoles': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminAdminList(uid)); }
              case 'adminSetRole': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminSetRole(uid, body)); }
              case 'adminBackup': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminBackup(uid)); }
              case 'adminCleanupScan': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminCleanupScan(uid)); }
              case 'adminCleanupRun': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminCleanupRun(uid, body)); }
              case 'adminFeatures': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminFeatures(uid, body)); }
              case 'adminAuditLog': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminAuditLog()); }
              case 'adminDailyReport': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await dailyReport()); }
              case 'adminRunQueue': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await runBroadcastQueue()); }
              case 'adminRunHotDigest': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminRunHotDigest()); }
              case 'adminMessageUser': { if (!isAdminUser) return L.fail(res, 'শুধু অ্যাডমিন', 403); return out(res, await adminMessageUser(uid, body)); }

        default: return L.fail(res, 'অজানা অ্যাডমিন action: ' + action, 404);
      }
    }

    return L.fail(res, 'অজানা action: ' + action, 404);
  } catch (e) {
    return L.fail(res, (e && e.message) || e, 500);
  }
};

/* tg.js / cron.js-এর জন্য */
module.exports.autoCollectRun = autoCollect;      /* ক্রন থেকে সোর্স সাইট ঘোরা */
module.exports.uploadToStorage = uploadToStorage;
module.exports.fetchPostPreview = fetchPostPreview;
module.exports.ticketReplyFromTelegram = ticketReplyFromTelegram;
module.exports.threadReplyToUser = threadReplyToUser;
module.exports.ensureThread = ensureThread;
module.exports.notifyAdminsOfTicket = notifyAdminsOfTicket;
