/* ══════════════════════════════════════════════════════════════════════════
   ADBOX Tele SHOP v2 — সব ডেটা অপারেশন এক জায়গায় (Vercel + Firebase)
   body: { action, idToken, ... }
   ══════════════════════════════════════════════════════════════════════════ */
const L = require('./_lib');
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
async function publicBranding() {
  const cfg = await cfgGet();
  return {
    storeName: cfg.storeName || 'ADBOX Tele SHOP',
    storeTitle: cfg.storeTitle || 'ADBOX Tele SHOP',
    storeTagline: cfg.storeTagline || 'সব ডিজিটাল প্রোডাক্ট এক জায়গায়',
    storeLogo: cfg.storeLogo || '/logo.svg',
    dashboardTitle: cfg.dashboardTitle || 'ADBOX Tele SHOP ড্যাশবোর্ড',
    botUsername: (cfg.botUsername || 'adboxshopbot').replace(/^@/, ''),
    supportLink: cfg.supportLink || '',
    currency: cfg.currencySymbol || '৳',
  };
}

async function publicStore() {
  const [products, cfg, feed] = await Promise.all([
    db.get('products').catch(() => null),
    cfgGet(),
    db.get('feed').catch(() => null),
  ]);
  const list = listOf(products).filter(p => p.status !== 'hidden' && p.status !== 'draft');
  const cats = cfg.categories
    ? (Array.isArray(cfg.categories) ? cfg.categories : Object.values(cfg.categories)).filter(Boolean)
    : [];

  return {
    storeName: cfg.storeName || 'ADBOX Tele SHOP',
    storeTitle: cfg.storeTitle || 'ADBOX Tele SHOP',
    storeTagline: cfg.storeTagline || 'সব ডিজিটাল প্রোডাক্ট এক জায়গায়',
    storeLogo: cfg.storeLogo || '/logo.svg',
    dashboardTitle: cfg.dashboardTitle || 'ADBOX Tele SHOP ড্যাশবোর্ড',
    currency: cfg.currencySymbol || '৳',
    currencyCode: cfg.currencyCode || 'BDT',
    botUsername: (cfg.botUsername || 'adboxshopbot').replace(/^@/, ''),
    supportLink: cfg.supportLink || '',
    marquee: cfg.marquee || '🏷️ অর্ডারের আগে নিয়ম ও শর্তাবলী পড়ে নিন — এখানে ক্লিক করুন।',
    categories: cats,
    terms: cfg.terms || {},
    sellerTerms: cfg.sellerTerms || {},
    paymentMethods: cfg.paymentMethods || [],
    withdrawMethods: cfg.withdrawMethodsList || cfg.withdrawMethods || [],
    minWithdraw: num(cfg.minWithdraw || 0),
    withdrawEnabled: cfg.withdrawSystemEnabled !== false,
    support: cfg.supportLink || '',
    sellerFeePct: num(cfg.sellerPlatformFee || 20),
    directCommission: num(cfg.directCommission || 0),
    lifetimeCommission: num(cfg.lifetimeCommission || 0),
    referralCoupons: cfg.referralCoupons || [],
    flashSale: cfg.flashSale || null,
    features: cfg.features || {},
    products: list.map(p => ({
      id: p._key,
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
  const isAdm = !!(admins && (admins[uid] === true || admins[uid]));
  return {
    user: u,
    uid,
    isAdmin: isAdm,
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
  const productId = clean(body.productId, 80);
  const product = await db.get('products/' + productId).catch(() => null);
  if (!product) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };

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
    status: instant ? 'completed' : 'pending',
    deliveredData,
    timestamp: now(),
  });

  await db.update('products/' + productId, { soldCount: parseInt(product.soldCount || 0, 10) + 1 });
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
      (instant && deliveredData ? '\n\n🔗 <a href="' + deliveredData + '">ডাউনলোড লিংক</a>' : '\n\nঅ্যাডমিন যাচাই করে ডেলিভারি দেবেন।'),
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

  return { orderId, status: instant ? 'completed' : 'pending', amount: price, deliveredData };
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
  return {
    products: mine.length, sales: sold.length,
    pending: money(pending), approved: money(approved), earned: money(pending + approved),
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
    status: 'pending', timestamp: now(),
  });
  return { submissionId: id, status: 'pending' };
}

async function saveProduct(uid, isAdminUser, body) {
  const p = body.product || {};
  if (!clean(p.title)) return { error: 'প্রোডাক্টের নাম দিন' };
  const rec = {
    title: clean(p.title, 120), description: safeHtml(clean(p.description, 3000)),
    regularPrice: money(p.regularPrice), discountPrice: money(p.discountPrice),
    thumbnail: clean(p.thumb, 500), category: clean(p.category, 60) || 'all',
    stock: parseInt(p.stock || 0, 10), deliveryLink: clean(p.deliveryLink, 800),
    demoLink: clean(p.demoLink, 300), deliveryType: p.deliveryLink ? 'auto' : 'manual',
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
  const q = clean(body.q, 60).toLowerCase();
  const admins = await db.get('admins').catch(() => null) || {};
  return {
    users: (q ? all.filter(u => JSON.stringify(u).toLowerCase().indexOf(q) !== -1) : all)
      .sort((a, b) => (b.joinDate || 0) - (a.joinDate || 0)).slice(0, 100)
      .map(u => ({
        uid: u._key, name: u.firstName || u.username || '', tg: u.telegramId || '',
        balance: num(u.walletBalance), status: u.status || 'active', joined: u.joinDate || 0,
        isAdmin: !!(admins[u._key] === true || admins[u._key]),
      })),
  };
}

async function adminSetUser(body) {
  const uid = clean(body.uid, 100);
  if (!uid) return { error: 'uid নেই' };
  const patch = {};
  if (body.balance !== undefined) patch.walletBalance = money(body.balance);
  if (body.status) patch.status = clean(body.status, 20);
  if (Object.keys(patch).length) await db.update('users/' + uid, patch);
  if (body.isAdmin !== undefined) await db.set('admins/' + uid, body.isAdmin ? true : null);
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
    const u = await db.get('users/' + d.userId).catch(() => null) || {};
    const bal = money(num(u.walletBalance) + num(d.amount));
    await db.update('users/' + d.userId, { walletBalance: bal });
    await db.push('notices/' + d.userId, {
      title: '✅ ডিপোজিট অনুমোদিত', message: num(d.amount) + ' ওয়ালেটে যোগ হয়েছে',
      at: now(), read: false, link: 'wallet-deposit', type: 'wallet', level: 'success',
    }).catch(() => {});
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
    'minWithdraw', 'depositBonus', 'supportLink', 'marquee', 'categories', 'paymentMethods',
    'withdrawMethodsList', 'referralCoupons', 'terms', 'sellerTerms', 'features'];
  const patch = {};
  allow.forEach(k => { if (body.config && body.config[k] !== undefined) patch[k] = body.config[k]; });
  if (body.config && body.config.features) patch.features = Object.assign({}, cfg.features || {}, body.config.features);
  if (!Object.keys(patch).length) return { error: 'কিছু দেওয়া হয়নি' };
  await db.update('config', patch);
  return { saved: Object.keys(patch) };
}

/* ───────── অ্যাডমিন: পেমেন্ট মেথড / উইথড্র মেথড / ক্যাটাগরি (সেটিংসের ভেতরেই) ───────── */
async function adminMethods(body) {
  const cfg = await cfgGet();
  const touch = { updatedAt: now() };

  if (body.paymentMethods !== undefined) {
    const list = (Array.isArray(body.paymentMethods) ? body.paymentMethods : [])
      .map(m => ({
        name: clean(m && m.name, 40),
        number: clean(m && m.number, 120),
        desc: clean(m && m.desc, 200),
        active: m && m.active === false ? false : true,
      }))
      .filter(m => m.name);
    if (list.length > 30) return { error: 'সর্বোচ্চ ৩০টি মেথড' };
    await db.set('config/paymentMethods', list.length ? list : null);
  }

  if (body.withdrawMethods !== undefined) {
    const list = (Array.isArray(body.withdrawMethods) ? body.withdrawMethods : [])
      .map(m => ({ name: clean(m && m.name, 40), desc: clean(m && m.desc, 200), active: m && m.active === false ? false : true }))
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

async function adminSetAdmins(body) {
  const ids = (body.tgIds || []).map(s => String(s).trim()).filter(Boolean);
  await db.set('config/adminTelegramIds', ids.length ? ids : null);
  return { adminTelegramIds: ids };
}

/* ───────────────────── ROUTER ───────────────────── */
const out = (res, x) => (x && x.error) ? L.fail(res, x.error) : L.ok(res, x);

module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  let body = {};
  try { body = await L.readBody(req); } catch (e) { return L.fail(res, 'bad body'); }
  const action = String(body.action || (req.query && req.query.action) || '');

  /* লগইন ছাড়া */
  if (action === 'store') { try { return L.ok(res, await publicStore()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'branding') { try { return L.ok(res, await publicBranding()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'ping') return L.ok(res, { now: now(), v: 'v2.1' });
  if (action === 'reviewsFor') { try { return L.ok(res, await reviewsFor(body)); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'couponPreview') { try { return out(res, await couponCheck(clean(body.uid, 100) || 'guest', body)); } catch (e) { return L.fail(res, e.message, 500); } }

  try {
    const uid = await L.verifyIdToken(body.idToken);
    if (!uid) return L.fail(res, 'সেশন নেই — আবার লগইন করুন', 401);
    const isAdminUser = await L.isAdmin(uid, null);

    switch (action) {
      case 'me': return out(res, await me(uid));
      case 'updateProfile': return out(res, await updateProfile(uid, body));
      case 'wishlistToggle': return out(res, await toggleWishlist(uid, body));
      case 'orders': return out(res, await listOrders(uid));
      case 'buy': return out(res, await buy(uid, body));
      case 'notices': return out(res, await listNotices(uid));
      case 'noticesRead': return out(res, await markNoticesRead(uid));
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
      default: break;
    }

    if (action.indexOf('admin') === 0) {
      if (!isAdminUser) return L.fail(res, 'অ্যাডমিন অনুমতি নেই', 403);
      switch (action) {
        case 'adminOverview': return out(res, await adminOverview());
        case 'adminOrders': return out(res, await adminOrders(body));
        case 'adminSetOrder': return out(res, await adminSetOrder(body));
        case 'adminUsers': return out(res, await adminUsers(body));
        case 'adminSetUser': return out(res, await adminSetUser(body));
        case 'adminDeposits': return out(res, await adminDeposits());
        case 'adminSetDeposit': return out(res, await adminSetDeposit(body));
        case 'adminWithdrawals': return out(res, await adminWithdrawals());
        case 'adminSetWithdraw': return out(res, await adminSetWithdraw(body));
        case 'adminSubmissions': return out(res, await adminSubmissions());
        case 'adminReviewSubmission': return out(res, await adminReviewSubmission(body));
        case 'adminSaveConfig': return out(res, await adminSaveConfig(body));
      case 'adminMethods': return out(res, await adminMethods(body));
        case 'adminBroadcast': return out(res, await adminBroadcast(body));
        case 'adminNotice': return out(res, await adminNotice(body));
        case 'adminSetAdmins': return out(res, await adminSetAdmins(body));
        default: return L.fail(res, 'অজানা অ্যাডমিন action: ' + action, 404);
      }
    }

    return L.fail(res, 'অজানা action: ' + action, 404);
  } catch (e) {
    return L.fail(res, (e && e.message) || e, 500);
  }
};
