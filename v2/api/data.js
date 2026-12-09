/* POST /api/data — সব ডেটা অপারেশন এক জায়গায়
   body: { action, idToken, ...ফিল্ড }                                      */
const L = require('./_lib');
const db = L.db;

const money = (n) => Math.round((parseFloat(n) || 0) * 100) / 100;
const priceOf = (p) => {
  const reg = parseFloat(p.regularPrice || p.price || 0);
  const dis = parseFloat(p.discountPrice || p.salePrice || 0);
  return (dis > 0 && dis < reg) ? dis : reg;
};
const listOf = (val) => (val ? Object.entries(val).map(([k, v]) => Object.assign({ _key: k }, v)) : []);
const clean = (s, n) => String(s == null ? '' : s).slice(0, n || 500);

/* ───────────────────── PUBLIC (লগইন ছাড়া) ───────────────────── */
async function publicStore() {
  const [products, cfg, feed] = await Promise.all([
    db.get('products').catch(() => null),
    db.get('config').catch(() => null),
    db.get('feed').catch(() => null),
  ]);
  const active = listOf(products).filter(p => p && p.status !== 'hidden' && p.status !== 'draft');
  return {
    storeName: (cfg && cfg.storeName) || 'ADBOX Tele Shop',
    currency: (cfg && cfg.currencySymbol) || '৳',
    features: (cfg && cfg.features) || {},
    products: active.map(p => ({
      id: p._key, title: p.title || p.name || 'Untitled',
      regularPrice: parseFloat(p.regularPrice || p.price || 0),
      discountPrice: parseFloat(p.discountPrice || p.salePrice || 0),
      price: priceOf(p), thumb: p.thumbnail || p.thumb || p.image || '',
      description: p.description || '', category: p.category || '',
      stock: parseInt(p.stock || 0, 10), soldCount: parseInt(p.soldCount || 0, 10),
      flash: !!(p.flashSale && p.flashSale.active),
    })),
    liveFeed: listOf(feed).slice(-15).reverse(),
  };
}

/* ───────────────────── USER ───────────────────── */
async function getUser(uid) {
  const u = await db.get('users/' + uid).catch(() => ({}));
  return Object.assign({}, u || {}, { uid });
}

async function updateProfile(uid, body) {
  const allow = ['firstName', 'username', 'phone', 'address', 'photoUrl'];
  const patch = {};
  allow.forEach(k => { if (body[k] !== undefined) patch[k] = clean(body[k], 160); });
  if (Object.keys(patch).length) await db.update('users/' + uid, patch);
  return { saved: Object.keys(patch) };
}

async function listOrders(uid) {
  const all = listOf(await db.get('orders').catch(() => null))
    .filter(o => String(o.userId) === String(uid))
    .map(o => ({
      id: o._key, productId: o.productId, productTitle: o.productTitle,
      amount: o.exactPriceNum || parseFloat(String(o.amount || '0').replace(/[^\d.]/g, '')) || 0,
      status: o.status || 'pending', paymentMethod: o.paymentMethod || '',
      timestamp: o.timestamp || 0, deliveredData: o.deliveredData || '',
    }))
    .sort((a, b) => b.timestamp - a.timestamp);
  return { orders: all };
}

async function buy(uid, body) {
  const productId = clean(body.productId, 80);
  const product = await db.get('products/' + productId).catch(() => null);
  if (!product) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };

  const user = await getUser(uid);
  const base = priceOf(product);
  const payType = body.paymentType === 'wallet' ? 'wallet' : 'manual';
  const cfg = (await db.get('config').catch(() => null)) || {};
  const cur = cfg.currencySymbol || '৳';

  /* ফ্ল্যাশ সেল */
  let price = base, flashPct = 0;
  const fsale = (cfg.flashSale) || {};
  if (fsale.active === true && parseFloat(fsale.endsAt || 0) > Date.now() && parseFloat(fsale.percent || 0) > 0) {
    flashPct = parseFloat(fsale.percent);
    price = money(base * (100 - flashPct) / 100);
  }

  /* কুপন */
  let couponCode = '', couponDiscount = 0;
  const code = clean(body.couponCode, 40).toUpperCase();
  if (code) {
    const c = await db.get('coupons/' + code).catch(() => null);
    if (c && c.active !== false) {
      const used = await db.get('coupons/' + code + '/usedBy/' + uid).catch(() => null);
      if (!used) {
        if (c.type === 'percent' || c.percent) couponDiscount = money(price * parseFloat(c.percent || c.value || 0) / 100);
        else couponDiscount = parseFloat(c.value || c.amount || 0);
        couponDiscount = Math.min(couponDiscount, price);
      }
    } else if (body.requireCoupon) {
      return { error: 'কুপন কোড সঠিক নয়' };
    }
  }
  const finalPrice = money(price - couponDiscount);

  /* ওয়ালেট পেমেন্ট */
  let instant = false;
  if (payType === 'wallet') {
    const bal = parseFloat(user.walletBalance || 0);
    if (bal < finalPrice) return { error: 'ওয়ালেটে পর্যাপ্ত টাকা নেই (দরকার ' + cur + finalPrice + ')' };
    await db.update('users/' + uid, { walletBalance: money(bal - finalPrice) });
    instant = !!(product.deliveryLink || product.deliveryType === 'auto');
  }

  /* ডেলিভারি লিংক/ডেটা */
  let deliveredData = '';
  if (instant && product.deliveryLink) deliveredData = String(product.deliveryLink);

  const orderId = await db.push('orders', {
    userId: uid,
    userName: user.firstName || user.username || 'User',
    productId, productTitle: product.title || product.name || '',
    productLogo: product.thumbnail || '',
    amount: finalPrice + ' BDT', exactPriceNum: finalPrice,
    paymentMethod: payType === 'wallet' ? 'Wallet Balance' : clean(body.paymentMethod, 60),
    senderNumber: payType === 'wallet' ? ('Wallet (ID: ' + uid + ')') : clean(body.senderNumber, 40),
    trxId: payType === 'wallet' ? ('WALLET_' + Date.now().toString(36).toUpperCase()) : clean(body.trxId, 60),
    message: clean(body.message, 400),
    couponUsed: couponCode, flashSalePercent: flashPct,
    sellerId: product.sellerId || '',
    status: instant ? 'completed' : 'pending',
    deliveredData,
    timestamp: Date.now(),
  });

  await db.update('products/' + productId, { soldCount: parseInt(product.soldCount || 0, 10) + 1 });
  if (couponCode) await db.set('coupons/' + couponCode + '/usedBy/' + uid, true);
  await db.push('notices/' + uid, {
    title: instant ? '✅ অর্ডার সম্পন্ন' : '🛒 অর্ডার জমা হয়েছে',
    message: '\"' + (product.title || '') + '\" — ' + cur + finalPrice,
    at: Date.now(), read: false, link: 'orders',
  }).catch(() => {});

  /* বটে নোটিফিকেশন (থাকলে) */
  await L.tgApi('sendMessage', {
    chat_id: String(user.telegramId || ''), parse_mode: 'HTML',
    text: (instant ? '✅ <b>অর্ডার সম্পন্ন</b>' : '🛒 <b>অর্ডার জমা হয়েছে</b>') +
      '\n\n' + (product.title || '') + '\nপরিমাণ: <b>' + cur + finalPrice + '</b>' +
      (instant && deliveredData ? '\n\n🔗 ডেলিভারি: ' + deliveredData : '\n\nঅ্যাডমিন যাচাই করলে ডেলিভারি পাবেন।'),
  }).catch(() => {});

  return { orderId, status: instant ? 'completed' : 'pending', amount: finalPrice, deliveredData };
}

async function listNotices(uid) {
  const n = listOf(await db.get('notices/' + uid).catch(() => null))
    .map(x => Object.assign({}, x, { id: x._key }))
    .sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 40);
  const unread = n.filter(x => !x.read).length;
  return { notices: n, unread };
}
async function markNoticesRead(uid) {
  const n = await db.get('notices/' + uid).catch(() => null) || {};
  const patch = {};
  Object.keys(n).forEach(k => { if (!n[k].read) patch[k + '/read'] = true; });
  if (Object.keys(patch).length) await db.update('notices/' + uid, patch);
  return { cleared: Object.keys(patch).length };
}

/* ───────────────────── SELLER ───────────────────── */
async function sellerStats(uid) {
  const products = listOf(await db.get('products').catch(() => null)).filter(p => String(p.sellerId || '') === String(uid));
  const orders = listOf(await db.get('orders').catch(() => null)).filter(o => String(o.sellerId || '') === String(uid));
  const logs = listOf(await db.get('users/' + uid + '/seller_logs').catch(() => null));
  const earned = logs.reduce((s, x) => s + (parseFloat(x.amount) || 0), 0);
  return { products: products.length, orders: orders.length, earned: money(earned), logs: logs.slice(-20) };
}
async function saveProduct(uid, isAdminUser, body) {
  const p = body.product || {};
  if (!p.title) return { error: 'প্রোডাক্টের নাম দিন' };
  const rec = {
    title: clean(p.title, 120), description: clean(p.description, 2000),
    regularPrice: money(p.regularPrice), discountPrice: money(p.discountPrice),
    thumbnail: clean(p.thumb || p.thumbnail, 500), category: clean(p.category, 60),
    stock: parseInt(p.stock || 0, 10), deliveryLink: clean(p.deliveryLink, 800),
    deliveryType: p.deliveryType === 'auto' ? 'auto' : 'manual',
    status: p.status === 'draft' ? 'draft' : 'active', updatedAt: Date.now(),
  };
  if (body.id) {
    const cur = await db.get('products/' + body.id).catch(() => null);
    if (!cur) return { error: 'প্রোডাক্ট পাওয়া যায়নি' };
    if (!isAdminUser && String(cur.sellerId || '') !== String(uid)) return { error: 'এটা আপনার প্রোডাক্ট নয়' };
    await db.update('products/' + body.id, rec);
    return { id: body.id, updated: true };
  }
  rec.sellerId = uid; rec.createdAt = Date.now(); rec.soldCount = 0;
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
  const [users, orders, products, cfg] = await Promise.all([
    db.get('users').catch(() => null), db.get('orders').catch(() => null),
    db.get('products').catch(() => null), db.get('config').catch(() => null),
  ]);
  const o = listOf(orders), u = listOf(users);
  const revenue = o.filter(x => x.status === 'completed').reduce((s, x) => s + (parseFloat(x.exactPriceNum) || 0), 0);
  return {
    counts: { users: u.length, products: listOf(products).length, orders: o.length, pending: o.filter(x => x.status === 'pending').length },
    revenue: money(revenue),
    recentOrders: o.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 25)
      .map(x => ({ id: x._key, user: x.userName || x.userId, title: x.productTitle, amount: parseFloat(x.exactPriceNum) || 0, status: x.status, at: x.timestamp })),
    config: cfg || {},
  };
}
async function adminOrders(body) {
  const all = listOf(await db.get('orders').catch(() => null));
  const status = body.status || '';
  const rows = (status ? all.filter(o => o.status === status) : all)
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 100)
    .map(o => ({
      id: o._key, userId: o.userId, user: o.userName || o.userId, title: o.productTitle,
      amount: parseFloat(o.exactPriceNum) || 0, status: o.status || 'pending',
      trxId: o.trxId || '', method: o.paymentMethod || '', at: o.timestamp,
    }));
  return { orders: rows };
}
async function adminSetOrder(body) {
  const id = clean(body.id, 80), status = clean(body.status, 20);
  if (!['pending', 'completed', 'rejected', 'processing'].includes(status)) return { error: 'ভুল স্ট্যাটাস' };
  const o = await db.get('orders/' + id).catch(() => null);
  if (!o) return { error: 'অর্ডার পাওয়া যায়নি' };
  const patch = { status: status, updatedAt: Date.now() };
  if (body.deliver && status === 'completed') patch.deliveredData = clean(body.deliver, 800);
  await db.update('orders/' + id, patch);
  await db.push('notices/' + o.userId, {
    title: status === 'completed' ? '✅ অর্ডার ডেলিভারি হয়েছে' : status === 'rejected' ? '❌ অর্ডার বাতিল' : '🔄 অর্ডার আপডেট',
    message: (o.productTitle || '') + (patch.deliveredData ? '\n🔗 ' + patch.deliveredData : ''),
    at: Date.now(), read: false, link: 'orders',
  }).catch(() => {});
  await L.tgApi('sendMessage', {
    chat_id: String(o.userId).replace(/^tg/, ''), parse_mode: 'HTML',
    text: (status === 'completed' ? '✅ <b>অর্ডার ডেলিভারি হয়েছে</b>' : status === 'rejected' ? '❌ <b>অর্ডার বাতিল হয়েছে</b>' : '🔄 <b>অর্ডার আপডেট</b>') +
      '\n\n' + (o.productTitle || '') + (patch.deliveredData ? '\n\n🔗 ' + patch.deliveredData : ''),
  }).catch(() => {});
  return { updated: true, status };
}
async function adminUsers(body) {
  const all = listOf(await db.get('users').catch(() => null));
  const q = clean(body.q, 60).toLowerCase();
  const rows = (q ? all.filter(u => JSON.stringify(u).toLowerCase().includes(q)) : all)
    .sort((a, b) => (b.joinDate || 0) - (a.joinDate || 0)).slice(0, 100)
    .map(u => ({
      uid: u._key, name: u.firstName || u.username || '', tg: u.telegramId || '',
      balance: parseFloat(u.walletBalance || 0), status: u.status || 'active', joined: u.joinDate || 0,
    }));
  return { users: rows };
}
async function adminSetUser(body) {
  const uid = clean(body.uid, 100), patch = {};
  if (body.balance !== undefined) patch.walletBalance = money(body.balance);
  if (body.status) patch.status = clean(body.status, 20);
  if (body.isAdmin !== undefined) {
    await db.set('admins/' + uid, body.isAdmin ? true : null);
  }
  if (!Object.keys(patch).length && body.isAdmin === undefined) return { error: 'কিছু দেওয়া হয়নি' };
  if (Object.keys(patch).length) await db.update('users/' + uid, patch);
  return { updated: true, patch };
}
async function adminSaveConfig(body) {
  const cfg = (await db.get('config').catch(() => null)) || {};
  const allow = ['storeName', 'currencySymbol', 'botUsername', 'miniAppUrl', 'notifyChatId', 'channel',
    'autoBroadcast', 'broadcastIntervalHours', 'broadcastSource', 'flashSale', 'sellerPlatformFee',
    'directCommission', 'lifetimeCommission', 'withdrawSystemEnabled', 'minWithdraw', 'depositBonus'];
  const patch = {};
  allow.forEach(k => { if (body.config && body.config[k] !== undefined) patch[k] = body.config[k]; });
  if (body.config && body.config.features) patch.features = Object.assign({}, cfg.features || {}, body.config.features);
  if (!Object.keys(patch).length) return { error: 'কিছু দেওয়া হয়নি' };
  await db.update('config', patch);
  return { saved: Object.keys(patch), config: Object.assign({}, cfg, patch) };
}
async function adminBroadcast(body) {
  /* এখানেই অটো-পোস্ট/ব্রডকাস্ট — Apps Script ছাড়াই, Vercel থেকে */
  const text = clean(body.text, 3500);
  const photo = clean(body.photo, 800);
  const target = body.target === 'chat' ? 'chat' : 'channel';
  const cfg = (await db.get('config').catch(() => null)) || {};
  const chatId = target === 'channel' ? (cfg.channel || '') : (cfg.notifyChatId || '');
  if (!chatId) return { error: 'চ্যানেল/চ্যাট সেট করা নেই (Settings-এ দিন)' };

  const payload = { chat_id: chatId, parse_mode: 'HTML', disable_web_page_preview: false };
  let r;
  if (photo) r = await L.tgApi('sendPhoto', Object.assign({ photo, caption: text }, payload));
  else r = await L.tgApi('sendMessage', Object.assign({ text }, payload));
  await db.push('broadcast_log', { text, photo, target, chatId, ok: !!(r && r.ok), at: Date.now() }).catch(() => {});
  return r && r.ok ? { sent: true, chatId } : { error: (r && r.description) || 'পাঠানো যায়নি' };
}
async function adminSetAdmins(body) {
  const ids = (body.tgIds || []).map(s => String(s).trim()).filter(Boolean);
  await db.set('config/adminTelegramIds', ids.length ? ids : null);
  return { adminTelegramIds: ids };
}


/* ───────────────────── ডিপোজিট / সাপোর্ট ───────────────────── */
async function depositRequest(uid, body) {
  const amount = money(body.amount), trx = clean(body.trxId, 60);
  if (!amount || amount <= 0) return { error: 'পরিমাণ দিন' };
  if (!trx) return { error: 'TrxID দিন' };
  const id = await db.push('deposits', {
    userId: uid, amount, trxId: trx, status: 'pending', at: Date.now(), method: clean(body.method, 40) || 'bKash/Nagad',
  });
  await db.push('notices/' + uid, {
    title: '💰 ডিপোজিট অনুরোধ', message: money(amount) + ' — ' + cur + ' (TrxID ' + trx + ') যাচাই হচ্ছে',
    at: Date.now(), read: false, link: 'wallet',
  }).catch(() => {});
  return { depositId: id, status: 'pending' };
}
var cur = '৳';

async function createTicket(uid, body) {
  const msg = clean(body.message, 1500);
  if (!msg) return { error: 'বার্তা লিখুন' };
  const id = await db.push('support_tickets', { userId: uid, message: msg, status: 'open', at: Date.now() });
  return { ticketId: id };
}
async function adminDeposits(body) {
  const all = listOf(await db.get('deposits').catch(() => null))
    .sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 80)
    .map(d => ({ id: d._key, userId: d.userId, amount: d.amount, trxId: d.trxId, status: d.status, at: d.at }));
  return { deposits: all };
}
async function adminSetDeposit(body) {
  const id = clean(body.id, 80), st = clean(body.status, 20);
  if (!['approved', 'rejected'].includes(st)) return { error: 'ভুল স্ট্যাটাস' };
  const d = await db.get('deposits/' + id).catch(() => null);
  if (!d) return { error: 'পাওয়া যায়নি' };
  if (d.status === 'approved') return { error: 'আগেই অনুমোদিত' };
  await db.update('deposits/' + id, { status: st, at2: Date.now() });
  if (st === 'approved') {
    const u = await db.get('users/' + d.userId).catch(() => ({})) || {};
    const bal = parseFloat(u.walletBalance || 0) + parseFloat(d.amount || 0);
    await db.update('users/' + d.userId, { walletBalance: money(bal) });
    await db.push('notices/' + d.userId, {
      title: '✅ ডিপোজিট অনুমোদিত', message: money(d.amount) + ' ওয়ালেটে যোগ হয়েছে',
      at: Date.now(), read: false, link: 'wallet',
    }).catch(() => {});
  }
  return { updated: true, status: st };
}

/* ───────────────────── ROUTER ───────────────────── */
/* ⚠️ হ্যান্ডলার {error:...} ফেরালে সেটা ব্যর্থতা — ok:true নয় */
const out = (res, x) => (x && x.error) ? L.fail(res, x.error) : L.ok(res, x);
module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  let body = {};
  try { body = await L.readBody(req); } catch (e) { return L.fail(res, 'bad body'); }
  const action = String(body.action || (req.query && req.query.action) || '');

  /* লগইন ছাড়া */
  if (action === 'store') { try { return out(res, await publicStore()); } catch (e) { return L.fail(res, e.message, 500); } }
  if (action === 'ping') return L.ok(res, { now: Date.now(), v: 'v2' });

  /* লগইন দরকার */
  try {
    const uid = await L.verifyIdToken(body.idToken);
    if (!uid) return L.fail(res, 'সেশন নেই — আবার লগইন করুন', 401);
    const isAdminUser = await L.isAdmin(uid, null);

    switch (action) {
      case 'me': {
        const u = await getUser(uid);
        const admins = uid ? await db.get('admins').catch(() => null) : null;
        return L.ok(res, { user: u, isAdmin: isAdminUser, adminList: isAdminUser ? admins : null });
      }
      case 'updateProfile': return out(res, await updateProfile(uid, body));
      case 'orders': return out(res, await listOrders(uid));
      case 'buy': return out(res, await buy(uid, body));
      case 'depositRequest': return out(res, await depositRequest(uid, body));
      case 'createTicket': return out(res, await createTicket(uid, body));
      case 'notices': return out(res, await listNotices(uid));
      case 'noticesRead': return out(res, await markNoticesRead(uid));
      case 'sellerStats': return out(res, await sellerStats(uid));
      case 'saveProduct': return out(res, await saveProduct(uid, isAdminUser, body));
      case 'deleteProduct': return out(res, await deleteProduct(uid, isAdminUser, body));

      /* অ্যাডমিন */
      case 'adminOverview': case 'adminOrders': case 'adminSetOrder': case 'adminUsers':
      case 'adminDeposits': case 'adminSetDeposit': case 'adminSetUser': case 'adminSaveConfig': case 'adminBroadcast': case 'adminSetAdmins': {
        if (!isAdminUser) return L.fail(res, 'অ্যাডমিন অনুমতি নেই', 403);
        if (action === 'adminOverview') return out(res, await adminOverview());
        if (action === 'adminOrders') return out(res, await adminOrders(body));
        if (action === 'adminSetOrder') return out(res, await adminSetOrder(body));
        if (action === 'adminUsers') return out(res, await adminUsers(body));
        if (action === 'adminDeposits') return out(res, await adminDeposits(body));
        if (action === 'adminSetDeposit') return out(res, await adminSetDeposit(body));
        if (action === 'adminSetUser') return out(res, await adminSetUser(body));
        if (action === 'adminSaveConfig') return out(res, await adminSaveConfig(body));
        if (action === 'adminBroadcast') return out(res, await adminBroadcast(body));
        if (action === 'adminSetAdmins') return out(res, await adminSetAdmins(body));
        break;
      }
      default: return L.fail(res, 'অজানা action: ' + action, 404);
    }
  } catch (e) {
    return L.fail(res, (e && e.message) || e, 500);
  }
};
