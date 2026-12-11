/* GET /api/cron — সব অটো-কাজ এক জায়গায় (Vercel Cron / cron-job.org)
   ১) অটো-ব্রডকাস্ট  ২) নতুন প্রোডাক্ট শো-অফ  ৩) দৈনিক হট সেল (চ্যানেল+গ্রুপ+ইউজার)
   ৪) শিডিউলড কিউ  ৫) দৈনিক রিপোর্ট  ৬) কার্ট রিমাইন্ডার  ৭) লগ পরিষ্কার
   Apps Script / BotFather trigger কিছুই লাগে না। */
const L = require('./_lib');
const AP = require('./autopost');

const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
const listOf = (o) => (o && typeof o === 'object' ? Object.entries(o).map(([k, v]) => Object.assign({ _key: k }, v)) : []);
const num = (v) => { const n = parseFloat(String(v == null ? 0 : v).replace(/[^\d.-]/g, '')); return isNaN(n) ? 0 : n; };

module.exports = async (req, res) => {
  /* সুরক্ষা: Vercel Cron নিজে থেকেই Authorization: Bearer <CRON_SECRET> পাঠায়।
     বাইরের ক্রন সার্ভিসের জন্য ?key=<CRON_SECRET> ও চলে। */
  if (L.ENV.cronSecret) {
    const got = String((req.headers && req.headers.authorization) || '');
    const key = String((req.query && (req.query.key || req.query.secret)) || '');
    const okHeader = got === 'Bearer ' + L.ENV.cronSecret;
    const okKey = !!key && key === L.ENV.cronSecret;
    if (!okHeader && !okKey) return L.fail(res, 'unauthorized', 401);
  }

  const host = req.headers.host || '';

  /* টার্গেট লিস্ট: চ্যানেল + গ্রুপ(notifyChatId) [+ চাইলে সব ইউজারের ইনবক্স] */
  async function broadcastTargets(c, flag) {
    const t = [];
    if (c.channel) t.push({ id: c.channel, kind: 'channel' });
    if (c.notifyChatId && String(c.notifyChatId) !== String(c.channel)) t.push({ id: c.notifyChatId, kind: 'group' });
    /* গ্রুপ/চ্যানেল বাদে চ্যানেলের ডিফল্ট — কোনো টার্গেট না থাকলে কিছুই পাঠাই না */
    /* ঘন ঘন অটো-ব্রডকাস্ট ডিফল্টে ইউজারকে যায় না; নতুন প্রোডাক্ট ও দৈনিক হট সেল ডিফল্টে যায় */
    const on = flag === 'broadcastToUsers' ? c[flag] === true : c[flag] !== false;
    if (flag && on) {
      const users = listOf(await L.db.get('users').catch(() => null));
      users.filter(u => u && u.telegramId && u.botBlocked !== true).slice(0, 500)
        .forEach(u => t.push({ id: String(u.telegramId), kind: 'user', uid: u._key }));
    }
    return t;
  }
  /* একই টেক্সট সব টার্গেটে — Telegram সীমা রক্ষা করে (ইউজারদের মধ্যে ব্যাচ) */
  async function sendAll(targets, text, photo, c, h, tag) {
    let okCount = 0, fail = 0;
    for (const tg of targets) {
      const r = await AP.send(tg.id, text, photo, c, h);
      if (r && r.ok) okCount++; else fail++;
      if (tg.kind === 'user') await new Promise(z => setTimeout(z, 45));
    }
    await L.db.push('broadcast_log', { auto: true, tag, targets: targets.length, okCount, at: Date.now() }).catch(() => {});
    return { tag, okCount, fail, targets: targets.length };
  }

  const cfg = (await L.db.get('config').catch(() => null)) || {};
  const features = cfg.features || {};
  const out = { at: Date.now(), ran: [] };
  const cur = cfg.currencySymbol || '৳';
  const botUser = (cfg.botUsername || 'adboxshopbot').replace(/^@/, '');
  const appUrl = (cfg.miniAppUrl || '').replace(/\/+$/, '') || ('https://' + botUser + '.t.me');
  const markup = { inline_keyboard: [[{ text: '🛍 শপ খুলুন', web_app: { url: appUrl } }]] };

  /* ───────── ১) অটো-ব্রডকাস্ট (চ্যানেল + গ্রুপ + চাইলে ইউজার) ───────── */
  const auto = cfg.autoBroadcast === true || (cfg.autoBroadcast && cfg.autoBroadcast.enabled === true);
  const hours = parseFloat(cfg.broadcastIntervalHours || 6);
  const last = parseFloat(cfg.lastAutoBroadcastAt || 0);

  if (!auto) {
    out.ran.push({ broadcast: 'skipped', reason: 'autoBroadcast বন্ধ' });
  } else if (hours > 0 && Date.now() - last < hours * 3600 * 1000) {
    out.ran.push({ broadcast: 'skipped', reason: 'এখনো সময় হয়নি (' + hours + 'ঘ)', nextAt: last + hours * 3600 * 1000 });
  } else {
    const source = cfg.broadcastSource || 'product';
    let text = '', photo = '', pid = '';

    if (source === 'custom' && cfg.broadcastCustomText) {
      text = String(cfg.broadcastCustomText);
    } else if (source === 'flash' && cfg.flashSale && cfg.flashSale.active) {
      text = '⚡ <b>ফ্ল্যাশ সেল চলছে!</b>\n\n' + parseInt(cfg.flashSale.percent || 0) + '% ছাড় — সীমিত সময়ের জন্য।\n\n🛍 মিনি-অ্যাপে কিনুন।';
    } else {
      const list = listOf(await L.db.get('products').catch(() => null))
        .filter(p => p && p.status !== 'draft' && p.status !== 'hidden' && num(p.stock) !== 0);
      if (!list.length) {
        out.ran.push({ broadcast: 'skipped', reason: 'কোনো প্রোডাক্ট নেই' });
      } else {
        const p = source === 'top'
          ? list.slice().sort((a, b) => parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10))[0]
          : pick(list);
        photo = AP.imgOf(p, cfg);
        pid = p._key;
        text = AP.productCard(p, cfg, { head: '🔥 <b>আজকের সেরা ডিল</b>' });
      }
    }

    if (text) {
      const targets = await broadcastTargets(cfg, 'broadcastToUsers');
      out.ran.push({ broadcast: await sendAll(targets, text, photo, cfg, host, 'auto') });
      await L.db.update('config', { lastAutoBroadcastAt: Date.now() }).catch(() => {});
      if (pid) await L.db.update('config', { lastBroadcastProductId: pid }).catch(() => {});
    }
  }

  /* ───────── ২) নতুন প্রোডাক্ট শো-অফ (যোগ হওয়ার সাথে সাথে একবার) ───────── */
  try {
    if (AP.featOn(features, 'newProductPost') && (cfg.newProductPost !== false)) {
      const list = listOf(await L.db.get('products').catch(() => null))
        .filter(p => p && p.status !== 'draft' && p.status !== 'hidden' && num(p.stock) !== 0);
      const seen = Object.keys(cfg.postedProducts || {});
      const fresh = list.filter(p => seen.indexOf(p._key) === -1)
        .sort((a, b) => num(b.createdAt) - num(a.createdAt));
      if (fresh.length) {
        const targets = await broadcastTargets(cfg, 'newProductToUsers');
        let posted = 0;
        for (const p of fresh.slice(0, 3)) {
          const r = await sendAll(targets, AP.newProductPost(p, cfg), AP.imgOf(p, cfg), cfg, host, 'newProduct');
          await L.db.update('config/postedProducts', { [p._key]: Date.now() }).catch(() => {});
          if (r && r.okCount) posted++;
        }
        out.ran.push({ newProducts: posted, pending: Math.max(0, fresh.length - 3) });
      } else {
        out.ran.push({ newProducts: 'skipped', reason: 'নতুন প্রোডাক্ট নেই' });
      }
    }
  } catch (e) {}

  /* ───────── ৩) দৈনিক হট সেল ডাইজেস্ট — দিনে একবার ───────── */
  try {
    const lastHot = num(cfg.lastHotDailyAt);
    const hotOn = AP.featOn(features, 'dailyHotSales') && cfg.dailyHotSales !== false;
    if (hotOn && Date.now() - lastHot > 20 * 3600 * 1000) {
      const list = listOf(await L.db.get('products').catch(() => null))
        .filter(p => p && p.status !== 'draft' && p.status !== 'hidden' && num(p.soldCount) > 0);
      if (list.length) {
        const top = list.slice().sort((a, b) => parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10))[0];
        const targets = await broadcastTargets(cfg, 'hotSalesToUsers');
        const r = await sendAll(targets, AP.hotSalesDigest(list, cfg), AP.imgOf(top, cfg), cfg, host, 'hotSales');
        await L.db.update('config', { lastHotDailyAt: Date.now() }).catch(() => {});
        out.ran.push({ hotSales: r });
      } else {
        out.ran.push({ hotSales: 'skipped', reason: 'বিক্রি হওয়া প্রোডাক্ট নেই' });
      }
    }
  } catch (e) {}

  /* ───────── ৪) শিডিউলড কিউ (১০) ───────── */
  try {
    const due = listOf(await L.db.get('broadcast_queue').catch(() => null))
      .filter(x => x && !x.sent && num(x.sendAt) <= Date.now());
    for (const item of due.slice(0, 5)) {
      const target = item.target === 'chat' ? (cfg.notifyChatId || '') : (cfg.channel || '');
      if (!target) { out.ran.push({ queue: item._key, error: 'চ্যাট সেট নেই' }); continue; }
      const payload = { chat_id: target, parse_mode: 'HTML' };
      const r2 = item.photo
        ? await L.tgApi('sendPhoto', Object.assign({ photo: item.photo, caption: item.text }, payload))
        : await L.tgApi('sendMessage', Object.assign({ text: item.text }, payload));
      await L.db.update('broadcast_queue/' + item._key, { sent: true, sentAt: Date.now(), ok: !!(r2 && r2.ok) }).catch(() => {});
      out.ran.push({ queue: item._key, ok: !!(r2 && r2.ok) });
    }
  } catch (e) {}

  /* ───────── ৫) দৈনিক রিপোর্ট (১৫) — ২০ ঘণ্টায় একবার ───────── */
  try {
    const lastDaily = num(cfg.lastDailyReportAt);
    if (features.dailyReport !== false && cfg.notifyChatId && Date.now() - lastDaily > 20 * 3600 * 1000) {
      const all = listOf(await L.db.get('orders').catch(() => null));
      const dayAgo = Date.now() - 86400000;
      const today = all.filter(o => num(o.timestamp) >= dayAgo);
      const done = today.filter(o => o.status === 'completed');
      const revenue = done.reduce((a, o) => a + num(o.exactPriceNum), 0);
      await L.tgApi('sendMessage', {
        chat_id: cfg.notifyChatId, parse_mode: 'HTML',
        text: '📊 <b>দৈনিক রিপোর্ট — ADBOX Tele SHOP</b>\n\n'
          + '🛒 নতুন অর্ডার: <b>' + today.length + '</b> (সম্পন্ন ' + done.length + ')\n'
          + '💰 আয়: <b>' + cur + revenue.toFixed(2) + '</b>\n'
          + '⏳ অপেক্ষমাণ: <b>' + all.filter(o => o.status === 'pending').length + '</b>',
      }).catch(() => {});
      await L.db.update('config', { lastDailyReportAt: Date.now() }).catch(() => {});
      out.ran.push({ dailyReport: true });
    }
  } catch (e) {}

  /* ───────── ৬) কার্ট রিমাইন্ডার (৫) ───────── */
  try {
    if (features.cartReminder !== false) {
      const carts = listOf(await L.db.get('carts').catch(() => null));
      let sentCart = 0;
      for (const c of carts.slice(0, 60)) {
        const items = listOf(c.items || {});
        if (!items.length) continue;
        if (Date.now() - num(c.updatedAt) < 2 * 3600000) continue;
        if (num(c.remindedAt) && Date.now() - num(c.remindedAt) < 24 * 3600000) continue;
        const u = await L.db.get('users/' + c._key).catch(() => null);
        if (!u || !u.telegramId) continue;
        const prod = await L.db.get('products/' + items[0].productId).catch(() => null);
        await L.db.set('carts/' + c._key + '/remindedAt', Date.now()).catch(() => {});
        await L.db.push('notices/' + c._key, {
          title: '🛒 কার্টে প্রোডাক্ট আছে', message: ((prod && prod.title) || '') + ' — এখনই কিনুন',
          at: Date.now(), read: false, link: '', type: 'order', level: 'info',
        }).catch(() => {});
        await L.tgApi('sendMessage', {
          chat_id: String(u.telegramId), parse_mode: 'HTML',
          text: '🛒 <b>আপনার কার্টে প্রোডাক্ট অপেক্ষা করছে</b>\n\n' + ((prod && prod.title) || '') + '\n\nএখনই অর্ডার করুন।',
        }).catch(() => {});
        sentCart++;
      }
      if (sentCart) out.ran.push({ cartReminders: sentCart });
    }
  } catch (e) {}

  /* ───────── ৭) লগ পরিষ্কার — ২০০টির বেশি পুরনো লগ রাখি না ───────── */
  try {
    const logs = await L.db.get('broadcast_log').catch(() => null) || {};
    const keys = Object.keys(logs);
    if (keys.length > 250) {
      const old = keys.sort().slice(0, keys.length - 200);
      const patch = {}; old.forEach(k => { patch[k] = null; });
      await L.db.update('broadcast_log', patch);
      out.ran.push({ pruned: old.length });
    }
  } catch (e) {}

    /* ───────── ৮) 🔗 সোর্স সাইট থেকে অটো সংগ্রহ (ড্রাফটে) ───────── */
  try {
    if (cfg.autoCollectEnabled !== false) {
      const D = require('./data.js');
      const srcs = listOf(await L.db.get('import_sources').catch(() => null)).filter(x => x.enabled !== false);
      if (srcs.length) {
        /* ক্রন থেকেই একই ফাংশন — চাইলে ?collect=1 দিয়ে জোর করা যায় */
        const r = await D.autoCollectRun({ maxPer: parseInt(cfg.autoCollectMax || 5, 10) || 5 });
        out.ran.push({ autoCollect: r });
      }
    }
  } catch (e) { out.ran.push({ autoCollect: { error: (e && e.message) || 'failed' } }); }

return L.ok(res, out);
};
