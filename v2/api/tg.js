/* POST /api/tg — বটের গেটওয়ে (Telegram webhook)
   /start → সুন্দর গ্রিটিং + শপ বাটন (+ নতুন ইউজার হলে ফুল গাইড)
   /guide /help /rules /support /orders → সাহায্য
   সেট করতে:  https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<app>.vercel.app/api/tg&secret_token=<TG_WEBHOOK_SECRET> */
const L = require('./_lib');
const AP = require('./autopost');

const BOT_LINK = () => 'https://t.me/' + ((process.env.BOT_USERNAME || 'adboxshopbot').replace(/^@/, ''));

/* ───────── গ্রিটিং টেক্সট ─────────
   অ্যাডমিন সেটিংসে নিজের লেখা দিলে সেটাই যায় (নিচের ডিফল্টটা শুধু ব্যাকআপ)।
   প্লেসহোল্ডার: {store} {name} {salaam} {offer}
   নতুন/পুরনো আলাদা লেখা: welcomeTextNew / welcomeTextOld
*/
function fillTokens(tpl, map) {
  return String(tpl).replace(/\{(store|name|salaam|offer)\}/g, (m, k) => map[k] == null ? '' : String(map[k]));
}
function greeting(cfg, name, opts) {
  const store = cfg.storeName || 'ADBOX Tele SHOP';
  opts = opts || {};
  const hour = new Date(Date.now() + 6 * 3600 * 1000).getUTCHours();   /* BD (UTC+6) */
  const salaam = hour < 12 ? 'শুভ সকাল' : hour < 16 ? 'শুভ দুপুর' : hour < 19 ? 'শুভ বিকেল' : 'শুভ সন্ধ্যা';

  /* ১) নিজের লেখা (নতুন / পুরনো আলাদা) */
  /* খালি/ফাঁকা হলে ডিফল্টে ফিরি (আগের ভুল মান আটকে না থাকে) */
  const pick = (...v) => { for (const x of v) { const t = String(x == null ? '' : x).trim(); if (t) return t; } return ''; };
  const custom = pick(opts.isNew ? cfg.welcomeTextNew : cfg.welcomeTextOld, cfg.welcomeText);
  if (custom) {
    const txt = fillTokens(custom, { store, name, salaam, offer: opts.offer || '' }).slice(0, 1000);
    /* বাটন-লাইন নিজে না লিখলে নিচে জুড়ে দিই */
    return /শপ খুলুন|চাপ দিন/.test(txt) ? txt : (txt + '\n\nনিচের বাটনে চাপ দিয়ে শপ খুলুন — লগইন লাগবে না।');
  }

  /* ২) ডিফল্ট */
  return '<b>' + store + '</b>-এ আপনাকে স্বাগতম!\n'
    + '━━━━━━━━━━━━━━━━━━\n\n'
    + salaam + ', <b>' + name + '</b>!\n'
    + (opts.isNew ? 'আপনি আমাদের <b>নতুন সদস্য</b> — প্রথম অর্ডারেই সেরা দাম!\n' : 'আবারও আসার জন্য ধন্যবাদ!\n')
    + '\n<b>এখানে যা যা পাবেন</b>\n'
    + '· আগে নিজের ID-তে ডিপোজিট করুন — অ্যাডমিন অনুমোদনের পর ওয়ালেট থেকে অর্ডার করুন\n'
    + '· Auto delivery হলে সাথে সাথে লিংক; Manual/Service হলে কাজ শেষে My Orders ও Telegram-এ পাবেন\n'
    + '· রেফার করে কুপন ও বোনাস\n'
    + '· প্রতিদিন ফ্রি স্পিন — ওয়ালেট বোনাস\n'
    + '· ২৪/৭ সাপোর্ট টিকেট\n'
    + (opts.offer ? '\n<b>' + opts.offer + '</b>' : '')
    + '\n\nনিচের বাটনে চাপ দিয়ে শপ খুলুন — লগইন লাগবে না।';
}

/* ───────── পুরো ইনস্ট্রাকশন (গাইড) ───────── */
function guideText(cfg) {
  const store = cfg.storeName || 'ADBOX Tele SHOP';
  const cur = cfg.currencySymbol || '৳';
  const pay = (cfg.paymentMethods || []).filter(m => m && m.active !== false).map(m => m.name).filter(Boolean).join(' / ') || 'bKash / Nagad';
  return '<b>' + store + ' — সম্পূর্ণ গাইড</b>\n'
    + '━━━━━━━━━━━━━━━━━━\n\n'
    + '<b>১) অ্যাকাউন্ট ও ID</b>\n'
    + '• আলাদা রেজিস্ট্রেশন নেই — Telegram দিয়েই অ্যাকাউন্ট তৈরি হয়। আপনার ID-র ওয়ালেটেই কেনাকাটার ব্যালেন্স থাকবে।\n\n'
    + '<b>২) আগে ID-তে ডিপোজিট করুন</b>\n'
    + '• Wallet-first পদ্ধতি: অর্ডারের আগে নিজের ID/ওয়ালেটে পর্যাপ্ত ব্যালেন্স যোগ করুন; ডিপোজিট অনুমোদনের পর Wallet বেছে অর্ডার দিন।\n'
    + '• Profile → <b>Deposit</b> → পরিমাণ ও মেথড (' + pay + ') বাছুন। দেখানো নম্বরে টাকা পাঠিয়ে প্রেরকের নম্বর ও TrxID দিয়ে রিকোয়েস্ট জমা দিন।\n'
    + '• ডিপোজিট <b>Pending</b> থাকবে। অ্যাডমিন পেমেন্ট যাচাই করে অনুমোদন দিলে টাকা আপনার ID-র ব্যালেন্সে যোগ হবে; অনুমোদনের নোটিফিকেশন পাবেন।\n'
    + '• শুধু টাকা পাঠালেই ব্যালেন্স যোগ হয় না — TrxID/প্রেরকের নম্বরসহ রিকোয়েস্ট দিন এবং অনুমোদন হওয়া পর্যন্ত অপেক্ষা করুন। ডিপোজিট অর্ডার নয়।\n\n'
    + '<b>৩) প্রোডাক্ট অর্ডার</b>\n'
    + '• ক্যাটাগরি → প্রোডাক্ট → প্যাকেজ বেছে <b>Order</b> চাপুন। দরকার হলে লিংক, অ্যাকাউন্ট তথ্য বা বট/অ্যাপের ব্রিফ পূরণ করে নিশ্চিত করুন।\n'
    + '• Wallet বেছে অর্ডার নিশ্চিত করলে নির্ধারিত টাকা আপনার ওয়ালেট থেকে কাটা হবে। ব্যালেন্স কম থাকলে বাকি টাকা ডিপোজিট করুন; অনুমোদনের পর প্রোডাক্টে ফিরে অর্ডারটি আবার নিশ্চিত করুন।\n'
    + '• অর্ডার আইডি ও স্ট্যাটাস <b>My Orders</b>-এ থাকবে; অর্ডারের আপডেট Telegram-এও পাঠানো হবে।\n\n'
    + '<b>৪) ডেলিভারি কোথায় পাবেন?</b>\n'
    + '• <b>Auto delivery:</b> প্রোডাক্টে নিরাপদ ডেলিভারি লিংক সেট থাকলে অর্ডার সম্পন্ন হওয়ার সঙ্গে সঙ্গেই লিংক My Orders-এ দেখাবে এবং Telegram-এ নোটিফিকেশন আসবে।\n'
    + '• <b>Manual / service delivery:</b> অর্ডার Pending/Processing থাকবে। অ্যাডমিন কাজ/তথ্য যাচাই করে ডেলিভারি লিংক যোগ করলে অর্ডার Completed হবে; My Orders ও Telegram-এ লিংক পাবেন। সময় প্রোডাক্টের ETA/কাজের ধরন অনুযায়ী।\n'
    + '• My Orders থেকে <b>ডেলিভারি পাতা খুলুন</b> বা লিংক কপি করুন। সম্পন্ন অর্ডারে লিংক হারালে <b>লিংক আবার পাঠান</b> চাপুন; দেরি/সমস্যা হলে অর্ডার আইডিসহ সাপোর্টে লিখুন।\n\n'
    + '<b>৫) ওয়ালেট ও উইথড্র</b>\n'
    + (cfg.depositBonus && cfg.depositBonus.percent ? '• ডিপোজিট বোনাস: ' + cfg.depositBonus.percent + '% (সর্বনিম্ন ' + cur + (cfg.depositBonus.min || 0) + ')।\n' : '')
    + '• উইথড্র: সর্বনিম্ন ' + cur + (cfg.minWithdraw || 100) + ', মেথড ও অ্যাকাউন্ট দিয়ে অনুরোধ করুন।\n\n'
    + '<b>৬) রেফার ও বোনাস</b>\n'
    + '• Profile → Referral link কপি করে বন্ধুদের পাঠান; নির্দিষ্ট রেফারে কুপন আনলক হতে পারে।\n'
    + '• স্পিন চালু থাকলে প্রতিদিন একবার ঘুরিয়ে ওয়ালেট বোনাস জিতুন।\n\n'
    + '<b>৭) সেলার হতে চাইলে</b>\n'
    + '• Profile → Seller Center → প্রোডাক্ট দিন। ডেলিভারি তথ্যসহ জমা দিন; অ্যাডমিন অনুমোদনের পর লাইভ হবে।\n'
    + '• প্রতি সেলে ' + (100 - (cfg.sellerPlatformFee || 20)) + '% আয় আপনার।\n\n'
    + '<b>৮) সমস্যা হলে</b>\n'
    + '• Profile → Support → নতুন টিকেট; অর্ডার/ডিপোজিট আইডি দিলে দ্রুত খুঁজে দেখা যাবে।\n'
    + (cfg.supportLink ? '• সরাসরি: ' + cfg.supportLink + '\n' : '')
    + '\n━━━━━━━━━━━━━━━━━━\n'
    + 'কমান্ড: /start · /guide · /orders · /support · /rules';
}

/* ───────── নিয়মাবলী ───────── */
function rulesText(cfg) {
  const t = cfg.terms || {};
  const body = t.bn || t.en || '';
  const clean = String(body).replace(/<[^>]*>/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  return '<b>নিয়ম ও শর্তাবলী</b>\n━━━━━━━━━━━━━━━━━━\n\n'
    + (clean ? clean.slice(0, 2500) : '• ডিজিটাল প্রোডাক্ট — ডেলিভারির পর ফেরতযোগ্য নয়।\n• ফেক TrxID দিলে অ্যাকাউন্ট ব্লক হবে।\n• সেলার ফেক প্রোডাক্ট দিলে অ্যাকাউন্ট বাতিল।');
}

/* গ্রুপ/প্রাইভেট — সবখানে কাজ করা 'শপ খুলুন' (url বাটন, web_app নয়) */
function shopMsgKb(cfg, host) {
  const appUrl = (cfg.miniAppUrl || '').replace(/\/+$/, '') ||
    ('https://' + String(cfg.botUsername || process.env.BOT_USERNAME || 'adboxshopbot').replace(/^@/, '') + '.t.me');
  return { inline_keyboard: [[{ text: 'শপ খুলুন', url: appUrl }]] };
}

/* Telegram-এর ভেতরেই খোলার বাটন: গ্রুপ/চ্যানেল/অ্যাডমিন — সব url/dl, web_app নয় */
async function supportKeyboard(cfg) {
  const list = Array.isArray(cfg.supportTargets) ? cfg.supportTargets : [];
  const rows = [];
  const icon = { admin: 'অ্যাডমিনকে মেসেজ', group: 'সাপোর্ট গ্রুপে যান', channel: 'চ্যানেলে যান', user: 'সাপোর্টে লিখুন' };
  for (const t of list) {
    let v = String(t && (t.value || t.handle) || '').trim();
    if (!v) continue;
    const m = v.match(/t\.me\/(?:joinchat\/)?\+?([A-Za-z0-9_\-]+)/i);
    if (m) v = m[1];
    v = v.replace(/^https?:\/\/t\.me\//i, '').replace(/^@/, '');
    if (!v) continue;
    /* -100... গ্রুপ আইডি হলে t.me/c/ লিংক বানাই */
    const url = /^-100\d+$/.test(v) ? ('https://t.me/c/' + v.replace('-100', '') + '/1') : ('https://t.me/' + v);
    rows.push([{ text: (icon[t.kind] || 'সাপোর্ট') + ' — ' + (t.label || v), url }]);
  }
  /* কিছু সেট না থাকলে পুরনো supportLink */
  if (!rows.length) {
    const legacy = String(cfg.supportLink || '').trim();
    if (legacy) rows.push([{ text: 'সাপোর্ট — অ্যাডমিনকে মেসেজ', url: legacy.indexOf('http') === 0 ? legacy : 'https://t.me/' + legacy.replace(/^@/, '') }]);
  }
  rows.push([{ text: 'অ্যাপে টিকেট খুলুন', web_app: { url: (cfg.miniAppUrl || ('https://' + (cfg.botUsername || 'adboxshopbot').replace(/^@/, '') + '.t.me')).replace(/\/+$/, '') } }]);
  return { inline_keyboard: rows };
}

/* ───────── ইউজারের অর্ডার লিস্ট ───────── */
async function ordersText(uid, cfg) {
  const cur = cfg.currencySymbol || '৳';
  const all = AP.listOf(await L.db.get('orders').catch(() => null))
    .filter(o => String(o.userId) === String(uid))
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 8);
  if (!all.length) return 'আপনার কোনো অর্ডার নেই।\n\nশপ খুলে প্রথম অর্ডার করুন।';
  const icon = (s) => s === 'completed' ? '[সম্পন্ন]' : s === 'rejected' ? '[বাতিল]' : '[অপেক্ষমাণ]';
  const label = (s) => s === 'completed' ? 'সম্পন্ন' : s === 'rejected' ? 'বাতিল' : 'অপেক্ষমাণ';
  return '<b>আপনার সর্বশেষ অর্ডার</b>\n━━━━━━━━━━━━━━━━━━\n\n'
    + all.map(o => icon(o.status) + ' <b>' + AP.clean(o.productTitle || 'প্রোডাক্ট', 45) + '</b>\n'
      + '     ' + cur + AP.num(o.exactPriceNum || o.amount) + ' · ' + label(o.status)
      + ' · #' + AP.clean(o._key, 12) + (o.deliveredData ? '\n     লিংক আছে (অ্যাপে দেখুন)' : '')).join('\n\n')
    + '\n\nবিস্তারিত ও ডেলিভারি লিংক মিনি-অ্যাপের অর্ডার পেজে।';
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  /* সিক্রেট (ঐচ্ছিক, কিন্তু সুপারিশকৃত) */
  const secret = process.env.TG_WEBHOOK_SECRET || '';
  if (secret && String(req.headers['x-telegram-bot-api-secret-token'] || '') !== secret) {
    return L.fail(res, 'bad secret', 401);
  }

  const upd = await L.readBody(req);
  try {
    /* ── ইনলাইন বাটনের ক্লিক (গাইড / অর্ডার / নিয়ম / সাপোর্ট) ── */
    const cb = upd.callback_query;
    if (cb && cb.data) {
      const cChat = cb.message && cb.message.chat ? cb.message.chat.id : cb.from.id;
      const cUid = 'tg' + cb.from.id;
      const cCfg = (await AP.cfgGet()) || {};
      const cHost = req.headers.host || '';
      await L.tgApi('answerCallbackQuery', { callback_query_id: cb.id }).catch(() => {});
      let payload;
      if (cb.data === 'guide') payload = { text: guideText(cCfg), reply_markup: shopMsgKb(cCfg, cHost) };
      else if (cb.data === 'rules') payload = { text: rulesText(cCfg), reply_markup: shopMsgKb(cCfg, cHost) };
      else if (cb.data === 'myorders') payload = { text: await ordersText(cUid, cCfg), reply_markup: shopMsgKb(cCfg, cHost) };
      else if (cb.data === 'mysmm') {
        const mine = AP.listOf(await L.db.get('smm_orders').catch(() => null))
          .filter(o => String(o.userId) === String(cUid))
          .sort((a, b) => AP.num(b.timestamp) - AP.num(a.timestamp)).slice(0, 8);
        const cur = cCfg.currencySymbol || '৳';
        const lbl = { pending: 'পেন্ডিং', processing: 'প্রসেসিং', inprogress: 'চলছে', completed: 'সম্পন্ন', partial: 'আংশিক', rejected: 'বাতিল', refunded: 'রিফান্ড' };
        const body = mine.length
          ? mine.map(o => '• <b>' + AP.clean(o.serviceName, 40) + '</b> — ' + (lbl[o.status] || o.status)
              + '\n   ' + AP.num(o.qty) + 'টি · ' + cur + AP.num(o.amount) + ' · প্রোগ্রেস ' + AP.num(o.progress) + '/' + AP.num(o.qty)).join('\n\n')
          : 'এখনো কোনো SMM অর্ডার নেই।';
        payload = {
          text: '<b>📣 আমার SMM অর্ডার</b>\n━━━━━━━━━━━━━━━━━━\n\n' + body
            + '\n\n<i>প্রতিটি ধাপে এখানেই আপডেট পাবেন।</i>',
          reply_markup: { inline_keyboard: [[{ text: 'SMM সার্ভিস দেখুন', web_app: { url: AP.shopUrl(cCfg, cHost) } }]] },
        };
      }
      else if (cb.data === 'support') payload = { text: '<b>সাপোর্ট</b>\n\nনিচের যেকোনো একটায় চাপ দিন — সবই Telegram-এর ভেতরেই খুলবে।', reply_markup: await supportKeyboard(cCfg) };
      else payload = { text: 'বাটনটি কাজ করছে না — /start দিন।', reply_markup: shopMsgKb(cCfg, cHost) };
      await L.tgApi('sendMessage', Object.assign({ chat_id: cChat, parse_mode: 'HTML' }, payload));
      return L.ok(res, { callback: cb.data });
    }

    const msg = upd.message || upd.edited_message;
    if (!msg || !msg.text) return L.ok(res, { ignored: true });

    /* ── গ্রুপ টপিক (থ্রেড) সাপোর্ট: অ্যাডমিন থ্রেডে লিখলেই ইউজারের কাছে ── */
    const th = msg.message_thread_id;
    const isGroup = msg.chat && (msg.chat.type === 'group' || msg.chat.type === 'supergroup');
    if (isGroup && th && !msg.from.is_bot) {
      const D = require('./data.js');
      const tmap = await L.db.get('thread_reply_map/' + msg.chat.id + '_' + th).catch(() => null);
      if (tmap && tmap.uid) {
        const nm = [msg.from.first_name, msg.from.last_name].filter(Boolean).join(' ') || 'অ্যাডমিন';
        const r = await D.threadReplyToUser(String(msg.chat.id), th, msg.text, nm);
        if (r && r.sent) {
          await L.tgApi('sendMessage', { chat_id: msg.chat.id, message_thread_id: th,
            text: '✅ উত্তর ইউজারের কাছে পাঠানো হয়েছে।' }).catch(() => {});
          return L.ok(res, { threadReply: tmap.uid });
        }
      }
    }

    /* ── অ্যাডমিন টিকেটের মেসেজে Reply করলে → ইউজারের কাছে উত্তর ── */
    const rep = msg.reply_to_message;
    if (rep && rep.message_id && !/^\//.test(String(msg.text || '').trim())) {
      const mapKey = msg.chat.id + '_' + rep.message_id;
      const mapped = await L.db.get('support_reply_map/' + mapKey).catch(() => null);
      if (mapped && mapped.ticketId) {
        const D = require('./data.js');
        const name = [msg.from && msg.from.first_name, msg.from && msg.from.last_name].filter(Boolean).join(' ') || 'admin';
        const r = await D.ticketReplyFromTelegram(mapped.ticketId, msg.text, name);
        if (r && r.saved) {
          await L.tgApi('sendMessage', { chat_id: msg.chat.id, parse_mode: 'HTML',
            text: 'উত্তর ইউজারের কাছে পাঠানো হয়েছে  <code>#' + mapped.ticketId + '</code>' }).catch(() => {});
          return L.ok(res, { ticketReply: mapped.ticketId });
        }
      }
    }


    const chatId = msg.chat.id;
    const text = String(msg.text || '').trim();
    const user = msg.from || {};
    const name = [user.first_name, user.last_name].filter(Boolean).join(' ') || 'বন্ধু';
    const uid = 'tg' + user.id;
    const cfg = (await AP.cfgGet()) || {};
    const host = req.headers.host || '';
    const shopBtn = AP.shopButton(cfg, host);
    const isPrivate = msg.chat.type === 'private';
    /* গ্রুপে গ্রিটিং স্প্যাম না করে শুধু শপ বাটন দিই */
    if (!isPrivate) {
      if (/^\/start/.test(text)) {
        await L.tgApi('sendMessage', { chat_id: chatId, parse_mode: 'HTML',
          text: '<b>' + (cfg.storeName || 'ADBOX Tele SHOP') + '</b> — নিচের বাটনে শপ খুলুন।',
          reply_markup: shopBtn });
      }
      return L.ok(res, { group: true });
    }

    /* ── /start [referral] ── */
    if (/^\/start/.test(text)) {
      const payload = text.split(/\s+/)[1] || '';
      if (payload) {
        await L.db.set('referrals/' + payload + '/' + uid, { at: Date.now(), name }).catch(() => {});
      }
      /* ইউজার অ্যাকাউন্ট না থাকলে তৈরি (বট থেকেই) */
      let isNew = false;
      try {
        const known = await L.db.get('tg_auth/' + user.id).catch(() => null);
        await L.upsertUser(uid, user);
        isNew = !known;
        if (!known) await L.db.set('tg_auth/' + user.id, { at: Date.now(), uid, name }).catch(() => {});
      } catch (e) {}

      /* চলমান অফার/ফ্ল্যাশ সেল গ্রিটিংয়ে দেখাই */
      let offer = '';
      try {
        const hot = AP.listOf(await L.db.get('products').catch(() => null))
          .filter(p => p && p.status !== 'draft' && p.status !== 'hidden');
        const best = hot.map(p => ({ p, d: AP.priceOf(p) })).filter(x => x.d.off > 0)
          .sort((a, b) => b.d.off - a.d.off)[0];
        if (cfg.flashSale && cfg.flashSale.active) offer = 'ফ্ল্যাশ সেল চলছে — ' + parseInt(cfg.flashSale.percent || 0) + '% ছাড়!';
        else if (best) offer = AP.clean(best.p.title, 40) + ' — ' + best.d.off + '% ছাড়';
      } catch (e) {}

      const keyboard = { inline_keyboard: [
        [{ text: 'শপ খুলুন', web_app: { url: AP.shopUrl(cfg, host) } }],
        [{ text: 'সম্পূর্ণ গাইড', callback_data: 'guide' }, { text: 'আমার অর্ডার', callback_data: 'myorders' }],
        [{ text: 'নিয়মাবলী', callback_data: 'rules' }, { text: 'সাপোর্ট', callback_data: 'support' }],
        ...(Array.isArray(cfg.supportTargets) && cfg.supportTargets.length
          ? (await supportKeyboard(cfg)).inline_keyboard.filter(r => r[0] && r[0].url) : []),
      ] };
      /* 🖼 স্বাগতম ছবি (সেট করা থাকলে) — না থাকলে আগের মতোই শুধু লেখা যায়,
         তাই পুরনো সেটআপ কখনো ভাঙবে না */
      const welcomeImg = String(cfg.welcomeImage || '').trim();
      let sent = null;
      if (welcomeImg) {
        sent = await L.tgApi('sendPhoto', {
          chat_id: chatId, photo: welcomeImg, parse_mode: 'HTML',
          caption: greeting(cfg, AP.clean(name, 40), { isNew, offer }),
          reply_markup: keyboard,
        }).catch(() => null);
        if (!(sent && sent.ok)) {
          /* ছবি ভাঙা/ব্লকড হলে লেখা মেসেজেই ফলব্যাক */
          sent = await L.tgApi('sendMessage', {
            chat_id: chatId, parse_mode: 'HTML',
            text: greeting(cfg, AP.clean(name, 40), { isNew, offer }),
            reply_markup: keyboard,
          }).catch(() => null);
        }
      } else {
        sent = await L.tgApi('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: greeting(cfg, AP.clean(name, 40), { isNew, offer }),
          reply_markup: keyboard,
        });
      }
      /* নতুন ইউজার হলে সাথে পূর্ণ গাইডটাও পাঠাই (আলাদা মেসেজ) */
      if (isNew) {
        await L.tgApi('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML', text: guideText(cfg),
          reply_markup: { inline_keyboard: [[{ text: 'এখনই শপে যান', web_app: { url: AP.shopUrl(cfg, host) } }]] },
        });
      }
      return L.ok(res, { started: true, isNew });
    }

    /* ── কমান্ডগুলো ── */
    const cmd = (text.split(/\s+/)[0] || '').toLowerCase().replace(/@.*$/, '');
    if (cmd === '/guide' || cmd === '/help' || cmd === '/start_guide') {
      await L.tgApi('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: guideText(cfg), reply_markup: shopBtn });
      return L.ok(res, { guide: true });
    }
    if (cmd === '/rules' || cmd === '/terms' || cmd === '/shorts') {
      await L.tgApi('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: rulesText(cfg), reply_markup: shopBtn });
      return L.ok(res, { rules: true });
    }
    if (cmd === '/orders' || cmd === '/myorders' || cmd === '/order') {
      await L.tgApi('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: await ordersText(uid, cfg), reply_markup: shopBtn });
      return L.ok(res, { orders: true });
    }
    /* 🛍 /shop — দ্রুত শপ (গ্রিটিং ছাড়া, হালকা) */
    if (cmd === '/shop' || cmd === '/store' || cmd === '/products' || cmd === '/buy') {
      let top = [];
      try {
        top = AP.listOf(await L.db.get('products').catch(() => null))
          .filter(x => x && x.status !== 'draft' && x.status !== 'hidden').slice(0, 5);
      } catch (e) {}
      const cur = cfg.currencySymbol || '৳';
      await L.tgApi('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '<b>' + (cfg.storeName || 'ADBOX Tele SHOP') + '</b> — শপ\n━━━━━━━━━━━━━━━━━━\n\n'
          + (top.length ? top.map(x => '• ' + AP.clean(x.title, 45) + ' — <b>' + cur + AP.num(AP.priceOf(x).price) + '</b>').join('\n')
                        : 'এখনো কোনো প্রোডাক্ট যোগ করা হয়নি — শীঘ্রই আসছে।')
          + '\n\nনিচের বাটনে চাপ দিয়ে সব প্রোডাক্ট, দাম ও ডেমো দেখুন।',
        reply_markup: shopBtn,
      });
      return L.ok(res, { shop: true, count: top.length });
    }

    /* 📣 /smm — সোশ্যাল বুস্টিং সার্ভিসের তালিকা */
    if (cmd === '/smm' || cmd === '/boost' || cmd === '/service' || cmd === '/services') {
      if (cfg.smmEnabled === false) {
        await L.tgApi('sendMessage', { chat_id: chatId, parse_mode: 'HTML',
          text: '📣 SMM সার্ভিস এখন বন্ধ আছে। চালু হলে এখানেই জানিয়ে দেওয়া হবে।', reply_markup: shopBtn });
        return L.ok(res, { smm: 'off' });
      }
      const svcs = AP.listOf(await L.db.get('smm_services').catch(() => null))
        .filter(x => x && x.status !== 'off' && x.isPublic !== false)
        .sort((a, b) => (parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10)));
      const cur = cfg.currencySymbol || '৳';
      const lines = svcs.slice(0, 8).map(x => {
        const pk = AP.listOf(x.packages).map(p => AP.num(p.qty) + ' → ' + cur + AP.num(p.price)).slice(0, 3).join('  ·  ');
        return '• <b>' + AP.clean(x.name, 45) + '</b>\n   ' + (pk || (cur + AP.num(x.pricePerUnit) + ' / পিস'));
      });
      await L.tgApi('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '<b>📣 SMM সার্ভিস</b> — সোশ্যাল বুস্টিং\n━━━━━━━━━━━━━━━━━━\n\n'
          + (lines.length ? lines.join('\n\n') : 'এখনো কোনো সার্ভিস যোগ করা হয়নি।')
          + '\n\n<i>ফলোয়ার · লাইক · ভিউ · সাবস্ক্রাইবার — অর্ডার দিলে প্রতিটি ধাপে আপডেট পাবেন।</i>',
        reply_markup: { inline_keyboard: [
          [{ text: '📣 SMM সার্ভিস দেখুন', web_app: { url: AP.shopUrl(cfg, host) } }],
          [{ text: 'আমার SMM অর্ডার', callback_data: 'mysmm' }],
        ] },
      });
      return L.ok(res, { smm: true, count: svcs.length });
    }

    /* 💰 /wallet — ব্যালেন্স ও ডিপোজিট */
    if (cmd === '/wallet' || cmd === '/balance' || cmd === '/deposit') {
      const u = await L.db.get('users/' + uid).catch(() => null) || {};
      const bal = Number(u.walletBalance || u.balance || 0) || 0;
      const cur = cfg.currencySymbol || '৳';
      await L.tgApi('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '<b>আপনার ওয়ালেট</b>\n━━━━━━━━━━━━━━━━━━\n\n'
          + 'ব্যালেন্স: <b>' + cur + AP.num(bal) + '</b>\n\n'
          + 'ডিপোজিট করতে নিচের বাটন থেকে অ্যাপের ওয়ালেট পেজ খুলুন — bKash / Nagad / Binance।\n'
          + 'টাকা পাঠিয়ে TrxID দিলে অ্যাডমিন যাচাই করে ব্যালেন্স যোগ করে দেবেন।',
        reply_markup: { inline_keyboard: [
          [{ text: 'ওয়ালেট খুলুন', web_app: { url: AP.shopUrl(cfg, host) + '#wallet' } }],
          [{ text: 'আমার অর্ডার', callback_data: 'myorders' }],
        ] },
      });
      return L.ok(res, { wallet: true, balance: bal });
    }

    if (cmd === '/support' || cmd === '/help2' || cmd === '/contact') {
      await L.tgApi('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '<b>সাপোর্ট</b>\n\nনিচের যেকোনো একটায় চাপ দিন — সবই Telegram-এর ভেতরেই খুলবে, ব্রাউজার লাগবে না।',
        reply_markup: await supportKeyboard(cfg),
      });
      return L.ok(res, { support: true });
    }

    /* ── অন্যান্য মেসেজ ── */
    await L.tgApi('sendMessage', {
      chat_id: chatId, parse_mode: 'HTML',
      text: 'আমি একটি শপ বট — সাধারণ কথাবার্তা বুঝি না, তবে নিচের কমান্ডগুলো কাজ করে:\n\n'
        + '/start — স্বাগতম + শপ\n/shop — সব প্রোডাক্ট\n/orders — আমার অর্ডার ও লিংক\n/wallet — ব্যালেন্স ও ডিপোজিট\n'
        + '/support — সাপোর্ট\n/guide — সম্পূর্ণ গাইড\n/rules — নিয়মাবলী',
      reply_markup: shopBtn,
    });
    return L.ok(res, { helped: true });
  } catch (e) {
    return L.ok(res, { error: (e && e.message) || String(e) });   /* Telegram-কে সবসময় 200 দিই */
  }
};

module.exports.greeting = greeting;
module.exports.guideText = guideText;
module.exports.rulesText = rulesText;
module.exports.ordersText = ordersText;
