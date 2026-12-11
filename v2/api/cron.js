/* GET /api/cron — Vercel Cron দিনে একবার চালায় (Hobby)। ফ্রি প্ল্যানে ঘণ্টায় ঘণ্টায় চালাতে চাইলে
   cron-job.org / GitHub Actions দিয়ে ?key=<CRON_SECRET> লিংক হিট করুন।
   কাজ: অটো-ব্রডকাস্ট / অটো-পোস্ট। Apps Script/BotFather কিছুই লাগে না। */
const L = require('./_lib');
const crypto = require('crypto');

const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

module.exports = async (req, res) => {
  /* সুরক্ষা: Vercel Cron নিজে থেকেই Authorization: Bearer <CRON_SECRET> পাঠায় */
  if (L.ENV.cronSecret) {
    const got = String((req.headers && req.headers.authorization) || '');
    const key = String((req.query && (req.query.key || req.query.secret)) || '');
    const okHeader = got === 'Bearer ' + L.ENV.cronSecret;
    const okKey = key && key === L.ENV.cronSecret;
    if (!okHeader && !okKey) return L.fail(res, 'unauthorized', 401);
  }

  const cfg = (await L.db.get('config').catch(() => null)) || {};
  const out = { at: Date.now(), ran: [] };

  /* ১) অটো-ব্রডকাস্ট চালু? */
  const auto = cfg.autoBroadcast === true || (cfg.autoBroadcast && cfg.autoBroadcast.enabled === true);
  if (!auto) return L.ok(res, { skipped: 'autoBroadcast বন্ধ', ...out });

  const hours = parseFloat(cfg.broadcastIntervalHours || 6);
  const last = parseFloat(cfg.lastAutoBroadcastAt || 0);
  if (hours > 0 && Date.now() - last < hours * 3600 * 1000) {
    return L.ok(res, { skipped: 'এখনো সময় হয়নি (' + hours + 'ঘ)', nextAt: last + hours * 3600 * 1000 });
  }

  /* ২) কী পাঠাব — প্রোডাক্ট / নোটিশ / কাস্টম */
  const source = cfg.broadcastSource || 'product';
  let text = '', photo = '';
  const cur = cfg.currencySymbol || '৳';

  if (source === 'custom' && cfg.broadcastCustomText) {
    text = String(cfg.broadcastCustomText);
  } else if (source === 'flash' && cfg.flashSale && cfg.flashSale.active) {
    text = '⚡ <b>ফ্ল্যাশ সেল চলছে!</b>\n\n' + parseInt(cfg.flashSale.percent || 0) + '% ছাড় — সীমিত সময়ের জন্য।\n\n🛍 মিনি-অ্যাপে কিনুন।';
  } else {
    const products = await L.db.get('products').catch(() => null);
    const list = (products ? Object.entries(products).map(([k, v]) => Object.assign({ _k: k }, v)) : [])
      .filter(p => p && p.status !== 'draft' && p.status !== 'hidden');
    if (!list.length) return L.ok(res, { skipped: 'কোনো প্রোডাক্ট নেই' });
    /* top = সবচেয়ে বেশি বিক্রিত · product = যেকোনো একটি র‍্যান্ডম */
    const p = source === 'top'
      ? list.slice().sort((a, b) => (parseInt(b.soldCount || 0, 10)) - (parseInt(a.soldCount || 0, 10)))[0]
      : pick(list);
    const reg = parseFloat(p.regularPrice || p.price || 0);
    const dis = parseFloat(p.discountPrice || p.salePrice || 0);
    const price = (dis > 0 && dis < reg) ? dis : reg;
    photo = p.thumbnail || p.thumb || p.image || '';
    text = '🔥 <b>' + (p.title || p.name || 'প্রোডাক্ট') + '</b>\n\n' +
      (p.description ? String(p.description).slice(0, 400) + '\n\n' : '') +
      '💰 মূল্য: <b>' + cur + price + '</b>' + (dis > 0 && dis < reg && dis > 0 ? '  <s>' + cur + reg + '</s>' : '') +
      '\n\n📱 মিনি-অ্যাপে ঢুকে অর্ডার করুন।';
  }

  const chatId = cfg.channel || cfg.notifyChatId || '';
  if (!chatId) return L.ok(res, { skipped: 'চ্যানেল/চ্যাট সেট নেই' });

  /* মিনি-অ্যাপ খোলার বাটন — পোস্টে চাপলেই সরাসরি শপ */
  const botUser = (cfg.botUsername || 'adboxshopbot').replace(/^@/, '');
  const appUrl = (cfg.miniAppUrl || '').replace(/\/+$/, '') || ('https://' + botUser + '.t.me');
  const markup = { inline_keyboard: [[{ text: '🛍 শপ খুলুন', web_app: { url: appUrl } }]] };

  const r = photo
    ? await L.tgApi('sendPhoto', { chat_id: chatId, photo, caption: text, parse_mode: 'HTML', reply_markup: markup })
    : await L.tgApi('sendMessage', { chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: false, reply_markup: markup });

  await L.db.update('config', { lastAutoBroadcastAt: Date.now() }).catch(() => {});
  await L.db.push('broadcast_log', { auto: true, chatId, ok: !!(r && r.ok), at: Date.now() }).catch(() => {});
  out.ran.push({ broadcast: !!(r && r.ok), chatId, error: r && !r.ok ? r.description : undefined });

  /* ৩) পরিষ্কার করা — পুরনো ব্রডকাস্ট লগ ২০০টির বেশি রাখি না */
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

  return L.ok(res, out);
};
