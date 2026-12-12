/* api/autopost.js — চ্যানেল/গ্রুপ ও ইউজারের কাছে অটো-পোস্টের সব ফরম্যাটার
   ব্যবহার করে: cron.js (দৈনিক হট সেল, নতুন প্রোডাক্ট), data.js (ডিপোজিট/উইথড্র/অর্ডার নোটিশ) */
const L = require('./_lib');

const listOf = (o) => (o && typeof o === 'object' ? Object.entries(o).map(([k, v]) => Object.assign({ _key: k }, v)) : []);
const num = (v) => { const n = parseFloat(String(v == null ? 0 : v).replace(/[^\d.-]/g, '')); return isNaN(n) ? 0 : n; };

/* ── শর্টকাট ── */
async function cfgGet() { return (await L.db.get('config').catch(() => null)) || {}; }
function featOn(features, key) { return !features || features[key] !== false; }

function shopUrl(cfg, host) {
  const bot = String(cfg.botUsername || process.env.BOT_USERNAME || 'adboxshopbot').replace(/^@/, '');
  return (cfg.miniAppUrl || '').replace(/\/+$/, '') || ('https://' + bot + '.t.me');
}
function shopButton(cfg, host, label) {
  return { inline_keyboard: [[{ text: label || 'শপ খুলুন', web_app: { url: shopUrl(cfg, host) } }]] };
}
/* প্রোডাক্টের ছবি না থাকলে লোগো/শপের ছবি */
function imgOf(p, cfg) {
  return p.thumbnail || p.thumb || p.image || (cfg && (cfg.storeLogo || cfg.logoUrl)) || '';
}
function priceOf(p) {
  const reg = num(p.regularPrice != null ? p.regularPrice : p.price);
  const dis = num(p.discountPrice != null ? p.discountPrice : p.salePrice);
  return { price: (dis > 0 && dis < reg) ? dis : reg, reg, off: (dis > 0 && dis < reg) ? Math.round((reg - dis) / reg * 100) : 0 };
}
const clean = (s, n) => String(s == null ? '' : s).slice(0, n || 500);
const stripTags = (s) => String(s || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

/* ── হেল্পার: ছবি থাকলে sendPhoto, না থাকলে (বা ছবি পাঠাতে ব্যর্থ হলে) sendMessage ── */
async function send(chatId, text, photo, cfg, host, button) {
  if (!chatId) return { ok: false, error: 'চ্যাট সেট নেই' };
  const markup = button === null ? undefined : (button || shopButton(cfg, host));
  let r;
  if (photo) {
    r = await L.tgApi('sendPhoto', Object.assign({ chat_id: chatId, photo, caption: text, parse_mode: 'HTML' },
      markup ? { reply_markup: markup } : {}));
    if (r && !r.ok && /not a valid|wrong file|failed to get HTTP URL|PHOTO_INVALID/i.test(String(r.description || ''))) {
      r = await L.tgApi('sendMessage', Object.assign({ chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: false },
        markup ? { reply_markup: markup } : {}));
    }
  } else {
    r = await L.tgApi('sendMessage', Object.assign({ chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: false },
      markup ? { reply_markup: markup } : {}));
  }
  await L.db.push('broadcast_log', { chatId: String(chatId), ok: !!(r && r.ok), at: Date.now(), kind: 'auto' }).catch(() => {});
  return { ok: !!(r && r.ok), error: r && !r.ok ? r.description : undefined };
}

/* ═════════ ১) প্রোডাক্ট কার্ড ═════════
   { head, product, extra } → সুন্দর কার্ড টেক্সট */
function productCard(p, cfg, opts) {
  opts = opts || {};
  const cur = cfg.currencySymbol || '৳';
  const { price, reg, off } = priceOf(p);
  const cat = (cfg.categories || []).find(c => String(c.id || c.name) === String(p.category));
  const seller = p.sellerName ? '\n👤 সেলার: <b>' + clean(p.sellerName, 40) + '</b>' : '';
  const sold = parseInt(p.soldCount || 0, 10);
  const stock = p.stock === undefined ? null : num(p.stock);
  const lines = [];
  lines.push(opts.head || '<b>হট প্রোডাক্ট</b>');
  lines.push('');
  lines.push('<b>' + clean(p.title || p.name || 'প্রোডাক্ট', 120) + '</b>');
  if (cat) lines.push(clean(cat.name || cat.id, 40) + (cat.tag ? ' · ' + clean(cat.tag, 20) : ''));
  lines.push('');
  lines.push('মূল্য: <b>' + cur + price + '</b>' + (off > 0 ? '   <s>' + cur + reg + '</s>   <b>' + off + '% ছাড়</b>' : ''));
  /* 🆕 ডিজিটাল প্রোডাক্টের তথ্য (ভিসিসি / এআই টুল / সাবস্ক্রিপশন / গিফট কার্ড / সিভি) */
  if (p.planLabel) lines.push('প্ল্যান: <b>' + clean(p.planLabel, 40) + '</b>');
  if (p.warrantyLabel) lines.push('ওয়ারেন্টি: ' + clean(p.warrantyLabel, 40));
  if (sold > 0) lines.push('বিক্রি হয়েছে: <b>' + sold + '+</b>');
  if (p.stockTracked === true && stock !== null && stock <= 0) lines.push('⛔ <b>স্টক শেষ</b> — স্টক এলে আবার পোস্ট করা হবে।');
  else if (stock !== null && stock > 0 && stock < 50) lines.push('স্টক: <b>' + stock + 'টি</b> বাকি — দ্রুত করুন!');
  const desc = stripTags(p.description || p.shortDesc || '').slice(0, 260);
  if (desc) lines.push('', desc);
  if (p.demoLink) lines.push('ডেমো: ' + clean(p.demoLink, 120));
  if (seller) lines.push(seller.trim());
  if (opts.extra) lines.push('', opts.extra);
  lines.push('', '<i>অটো ডেলিভারি · মিনি-অ্যাপে অর্ডার করুন</i>');
  return lines.join('\n');
}

/* ═════════ ২) নতুন প্রোডাক্ট শো-অফ ═════════ */
function newProductPost(p, cfg) {
  return productCard(p, cfg, { head: '<b>নতুন প্রোডাক্ট এসেছে!</b>' });
}

/* ═════════ ৩) দৈনিক হট সেল ডাইজেস্ট (টপ ৩) ═════════ */
function hotSalesDigest(list, cfg) {
  const cur = cfg.currencySymbol || '৳';
  const top = list.slice()
    .sort((a, b) => parseInt(b.soldCount || 0, 10) - parseInt(a.soldCount || 0, 10))
    .slice(0, 3);
  const medal = ['১.', '২.', '৩.'];
  const lines = ['<b>আজকের হট সেল</b> — সবচেয়ে বেশি বিক্রি হওয়া', ''];
  top.forEach((p, i) => {
    const { price, off } = priceOf(p);
    lines.push('<b>' + medal[i] + ' ' + clean(p.title || p.name, 70) + '</b>');
    lines.push('     ' + cur + price + (off > 0 ? '   (' + off + '% ছাড়)' : '') + '   ·   ' + parseInt(p.soldCount || 0, 10) + '+ বিক্রি');
  });
  lines.push('', 'সব প্রোডাক্ট এক জায়গায় — মিনি-অ্যাপে ঢুকে অর্ডার করুন।');
  return lines.join('\n');
}

/* ═════════ ৪) ডিপোজিট অটো-পোস্ট ═════════ */
function depositPost(name, amount, cfg, opts) {
  const cur = cfg.currencySymbol || '৳';
  opts = opts || {};
  const safe = clean(name || 'একজন গ্রাহক', 20);
  return '<b>নতুন ডিপোজিট!</b>\n\n'
    + safe + ' ওয়ালেটে <b>' + cur + amount + '</b> যোগ করেছেন।'
    + (opts.bonus > 0 ? '\nবোনাস পেয়েছেন <b>' + cur + opts.bonus + '</b>' : '')
    + '\n\nতারাও ডিপোজিট করে আজই কেনাকাটা শুরু করুন!';
}

/* ═════════ ৫) উইথড্র অটো-পোস্ট ═════════ */
function withdrawPost(name, amount, cfg, opts) {
  const cur = cfg.currencySymbol || '৳';
  opts = opts || {};
  const safe = clean(name || 'একজন গ্রাহক', 20);
  return '<b>পেমেন্ট সম্পন্ন!</b>\n\n'
    + safe + ' <b>' + cur + amount + '</b> উইথড্র করেছেন'
    + (opts.method ? ' (' + clean(opts.method, 20) + ')' : '') + '।'
    + '\n\nদ্রুত ও নিরাপদ পেমেন্ট — বিশ্বাসই আমাদের শক্তি।';
}

module.exports = {
  cfgGet, featOn, shopUrl, shopButton, imgOf, priceOf, send, productCard,
  newProductPost, hotSalesDigest, depositPost, withdrawPost, listOf, num, clean,
};
