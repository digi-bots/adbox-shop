/* GET /api/setup — একবারের জন্য: কনফিগ/বট তথ্য দেখা ও ওয়েবহুক বসানো
   GET /api/setup?do=webhook  → টেলিগ্রাম ওয়েবহুক সেট করে (Vercel-এর Telegram যাচাইয়ের জন্য লাগে না) */
const L = require('./_lib');
const crypto = require('crypto');

/* সিক্রেটের ছোট ফিঙ্গারপ্রিন্ট — পুরো মান প্রকাশ করে না, শুধু মিলিয়ে দেখার জন্য */
function fp(v) {
  const raw = String(v || '');
  if (!raw) return null;
  return {
    /* পুরো মান প্রকাশ না করে "শেষ ৬ অক্ষরের" হ্যাশ — যাচাই করা যায়, ফাঁস হয় না */
    tail6sha: crypto.createHash('sha256').update(raw.slice(-6)).digest('hex').slice(0, 8),
    head2: raw.slice(0, 2),
    /* সম্ভাব্য ভুলগুলো: পুরো URL পেস্ট, Bearer লেখা, কোট, কমা */
    looksLikeUrl: /^https?:\/\//i.test(raw),
    hasBearer: /^Bearer\s/i.test(raw),
    hasQuotes: /^["']|["']$/.test(raw),
    hasComma: raw.includes(','),
    len: raw.length,
    trimLen: raw.trim().length,
    spacey: raw !== raw.trim(),   /* পেস্টের সময় স্পেস/নিউলাইন ঢুকেছে? */
  };
}

module.exports = async (req, res) => {
  const do_ = String((req.query && req.query.do) || '');
  try {
    const cfg = (await L.db.get('config').catch(() => null)) || {};
    const sa = !!L.serviceAccount();
    const bot = L.ENV.botToken ? await L.tgApi('getMe', {}) : { ok: false };
    const out = {
      version: 'v2',
      env: {
        FIREBASE_API_KEY: !!L.ENV.apiKey,
        FIREBASE_PROJECT_ID: L.ENV.projectId,
        FIREBASE_DB_URL: L.ENV.dbUrl,
        FB_SA_JSON: sa,
        TELEGRAM_BOT_TOKEN: !!L.ENV.botToken,
        FB_ADMIN_EMAIL: !!L.ENV.adminEmail,
        FB_ADMIN_PASSWORD: !!L.ENV.adminPassword,
        ADMIN_TG_IDS: L.ENV.adminTgIds,
        CRON_SECRET: !!L.ENV.cronSecret,
        TG_WEBHOOK_SECRET: !!process.env.TG_WEBHOOK_SECRET,
      },
      bot: bot && bot.ok ? { username: bot.result.username, id: bot.result.id } : { error: (bot && bot.description) || 'token নেই' },
      secretCheck: {
        cron: fp(process.env.CRON_SECRET),
        tgWebhook: fp(process.env.TG_WEBHOOK_SECRET),
        /* ক্রনের মতো একই যাচাই — ?croncheck=<secret> দিলে মিলল কি না জানায় */
        cronTail: (function () {
          const given = String((req.query && req.query.crontail) || '');
          if (!given) return 'লিংকের শেষে ?crontail=<আপনার CRON_SECRET-এর শেষ ৬ অক্ষর> দিলে মিলল কি না দেখাবে';
          const want = String(process.env.CRON_SECRET || '').slice(-6);
          if (!want) return 'CRON_SECRET সেট নেই';
          return given === want ? '✅ মিলেছে (আপনার সিক্রেট ঠিক আছে)' : '❌ মেলেনি — Vercel-এ বসানো CRON_SECRET ভিন্ন';
        })(),
        tgTail: (function () {
          const given = String((req.query && req.query.tgtail) || '');
          if (!given) return '?tgtail=<TG_WEBHOOK_SECRET-এর শেষ ৬ অক্ষর> দিলে মিলল কি না দেখাবে';
          const want = String(process.env.TG_WEBHOOK_SECRET || '').slice(-6);
          if (!want) return 'TG_WEBHOOK_SECRET সেট নেই';
          return given === want ? '✅ মিলেছে' : '❌ মেলেনি';
        })(),
      },
      storeName: cfg.storeName || '',
      storeTitle: cfg.storeTitle || 'ADBOX Tele SHOP',
      storeTagline: cfg.storeTagline || '', storeLogo: cfg.storeLogo || '/logo.svg',
      dashboardTitle: cfg.dashboardTitle || 'ADBOX Tele SHOP ড্যাশবোর্ড',
      channel: cfg.channel || '', notifyChatId: cfg.notifyChatId || '',
      autoBroadcast: cfg.autoBroadcast === true, lastAutoBroadcastAt: cfg.lastAutoBroadcastAt || 0,
    };
    if (do_ === 'db') { out.dbTest = await L.db.get('config/storeName').catch(e => ({ error: e.message })); }
    if (do_ === 'setname' && req.query.name) { await L.db.update('config', { storeName: String(req.query.name) }); out.setname = true; }
    return L.ok(res, out);
  } catch (e) { return L.fail(res, (e && e.message) || e, 500); }
};
