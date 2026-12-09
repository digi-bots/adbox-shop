/* GET /api/setup — একবারের জন্য: কনফিগ/বট তথ্য দেখা ও ওয়েবহুক বসানো
   GET /api/setup?do=webhook  → টেলিগ্রাম ওয়েবহুক সেট করে (Vercel-এর Telegram যাচাইয়ের জন্য লাগে না) */
const L = require('./_lib');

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
      },
      bot: bot && bot.ok ? { username: bot.result.username, id: bot.result.id } : { error: (bot && bot.description) || 'token নেই' },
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
