/* POST /api/tg — বটের গেটওয়ে (Telegram webhook)
   /start → মিনি-অ্যাপ বাটন, রেফারেল সেভ
   সেট করতে:  https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<app>.vercel.app/api/tg&secret_token=<TG_WEBHOOK_SECRET> */
const L = require('./_lib');

const BOT_LINK = () => 'https://t.me/' + ((process.env.BOT_USERNAME || 'adboxshopbot').replace(/^@/, ''));

module.exports = async (req, res) => {
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  /* সিক্রেট (ঐচ্ছিক, কিন্তু সুপারিশকৃত) */
  const secret = process.env.TG_WEBHOOK_SECRET || '';
  if (secret && String(req.headers['x-telegram-bot-api-secret-token'] || '') !== secret) {
    return L.fail(res, 'bad secret', 401);
  }

  const upd = await L.readBody(req);
  try {
    const msg = upd.message || upd.edited_message;
    if (!msg || !msg.text) return L.ok(res, { ignored: true });

    const chatId = msg.chat.id;
    const text = String(msg.text || '');
    const user = msg.from || {};
    const name = [user.first_name, user.last_name].filter(Boolean).join(' ') || 'বন্ধু';

    if (/^\/start/.test(text)) {
      const payload = text.split(' ')[1] || '';
      if (payload) {
        const uid = 'tg' + user.id;
        await L.db.set('referrals/' + payload + '/' + uid, { at: Date.now(), name }).catch(() => {});
      }
      const cfg = (await L.db.get('config').catch(() => null)) || {};
      const appUrl = (cfg.miniAppUrl || ('https://' + (req.headers.host || '') + '/')).replace(/\/+$/, '');

      await L.tgApi('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '🛍 <b>' + (cfg.storeName || 'ADBOX Tele Shop') + '</b>\n\n'
          + 'স্বাগতম, ' + name + '!\n'
          + 'ডিজিটাল প্রোডাক্ট কিনতে নিচের বাটনে চাপুন — লগইন লাগবে না, আপনার টেলিগ্রাম দিয়েই ঢুকে যাবেন।',
        reply_markup: {
          inline_keyboard: [[{ text: '🛍 শপ খুলুন', web_app: { url: appUrl } }]],
        },
      });
      return L.ok(res, { started: true });
    }

    /* অন্যান্য মেসেজ → সাহায্য */
    await L.tgApi('sendMessage', {
      chat_id: chatId, parse_mode: 'HTML',
      text: 'শপ খুলতে 👉 /start',
      reply_markup: { inline_keyboard: [[{ text: '🛍 শপ খুলুন', web_app: { url: ('https://' + (req.headers.host || '') + '/') } }]] },
    });
    return L.ok(res, { helped: true });
  } catch (e) {
    return L.ok(res, { error: (e && e.message) || String(e) });   /* Telegram-কে সবসময় 200 দিই */
  }
};
