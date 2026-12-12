/* POST /api/auth — Telegram initData → Firebase session
   body: { initData }
   → { ok, uid, token, refreshToken, expiresIn, profile, isAdmin, account } */
const L = require('./_lib');

module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'POST') return L.fail(res, 'POST only', 405);

  try {
    const body = await L.readBody(req);
    const initData = body.initData || (req.query && req.query.initData) || '';
    const r = await L.loginTelegram(initData);
    if (!r.ok) return L.fail(res, r.error, 401);

    const profile = await L.upsertUser(r.uid, r.user);
    const admin = await L.isAdmin(r.uid, r.user);

    /* ⛔ সম্পূর্ণ ব্যান হলে অ্যাপে ঢুকতে দিই না (আপিলের লেখা সহ) */
    const bSt = String((profile && profile.status) || '').toLowerCase();
    const banned = (profile && profile.banned === true) || bSt === 'banned' || bSt === 'blocked';
    if (banned && !admin) {
      return L.fail(res, 'আপনার অ্যাকাউন্টটি বন্ধ করা হয়েছে' + ((profile && profile.banReason) ? ' — কারণ: ' + profile.banReason : '') + '\n\nআপিল করতে সাপোর্টে মেসেজ দিন।', 403, { banned: true });
    }

    return L.ok(res, {
      uid: r.uid,
      token: r.session.idToken,
      refreshToken: r.session.refreshToken,
      expiresIn: parseInt(r.session.expiresIn || '3600', 10),
      account: r.account,
      isAdmin: admin,
      profile,
    });
  } catch (e) {
    return L.fail(res, (e && e.message) || e, 500);
  }
};
