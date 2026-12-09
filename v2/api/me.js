/* POST /api/me — হালকা পোলিং: ব্যালেন্স, সাধারণ হিসাব, আনরিড নোটিশ */
const L = require('./_lib');

module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  try {
    const body = req.method === 'POST' ? await L.readBody(req) : {};
    const idToken = body.idToken || (req.query && req.query.idToken) || '';
    const uid = await L.verifyIdToken(idToken);
    if (!uid) return L.fail(res, 'সেশন নেই', 401);

    const [user, orders, notices] = await Promise.all([
      L.db.get('users/' + uid).catch(() => ({})),
      L.db.get('orders').catch(() => null),
      L.db.get('notices/' + uid).catch(() => null),
    ]);
    const mine = orders ? Object.entries(orders).map(([k, v]) => Object.assign({ _k: k }, v)).filter(o => String(o.userId) === String(uid)) : [];
    const nArr = notices ? Object.values(notices) : [];

    return L.ok(res, {
      uid,
      user: Object.assign({}, user || {}, { uid }),
      orders: mine.map(o => ({ id: o._k, status: o.status, amount: parseFloat(o.exactPriceNum) || 0 })),
      unread: nArr.filter(n => !n.read).length,
    });
  } catch (e) { return L.fail(res, (e && e.message) || e, 500); }
};
