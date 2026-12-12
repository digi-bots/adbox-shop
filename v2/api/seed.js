/* GET /api/seed?key=<CRON_SECRET> — একবার চালালেই ডেমো প্রোডাক্ট, পেমেন্ট মেথড, ক্যাটাগরি বসে
   ?clean=1 দিলে ডেমো প্রোডাক্টগুলো আবার মুছে ফেলে (আসল ডেটা ছোঁয় না — id সবসময় demo_*) */
const L = require('./_lib');

const DEMO = [
  { key: 'demo_1', title: 'Facebook Auto Post Bot Script', regularPrice: 1500, discountPrice: 990, category: 'script', soldCount: 143, stock: 50,
    thumbnail: 'https://picsum.photos/seed/adbox1/800/600',
    description: 'সম্পূর্ণ অটো পোস্ট স্ক্রিপ্ট — ফেসবুক পেজে শিডিউল পোস্ট, লাইফটাইম আপডেট ও সেটআপ সাপোর্ট।', deliveryLink: 'https://example.com/dl/demo1', demoLink: 'https://t.me/adboxpro' },
  { key: 'demo_2', title: 'Telegram Mini App Starter Kit', regularPrice: 2500, discountPrice: 1990, category: 'miniapp', soldCount: 87, stock: 20,
    thumbnail: 'https://picsum.photos/seed/adbox2/800/600',
    description: 'Vercel + Firebase রেডি মিনি-অ্যাপ টেমপ্লেট — সোর্স কোডসহ, ৩০ মিনিটে নিজের শপ চালু করুন।', deliveryLink: 'https://example.com/dl/demo2' },
  { key: 'demo_3', title: 'Premium Netflix 1 মাস', regularPrice: 450, discountPrice: 320, category: 'subscription', soldCount: 412, stock: 100,
    thumbnail: 'https://picsum.photos/seed/adbox3/800/600',
    description: '৪K প্রিমিয়াম অ্যাকাউন্ট, ১ মাস মেয়াদ, রিপ্লেস গ্যারান্টি।', deliveryLink: 'https://example.com/dl/demo3' },
  { key: 'demo_4', title: 'Canva Pro (১ বছর)', regularPrice: 1200, discountPrice: 690, category: 'subscription', soldCount: 231, stock: 40,
    thumbnail: 'https://picsum.photos/seed/adbox4/800/600',
    description: 'লাইফটাইম ডিজাইন টুল — সব প্রিমিয়াম টেমপ্লেট, ১ বছরের অ্যাক্সেস।', deliveryLink: 'https://example.com/dl/demo4' },
];

module.exports = async (req, res) => {
  if (L.ENV.cronSecret) {
    const key = String((req.query && (req.query.key || req.query.secret)) || '');
    const got = String((req.headers && req.headers.authorization) || '');
    if (key !== L.ENV.cronSecret && got !== 'Bearer ' + L.ENV.cronSecret) return L.fail(res, 'unauthorized', 401);
  }
  const cfg = (await L.db.get('config').catch(() => null)) || {};
  if (req.query && req.query.clean === '1') {
    const patch = {}; DEMO.forEach(d => { patch[d.key] = null; });
    await L.db.update('products', patch);
    return L.ok(res, { cleaned: DEMO.length });
  }
  const now = Date.now();
  for (const d of DEMO) {
    const { key, ...rest } = d;
    await L.db.update('products/' + key, Object.assign(rest, {
      status: 'active', deliveryType: 'auto', sellerId: '', sellerName: 'ADBOX', createdAt: now - Math.floor(Math.random() * 86400000),
    })).catch(() => {});
  }
  /* পেমেন্ট ও ক্যাটাগরি শুধু খালি থাকলে */
  const patch = {};
  if (!Array.isArray(cfg.paymentMethods) || !cfg.paymentMethods.length) {
    patch.paymentMethods = [{ name: 'bKash', number: '01712345678', desc: 'Send Money করুন' }, { name: 'Nagad', number: '01812345678', desc: 'Send Money করুন' }];
  }
  if (!Array.isArray(cfg.withdrawMethodsList) || !cfg.withdrawMethodsList.length) {
    patch.withdrawMethodsList = [{ name: 'bKash' }, { name: 'Nagad' }];
  }
  if (!Array.isArray(cfg.categories) || !cfg.categories.length) {
    patch.categories = [
      { id: 'vcc', name: 'ভিসিসি / কার্ড', tag: 'নতুন' },
      { id: 'aitool', name: 'এআই টুল', tag: 'হট' },
      { id: 'aiapp', name: 'এআই অ্যাপ', tag: '' },
      { id: 'subscription', name: 'সাবস্ক্রিপশন', tag: 'সেল' },
      { id: 'giftcard', name: 'গিফট কার্ড', tag: '' },
      { id: 'cv', name: 'সিভি / ই-সিভি', tag: '' },
      { id: 'script', name: 'স্ক্রিপ্ট', tag: '' },
      { id: 'miniapp', name: 'মিনি অ্যাপ', tag: '' },
    ];
  }
  if (!cfg.currencySymbol) patch.currencySymbol = '৳';
  /* 📣 SMM — ডিফল্ট ৩টি সার্ভিস (অ্যাডমিন এডিট/ডিলিট করতে পারবেন) */
  const smmExisting = await L.db.get('smm_services').catch(() => null);
  if (!smmExisting) {
    patch.__smmSeed = [
      { name: 'ফেসবুক পেজ ফলোয়ার', platform: 'facebook', kind: 'follower', status: 'active', isPublic: true,
        description: 'রিয়েল ফলোয়ার, ধীরে ডেলিভারি — পেজ পাবলিক থাকতে হবে।',
        packages: [{ qty: 1000, price: 200 }, { qty: 5000, price: 900 }, { qty: 10000, price: 1700 }],
        minQty: 500, maxQty: 20000, startCount: 0, warrantyLabel: '৩০ দিন রিফিল', deliveryTime: '০–২৪ ঘণ্টা' },
      { name: 'ইউটিউব ভিউ', platform: 'youtube', kind: 'view', status: 'active', isPublic: true,
        description: 'নন-ড্রপ ভিউ, দ্রুত শুরু।',
        packages: [{ qty: 1000, price: 100 }, { qty: 5000, price: 450 }],
        minQty: 1000, maxQty: 100000, startCount: 0, warrantyLabel: '', deliveryTime: '০–৬ ঘণ্টা' },
      { name: 'টেলিগ্রাম চ্যানেল মেম্বার', platform: 'telegram', kind: 'member', status: 'active', isPublic: true,
        description: 'রিয়েল মেম্বার — চ্যানেল পাবলিক থাকতে হবে।',
        packages: [{ qty: 1000, price: 350 }],
        minQty: 500, maxQty: 50000, startCount: 0, warrantyLabel: '৭ দিন', deliveryTime: '০–১২ ঘণ্টা' },
    ];
  }
  if (patch.__smmSeed) {
    for (const svc of patch.__smmSeed) {
      await L.db.push('smm_services', Object.assign({ createdAt: Date.now(), soldCount: 0 }, svc)).catch(() => {});
    }
    delete patch.__smmSeed;
  }
  if (Object.keys(patch).length) await L.db.update('config', patch).catch(() => {});
  return L.ok(res, { seeded: DEMO.length, config: Object.keys(patch) });
};
