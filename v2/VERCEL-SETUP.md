# 🚀 ADBOX Tele SHOP — Vercel সেটআপ (হুবহু যা বসাবেন)

> রিপো: **`digi-bots/adbox-shop`** · ব্রাঞ্চ: **`main`** · কোড থাকে **`v2/`** ফোল্ডারে
> Vercel প্রজেক্ট (স্ক্রিনশটে দেখা): `ad-box1/adbox-shop`

---

## ১) Settings → Build and Deployment (স্ক্রিনশটের পেজ)

| ফিল্ড | যা বসাবেন | স্ক্রিনশটে |
|---|---|---|
| **Framework Preset** | `Other` | উপরে (Build Command-এর ওপরের অংশে) |
| **Build Command** | **খালি** (Override বন্ধ) | `None` / ফাঁকা |
| **Output Directory** | **খালি** (Override বন্ধ) | `None` / ফাঁকা |
| **Install Command** | **খালি** (Override বন্ধ) | `None` / ফাঁকা |
| **Development Command** | **খালি** (Override বন্ধ) | `None` / ফাঁকা |
| **Root Directory** | ✅ **`v2`** | আপনি ঠিকই দিয়েছেন — **Save চাপুন** |
| Include files outside the root directory | **Enabled** (ছেড়ে দিন) | ঠিক আছে |
| Skip deployments when no changes in root | **Enabled** (চেড়ে দিন) | ঠিক আছে |
| **Ignored Build Step** | `Automatic` (ছেড়ে দিন) | ঠিক আছে |

> ⚠️ **সবচেয়ে জরুরি:** Root Directory `v2` — কিন্তু **Save বাটন চাপা হয়েছে কিনা দেখুন**। চাপার পর উপরে "Build and Deployment" পেজে গেলে Root Directory-তে `v2` দেখাবে, আর `Your code is in the v2 directory` ধরনের লেখা থাকবে। Save না হলে কিছুই বদলাবে না।

**Build Command / Output Directory ফাঁকা রাখাই সঠিক** — এ প্রজেক্টে কোনো বিল্ড নেই। `v2/index.html` স্ট্যাটিক ফাইল হিসেবে যাবে, `v2/api/*.js` গুলো Serverless Function হিসেবে নিজে থেকেই ডিটেক্ট হবে। কোনো npm install/bundle লাগে না (কোনো dependency নেই)।

---

## ২) Settings → Environment Variables (৮টি)

Production + Preview + Development — **তিনটাতেই** টিক দিয়ে সেভ করুন।

| Name | Value (আপনার নিজের) | নোট |
|---|---|---|
| `FIREBASE_PROJECT_ID` | `adbox-shop-8e3c3` | Firebase → Project settings |
| `FIREBASE_API_KEY` | `AIzaSy…` | Firebase → Project settings → Web API Key |
| `FIREBASE_DB_URL` | `https://adbox-shop-8e3c3-default-rtdb.asia-southeast1.firebasedatabase.app` | **`-8e3c3-default-`** এখানেই ভুল হয় সবচেয়ে বেশি |
| `FB_SA_JSON` | service account JSON **পুরোটা এক লাইনে** | Firebase → Project settings → Service accounts → Generate new private key |
| `TELEGRAM_BOT_TOKEN` | `1234:AA…` | BotFather |
| `ADMIN_TG_IDS` | `1604189136` | কমা দিয়ে একাধিক দেওয়া যাবে |
| `CRON_SECRET` | যেকোনো লম্বা র‍্যান্ডম লেখা | Vercel Cron নিজেই হেডারে পাঠাবে |
| `TG_WEBHOOK_SECRET` | আরেকটি র‍্যান্ডম লেখা | `/api/tg` ওয়েবহুকে লাগবে |
| *(ঐচ্ছিক)* `ADMIN_UIDS` | যেমন `tg1604189136` | TG আইডি ছাড়াও UID দিয়ে অ্যাডমিন চেনা |
| *(ঐচ্ছিক)* `BOT_USERNAME` | `adboxshopbot` | ডিফল্ট হিসেবেই কাজ করে |
| *(ঐচ্ছিক)* `AUTH_EMAIL_DOMAIN` | `adbox.pro.bd` | পুরনো অ্যাকাউন্ট ম্যাচিং |

**`FB_SA_JSON` এক লাইনে বানানোর টিপস:** JSON ফাইলটা নোটপ্যাডে খুলে `Ctrl+A` → `Ctrl+C`, তারপর Vercel-এর বক্সে পেস্ট করলেই এক লাইনে ঢুকে যায়। `private_key`-এর ভেতরের `\n` গুলো **মুছবেন না** — ডাউনলোড করা ফাইলে যেমন আছে তেমনই থাকতে হবে (এক লাইনে থাকলেও `\n` অক্ষরগুলো লেখা থাকবে)।

সব env বসানোর পর → **Deployments → সর্বশেষ → ⋯ → Redeploy** (env যোগ করলে রিডিপ্লয় বাধ্যতামূলক)।

---

## ৩) Git সেটিংস (Settings → Git)

| সেটিং | মান |
|---|---|
| Production Branch | `main` |
| Root Directory | `v2` (একই — উপরের সেটিংসের সাথে শেয়ারড) |
| Auto-deploy on push | চালু রাখুন |

এরপর রিপোতে যেকোনো পুশ হলে Vercel নিজেই নতুন ভার্সন বানাবে।

---

## ৪) Redeploy-এর পর যাচাই (৩টি লিংক)

```
https://adbox-shop.vercel.app/api/setup        ← /api নয়, /v2/api নয় — রুটেই
https://adbox-shop.vercel.app/                 ← বাইরের ব্রাউজারে "টেলিগ্রামে খুলুন" গেট দেখাবে
https://adbox-shop.vercel.app/logo.svg         ← ADBOX লোগো দেখাবে
```

`/api/setup`-এ এমন কিছু দেখতে হবে:

```json
{
  "version": "v2",
  "env": {
    "FIREBASE_API_KEY": true,
    "FIREBASE_PROJECT_ID": "adbox-shop-8e3c3",
    "FIREBASE_DB_URL": "https://adbox-shop-8e3c3-default-rtdb.asia-southeast1.firebasedatabase.app",
    "FB_SA_JSON": true,
    "TELEGRAM_BOT_TOKEN": true,
    "ADMIN_TG_IDS": ["1604189136"],
    "CRON_SECRET": true
  },
  "bot": { "username": "adboxshopbot", "id": 348113788108 },
  "storeTitle": "ADBOX Tele SHOP"
}
```

কোনোটা `false` বা `bot.error` দেখালে সেই env-টাই ভুল — ঠিক করে আবার Redeploy।

---

## ৫) বটের webhook (একবার)

```
https://api.telegram.org/bot<BOT_TOKEN>/setWebhook?url=https://adbox-shop.vercel.app/api/tg&secret_token=<TG_WEBHOOK_SECRET>
```

`{"ok":true,"description":"Webhook was set"}` এলেই কাজ শেষ। তারপর বটে `/start` → **"শপ খুলুন"** → মিনি অ্যাপ খুলে অটো লগইন হয়ে সরাসরি প্যানেলে ঢুকবে।

মিনি অ্যাপ URL বাছাই (দুটোর একটাই যথেষ্ট):
- BotFather → `/setmenubutton` → `https://adbox-shop.vercel.app/`
- অথবা বটের `/start` বাটন (কোডেই আছে)

---

## ৬) যদি ডিপ্লয়ে সমস্যা করে (ট্রাবলশুট)

| সমস্যা | কারণ ও সমাধান |
|---|---|
| `/` 404 | Root Directory **Save হয়নি** বা `v2` দিতে ভুল হয়েছে → আবার সেভ করে **Redeploy** |
| `/api/setup` 404 | Root Directory **রুটে** থাকলে `/v2/api/...` হয়; `v2` দিলে ঠিক `/api/setup` হবে |
| `/api/*` 500 + "FB_SA_JSON" | service account JSON ভাঙা/একাধিক লাইনে → আবার এক লাইনে বসান |
| `/api/*` 401 / "সেশন নেই" | `TELEGRAM_BOT_TOKEN` ভুল বটের → BotFather থেকে নতুন টোকেন |
| বাইরের ব্রাউজারে শপ খোলে | এটা হবে না — গেট আছে; খুললে বুঝবেন পুরনো ডিপ্লয়ে চলছে (Redeploy করুন) |
| **লাল লেখা: "Hobby accounts are limited to daily cron jobs"** | এটা **এরর নয়, ওয়ার্নিং** — Redeploy চাপলেই ডিপ্লয়ে হবে। ফ্রি প্ল্যানে cron দিনে ১ বার চলে (আমরা `0 6 * * *` করে দিয়েছি)। ঘণ্টায় ঘণ্টায় চাইলে cron-job.org দিয়ে `?key=<CRON_SECRET>` হিট করুন |
| পুরনো সাইট `/app`, `/admin` ২০০ দেখাচ্ছে | সেগুলো রিপোর **রুটের** পুরনো GAS বিল্ড — `v2/` আলাদা, একটার সাথে আরেকটার সম্পর্ক নেই |

---

## ⏰ Redeploy ডায়ালগে যা দেখাচ্ছে (স্ক্রিনশট ২)

```
Environment: Production ▾
Deployment: adbox-shop-602abz7v-... [Current]  main  ← 22 minutes ago
Assigned domains: adbox-shop.vercel.app
□ Use existing Build Cache  (টিক দেবেন না)
[ Cancel ]  [ Redeploy ]
```

- **"Hobby accounts are limited to daily cron jobs…"** → শুধু ওয়ার্নিং, **Redeploy চাপুন** ✅
- **Use existing Build Cache** → টিক দেবেন না (নতুন কোড পরিষ্কারভাবে বিল্ড হোক)
- Redeploy শেষে ডোমেইন একই থাকবে: `adbox-shop.vercel.app`

## 📋 এক নজরে চেকলিস্ট

- [ ] Framework Preset = **Other**
- [ ] Build / Output / Install / Dev Command = **ফাঁকা**
- [ ] Root Directory = **`v2`** → **Save**
- [ ] ৮টি env (Production + Preview + Development)
- [ ] Redeploy
- [ ] `/api/setup` → সব `true`, `bot.username = adboxshopbot`
- [ ] webhook সেট
- [ ] বটে `/start` → শপ খোলে ✅
