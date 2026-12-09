# 🚀 ADBOX v2 — সরল পুনর্নির্মাণ (Apps Script ছাড়াই)

**নতুন আর্কিটেকচার — মাত্র ৩টি জিনিস:**

```
┌─────────────┐      ┌──────────────────────┐      ┌──────────────────┐
│  Telegram   │ ───► │  Vercel              │ ───► │  Firebase        │
│  মিনি অ্যাপ  │      │  · সাইট (index.html) │      │  · Auth (লগইন)   │
│  (শুধু TG)  │      │  · /api/auth         │      │  · RTDB (ডেটা)   │
└─────────────┘      │  · /api/data         │      └──────────────────┘
                     │  · /api/tg  (বট)     │              ▲
                     │  · /api/cron (অটো)   │──────────────┘
                     └──────────────────────┘
```

### ❌ যা আর নেই
- Apps Script / GAS ডিপ্লয় — **একেবারে নেই**
- `?diag` `?selftest` `?admin=1` — দরকার নেই
- HMAC / backend পাসওয়ার্ড লগইন / `TOO_MANY_ATTEMPTS` — আর কখনো আসবে না
- আলাদা `my-adminpanel.html` — অ্যাডমিন প্যানেল **মিনি অ্যাপের ভেতরেই**

### ✅ যা আছে (সব ফিচার)
হোম · প্রোডাক্ট · কার্ট · চেকআউট (ওয়ালেট/ম্যানুয়াল) · অর্ডার ট্র্যাকিং ·
ওয়ালেট + ডিপোজিট · প্রোফাইল · রেফারেল · সেলার ড্যাশবোর্ড · সাপোর্ট টিকিট ·
অ্যাডমিন: ড্যাশবোর্ড / অর্ডার / ডিপোজিট / ইউজার / প্রোডাক্ট / সেটিংস / **ব্রডকাস্ট**

---

## 📁 ফাইল (মোট ১৩টি, ১৪৮ KB)

```
adbox-v2/
├── index.html            ← পুরো মিনি অ্যাপ + অ্যাডমিন প্যানেল (এক ফাইল)
├── api/
│   ├── _lib.js           ← Firebase RTDB · Telegram যাচাই · টোকেন
│   ├── auth.js           ← POST /api/auth   (initData → লগইন)
│   ├── data.js           ← POST /api/data   (সব ডেটা অপারেশন)
│   ├── me.js             ← POST /api/me     (হালকা পোলিং)
│   ├── tg.js             ← POST /api/tg     (বট: /start)
│   ├── cron.js           ← GET  /api/cron   (অটো-ব্রডকাস্ট)
│   └── setup.js          ← GET  /api/setup  (কনফিগ চেক)
├── database.rules.json   ← RTDB রুলস (আপডেট করা)
├── vercel.json           ← cron + headers
├── package.json
├── .env.example          ← ৮টি env-এর নাম
└── .gitignore
```

---

## 🔧 ধাপে ধাপে সেটআপ (১৫ মিনিট)

### ধাপ ১ — Firebase: service account চাবি নিন
1. [Firebase Console](https://console.firebase.google.com) → `adbox-shop-8e3c3`
2. **⚙️ Project settings → Service accounts → Generate new private key**
3. যে `.json` ফাইল নামবে সেটা খুলে **পুরোটা এক লাইনে** কপি রাখুন (পরে `FB_SA_JSON`-এ লাগবে)

### ধাপ ২ — Firebase Auth-এ ইমেইল/পাসওয়ার্ড চালু
**Authentication → Sign-in method → Email/Password → Enable**
(পুরনো `BACKEND_EMAIL` অ্যাকাউন্টটাই ব্যবহার হবে — নতুন কিছু বানাতে হবে না)

### ধাপ ৩ — Vercel-এ প্রজেক্ট বানান
কোড ইতিমধ্যেই পুশ করা আছে 👉 **`digi-bots/adbox-shop` রিপোর `v2/` ফোল্ডারে** (commit `e610da24`)

1. [vercel.com/new](https://vercel.com/new) → **Import** → `digi-bots/adbox-shop`
2. ⚠️ **Root Directory → `v2`** সেট করুন (Edit চেপে) ← সবচেয়ে জরুরি ধাপ
3. Framework Preset: **Other** · Build Command: **খালি** · Output Directory: **খালি**
4. **Deploy**

> আলাদা রিপো (`adbox-v2`) বানালে Root Directory বদলাতে হবে না — `v2/`-এর ফাইলগুলোই সেখানে রাখবেন।

### ধাপ ৪ — Environment Variables বসান
Vercel → প্রজেক্ট → **Settings → Environment Variables** → নিচের ৮টি যোগ করুন:

| নাম | কোথা থেকে |
|---|---|
| `FIREBASE_API_KEY` | Firebase → Project settings → Web API Key |
| `FIREBASE_PROJECT_ID` | `adbox-shop-8e3c3` |
| `FIREBASE_DB_URL` | `https://adbox-shop-8e3c3-default-rtdb.asia-southeast1.firebasedatabase.app` |
| `FB_SA_JSON` | ধাপ ১-এর পুরো JSON, **এক লাইনে** |
| `TELEGRAM_BOT_TOKEN` | BotFather |
| `ADMIN_TG_IDS` | আপনার TG আইডি (`1604189136`) |
| `FB_ADMIN_EMAIL` | পুরনো `BACKEND_EMAIL` |
| `FB_ADMIN_PASSWORD` | পুরনো `BACKEND_PASSWORD` |
| `CRON_SECRET` | যেকোনো লম্বা র‍্যান্ডম লেখা |
| `TG_WEBHOOK_SECRET` | আরেকটি র‍্যান্ডম লেখা |

> `ADMIN_UIDS` ঐচ্ছিক — `adminUid` না মিললেও `admins/<uid>` বা `ADMIN_TG_IDS` দিয়েই অ্যাডমিন চেনা হবে।

বসানোর পর **Deployments → ⋯ → Redeploy** করুন (env যোগ করলে রিডিপ্লয় লাগে)।

### ধাপ ৫ — যাচাই
ব্রাউজারে খুলুন:
```
https://<আপনার-অ্যাপ>.vercel.app/api/setup
```
সব `true` দেখলে (এবং `bot.username: adboxshopbot`) সেটআপ ঠিক ✅

### ধাপ ৬ — বটের webhook বসান (একবার)
ব্রাউজারে এই লিংকটা খুলুন (টোকেন ও সিক্রেট বসিয়ে):
```
https://api.telegram.org/bot<BOT_TOKEN>/setWebhook?url=https://<আপনার-অ্যাপ>.vercel.app/api/tg&secret_token=<TG_WEBHOOK_SECRET>
```
`{"ok":true,...}` এলেই `/start` কাজ করবে।

### ধাপ ৭ — মিনি অ্যাপ URL বাছাই
দুটোর একটাই যথেষ্ট:
- **বট বাটন** → `https://<আপনার-অ্যাপ>.vercel.app/` (নিজেই `/api/tg` থেকে যায়)
- **BotFather** → `/setmenubutton` → একই URL

---

## ✅ যা আমি ইতিমধ্যেই যাচাই করেছি (৩৪/৩৪ টেস্ট পাস)

ফেক Firebase + আসল HMAC দিয়ে চালানো টেস্ট:

| গ্রুপ | যা প্রমাণ হলো |
|---|---|
| **Telegram যাচাই** (৪) | বৈধ initData ✅ · জাল বাতিল ✅ · খালি বাতিল ✅ · পুরনো (>২৪ঘ) বাতিল ✅ |
| **লগইন** (৪) | পুরনো `tg_auth` অ্যাকাউন্ট ফিরে আসে ✅ · **পুরনো ব্যালেন্স অটুট** ✅ · নতুন ইউজার তৈরি ✅ · অ্যাডমিন চেনা ✅ |
| **স্টোর** (৪) | লগইন ছাড়াই পড়া ✅ · লুকানো প্রোডাক্ট বাদ ✅ · ছাড়ের দাম সঠিক ✅ · ভুল টোকেন → 401 ✅ |
| **অর্ডার** (৫) | ম্যানুয়াল অর্ডার ✅ · DB-তে সেভ ✅ · soldCount ✅ · ওয়ালেট কাটা ✅ · অটো-ডেলিভারি ✅ |
| **অ্যাডমিন** (৬) | overview ✅ · সাধারণ ইউজার ৪০৩ ✅ · ডেলিভারি ✅ · কনফিগ সেভ ✅ | 
| **অটো-পোস্ট** (৪) | GAS ছাড়া ব্রডকাস্ট ✅ · লগ ✅ · cron চালায় ✅ · সময় না হলে থামে ✅ |
| **ডিপোজিট** (৩) | অনুরোধ ✅ · অনুমোদনে ব্যালেন্স যোগ ✅ · নোটিশ ✅ |


### 📸 আসল ব্রাউজারে চালিয়ে তোলা স্ক্রিনশট
| ফাইল | কী দেখায় |
|---|---|
| `v2-1-home.png` | হোম — ব্যালেন্স/অর্ডার/কার্ট · ফ্ল্যাশ সেল · ক্যাটাগরি · প্রোডাক্ট |
| `v2-2-product.png` | প্রোডাক্ট মোডাল |
| `v2-3-orders.png` | অর্ডার ট্র্যাকিং |
| `v2-4-wallet.png` | ওয়ালেট + ডিপোজিট + লেনদেন |
| `v2-5-profile.png` | প্রোফাইল / রেফারেল / সেলার / সাপোর্ট |
| `v2-6-admin.png` | **অ্যাডমিন ড্যাশবোর্ড — মিনি অ্যাপের ভেতরেই** |
| `v2-7-admin-orders.png` | অ্যাডমিন অর্ডার + ডেলিভার/বাতিল |
| `v2-8-admin-settings.png` | সেটিংস + অটো-ব্রডকাস্ট টগল |
| `v2-outside.png` | বাইরের ব্রাউজারে "টেলিগ্রামে খুলুন" গেট |

> স্ক্রিনশট ফেক API দিয়ে — আসল ডেটা/টোকেন ছাড়াই শুধু UI যাচাই করা হয়েছে।

চালাতে: `node verify/v2-tests.js` → **পাস: 34   ❌ ফেল: 0**


---

## 🔄 পুরনো ডেটা কীভাবে টিকে থাকবে

| পুরনো জিনিস | v2 কীভাবে পড়বে |
|---|---|
| `products/`, `orders/`, `users/`, `config/` | **একই পাথ, একই ফিল্ড** — কিছু বদলাতে হবে না |
| পুরনো GAS-বানানো অ্যাকাউন্ট | `tg_auth/<tgId>` থেকে ইমেইল/পাসওয়ার্ড নিয়ে ঢোকে ✅ |
| `tg_auth` না থাকলে | পুরনো নিয়মে পাসওয়ার্ড নিজেই বানিয়ে চেষ্টা করে (`tg_<id>@adbox.pro.bd`) ✅ |
| তারপরও না হলে | নতুন uid = `tg<tgId>` — পরিষ্কার নতুন অ্যাকাউন্ট |

> **ডেটা মুছি না, কিছুই রিসেট করছি না।** `/config` তো এখনো পাবলিকই আছে (নাম/কারেন্সি/ফিচার দেখাতে)।

---

## 🆚 পুরনো vs নতুন

| | পুরনো (GAS) | **নতুন (v2)** |
|---|---|---|
| ডিপ্লয় | Apps Script paste + New version | **GitHub push (অটো)** |
| লগইন | HMAC + backend পাসওয়ার্ড → রেট লিমিট | **initData → কাস্টম টোকেন** (সীমা নেই) |
| স্পিনার/টাইমআউট | প্রায়ই | **নেই** (২৫s গার্ড + আসল এরর) |
| অ্যাডমিন প্যানেল | আলাদা ফাইল, লগইন লাগত | **মিনি অ্যাপের ভেতরে, TG দিয়েই** |
| অটো-ব্রডকাস্ট | GAS trigger | **Vercel Cron `/api/cron`** |
| ফাইল সংখ্যা | ৪০০KB Code.gs + ২ প্যানেল | **১৩টি ফাইল, ১৪৮KB** |

### ধাপ ৮ — অটো-ব্রডকাস্ট চালু
মিনি অ্যাপ → Admin → **সেটিংস** → 🔁 **অটো-ব্রডকাস্ট** চালু → ঘণ্টা দিন (যেমন ৬) → সেভ।
Vercel Cron প্রতি ঘণ্টায় `/api/cron` চালাবে, সময় হলে **নিজেই চ্যানেলে পোস্ট** করবে।
(সেটিংসে চ্যানেল `@adboxpro` লিখে সেভ করুন, আর বটকে চ্যানেলের **অ্যাডমিন** বানান)
