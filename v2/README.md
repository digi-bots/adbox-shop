# 🛍 ADBOX Tele SHOP — ডিজিটাল স্টোর (Vercel + Firebase, Apps Script ছাড়াই)

> **ব্র্যান্ড:** `ADBOX Tele SHOP` · লোগো `v2/logo.svg` · ট্যাগলাইন "সব ডিজিটাল প্রোডাক্ট এক জায়গায়"
> নাম/লোগো/ট্যাগলাইন সবই **অ্যাডমিন → সেটিংস** থেকে বদলানো যায় (`storeTitle`, `storeTagline`, `storeLogo`, `dashboardTitle`)।

**নতুন আর্কিটেকচার — মাত্র ৩টি জিনিস:** (UI = EduShop-স্টাইল প্রিমিয়াম ডার্ক থিম)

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

### ✅ যা আছে (সব ফিচার — EduShop লেভেলের UI)
**ক্রেতা:** লোডার অ্যানিমেশন · টেলিগ্রাম-অটো লগইন · হেডারে ওয়ালেট ক্যাপসুল + Deposit পিল ·
মার্কি নোটিশ স্ট্রিপ · ক্যাটাগরি চিপ · সার্চ · ২-কলাম প্রোডাক্ট গ্রিড · বটম-শিট প্রোডাক্ট মোডাল
(সেলার কার্ড + রিভিউ) · ওয়ালেট দিয়ে ইনস্ট্যান্ট কিনুন · ম্যানুয়াল পেমেন্ট (bKash/Nagad/Binance/USDT) ·
কুপন/ফ্ল্যাশ সেল · উইশলিস্ট · অর্ডার ট্র্যাকিং + ডেলিভারি লিংক · রিভিউ ও রেটিং · ওয়ালেট হিস্ট্রি ·
রেফারেল লিংক + কুপন আনলক · সেভ করা পেমেন্ট · নোটিফিকেশন (৫ ট্যাব, ব্যাজ) · কারেন্সি BDT/USDT · সর্বনিম্ন ডিজাইন রেসপন্সিভ।

**সেলার:** প্রোডাক্ট সাবমিশন (অ্যাডমিন অনুমোদন) · বায়ো · ড্যাশবোর্ড (অপেক্ষমাণ/অনুমোদিত আয়, সেল লগ)।

**অ্যাডমিন (মিনি অ্যাপের ভেতরেই):** ড্যাশবোর্ড · অর্ডার (ডেলিভার/বাতিল) · ডিপোজিট · উইথড্র ·
ইউজার (ব্যালেন্স/অ্যাডমিন) · প্রোডাক্ট CRUD · সেলার সাবমিশন অনুমোদন ·
**সেটিংস — পেমেন্ট মেথড (নাম/নম্বর/নির্দেশনা/চালু-বন্ধ, অ্যাড+ডিলিট), উইথড্র মেথড, ক্যাটাগরি,
কমিশন, মার্কি, অটো-ব্রডকাস্ট** · ব্রডকাস্ট + সবাইকে নোটিশ।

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
├── logo.svg             ← ব্র্যান্ড লোগো (লোডার + ফেভিকন)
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

## ✅ যা আমি ইতিমধ্যেই যাচাই করেছি (৪৭/৪৭ টেস্ট পাস)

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
| **রেফারেল কুপন** (৪) | দাবি ✅ · `coupons/` তৈরি ✅ · spentRefers ✅ · চেকআউটে ১০% ✅ |
| **উইথড্র** (২) | অনুরোধে ব্যালেন্স কাটে ✅ · বাতিলে ফেরত ✅ |
| **সেলার** (৩) | সাবমিশন ✅ · অনুমোদনে প্রোডাক্ট লাইভ ✅ · সেলারকে নোটিশ ✅ |
| **রিভিউ/উইশ/হিস্ট্রি** (৪) | রিভিউ জমা ✅ · পাবলিক লিস্ট+গড় ✅ · উইশলিস্ট টগল ✅ · ওয়ালেট হিস্ট্রি ✅ |


### 📸 আসল ব্রাউজারে চালিয়ে তোলা স্ক্রিনশট (১৩টি)

| ফাইল | কী দেখায় |
|---|---|
| `v2-0-loader.png` | গ্লোয়িং আইকনের লোডার + প্রোগ্রেস বার |
| `v2-1-home.png` | হোম — হেডার (অ্যাভাটার/ID/ওয়ালেট ক্যাপসুল) · মার্কি · ক্যাটাগরি · সার্চ · ২-কলাম গ্রিড |
| `v2-2-product.png` | বটম-শিট প্রোডাক্ট মোডাল (দাম, বিবরণ, সেলার কার্ড, রিভিউ, ডেমো/শেয়ার/কিনুন) |
| `v2-3-checkout.png` | চেকআউট — কুপন, ওয়ালেট ইনস্ট্যান্ট পে, ম্যানুয়াল নম্বর + কপি |
| `v2-4-orders.png` | অর্ডার ট্র্যাকিং (অপেক্ষমাণ/সম্পন্ন/বাতিল) |
| `v2-5-profile.png` | প্রোফাইল — ওয়ালেট, সেলার সেন্টার, রেফারেল, কুপন |
| `v2-6-deposit.png` | ডিপোজিট মডাল (পেমেন্ট নম্বর + TrxID) |
| `v2-10-notices.png` | নোটিফিকেশন — ৫ ক্যাটাগরি ট্যাব + আনরিড ডট |
| `v2-11-seller.png` | সেলার ড্যাশবোর্ড — বায়ো, আয়, প্রোডাক্ট স্ট্যাটাস |
| `v2-7-admin-dash.png` | অ্যাডমিন ড্যাশবোর্ড — ৬ স্ট্যাট + সাম্প্রতিক অর্ডার |
| `v2-8-admin-orders.png` | অ্যাডমিন অর্ডার + ডেলিভার/বাতিল |
| `v2-9-admin-settings.png` | সেটিংস (স্টোর/পেমেন্ট/অটো-ব্রডকাস্ট) |
| `v2-12-admin-payment.png` | **পেমেন্ট মেথড এডিটর** — অ্যাড/এডিট/ডিলিট (চেকআউটে সরাসরি দেখাবে) |
| `v2-13-admin-payment-add.png` | নতুন মেথড যোগ করার ইনপুট |
| `v2-outside.png` | বাইরের ব্রাউজারে "টেলিগ্রামে খুলুন" গেট |

> স্ক্রিনশট ফেক API দিয়ে — আসল ডেটা/টোকেন ছাড়াই শুধু UI যাচাই করা হয়েছে। কনসোল এরর **০**।

চালাতে: `node verify/v2-tests.js` → **পাস: 47   ❌ ফেল: 0**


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

### 📡 `/api/data` — সব অ্যাকশন (এক লাইনে)

**পাবলিক:** `store` · `ping` · `reviewsFor` · `couponPreview`
**লগইন করা:** `me` · `updateProfile` · `wishlistToggle` · `orders` · `buy` · `notices` · `noticesRead` ·
`submitExtraInfo` · `submitReview` · `couponCheck` · `claimReferralCoupon` · `depositRequest` ·
`withdrawRequest` · `walletHistory` · `sellerStats` · `sellerSubmit` · `saveProduct` · `deleteProduct`
**শুধু অ্যাডমিন:** `adminOverview` · `adminOrders` · `adminSetOrder` · `adminUsers` · `adminSetUser` ·
`adminDeposits` · `adminSetDeposit` · `adminWithdrawals` · `adminSetWithdraw` · `adminSubmissions` ·
`adminReviewSubmission` · `adminSaveConfig` · `adminMethods` (পেমেন্ট/উইথড্র মেথড + ক্যাটাগরি) ·
`adminBroadcast` · `adminNotice` · `adminSetAdmins`

RTDB পাথ: `deposits/` · `withdraw_requests/` · `submitted_products/` · `reviews/` · `notices/<uid>` ·
`users/<uid>/{seller_logs, purchased_links, claimedCoupons}` · `coupons/<CODE>`

### 🏷 ব্র্যান্ডিং (ADBOX Tele SHOP)

| জায়গা | কী দেখায় | কোথা থেকে বদলাবেন |
|---|---|---|
| লোডার | লোগো + **ADBOX Tele SHOP** + ট্যাগলাইন | সেটিংস → `storeLogo`, `storeTitle`, `storeTagline` |
| ব্রাউজার ট্যাব | ADBOX Tele SHOP | `storeTitle` |
| হেডার | ছোট করে ব্র্যান্ড নাম | `storeTitle` |
| অ্যাডমিন প্যানেল | ADBOX Tele SHOP ড্যাশবোর্ড | `dashboardTitle` |
| বটের `/start` মেসেজ | স্টোরের নাম | `storeName` |

কোনো কোড বদলাতে হবে না — সব `config` নোড থেকে আসে (`/api/data → branding`, লগইন ছাড়াই পড়া যায়, তাই লোডারেই নামটা বসে যায়)।

### ধাপ ৮ — অটো-ব্রডকাস্ট চালু
মিনি অ্যাপ → Admin → **সেটিংস** → 🔁 **অটো-ব্রডকাস্ট** চালু → ঘণ্টা দিন (যেমন ৬) → সেভ।
**Hobby (ফ্রি) প্ল্যানে Vercel Cron দিনে মাত্র একবার চলে** (`0 6 * * *`, প্রতিদিন ৬টা UTC = দুপুর ১২টা BD)।
তাই স্ক্রিনশটের মতো লাল ওয়ার্নিং এলেও **ডিপ্লয়ে আটকাবে না** — `Redeploy` চাপলেই হবে।
ঘণ্টায় ঘণ্টায় চাইলে (ফ্রি-তে): [cron-job.org](https://cron-job.org) → নতুন job →
`https://<আপনার-অ্যাপ>.vercel.app/api/cron?key=<CRON_SECRET>` → প্রতি ঘণ্টা, অথবা দিনে ৪ বার।
`api/cron.js` হেডার (`Authorization: Bearer`) আর `?key=` — দুটোই চেনে।
(সেটিংসে চ্যানেল `@adboxpro` লিখে সেভ করুন, আর বটকে চ্যানেলের **অ্যাডমিন** বানান)
