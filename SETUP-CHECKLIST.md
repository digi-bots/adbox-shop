# AdBox Shop — Go-Live চেকলিস্ট (বাংলা)

> **এখনকার অবস্থা:** কোড ১০০% তৈরি, কিন্তু **সাইট এখনো LIVE না**।
> কারণ ৩টা জিনিস আপনার নিজের অ্যাকাউন্টে করতে হবে — আমি আপনার Firebase/GitHub/Vercel অ্যাকাউন্টে ঢুকতে পারি না।

**যা যা বাকি:** ☐ Firebase সেটআপ · ☐ GAS deploy · ☐ ১৩টা placeholder বসানো · ☐ GitHub push · ☐ Vercel deploy

---

## ধাপ ১ — Firebase (সময়: ~২০ মিনিট)

- [ ] https://console.firebase.google.com → **Add project** (নাম: `adbox-shop`)
- [ ] **Authentication → Sign-in method → Email/Password → Enable**
- [ ] **Realtime Database → Create database** → লোকেশন **asia-southeast1 (Singapore)** → **Locked mode**
- [ ] Database → **Rules** ট্যাব → `database.rules.json`-এর পুরো কনটেন্ট পেস্ট → **Publish**
- [ ] **Project settings → Your apps → Web (`</>`) → Config** — এখান থেকে ৬টা মান কপি করে রাখুন:
      `apiKey`, `authDomain`, `databaseURL`, `projectId`, `storageBucket`, `messagingSenderId`, `appId`
- [ ] **Authentication → Users → Add user** — ২টা অ্যাকাউন্ট বানান:
      - backend: `adbox.backend@adbox-shop.app` + শক্ত পাসওয়ার্ড → **BACKEND_EMAIL / BACKEND_PASSWORD**
      - admin: আপনার আসল ইমেইল (যেমন `you@gmail.com`) + পাসওয়ার্ড → `my-adminpanel.html`-এ লগইন করবেন
- [ ] **Realtime Database → Data** → `admins` নোড বানান, ভেতরে **দুটো UID** = `true`
      ```json
      { "admins": { "BACKEND_UID": true, "ADMIN_UID": true } }
      ```
      ⚠️ এটাই প্রথম অ্যাডমিন বানানোর একমাত্র উপায় (ক্লায়েন্ট থেকে self-grant বন্ধ)

## ধাপ ২ — Telegram Bot (সময়: ~৫ মিনিট)

- [ ] Telegram-এ **@BotFather** → `/newbot` → নাম + username → **BOT_TOKEN** কপি
- [ ] **@userinfobot**-এ মেসেজ → আপনার numeric chat id কপি → **ADMIN_CHAT_ID**

## ধাপ ৩ — GAS Backend (সময়: ~১০ মিনিট)

- [ ] https://script.google.com → **New project** → `gas/Code.gs`-এর পুরো কোড পেস্ট → Save
- [ ] **Project Settings → Script Properties** → এই ৮টা যোগ করুন:

      | Property | Value |
      |---|---|
      | `BOT_TOKEN` | BotFather টোকেন |
      | `FIREBASE_API_KEY` | Firebase `apiKey` |
      | `FIREBASE_DB_URL` | `databaseURL` (শেষে `/` ছাড়া) |
      | `BACKEND_EMAIL` | ধাপ ১-এর backend ইমেইল |
      | `BACKEND_PASSWORD` | backend পাসওয়ার্ড |
      | `ADMIN_CHAT_ID` | আপনার chat id |
      | `IMGBB_API_KEY` | https://api.imgbb.com থেকে ফ্রি key |
      | `AUTH_EMAIL_DOMAIN` | `adbox-shop.app` (index.html-এর সাথে **হুবহু এক**) |

- [ ] **Deploy → New deployment → Web app** → *Execute as: **Me*** · *Who can access: **Anyone*** → Deploy
- [ ] `…/exec` URL কপি করুন → এটাই **GAS_URL**
- [ ] (পরে কোড বদলালে) **Manage deployments → Edit → New version** — নাহলে পরিবর্তন কাজ করবে না

## ধাপ ৪ — ১৩টা Placeholder বসানো (সময়: ~৫ মিনিট)

`index.html` **এবং** `my-adminpanel.html` — দুইটাতেই (প্রতিটিতে ১০টা লাইন / ১৩টা value):

- [ ] `PASTE_API_KEY` → apiKey
- [ ] `YOUR_PROJECT.firebaseapp.com` → authDomain
- [ ] `YOUR_PROJECT-default-rtdb.firebaseio.com` → databaseURL
- [ ] `YOUR_PROJECT_ID` → projectId
- [ ] `YOUR_PROJECT.appspot.com` → storageBucket
- [ ] `PASTE_SENDER_ID` → messagingSenderId
- [ ] `PASTE_APP_ID` → appId
- [ ] `PASTE_GAS_WEB_APP_URL` → GAS `…/exec` URL
- [ ] `AUTH_EMAIL_DOMAIN` → `adbox-shop.app` (ইচ্ছেমতো, তবে GAS-এর সাথে একই)

> ✅ বসানো হয়ে গেলে সাইট নিজেই চালু হবে। না বসালে সুন্দর একটা "⚙️ Setup দরকার" স্ক্রিন দেখাবে (সাদা পেজ/লোডার আটকে থাকবে না)।

## ধাপ ৫ — GitHub → Vercel (সময়: ~১০ মিনিট)

- [ ] `adbox-shop-full.zip` extract → ফোল্ডারে গিয়ে:
      ```bash
      git remote add origin https://github.com/আপনার-ইউজারনেম/adbox-shop.git
      git push -u origin main
      ```
- [ ] https://vercel.com → GitHub দিয়ে লগইন → **Add New → Project** → repo import
- [ ] Framework Preset: **Other** · Build/Output: **খালি** · Env Vars: **কিছু না** → **Deploy**
- [ ] লিংক পাবেন: `https://adbox-shop-xxxx.vercel.app` · অ্যাডমিন: `/my-adminpanel.html`
- [ ] (ডোমেইন থাকলে) Vercel → Settings → Domains → `adbox.pro.bd` যোগ + DNS
- [ ] Firebase → Authentication → Settings → **Authorized domains** → Vercel ডোমেইন + নিজের ডোমেইন যোগ

## ধাপ ৬ — Telegram-এ বসানো

- [ ] @BotFather → `/mybots` → আপনার বট → **Bot Settings → Menu Button → Configure menu button** → URL: `https://আপনার-ডোমেইন`
- [ ] বটে `/start` → মেনু বাটনে চাপ → মিনি-অ্যাপ খুলছে কিনা দেখুন

---

## ✅ Go-Live টেস্ট (৫টা — এগুলো পাস হলেই সাইট Ready)

- [ ] **১** ব্রাউজারে signup → লগইন হয় → প্রোফাইল দেখা যায়
- [ ] **২** Telegram-এর ভেতরে খুললে auto-login হয় (আলাদা অ্যাকাউন্ট তৈরি হয়, ক্র্যাশ করে না)
- [ ] **৩** ওয়ালেট ডিপোজিট রিকোয়েস্ট → `my-adminpanel.html` → Approve → ইউজারের ব্যালেন্স বাড়ে
- [ ] **৪** ওয়ালেট দিয়ে কেনা → সাথে সাথে ভল্ট লিংক অটো-ডেলিভারি
- [ ] **৫** ম্যানুয়াল (bKash/Nagad) অর্ডার → অ্যাডমিন প্যানেল → **Deliver** → ইউজার Telegram-এ DM + সাইটে নোটিশ

---

## ⏱️ সময় ও ক্রম

| ধাপ | কাজ | সময় | কার কাজ |
|---|---|---|---|
| ১ | Firebase | ২০ মি | আপনি |
| ২ | BotFather | ৫ মি | আপনি |
| ৩ | GAS backend | ১০ মি | আপনি |
| ৪ | Placeholder বসানো | ৫ মি | আপনি (বা আমাকে মানগুলো দিন, আমি ফাইল বানিয়ে দেব) |
| ৫ | GitHub + Vercel | ১০ মি | আপনি |
| ৬ | Telegram menu | ২ মি | আপনি |
| — | **মোট** | **~৫০ মিনিট** | |

## 🔗 অ্যাকাউন্ট লিংক / মার্জ টেস্ট (নতুন ফিচার)

- [ ] **কেস A (নতুন ইউজার):** Telegram-এর ভেতরে খুলুন → Profile → Web Access → **"এই Telegram যুক্ত করুন"** → ✅ যুক্ত হয়েছে
- [ ] **কেস B (ওয়েব-ফার্স্ট ইউজার):** ব্রাউজারে signup → Telegram-এ খুলুন → সাইট বলবে এই TG আগেই একটি অ্যাকাউন্টের সাথে যুক্ত — "Continue with Telegram" চাপলে **একই** অ্যাকাউন্টে ঢুকবে (নতুন অ্যাকাউন্ট হবে না)
- [ ] **কেস C (মার্জ):** ওয়েব-অ্যাকাউন্টে কিছু ব্যালেন্স/অর্ডার আছে → Telegram অ্যাপে খুলে (ভিন্ন অ্যাকাউন্ট) Web Access → যুক্ত করুন → মেসেজ আসবে "দুটি অ্যাকাউন্ট একত্র হয়েছে", ব্যালেন্স যোগফল ঠিক আছে
- [ ] **কেস D (আনলিংক):** যুক্ত অ্যাকাউন্টে Web Access → বিচ্ছিন্ন করুন → নতুন পাসওয়ার্ড দেখাবে একবার, Telegram auto-login বন্ধ
- [ ] ⚠️ rules আপডেট না করলে (`telegram_links`, `uid_to_telegram`) লিংকিং কাজ করবে না — **আবার `database.rules.json` publish করুন**
- [ ] ⚠️ `gas/Code.gs` বদলেছে → **Deploy → Manage deployments → New version** করতে ভুলবেন না

## 🔴 যেগুলো এখনো Test হয়নি (সৎ কথা)

- অ্যাপটা **কখনো আসল Firebase-এ চালানো হয়নি** — সব চেক ছিল কোড-লেভেল (syntax, id/onclick, tag balance)
- তাই ধাপ ৬-এর ৫টা টেস্টই আসল প্রমাণ। কোনোটা ফেল করলে এরর মেসেজ + স্ক্রিনশট পাঠান — আমি ঠিক করে নতুন commit দেব
- ⚠️ আগের লিক হওয়া **ImgBB key** ImgBB ড্যাশবোর্ড থেকে Revoke করে নতুন key নিন (কোডে আর key নেই, তবু নিরাপত্তার জন্য)
