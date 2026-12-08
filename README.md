# AdBox Shop — Premium Digital Scripts & Mini Apps

Firebase Realtime Database + Firebase Auth + Google Apps Script (GAS) ব্যাকএন্ড + Telegram Bot/Mini App + PWA স্টোরফ্রন্ট।

**Build:** `v2025-12-05-e`

---

## 📁 ফাইল স্ট্রাকচার

| ফাইল | কাজ |
|---|---|
| `index.html` | স্টোরফ্রন্ট + Telegram Mini App + PWA (সব ইউজার-facing) |
| `my-adminpanel.html` | অ্যাডমিন কন্ট্রোল প্যানেল (আলাদা পেজ) |
| `database.rules.json` | Firebase Realtime Database নিরাপত্তা নিয়ম |
| `gas/Code.gs` | Google Apps Script ব্যাকএন্ড — ৯১টি অ্যাকশন |
| `manifest.json` | PWA manifest |
| `og-cover.svg` | সোশ্যাল শেয়ার ছবি |
| `vercel.json` | Vercel কনফিগ |
| `docs/` | ফিচার-বাই-ফিচার গাইড (বাংলা) |

---

## 🚀 ডিপ্লয় (৪ ধাপ)

### ১. Google Apps Script
1. [script.google.com](https://script.google.com) → নতুন প্রজেক্ট
2. `gas/Code.gs`-এর পুরো কোড পেস্ট
3. **Deploy → New deployment → Web app** → Execute as: **Me**, Who has access: **Anyone**
4. URL কপি করুন → `index.html` ও `my-adminpanel.html`-এ `PASTE_GAS_WEB_APP_URL` এর জায়গায় বসান

### ২. Script Properties (GAS → ⚙️ Project Settings)
| Property | মান |
|---|---|
| `FIREBASE_API_KEY` | Firebase Web API key |
| `BACKEND_EMAIL` | অ্যাডমিন অ্যাকাউন্টের ইমেইল (Firebase Auth-এ থাকতে হবে) |
| `BACKEND_PASSWORD` | ওই অ্যাকাউন্টের পাসওয়ার্ড |
| `AUTH_EMAIL_DOMAIN` | `adbox.pro.bd` |
| `BOT_TOKEN` | BotFather টোকেন |
| `BOT_USERNAME` | বটের username (যেমন `adboxshopbot`) |
| `SITE_URL` | `https://your-site.vercel.app` |
| `CHANNEL` | `@yourchannel` (ঐচ্ছিক) |

### ৩. Firebase
- **Authentication → Users** → অ্যাডমিন অ্যাকাউন্ট তৈরি করুন
- **Realtime Database → Data** → `admins/<UID> = true`
- **Rules** → `database.rules.json` পেস্ট → Publish

### ৪. হোস্টিং (Vercel)
```bash
npx vercel --prod
```
অথবা GitHub-এ পুশ করলে Vercel নিজেই ডিপ্লয় করবে।

---

## ⚙️ প্রথমবার সেটআপ (GAS editor-এ এক এক করে ▶ Run)

| ক্রম | ফাংশন | কাজ |
|---|---|---|
| ১ | `setupConfigDefaults` | স্টোর সেটিংস ডিফল্ট |
| ২ | `setupLinkStyle` | সাইট URL + বট লিংক + চ্যানেল |
| ৩ | `installAllTriggers` | ৯টি টাইম-ট্রিগার |
| ৪ | `selfTest` | পুরো সিস্টেমের রিপোর্ট |
| ৫ | `linkTgMySelf("আইডি")` | অ্যাডমিনের Telegram আইডি বসানো |
| ৬ | `testSend` | টেস্ট মেসেজ |

---

## 🎯 ফিচার

- 🛍️ স্টোরফ্রন্ট, কার্ট, চেকআউট, ডিপোজিট/উইথড্র
- 🤖 Telegram Bot — `/start`, `/orders`, `/wallet`, `/referral`, inline search
- 📲 PWA ইনস্টল + নোটিফিকেশন
- 🎛️ **৪৮টি ফিচার ফ্ল্যাগ** — admin panel থেকে On/Off
- 📣 Universal Broadcast — ১০টি টার্গেট, TG + অ্যাপ, ছবি, ইনলাইন বাটন, শিডিউল
- 🔹 **অ্যাডভান্সড সেগমেন্ট** — ৯টি ফিল্টার, লাইভ প্রিভিউ
- 🧪 **A/B টেস্ট** — দুই ভ্যারিয়েন্ট, খোলার হার, বিজয়ী রোলআউট
- 🎁 **সাজেশন ইঞ্জিন** — ১১টি রেডি আইডিয়া, স্কোরসহ, এক ক্লিকে চালু
- 🛒 **লাইভ প্রুফ টিকার** — আসল অর্ডার/ডিপোজিট/স্পিন, মাস্ক করা নাম
- 🔗 **বট লিংক ও বাটন** — প্রতিটি পোস্টে সাইট+বট বাটন, প্রোডাক্ট কার্ডে দাম/স্টক
- 🆔 **অ্যাডমিন Telegram** — প্যানেল থেকেই আইডি সেট + টেস্ট
- 🩺 **সিস্টেম চেক** — এক ক্লিকে ডায়াগনস্টিক
- 👥 RBAC (রোল), বাল্ক অর্ডার, কুপন, স্পিন হুইল, ফ্ল্যাশ সেল, লিডারবোর্ড

---

## 📚 ডকুমেন্টেশন
`docs/` ফোল্ডারে: RBAC · Universal Broadcast · Segments/A-B · Suggestions/Ticker · TG Links · Deploy Process

---

## ⚠️ নিরাপত্তা
- `PASTE_BOT_USERNAME` → আপনার বটের username বসান
- `BACKEND_PASSWORD`, `BOT_TOKEN` কখনো কোডে লিখবেন না — শুধু Script Properties-এ
- `database.rules.json` অবশ্যই Publish করুন
