# 🚀 নতুন আপডেট বসানোর সম্পূর্ণ প্রসেস (build `v2025-12-05-e`)

## 📦 যে ফাইলগুলো লাগবে
| ফাইল | আকার | কোথায় যাবে |
|---|---|---|
| `adbox-Code.gs` | 216K | Google Apps Script |
| `my-adminpanel.html` | 255K | Vercel |
| `index.html` | 253K | Vercel |
| `database.rules.json` | ছোট | Firebase → Rules |
| `manifest.json` · `og-cover.svg` | ছোট | Vercel (বদলায়নি, আগেরটা চলবে) |

সব একসাথে: `adbox-final.zip` (201K) · deploy প্যাক: `adbox-final-file-only.zip` (184K)

---

## ধাপ ১ — GAS কোড বদলানো (৫ মিনিট)
1. [script.google.com](https://script.google.com) → **AdBox Backend** খুলুন
2. বাঁয়ে **Code.gs** → `Ctrl+A` → `Delete`
3. `adbox-Code.gs` খুলুন → `Ctrl+A` → `Ctrl+C` → GAS-এ `Ctrl+V`
4. `Ctrl+S` (Save)
5. **Deploy → Manage deployments → ✏️ Edit → Version: New version → Deploy** ⚠️ "New version" না দিলে কিছুই বদলাবে না
6. ⚙️ **Project Settings → Script Properties** — এইগুলো থাকতে হবে:

| Property | মান |
|---|---|
| `FIREBASE_API_KEY` | `AIzaSyCsEoijt_i9NA8bX7np3ibxE7Kcpa0u6DM` |
| `BACKEND_EMAIL` | `adboxbackend@gmail.com` (বা `admin@adbox.pro.bd`) |
| `BACKEND_PASSWORD` | ওই অ্যাকাউন্টের পাসওয়ার্ড |
| `AUTH_EMAIL_DOMAIN` | `adbox.pro.bd` |
| `BOT_TOKEN` | BotFather-এর টোকেন |
| `BOT_USERNAME` | `adboxshopbot` |
| `SITE_URL` | `https://adbox-shop-2jvnwxpd1-ad-box1.vercel.app` |
| `CHANNEL` | `@আপনারচ্যানেল` (ঐচ্ছিক) |

---

## ধাপ ২ — GAS-এ ৪টা ফাংশন Run (৩ মিনিট)
ফাংশন ড্রপডাউন → বাছুন → ▶ Run (প্রথমবার অনুমতি দিন)

| ক্রম | ফাংশন | কাজ |
|---|---|---|
| ১ | `setupConfigDefaults` | config-এ ডিফল্ট সেটিংস (আগেই করা) |
| ২ | `setupLinkStyle` | সাইট URL + বট লিংক + চ্যানেল বসায় |
| ৩ | `installAllTriggers` | ৯টা ট্রিগার (ব্রডকাস্ট কিউ, রিমাইন্ডার…) |
| ৪ | `selfTest` | পুরো সিস্টেমের রিপোর্ট — সব ✅ হওয়া উচিত |

`testSend` চালালে আপনার Telegram-এ টেস্ট মেসেজ + বাটন যাবে।

---

## ধাপ ৩ — Firebase Rules (২ মিনিট)
Firebase → **Realtime Database → Rules** → সব মুছে `database.rules.json` পেস্ট → **Publish**
যাচাই: `"config": { ".read": true, ... }`

---

## ধাপ ৪ — Vercel-এ দুই ফাইল (৫ মিনিট)
### সবচেয়ে সহজ — GitHub ওয়েব দিয়ে
1. GitHub → আপনার রিপো → `index.html` → ✏️ Edit → `Ctrl+A` → Delete → নতুন কোড পেস্ট → **Commit changes**
2. একইভাবে `my-adminpanel.html`
3. Vercel ৩০–৬০ সেকেন্ডে নিজে ডিপ্লয় করবে (Deployments-এ দেখুন)

### অথবা CLI
```bash
cd adbox-final-files
npx vercel --prod
```

---

## ধাপ ৫ — যাচাই (২ মিনিট)
| দেখুন | ঠিক হলে |
|---|---|
| স্টোরফ্রন্ট Console → `APP_BUILD` | `v2025-12-05-e` |
| প্যানেলের বাঁয়ে নিচে | `v2025-12-05-e` |
| **Settings** পেজ | 📣 ব্রডকাস্ট ও নোটিশ · 🔗 লিংক ও বাটন সেকশন |
| **Notices** পেজ | শুধু Universal Broadcast |
| Control Center → 🩺 সিস্টেম চেক | সব ✅ |
| GAS `selfTest` | `GAS version: v2025-12-05-e` |

**সমস্যা হলে:** Ctrl+Shift+R (hard refresh) → না হলে Vercel → Deployments → সর্বশেষটা **Redeploy**

---

## 🔙 কিছু ভাঙলে ফেরানো
- GAS: Deploy → Manage deployments → আগের version বাছুন → Deploy
- Vercel: Deployments → আগের সফল ডিপ্লয়মেন্ট → ⋯ → **Promote to Production**
