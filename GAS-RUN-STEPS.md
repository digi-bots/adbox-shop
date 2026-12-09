# ▶️ GAS-এ কোন ফাংশন Run করতে হবে — ধাপে ধাপে
**বিল্ড:** `v2026-12-01-h`

---

## 🟢 সবচেয়ে সহজ: শুধু **একটি** ফাংশন Run করুন

GAS এডিটরে উপরের ড্রপডাউন থেকে বেছে নিন:

```
setupAll        ← এটাই চালান (▶ Run)
```

এটি নিজেই চারটি কাজ করে দেবে:

| ধাপ | কী হবে |
|---|---|
| ১ | ডিফল্ট কনফিগ বসাবে (`storeName`, `currencySymbol`, `usdtRate`, `minWithdraw` …) |
| ২ | সাইট / বট / চ্যানেল লিংক বসাবে (আপনার Vercel URL সহ) |
| ৩ | **৯টি ট্রিগার** বসাবে (ব্রডকাস্ট, রিমাইন্ডার, ডেইলি রিপোর্ট, ব্যাকআপ…) |
| ৪ | `selfTest` চালিয়ে রিপোর্ট দেবে |

বারবার চালালেও ক্ষতি নেই — পুরনো ট্রিগার মুছে নতুন করে বসায় (ডুপ্লিকেট হবে না)।

---

## 🔴 প্রথমবার Run করার আগে — ২টি Script Property (এটা ছাড়া কিছুই চলবে না)

GAS → বাম পাশে ⚙️ **Project Settings** → নিচে **Script Properties** → **Add script property**

| Property | Value | কেন দরকার |
|---|---|---|
| `BOT_TOKEN` | BotFather-এর টোকেন (`123456:ABC…`) | বট মেসেজ, লিংক, অ্যাডমিন নোটিফিকেশন |
| `BACKEND_PASSWORD` | নিজের বানানো শক্ত পাসওয়ার্ড | ব্যাকএন্ড Firebase অ্যাকাউন্ট |

ঐচ্ছিক (চাইলে পরে):
`BOT_USERNAME` = `adboxshopbot` · `SITE_URL` = `https://adbox-shop.vercel.app` · `CHANNEL` = `@yourchannel` · `IMGBB_API_KEY` (ছবি আপলোড)

> ⚠️ টোকেন কোডে লিখবেন না — শুধু Script Properties-এ।

---

## 📋 পুরো সেটআপ ক্রম (এই ক্রমেই করুন)

| # | কাজ | কোথায় |
|---|---|---|
| ১ | নতুন `Code.gs` পুরোটা পেস্ট | GAS editor |
| ২ | `BOT_TOKEN`, `BACKEND_PASSWORD` প্রপার্টি | Project Settings |
| ৩ | **`setupAll`** ▶ Run → পারমিশন **Allow** | GAS editor |
| ৪ | **Deploy → Manage deployments → ✏️ Edit → Version: New version → Deploy** | GAS editor |
| ৫ | `index.html`, `my-adminpanel.html`, `vercel.json` আপলোড | Vercel |
| ৬ | মিনি-অ্যাপ URL: `https://adbox-shop.vercel.app/` | BotFather → Menu Button |
| ৭ | Rules Publish + `admins/<আপনার UID> = true` | Firebase Console |
| ৮ | প্যানেলে লগইন → Settings → 🆔 অ্যাডমিনের Telegram → 📱 টেস্ট মেসেজ | Admin Panel |

---

## 🧰 কোন কাজে কোন ফাংশন (দরকার হলে আলাদা করে)

| ফাংশন | কখন Run করবেন |
|---|---|
| **`setupAll`** | সব একসাথে (সবচেয়ে ভালো) |
| `setupConfigDefaults` | শুধু ডিফল্ট কনফিগ দরকার হলে |
| `setupLinkStyle` | সাইট/বট/চ্যানেল লিংক আবার বসাতে |
| `installAllTriggers` | শুধু ৯টি ট্রিগার বসাতে/ঠিক করতে |
| `listTriggers` | কোন ট্রিগার বসে আছে দেখতে (লগে) |
| `selfTest` | পুরো সিস্টেমের রিপোর্ট (স্ক্রিপ্ট প্রপার্টি, বট, DB, লিংক) |
| `testSend` | অ্যাডমিনকে টেস্ট মেসেজ পাঠাতে |
| `siteLinkOff` | 🔴 ব্রডকাস্টে সাইটের লিংক বন্ধ (এডিটর থেকেই) |
| `siteLinkOn` | 🟢 সাইটের লিংক আবার চালু |

### 🔒 আপনার দরকারের দুটো (এডিটর থেকে এক ক্লিকে)

```
siteLinkOff   ▶ Run   → "🔴 সাইটের লিংক বন্ধ — কোনো পোস্টে সাইট URL যাবে না"
siteLinkOn    ▶ Run   → "🟢 সাইটের লিংক চালু — আবার সব ব্রডকাস্টে যাবে"
```
ফলাফল **Execution log**-এ দেখবেন। প্যানেলের সুইচ আর এই ফাংশন — দুটোই একই সেটিং বদলায়, যেটা সুবিধা সেটাই ব্যবহার করুন।

---

## ✅ Run করার পর কী দেখবেন

**Execution log-এ (setupAll):**
```
✅ ডিফল্ট কনফিগ বসানো হলো
✅ লিংক: 🌐 https://adbox-shop.vercel.app · 🤖 https://t.me/adboxshopbot · 📢 @adboxpro · সাইট পাবলিশ: ✅ চালু
✅ ট্রিগার: 9টি
✅ selfTest চালানো হলো
```

**তারপর যাচাই:**
1. প্যানেল খুলুন → **Diagnostics** → `version: v2026-12-01-h`, `hasBotToken: true`, `miniAppUrlOk: true`
2. Telegram-এ বটে `/start` → একবারই ওয়েলকাম + শপ বাটন (দুইবার চাপলেও স্প্যাম নয়)
3. প্যানেল → 🆔 → 📱 টেস্ট মেসেজ → ফোনে মেসেজ এলেই পুরো চেইন ঠিক

---

## ❗ পারমিশন স্ক্রিন এলে
`Authorization required` → **Review permissions** → আপনার অ্যাকাউন্ট বাছুন → **Advanced → Go to (project) (unsafe)** → **Allow**। এটা একবারই লাগে।
