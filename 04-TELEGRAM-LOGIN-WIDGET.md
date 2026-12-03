# Telegram + Web লগইন (Widget) — সেটআপ ও যাচাই

এখন লগইনের **দুই পথ**, দুটোই একই অ্যাকাউন্টে যায়:

| কোথায় খুলছেন | কী হয় |
|---|---|
| **Telegram-এর ভেতরে** (বট → মেনু বাটন) | Mini App auto-login (`initData` HMAC) — কিছু করতে হবে না |
| **বাইরের 브াউজার** (`adbox-shop.vercel.app`) | **"Login with Telegram" Widget** + এখনো username/password ফর্মও আছে |

---

## ⚠️ আপনার হাতে ২টি কাজ (আমি করতে পারি না)

### ১. `BOT_USERNAME` বসান
`index.html` লাইন ৮৫৬:
```js
const BOT_USERNAME = "PASTE_BOT_USERNAME";   // ← আপনার বটের @ ছাড়া নাম
```
উদাহরণ: বট `@AdBoxShopBot` হলে → `const BOT_USERNAME = "AdBoxShopBot";`

> আমি আপনার বটের username জানি না, তাই বসাতে পারিনি। **একটা লাইন** — বললেই বসিয়ে নতুন ফাইল দেব।

### ২. BotFather-এ ডোমেইন অনুমোদন (নাহলে Widget কাজ করবে না)
Telegram → **@BotFather**:
```
/setdomain
```
→ বট সিলেক্ট → ডোমেইন লিখুন (শুধু হোস্ট, `https://` ছাড়া):
```
adbox-shop.vercel.app
```
> পরে `adbox.pro.bd` চালু হলে আবার `/setdomain` দিয়ে সেটাও যোগ করুন।

**যাচাই:** BotFather লিখবে *"Success! Domain ... has been set"*।

---

## ডিপ্লয়

1. **GAS** → নতুন `gas/Code.gs` পেস্ট → **Deploy → Manage deployments → Edit → New version**
   (নতুন action: `telegramWidgetAuth`, `botInfo`)
2. **GitHub** → `index.html` আপলোড → Vercel auto-deploy

---

## যাচাই (৩ ধাপ)

1. **বটের টোকেন ঠিক আছে?** ব্রাউজারে খুলুন:
   `YOUR_GAS_URL`-এ POST করার দরকার নেই — Admin Panel-এর কনসোলেই যায়।
   *সহজ উপায়:* Telegram-এ আপনার বটে `/start` — বট সাড়া দিলে টোকেন ঠিক।
2. **Widget দেখা যাচ্ছে?** `https://adbox-shop.vercel.app` → সাইন-ইন স্ক্রিনে নীল **"Login with Telegram"** বাটন দেখা উচিত।
   - দেখা না গেলে: স্ক্রিপ্ট ব্লকড (adblock) বা `BOT_USERNAME` এখনো placeholder → ফলব্যাক বাটন দেখাবে
3. **লগইন টেস্ট:** বাটনে ক্লিক → Telegram পপআপ → "Allow" → অ্যাপে ঢুকে যাবে।
   - `Widget signature invalid` এলে ⇒ `/setdomain` করা হয়নি বা ভুল ডোমেইন
   - `Login expired` এলে ⇒ ২৪ ঘণ্টার বেশি পুরনো পেলোড (আবার ক্লিক করুন)

---

## কীভাবে কাজ করে (টেকনিক্যাল)

```
ব্রাউজার: telegram-widget.js  →  onTelegramWidgetAuth({id, first_name, username, auth_date, hash})
   ↓ POST (GAS)
GAS: secret = SHA256(BOT_TOKEN)
     check  = sha256(sorted "k=v" lines, HMAC)
     hash মিললে  → authenticateTelegramUser_(tg)  ← Mini App-ও এই একই ফাংশন ব্যবহার করে
   ↓
Firebase Auth: tg_<id>@adbox.pro.bd (অথবা linked ওয়েব অ্যাকাউন্টের ইমেইল) → idToken
```

নিরাপত্তা:
- `hash` ছাড়া কিছুই গ্রহণ করা হয় না; ভুল hash ⇒ `Widget signature invalid`
- `auth_date` ২৪ ঘণ্টার বেশি পুরনো হলে বাতিল (replay protection)
- পেলোড `localStorage`-এ ৩০ মিনিট ক্যাশ (Telegram-এর সুপারিশ) — বারবার ক্লিক লাগে না
- একই ব্যক্তি Telegram/Mini App/ওয়েব — **সব একই অ্যাকাউন্টে** (লিংক লজিক অটুট)
