# 🧑‍💻 উত্তর: **হ্যাঁ** — এখন মিনি অ্যাপ থেকে সব কাজ করা যাবে

**বিল্ড:** `v2026-12-01-tg2`

> আপনার প্রশ্ন: "মিনি অ্যাপ থেকে Open Store-এ ক্লিক করে TG auth করে মিনি অ্যাপ থেকে store visit, purchase ইত্যাদি করতে পারবে ইউজাররা?"

**উত্তর: হ্যাঁ — তবে আগে ৩টি আসল বাগ ছিল যা এটা আটকে রাখত। সব ঠিক করা হয়েছে ✅**

---

## 🐞 যেগুলো আসলেই ভাঙা ছিল (এবার ধরা পড়েছে)

### ১. 🔴 **Telegram সিগনেচার যাচাই কখনোই মিলত না** (সবচেয়ে বড়)
```js
const secret = hmacSha256_(botToken, 'WebAppData');   // → number[] (বাইট)
const calculated = hex_(hmacSha256_(dataCheckString, secret));  // ❌ ভুল HMAC
```
GAS-এর `computeHmacSha256Signature(value, key)`-এ key **শুধু স্ট্রিং** নেয়।
বাইট-কী দিতে হয় `Utilities.computeHmacSignature(MacAlgorithm.HMAC_SHA_256, Byte[], Byte[])` দিয়ে।
আগের কোড বাইটগুলোকে স্ট্রিং বানিয়ে HMAC করত — ০x৮০-এর বেশি বাইট নষ্ট হয়ে **ভুল হ্যাশ** আসত,
তাই আসল Telegram initData কখনো পাস করত না → **লগইনই হতো না**।

**ঠিক করা হয়েছে:**
```js
function hmacBytesKey_(value, keyBytes) {
  return Utilities.computeHmacSignature(
    Utilities.MacAlgorithm.HMAC_SHA_256, strBytes_(value), keyBytes);
}
```

### ২. 🔴 **লিংক করা অ্যাকাউন্টে ঢোকা যেত না ("Link data corrupted")**
একই Telegram দ্বিতীয়বার লগইন করলে ভিন্ন পাসওয়ার্ড দিয়ে চেষ্টা হতো → `corrupted` এরর।
**এখন:** সংরক্ষিত ক্রেডেনশিয়াল → তৈরি → **পাসওয়ার্ড মেরামত** → নতুন — ৪ ধাপে কখনো আটকায় না।

### ৩. 🔴 **অ্যাডমিন চেনা যেত না**
`isAdminTelegramId_` শুধু `ADMIN_CHAT_ID` প্রপার্টি দেখত, প্যানেলের 🆔 আইডি নয়।
**এখন:** `telegram_links/<tgId>` → uid → `admins/<uid>` পথও দেখে, তাই `/admin` কাজ করে।

---

## ✅ এখন পুরো পথ (আসল signed initData দিয়ে টেস্ট করা)

টেলিগ্রামের ডকুমেন্টেশন অনুযায়ী **সত্যিকারের সাইন করা initData** বানিয়ে পুরো চেইন চালানো হয়েছে —
`endtoend-miniapp.js` → **১৬/১৬ পাস**

```
১. বটে /start → 🛍 শপ খুলুন (web_app) → মিনি অ্যাপ খোলে
২. initData → GAS telegramAuth → ✅ অ্যাকাউন্ট তৈরি/পুনরুদ্ধার
৩. Firebase signIn (ইমেইল+পাসওয়ার্ড) → ✅ idToken
৪. প্রোডাক্ট দেখা (RTDB rules: auth != null) → ✅
৫. কার্টে যোগ (userCart) → ✅
৬. অর্ডার (createOrder — দাম সার্ভারে হিসাব) → ✅
৭. নিজের অর্ডার তালিকা → ✅
৮. ওয়ালেট/প্রোফাইল → ✅
```

**নিরাপত্তাও যাচাই হয়েছে:**
- ✅ ভুয়া/অন্য বটের initData → **বাতিল**
- ✅ ২৪ ঘণ্টার পুরনো initData → **বাতিল**
- ✅ সাধারণ ইউজার `admin.*` অ্যাকশন ডাকলে → **Admin access required**
- ✅ ডায়াগনস্টিকে (`debug=1`) টোকেন/পাসওয়ার্ড **ফাঁস হয় না**

---

## 🔎 দোকান "Open Store" থেকে কীভাবে কাজ করে

| ধাপ | কী হয় |
|---|---|
| `/start` → `🛍 শপ খুলুন` | `web_app` বাটন = আপনার GAS URL → মিনি অ্যাপ |
| অ্যাপ খোলে | `Telegram.WebApp.initData` → GAS-এ যাচাই → **অ্যাকাউন্ট নিজেই তৈরি** |
| ব্রাউজ | প্রোডাক্ট/ক্যাটাগরি/ফ্ল্যাশ সেল আসে (RTDB থেকে) |
| কিনা | কার্ট → অর্ডার → পেমেন্ট (bKash/Nagad/ওয়ালেট) |
| পরে | `📦 অর্ডার` / Profile → অর্ডার ইতিহাস, ওয়ালেট, রেফার, সেলার |
| অ্যাডমিন | `/admin` → `🛡️ প্যানেল খুলুন` → পাসওয়ার্ড ছাড়াই ঢোকা |

> ℹ️ **একবারই লগইন লাগে না** — মিনি অ্যাপ খোলার সময়টায় Telegram নিজেই initData পাঠায়,
> তাই ব্যবহারকারীকে আলাদা করে "Login with Telegram" চাপতে হয় না।

---

## 📋 আপনার কাজ

| # | কাজ |
|---|---|
| ১ | `adbox-Code.gs` (**440K**) পুরোটা → GAS `Code.gs` → Ctrl+A → Delete → Paste → 💾 Save |
| ২ | `setupAll` ▶ Run |
| ৩ | **Deploy → Manage deployments → ✏️ → Version: `New version` → Deploy** 🔴 |
| ৪ | বটে `/start` → 🛍 শপ খুলুন → কেনাকাটা করে দেখুন |

**যদি এখনো লগইন না হয়** — এটা জানানোর সহজ উপায় আছে:
GAS-এ `verifyTelegramInitData` এখন **`debug` মোড** সাপোর্ট করে। প্যানেলের 🆔 →
**🧪 পূর্ণ ডায়াগনস্টিক** চালালেই কোন ধাপে আটকাচ্ছে সরাসরি দেখতে পাবেন (টোকেন ছাপে না)।

---

## 📊 টেস্ট অবস্থা

```
run                    ৭৩ / ৭৩  ✅
new-features           ৩৮ / ৩৮  ✅
auto-broadcast         ১৩ / ১৩  ✅
sitelink-off-flow      ১৬ / ১৬  ✅
telegram-only          ১৬ / ১৬  ✅
end-to-end (mini app)  ১৬ / ১৬  ✅  ← নতুন
GAS ফাংশন              ২১৫ (২১৪ চলে; ১টি ইচ্ছাকৃত throw)
```

**ফাইল:** `adbox-Code.gs` (440K) · `adbox-final-file-only.zip` (324K) · `adbox-github-upload.zip` (372K)
