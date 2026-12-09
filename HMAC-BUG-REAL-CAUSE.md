# 🎯 আসল কারণ পাওয়া গেছে — HMAC-এর key বাইট-অ্যারে (number[]) ছিল

**বিল্ড:** `v2026-12-01-m`

---

## 🔴 স্ক্রিনশটে যা দেখা যাচ্ছিল

```
GAS version: v2026-12-01-j            🟢
HMAC আর্গুমেন্ট: ৩টি (পুরনো বাগ)      🔴
BOT_TOKEN: আছে                        🟢
BACKEND_PASSWORD: আছে                 🟢
সাইট লিংক পাবলিশ: বন্ধ                 🔴

❌ প্যারামিটারগুলো (String,number[]) Utilities.computeHmacSha256Signature-এর
   জন্য পদ্ধতি স্বাক্ষরের সাথে মেলে না।
```

ডায়াগনস্টিক বলছিল "৩টি" — কিন্তু বিস্তারিত এররটা দেখাচ্ছিল **`(String,number[])`**। মানে আসল সমস্যা ৩ আর্গুমেন্ট নয়, **key হিসেবে `number[]` (বাইট অ্যারে) পাঠানো**। এটা নতুন V8 রানটাইমে আর গ্রহণ করে না — GAS-এর HMAC-এ key **স্ট্রিং** হতে হবে।

---

## 🔍 কোডে কোথায় হচ্ছিল

```js
function sha256Bytes_(str) {
  return Utilities.computeDigest(..., SHA_256, str, Charset.UTF_8);   // → number[] (বাইট)
}

// ❌ ভুল: বাইট-অ্যারেকেই key বানিয়ে দেওয়া
const secret = sha256Bytes_(botToken + '|adbox-tg-auth');            // number[]
hmacSha256_('tgauth:' + tgId, secret)                                 // → throw
```

এটাই ব্যবহার হচ্ছিল:
- `telegramCredentials_` → **Telegram লগইন/অ্যাকাউন্ট তৈরির পাসওয়ার্ড**
- `telegramLinkedPassword_` → লিংক করা অ্যাকাউন্টের পাসওয়ার্ড
- `verifyTelegramWidget_` → ওয়েবের "Login with Telegram" বাটন

তাই `/start` চাপলে অ্যাকাউন্ট তৈরিতেই আটকে যাচ্ছিল, আর অ্যাডমিন টেস্ট মেসেজও যাচ্ছিল না।

> ℹ️ "সাইট লিংক পাবলিশ: বন্ধ" — এটা **ভুল নয়**, আপনি `siteLinkOff` চালিয়েছিলেন বলেই বন্ধ দেখাচ্ছে। চালু করতে: প্যানেলে টিক দিয়ে সেভ, বা GAS-এ `siteLinkOn` ▶ Run।

---

## ✅ যা ঠিক করা হয়েছে

```js
/** বাইট-অ্যারে (number[]) → আসল বাইটের স্ট্রিং */
function bytesToBinStr_(bytes) {
  var b = (bytes || []).map(function (x) { return String.fromCharCode((x + 256) % 256); }).join('');
  return Utilities.newBlob(b, 'application/octet-stream').getDataAsString('ISO-8859-1');
}

/** key স্ট্রিং → স্ট্রিং-ই পাঠাই (Bot API নিয়ম);
 *  key বাইট-অ্যারে → বাইট-স্ট্রিং বানিয়ে পাঠাই। কখনো ৩ আর্গুমেন্ট নয়। */
function hmacSha256_(value, key) {
  var k = (key && typeof key === 'object' && key.length !== undefined) ? bytesToBinStr_(key) : String(key == null ? '' : key);
  return Utilities.computeHmacSha256Signature(String(value == null ? '' : value), k);
}
```

আর `verifyTelegramWidget_`-এও সরাসরি `Utilities.computeHmacSha256Signature(fields, secret)` → `hmacSha256_(fields, secret)` করা হয়েছে (এটাও একই বাগে ভাঙত)।

**গুরুত্বপূর্ণ:** HMAC-এর *ফলাফল* এখনো আগের মতোই বাইট-অ্যারে — তাই `hex_()`, `b64url_()`, সিগনেচার যাচাই — সব অপরিবর্তিত, এবং আগের তৈরি অ্যাকাউন্ট/পাসওয়ার্ডও হুবহু একই থাকবে (অ্যাকাউন্ট হারাবে না)।

---

## 🧪 কেন আমার আগের টেস্ট এটা ধরেনি — এবং এখন ধরবে

আমার নকল `Utilities` বাইট-অ্যারে key **মেনে নিচ্ছিল** (আসল GAS নেয় না)। এখন নকলটা আসল GAS-এর মতো কঠোর:

```js
if (arguments.length > 2)  throw 'The parameters (String,String,String) don\'t match ...';
if (key && typeof key === 'object') throw 'The parameters (String,number[]) don\'t match ...';
if (value && typeof value === 'object') throw 'The parameters (number[],String) don\'t match ...';
```

নতুন ৬টি টেস্ট যোগ হয়েছে (§৭):

```
✅ hmacSha256_ — বাইট-অ্যারে key দিলেও ভাঙে না (number[] bug)
✅ hmacSha256_ — string key-ও কাজ করে
✅ telegramCredentials_ (password derivation) আর ক্র্যাশ করে না
✅ telegramLinkedPassword_ ও চলে
✅ telegramWidget_ সিগনেচার যাচাই সত্যিই কাজ করে (আসল HMAC)
✅ পুরনো ভুল ইনপুট (৩ আর্গুমেন্ট) এখন ধরা পড়ে
```

`new-features.js`: **৩২ / ৩২ পাস**

---

## 📋 আপনার ৩টি ধাপ

| # | কাজ | |
|---|---|---|
| ১ | `adbox-Code.gs` (240K) পুরোটা কপি → GAS-এর `Code.gs`-এ **Ctrl+A → Delete → Paste → 💾 Save** | বাকি |
| ২ | **Deploy → Manage deployments → ✏️ → Version: `New version` → Deploy** | বাকি |
| ৩ | প্যানেল → Settings → 🆔 → **🩺 GAS অবস্থা দেখুন** | যাচাই |

**ধাপ ৩-এ এখন এমন দেখাবে:**
```
🟢 GAS version: v2026-12-01-m
🟢 HMAC আর্গুমেন্ট: ২টি (ঠিক)
🟢 BOT_TOKEN: আছে
🟢 BACKEND_PASSWORD: আছে
```
তারপর **📱 টেস্ট মেসেজ** → ফোনে মেসেজ এলেই পুরো চেইন ঠিক (ডোমেইন → GAS → HMAC → বট → চ্যাট)।

> 📱 অ্যাডমিন TG ID `1604189136` ঠিক আছে — সেভ করার পর টেস্ট মেসেজ দিলে ওই ID-তেই যাবে।

---

## 📊 টেস্ট অবস্থা (এই ফিক্সের পর)

```
ইউনিট + ইন্টিগ্রেশন      ৭৩ / ৭৩  ✅
নতুন ফিচার + HMAC        ৩২ / ৩২  ✅  (আগে ২৬, নতুন ৬টি)
অটো ব্রডকাস্ট            ১৩ / ১৩  ✅
সাইট লিংক বন্ধ ফ্লো       ১৬ / ১৬  ✅
রাউটার অ্যাকশন           ৭৩ (৬৬ সফল, ৭ ডিজাইনমত ব্লকড)
GAS ফাংশন               ২০৮ (২০৭ চলে; ১টি ইচ্ছাকৃত throw)
```

**ফাইল:** `adbox-Code.gs` (240K) · `adbox-final-file-only.zip` (188K) · `adbox-github-upload.zip` (228K)
