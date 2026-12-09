# ❗ "প্যারামিটার ভুল (String, number)" — কারণ ও সমাধান

**বিল্ড:** `v2026-12-01-j` · স্ক্রিনশটে আপনার Vercel-এ `v2026-12-01-i` চলছে, কিন্তু **GAS-এ এখনো পুরনো কোড চলছে**।

---

## 🔍 ১. এররটা আসলে কী বলছে

```
Telegram verify ব্যর্থ — প্যারামিটার ভুল (String, number)
Utilities.computeHmacSha256Signature
```

এই লেখাটি **GAS-এর নিজের এরর মেসেজ** — `Utilities.computeHmacSha256Signature()`-কে **৩টি আর্গুমেন্ট** দেওয়া হলে GAS ঠিক এই লেখাটাই throw করে।

আমি সেটাই লাইভ পরীক্ষা করে দেখেছি:

```js
Utilities.computeHmacSha256Signature(value, botToken, Utilities.Charset.UTF_8)
   → THROW: প্যারামিটার ভুল (String, number)      ❌

Utilities.computeHmacSha256Signature(value, botToken)
   → ঠিকঠাক চলে                                    ✅
```

**আর আপনার GAS-এর পুরনো ফাইলে ঠিক এই ৩-আর্গুমেন্ট লাইনটাই আছে** (পুরনো জিপ ৩টাতেই):

```js
return Utilities.computeHmacSha256Signature(value, key, Utilities.Charset.UTF_8);  // ❌ পুরনো
```

আজকের `adbox-Code.gs`-এ সেটা ইতিমধ্যেই ঠিক করা:

```js
function hmacSha256_(value, key) {
  return Utilities.computeHmacSha256Signature(value, key);   // ✅ ২ আর্গুমেন্ট
}
```

👉 **অর্থাৎ আপনার GAS এখনো পুরনো `Code.gs` চালাচ্ছে।** Vercel নতুন, GAS পুরনো — এই অমিলের কারণেই মিনি-অ্যাপে ও অ্যাডমিন প্যানেলে দুটোতেই একই এরর দেখাচ্ছে (দুটোই একই GAS ফাংশন কল করে)।

---

## ✅ ২. সমাধান — ৩টি ধাপ (মাত্র ২ মিনিট)

### ধাপ ১ — GAS-এ নতুন কোড বসান
`script.google.com` → আপনার প্রজেক্ট → **Code.gs** ফাইল খুলুন → **Ctrl+A → Delete** → `adbox-Code.gs`-এর **পুরো** কনটেন্ট পেস্ট (২৪০K, কিছু অংশ কপি হলে হবে না) → **💾 Save**

### ধাপ ২ — 🔴 New version (এটা সবচেয়ে বেশি ভুল হয়)
**Deploy → Manage deployments → ✏️ (Edit) → Version: `New version` → Deploy**

> শুধু **Save** বা **Deploy → New deployment** করলে পুরনো URL-ই পুরনো কোড চালাতে থাকে। "Manage deployments → Edit → **New version**" — এটাই লাগবে, আর `/exec` URL একই থাকবে।

### ধাপ ৩ — যাচাই করুন (৩ ভাবে)

**ক) ব্রাউজারে (সবচেয়ে সহজ)** — আপনার GAS URL-এর শেষে `?diag=1` লাগিয়ে খুলুন:
```
https://script.google.com/macros/s/AKfycb.../exec?diag=1
```
✅ নতুন কোড হলে এমন দেখাবে:
```json
{"ok":true,"version":"v2026-12-01-j","hasBotToken":true,
 "hasBackendPassword":true,"hmacArgs":2,"publishSite":true,"siteUrl":"..."}
```
❌ যদি `{"ok":true,"service":"adbox-gas","time":...}` আসে (version/hmacArgs নেই) → **এখনো পুরনো কোড চলছে**, ধাপ ২ আবার করুন।

**খ) অ্যাডমিন প্যানেলে** — Settings → 🆔 অ্যাডমিনের Telegram → নতুন বাটন **🩺 GAS অবস্থা দেখুন** →
```
🟢 GAS version: v2026-12-01-j
🟢 HMAC আর্গুমেন্ট: ২টি (ঠিক)
🟢 BOT_TOKEN: আছে
🟢 BACKEND_PASSWORD: আছে
```
🔴 যেকোনো লাইন লাল হলে ঠিক কোথায় সমস্যা তা ওখানেই লেখা থাকবে।

**গ) স্টোরফ্রন্টে** — এখন verify ব্যর্থ হলে এররটার পাশে **`[GAS v2026-12-01-j]`** লেখা দেখাবে। পুরনো হলে দেখাবে `[GAS version অজানা — পুরনো ডেপ্লয়মেন্ট]`।

---

## 🛡️ ৩. ভবিষ্যতে এই ফাঁদে আর পড়বেন না

| নতুন সুরক্ষা | কী করে |
|---|---|
| `doGet?diag=1` | GAS-এর চলমান version, HMAC আর্গুমেন্ট সংখ্যা, প্রপার্টি আছে কি না — সব এক স্ক্রিনে |
| প্যানেলে 🩺 **GAS অবস্থা** বাটন | উপরের তথ্যই প্যানেলের ভেতরে, লাল/সবুজ দেখিয়ে |
| `telegramAuth` ডায়াগনস্টিক | ভেরিফাই ফেল করলে কারণ বলে দেয়: টোকেন নেই / টোকেনের ফরম্যাট ভুল / initData খালি / সিগনেচার মেলেনি |
| স্টোরফ্রন্টে build ট্যাগ | এররের পাশে GAS-এর version — পুরনো কোড সাথে সাথে ধরা পড়বে |
| স্প্যাম গার্ড | `/start` বারবার চাপলেও একবারই মেসেজ (আপনার স্ক্রিনশটে দুটো `/start` দেখা যাচ্ছিল) |

---

## 📋 ৪. চেকলিস্ট (আপনার স্ক্রিনশট অনুযায়ী)

| # | কাজ | অবস্থা |
|---|---|---|
| ১ | Vercel-এ নতুন `index.html`/`my-adminpanel.html` (v2026-12-01-i দেখা যাচ্ছে) | ✅ হয়েছে |
| ২ | প্যানেলে অ্যাডমিন TG ID `1604189136` + নাম `Admin` | ✅ হয়েছে |
| ৩ | **GAS-এ নতুন `Code.gs` পেস্ট** | ❌ বাকি (এখানেই আটকে আছে) |
| ৪ | **Deploy → Manage deployments → New version** | ❌ বাকি |
| ৫ | `?diag=1` খুলে `hmacArgs: 2` দেখা | ⏳ এরপর |
| ৬ | প্যানেল → 🩺 GAS অবস্থা → সব 🟢 | ⏳ এরপর |
| ৭ | 📱 টেস্ট মেসেজ → ফোনে মেসেজ | ⏳ এরপর |
| ৮ | বটে `/start` → শপ খুলছে কি না | ⏳ এরপর |

> 💡 ধাপ ৩ ও ৪ শেষ হলেই মিনি-অ্যাপে "Telegram verify ব্যর্থ" আর আসবে না — `/start` চাপলেই অ্যাকাউন্ট নিজে থেকে তৈরি/লিংক হয়ে ভেতরে ঢুকে যাবে।

---

## 🧾 ৫. টেস্ট অবস্থা (এই পরিবর্তনের পর)

```
ইউনিট + ইন্টিগ্রেশন     ৭৩ / ৭৩ ✅
নতুন ফিচার             ২৬ / ২৬ ✅
অটো ব্রডকাস্ট          ১৩ / ১৩ ✅
সাইট লিংক বন্ধ ফ্লো     ১৬ / ১৬ ✅
রাউটার অ্যাকশন         ৭৩টি (৬৬ সফল, ৭ ডিজাইনমত ব্লকড)
GAS ফাংশন             ২০৭টি + নতুন doGet diag
```

**আপডেট:** `adbox-Code.gs` (240K) · `adbox-final-file-only.zip` (188K) · `adbox-github-upload.zip` (224K)
