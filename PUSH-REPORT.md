# 📤 পুশ রিপোর্ট — `digi-bots/adbox-shop`

**সময়:** 2026-12-01 · **বিল্ড:** `v2026-12-01-tg3`

---

## ✅ যা করা হয়েছে

| ধাপ | ফলাফল |
|---|---|
| GitHub রিপো | `digi-bots/adbox-shop` (public, branch `main`) |
| পুশ কমিট | `40dbc1ff` → `ec2edcb3` → **`ec74c01b`** (সর্বশেষ) |
| ফাইল | **২৮টি** (আগের ৯টি গাইড অক্ষত রাখা হয়েছে) |
| Vercel | অটো ডিপ্লয় হয়েছে ✅ |

---

## 🌐 লাইভ যাচাই (curl দিয়ে পরীক্ষা করা)

| ঠিকানা | স্ট্যাটাস | কী দেখায় |
|---|---|---|
| `adbox-shop.vercel.app/` | **200** ✅ | দোকান — `ADBOX Tele Shop` |
| `adbox-shop.vercel.app/app` | **200** ✅ | দোকান (`/app.html` যোগ করেছি) |
| `adbox-shop.vercel.app/admin` | **200** ✅ | অ্যাডমিন প্যানেল (`/admin.html` যোগ করেছি) |

> আগে `/app` → **404 NOT_FOUND**, `/admin` → **404** ছিল। `cleanUrls` + `app.html` + `admin.html` দিয়ে ঠিক হয়েছে।

---

## 🔴 এখনো আপনার হাতের কাজ — GAS ডেপ্লয়মেন্ট (এটাই একমাত্র বাকি)

লাইভ GAS এখনো **পুরনো কোড** চালাচ্ছে:

```
GET /exec?diag=1  →  {"version":"v2026-12-01-m","hmacArgs":3,...}
                                    ↑ পুরনো              ↑ পুরনো বাগ
```

অর্থাৎ:
- ❌ Telegram initData যাচাই **এখনো ভাঙা** (`hmacArgs:3` = পুরনো HMAC পথ)
- ❌ `/exec` খুললে সাইট আসে না, শুধু `{"ok":true,...}` দেখায়
- ❌ `?admin=1` / `?selftest=1` কাজ করছে না

### ঠিক করার ধাপ (৫ মিনিট)

| # | কাজ | কোথায় |
|---|---|---|
| ১ | **`gas/Code.gs`** ফাইলের সব কপি করুন (রিপোতে আছে — ৪৩৭K, স্ক্রল করে Ctrl+A) | `digi-bots/adbox-shop` → `gas/Code.gs` → **Raw** |
| ২ | পুরনো কোড মুছে পেস্ট → **💾 Save** | Apps Script এডিটর |
| ৩ | `setupAll` ▶ **Run** | Apps Script |
| ৪ | **Deploy → Manage deployments → ✏️ → Version: `New version` → Deploy** 🔴 | Apps Script |
| ৫ | যাচাই: `/exec?diag=1` | নিচের লাইন আসতে হবে |

```json
{"ok":true,"version":"v2026-12-01-tg3","hmacArgs":2,
 "hmacKey":{"ok":true,"bytes":32}, ...}
```

তারপর `/exec` খুললে **সাইট** আসবে, `?admin=1`-এ **প্যানেল**, `?selftest=1`-এ **১০ ধাপের রিপোর্ট**।

> ⚠️ **না করলে:** Vercel-এর সাইট খুলবে, কিন্তু টেলিগ্রাম লগইন করলে
> "Invalid Telegram signature" আসবে — কারণ OAuth/verify GAS-এ হয়, আর GAS পুরনো।

---

## 🔍 পুশ করার আগে যে বাগগুলো ধরা পড়েছে ও ঠিক হয়েছে

| # | বাগ | প্রভাব | সমাধান |
|---|---|---|---|
| ১ | `YOUR_PROJECT` রিপ্লেস গার্ডের **regex-এর ভেতরে** ঢুকে গিয়েছিল | সাইট "Firebase setup দরকার" স্ক্রিন দেখাত (কনফিগ থাকা সত্ত্বেও) | bake/embed স্ক্রিপ্টে regex-নিরাপদ রিপ্লেস |
| ২ | `/admin` ও `/app` → 404 | প্যানেল/মিনি অ্যাপ খোলা যেত না | `admin.html`, `app.html` + `cleanUrls` |
| ৩ | প্যানেলে প্লেসহোল্ডার হিসেবে `vercel.app` উদাহরণ | বিভ্রান্তি | সব উদাহরণ সরানো, "খালি রাখলে নিজের GAS URL" |
| ৪ | প্যানেলে মিনি অ্যাপ URL খালি দেখাত | কপি বাটন অকেজো | `siteUrl` খালি হলে GAS URL দেখায় |
| ৫ | `X-Frame-Options: ALLOWALL` (ভুল হেডার) | — | সরানো (GAS সবসময় iframe-এ চলে) |

---

## 🔒 টোকেন সম্পর্কে

- টোকেন **কোনো ফাইলে লেখা হয়নি** — শুধু মেমরি/এনভায়রনমেন্ট ভেরিয়েবলে ব্যবহৃত
- পুশ শেষ, এবার **টোকেনটা রিভোক করে নতুন নিন**: GitHub → Settings → Developer settings → Personal access tokens → **Revoke**
- ওয়ার্কস্পেসে কোনো `.git-credentials` নেই — যাচাই করা হয়েছে

---

## 📊 টেস্ট অবস্থা (এই বিল্ডে)

```
run                    ৭৩ / ৭৩  ✅
new-features           ৩৮ / ৩৮  ✅
auto-broadcast         ১৩ / ১৩  ✅
sitelink-off-flow      ১৬ / ১৬  ✅
telegram-only          ১৬ / ১৬  ✅
end-to-end mini app    ১৬ / ১৬  ✅
GAS ফাংশন              ২১৫ (২১৪ চলে)
```

**রিপো:** `digi-bots/adbox-shop` · **Vercel:** `/` · `/app` · `/admin` — সব ২০০
