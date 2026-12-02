# AdBox Shop — আপডেট গাইড (rename সহ)

## ০. কী বদলাল

| আগে | এখন |
|---|---|
| `admin.html` | **`my-adminpanel.html`** |
| `https://site/admin.html` | `https://site/my-adminpanel.html` |

- `index.html`-এ admin প্যানেলের **কোনো লিংক ছিল না** → রিনেমে কিছু ভাঙবে না ✅
- README / চেকলিস্ট / রিপোর্ট — সব ডকুমেন্টও আপডেট করা হয়েছে
- কোডের ভেতরে (JS/GAS/rules) admin ফাইলের নাম কোথাও হার্ডকোড নেই → নিশ্চিন্ত

> ⚠️ اگر GitHub-এ পুরনো `admin.html` আগে থেকে থাকে, সেটা **মুছে দিন**, নাহলে দুইটা প্যানেল থাকবে (পুরনোটা পুরনো কোড চালাবে)।

## ১. REPLACE-ম্যাপ

| আপনার পুরনো ফাইল | নতুন ফাইল |
|---|---|
| `index (3).html` | **`index.html`** |
| `admin (2).html` | **`my-adminpanel.html`** |
| `database.rules.json` | **`database.rules.json`** |
| Apps Script-এর `Code.gs` | **`gas/Code.gs`** |
| — | `vercel.json`, `.gitignore`, README, SETUP-CHECKLIST, AUDIT-REPORT |

## ২. GitHub-এ তোলা

**Web UI (সহজ):** repo → **Add file → Upload files** → সব ফাইল ড্র্যাগ → Commit
→ তারপর পুরনো `admin.html`-এ গিয়ে **Delete file**
→ `gas/Code.gs` → পেন্সিল → Ctrl+A → নতুন কনটেন্ট পেস্ট → Commit

**কমান্ড:**
```bash
cd <এই ফোল্ডার>
git init && git branch -M main && git add . && git commit -m "rename panel + security update"
git remote add origin https://github.com/digi-bots/adbox-shop.git
git push -u origin main --force
git rm --cached admin.html  # (যদি পুরনো ফাইল এখনো repo-তে থাকে)
```

## ৩. MUST — Firebase rules Publish
RTDB → Rules → নতুন `database.rules.json` পুরোটা পেস্ট → **Publish**
(নতুন: `telegram_links`, `uid_to_telegram`)

## ৪. MUST — GAS New version
script.google.com → Code.gs → Ctrl+A → নতুন কনটেন্ট → Save
→ **Deploy → Manage deployments → Edit → New version → Deploy**
Script Properties-এ: `AUTH_EMAIL_DOMAIN = adbox.pro.bd`

## ৫. নতুন admin URL কোথায় দিতে হবে
- বুকমার্ক / ফোনের হোম স্ক্রিনে: `https://<site>/my-adminpanel.html`
- কোনো পুরনো লিংক শেয়ার করা থাকলে সেটা আর কাজ করবে না (`/admin.html` → 404)
- চাইলে Vercel-এ redirect যোগ করা যায় (`/admin.html` → `/my-adminpanel.html`) — বললে `vercel.json`-এ দিয়ে দেব

## ৬. টেস্ট
1. `/my-adminpanel.html` খুলে আসল ইমেইল+পাসওয়ার্ডে লগইন
2. `admins/<uid> = true` আছে কিনা দেখে প্যানেল লোড হয়
3. আগের ৫টি go-live টেস্ট + ৪টি লিংক টেস্ট
