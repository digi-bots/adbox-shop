# AdBox Shop — প্রি-পুশ অডিট রিপোর্ট
তারিখ: ২০২৫-১২-০২ · ফাইল: index.html · my-adminpanel.html · gas/Code.gs · database.rules.json · vercel.json

> ⚠️ **সীমাবদ্ধতা আগে বলে রাখি:** GitHub কানেক্টর এই সেশনে নেই, তাই আপনার repo-তে ঢুকে দেখা যায়নি।
> নিচের অডিট চলে **আপনার push করার ফাইলের হুবহু কপি**-র ওপর (workspace)। Repo-তে ঠিক এই ফাইলগুলোই যাবে।
> এবং এগুলো **সব static/স্ট্রাকচারাল চেক** — আসল Firebase-এ রান করা হয়নি।

---

## ✅ যা পাস করেছে (১১টি চেক)

| # | চেক | ফল |
|---|---|---|
| 1 | ফাইল উপস্থিতি (৯টি tracked) | ✅ |
| 2 | **সিক্রেট স্ক্যান** — `AIza…`, bot token, `ghp_`, ImgBB hex | ✅ কোনো আসল key নেই |
| 3 | **GAS রাউটার vs ক্লায়েন্ট কল** — ২৯ রুট, ২৩টি কল | ✅ "called but not routed: NONE" |
| 4 | ডেড কোড | ⚠️ পাওয়া গেছে → ঠিক করা হয়েছে (নিচে) |
| 5 | index/admin/GAS **JS syntax** | ✅ তিনটিই OK |
| 6 | **element id** রেফারেন্স | ✅ দুই ফাইলেই ০ missing |
| 7 | **onclick handler** ফাংশন | ✅ ০ missing |
| 8 | **DB path ↔ rules** কনসিস্টেন্সি | ✅ GAS-এর ১৫টি path, ক্লায়েন্টের ১৭টি — সবই rules-এ আছে |
| 9 | **rules wildcard scope** (`$tgId`/`$uid`) | ✅ ০ ভুল (আগের Publish এররটা গেছে) |
| 10 | strict JSON (rules + vercel.json) | ✅ |
| 11 | git অবস্থা — branch `main`, ১১ commit, remote নেই, tree clean | ✅ |

---

## 🔐 সিকিউরিটি ম্যাট্রিক্স (কে কী লিখতে পারে)

| ডেটা | ক্লায়েন্ট লিখতে পারে? |
|---|---|
| `walletBalance`, `wallet_ledger` | ❌ admin only ✅ |
| `purchased_links` (ভল্ট লিংক) | ❌ admin only ✅ |
| `status` (ban), `joinDate`, `totalRefers` | ❌ admin only ✅ |
| `telegramId`, `referralTimestamps`, `claimedCoupons` | ❌ admin only ✅ |
| `username`, `firstName`, `photoUrl`, `wishlist`, `profile` | ⚠️ নিজের, কিন্তু guarded (length/type validate) |
| `savedMethods` | ⚠️ নিজের, নো-গার্ড (শুধু নিজের নোড) |
| `product_vault` (আসল ডেলিভারি লিংক) | ❌ admin only — গ্রাহক কখনো পড়তে পারে না ✅ |
| `orders` লিখা | ❌ admin only (ক্লায়েন্ট শুধু নিজের অর্ডার পড়ে, RTDB query দিয়ে) ✅ |
| `telegram_links`, `uid_to_telegram` | ❌ admin only (GAS) ✅ |
| `admins/*` | ❌ admin only — self-grant অসম্ভব ✅ |

---

## 🔧 অডিটে যা ধরা পড়ে ঠিক করা হলো (commit `2fdb5b2`)

1. **my-adminpanel.html-এর setup guard অসঙ্গত** — index.html-এর গার্ড বাংলায় সুন্দর স্ক্রিন দেখায়, my-adminpanel.html-এর কপি আলাদা লেখা ছিল ("Firebase error"-এ পতিত হওয়ার ঝুঁকি)। এখন দুই ফাইলে **একই** গার্ড, এবং যাচাই করা হয়েছে `firebaseConfig`-এর **আগে** বসানো আছে:
   - index.html: guard@69310 < initializeApp@71107 ✅
   - my-adminpanel.html: guard@42224 < initializeApp@44021 ✅
2. **ডেড কোড** — `gas/Code.gs`-এ `dbDeleteOpen_` কেউ ব্যবহার করছিল না → সরানো হয়েছে (৮০ ফাংশনের অডিটে একটাই পাওয়া গিয়েছিল)।
3. **README**-এ "আপগ্রেড নোট" — কোন ফাইল বদলেছে, কী আবার publish/deploy করতে হবে।

---

## ⚠️ repo-তে যাওয়ার আগে আপনার MUST-লিস্ট

- [ ] **rules আবার Publish** (wildcard ফিক্স) — নাহলে Publish বাটনেই এরর
- [ ] **GAS আবার Deploy → New version** — নাহলে `startAccountLink` ইত্যাদি `Unknown action` দেবে
- [ ] `index.html` + `my-adminpanel.html` — **১৩টি placeholder** (Firebase ×7 + storageBucket + GAS_URL + domain) এখনো বসানো হয়নি; site এখন "⚙️ Setup দরকার" স্ক্রিন দেখাবে — এটা প্রত্যাশিত, বাগ নয়
- [ ] `AUTH_EMAIL_DOMAIN` দুই জায়গায় একই (index.html + GAS Script Property)
- [ ] ImgBB পুরনো key revoke

## 🟡 ছোট নোট (ব্লকার নয়)

- GitHub-এ push করার পর Vercel-এ **preset Other**, build/output খালি — `vercel.json` শুধু nosniff + Referrer-Policy; ইচ্ছাকৃতভাবে `X-Frame-Options` নেই (Telegram/Blogger iframe-এর জন্য)
- `.gitignore`-এ `.env`, `*.pem`, `*.key`, `secrets.json`, `.vercel` আছে ✅
- `gas/Code.gs` = ১৭৩১ লাইন, `index.html` = ২৭৯০, `my-adminpanel.html` = ১৭৫৩, rules = ২৩৩
- **এখনো কোনো runtime টেস্ট হয়নি** — আসল প্রমাণ হবে SETUP-CHECKLIST-এর ৫টি go-live টেস্ট + ৪টি লিংক/মার্জ টেস্ট
