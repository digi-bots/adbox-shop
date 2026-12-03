# ❗ এখনকার ২টি এরর — কারণ ও সমাধান

## এরর ১: `PERMISSION_DENIED` (Create Account-এ আটকে যাওয়া)

**কারণ:** অ্যাকাউন্ট তৈরি হয়েই গেছে (Firebase Auth), কিন্তু প্রথম লগইনে প্রোফাইল লেখার সময়
`walletBalance / totalRefers / spentRefers` একসাথে `set()` করা হচ্ছিল — **security rules** ওগুলো
শুধু অ্যাডমিনকে লিখতে দেয় → পুরো `set()` বাতিল → "Permission denied"।
তাই এখন `Create Account` চাপলে "এই username আগেই তৈরি" দেখায় (কারণ অ্যাকাউন্ট আসলেই আছে)।

**সমাধান (কোডে ফিক্স হয়ে গেছে):**
1. প্রোফাইল এখন **শুধু নিজের লেখার অনুমোদিত ফিল্ড** দিয়ে তৈরি হয়, ৩ স্তরের fallback সহ
2. বাকি ফিল্ড (walletBalance ইত্যাদি) সার্ভার থেকে বসে — নতুন GAS action **`syncUser`**
3. এরর মেসেজ এখন বলে দেয়: *"আগেই তৈরি — Sign In ট্যাবে একই username/password দিন"*

**আপনার এখন করার কাজ:** উপরে **Sign In** ট্যাবে গিয়ে `test` + পাসওয়ার্ড দিয়ে ঢুকুন।
ঢুকলে প্রোফাইল অটো ঠিক হয়ে যাবে।

---

## এরর ২: `Access Denied` (অ্যাডমিন প্যানেল)

**কারণ:** আপনার অ্যাকাউন্টটি `admins/<UID>`-তে নেই।
UID: `DnfFM4oh4oT7UMSa8182vU2` — এটাই RTDB-তে বসাতে হবে।

### ✅ সহজ পদ্ধতি (নতুন বাটন)
Access Denied স্ক্রিনে এখন **"👑 এই অ্যাকাউন্টকে Master Admin বানান"** বাটন আছে।
চাপলে নিজে থেকেই `admins/<UID> = true` হয়ে প্যানেল খুলে যাবে।
*(একবারই কাজ করে — প্রথম যে দাবি করবে সে-ই মালিক, পরে কেউ নিজেকে অ্যাডমিন বানাতে পারবে না।)*

> ⚠️ এই বাটনের জন্য **আগে নতুন `database.rules.json` Publish করতে হবে**।
> না করলে মেসেজ দেখাবে: *"rules এখনো পুরনো — Publish করে আবার চাপুন"*।

### ম্যানুয়াল পদ্ধতি (কোনো কিছু না করলে)
Firebase → **Realtime Database → Data** → রুটে:
```
admins
  └── DnfFM4oh4oT7UMSa8182vU2 : true
```
না থাকলে রুটে **⋮ → Import JSON** দিয়ে:
```json
{ "admins": { "DnfFM4oh4oT7UMSa8182vU2": true } }
```
⚠️ Import **Replace** নয়, **Merge/Update** বেছে নিন — নইলে বাকি ডেটা মুছে যাবে।

---

## এরর ৩: `Bot domain invalid` (Telegram Widget)
BotFather → `/setdomain` → আপনার বট → `adbox-shop.vercel.app`
(এটা না করা পর্যন্ত নীল Telegram বাটনে ক্লিক করলে এই লেখাটাই আসবে — বাগ নয়।)

---

## ডিপ্লয় অর্ডার (এই ৩টি ধাপ মিস করবেন না)
1. **Firebase → Rules** → `database.rules.json` পেস্ট → **Publish**
   (নতুন: `syncUser`-এর জন্য কিছু লাগে না, কিন্তু `master_claim` + ঠিক করা `users` নোড দরকার)
2. **GAS** → নতুন `Code.gs` → **New version** deploy (নতুন action: `syncUser`)
3. **GitHub** → `index.html` + `my-adminpanel.html` আপলোড

---

## 🔁 আপডেট (২য় রাউন্ড) — PERMISSION_DENIED এখনো এলে

কনসোলে যা দেখা গেছে: `enterApp Error: PERMISSION_DENIED (index 1291)` — অর্থাৎ **পুরনো `index.html`-ই চলছে**।
আপনার rules-এ `users/<uid>` এর নিচে `.write` শুধু অ্যাডমিনের জন্য, তাই একসাথে অনেক ফিল্ড লেখা
`set()` পুরোটাই বাতিল হচ্ছিল। এখন কোড **এক-এক করে শুধু অনুমোদিত ফিল্ড** লেখে:
`username` → `firstName` → `wishlist` (বাকিগুলো সার্ভার `syncUser` দিয়ে বসায়)।

### কোড আপডেট হয়েছে কিনা বুঝবেন কীভাবে
F12 → **Console** → লাইনটি দেখুন:
```
[AdBox] build v2025-12-04-a
```
- এই লাইন **আছে** → নতুন কোড চলছে
- **নেই** → পুরনো ফাইল ক্যাশে বসে আছে → **Ctrl + Shift + R** (hard refresh) করুন

### সবচেয়ে দ্রুত পথ (৩০ সেকেন্ড, কোড ছাড়াই)
Firebase → **Realtime Database → Data** → রুটে **⋮ → Import JSON** → `08-users-bootstrap.json` → **Merge**
```json
{ "users": { "DnfFM4oh4oT7UMSa8182vU2": { "username": "test", "firstName": "test",
  "status": "active", "joinDate": 1764540000000, "walletBalance": 0,
  "totalRefers": 0, "spentRefers": 0, "wishlist": [] } } }
```
এটা করলে `enterApp`-এ প্রোফাইল তৈরির ধাপটাই আর লাগবে না → সরাসরি ঢুকে যাবে।

### Rules-এ যোগ করা ফিল্ড (ঐচ্ছিক)
নতুন `database.rules.json`-এ `users/$uid` এর ভিতরে এখন যোগ করা যায়:
`"firstName"`, `"username"`, `"wishlist"` — এগুলো আগেই অনুমোদিত।
