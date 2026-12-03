# কেন "Access Denied" আর কেন লগইন ব্যর্থ — স্পষ্ট ব্যাখ্যা

## ১. প্যানেলে UID বদলে গেছে (গুরুত্বপূর্ণ!)

| স্ক্রিনশট | UID | Firebase প্রজেক্ট |
|---|---|---|
| আগের ছবি | `DnfFM4oh4oT7UMSa8182vU2` | `adbox-shop-8e3c3` (আমাদের) |
| **এখন** | `4HQsuBn0tbddMXjuB6jrFzHGdA3` | ❓ অন্য প্রজেক্ট? |

আপনি `/my-adminpanel.html` খুলেছেন **অন্য একটা Firebase Auth অ্যাকাউন্ট** দিয়ে — যেটা `adbox-shop-8e3c3` প্রজেক্টের নয়।
(পুরনো নোটে `4HQsuBn0...` বুটস্ট্র্যাপ অ্যাডমিন হিসেবে ছিল — অর্থাৎ একাধিক প্রজেক্ট/অ্যাকাউন্ট ঘুরছে।)

**ঠিক করার সহজ উপায়:** Access Denied স্ক্রিনে **"ম্যানুয়াল পদ্ধতি"** খুলুন → **JSON কপি** → Firebase
(adbox-shop-8e3c3) → Realtime Database → Data → **⋮ → Import JSON → Merge**।

## ২. কেন "👑 Master Admin" বাটনে কাজ হয়নি
`master_claim` নোডটা ডেটাবেসে **নেই** — অর্থাৎ নতুন `database.rules.json` এখনো **Publish করা হয়নি**।
পুরনো rules-এ ওই পথ লেখার অনুমতিই নেই, তাই দাবি রেজিস্টার হয় না।

👉 **Firebase → Rules → database.rules.json পেস্ট → Publish** → তারপর বাটনে আবার চাপুন।

## ৩. কেন `admin@adbox.pro.bd` দিয়ে স্টোরফ্রন্টে লগইন হয় না
কোড ভেতরে `username + "@adbox.pro.bd"` জোড়ে। পুরো ইমেইল দিলে হয়ে যাচ্ছিল:
```
admin@adbox.pro.bd@adbox.pro.bd   ← ভুল, তাই "invalid" এরর
```
**এখন ফিক্স করা হয়েছে** — শুধু `admin` লিখলেও চলবে, পুরো ইমেইল দিলেও কোড নিজেই ছেঁটে নেবে।

⚠️ তবে খেয়াল করুন: `admin@adbox.pro.bd` অ্যাকাউন্টটা যদি **অন্য প্রজেক্টের** হয়, তাহলে
`adbox-shop-8e3c3`-এ সেই ইউজার নেই — সেক্ষেত্রে "এই username-এ কোনো account নেই" আসবে।
**অ্যাডমিন প্যানেলের লগইন আলাদা** (পুরো ইমেইল দিয়ে) — সেটাই সঠিক জায়গা।

## ✅ এখনকার সঠিক ধাপ (এই ক্রমে)
1. **Firebase (adbox-shop-8e3c3) → Rules** → `database.rules.json` → **Publish**
2. **Data → Import JSON** → `08-users-bootstrap.json` → **Merge**  (আপনার `test` ইউজার)
3. সাইটে **Sign In** → `test` + পাসওয়ার্ড
4. `/my-adminpanel.html` → **👑 Master Admin** বাটন
5. Firebase → **Authentication → Users** → দেখুন `admin@adbox.pro.bd` আছে কিনা।
   না থাকলে **Add user** করে ওই ইমেইল+পাসওয়ার্ড দিন, ثم `admins/<তার UID> = true`

> একই প্রজেক্টের ভেতরে সব থাকলে আর কোনো Access Denied আসবে না।
