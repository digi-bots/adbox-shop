# কমিশন · সেলার Verified · চ্যানেল শিডিউল · Terms — সব চালু

## ১. Notify Chat ID (নতুন)
Admin → **Settings → Notify Chat ID** → `-1001234567890` (চ্যানেল/গ্রুপ) বা `7091234567` (ব্যক্তিগত)
- GAS প্রথমে Script Property `ADMIN_CHAT_ID` দেখে, না থাকলে **এই ফিল্ডটাই** ব্যবহার করে → অর্ডার/টিকিট অ্যালার্ট ওখানেই যাবে।
- চ্যানেলে পাঠাতে বটকে **অ্যাডমিন** করতে হবে (Post Messages পারমিশন)।

## ২. কমিশন (সেলার প্ল্যাটফর্ম ফি)
| ফিল্ড | মানে | উদাহরণ (প্রোডাক্ট ১০০০৳) |
|---|---|---|
| Seller Platform Fee % | প্ল্যাটফর্ম রাখে | ২০% → প্ল্যাটফর্ম ২০০৳, **সেলার ৮০০৳** |
| Direct Share % | শেয়ার লিংক → সরাসরি কিনলে | ২০% → ২০০৳ |
| Lifetime Referral % | রেফার করা ইউজার ভবিষ্যতে কিনলে | ৫% → ৫০৳ |

**নতুন:** অর্ডার **Deliver** করলে সেলারের pending earning অটো release হয়ে ওয়ালেটে যায় (আগে অ্যাডমিনকে আলাদা "Release" চাপতে হতো)। Reject হলে ওই লগ `cancelled` হয়ে যায়।

## ৩. Seller Auto Verify (নতুন)
`AutoVerify Min Sales` + `AutoVerify Min Amount` — দুটোই পূরণ হলে সেলার নিজেই verified:
- **Trust Score** = ডেলিভারি রেশিও (৫৫) + রেটিং (৩০) + সেল ভলিউম (১৫) + verified বোনাস (১০) → ০-১০০
- Verified হলে সেলার প্রোফাইলে ব্যাজ, নোটিশ + Telegram মেসেজ
- **Show Trust Score** টগল বন্ধ করলে কারও প্রোফাইলেই স্কোর দেখাবে না
- অ্যাডমিনের **Sellers** পেজে ম্যানুয়াল ভেরিফাই আগের মতোই আছে

## ৪. শিডিউলড চ্যানেল পোস্ট (`scheduled_posts`)
Admin → **Notices** → **Scheduled Channel Posts**:
- প্রোডাক্ট + Channel ID + সময় (+ প্রতিদিন repeat) → **Schedule করুন**
- লিস্টে status badge (pending/sent/failed), ডিলিট বাটন
- **"এখনই Due গুলো পাঠান"** → `scheduledPosts` সাথে সাথে চালায়
- অটো চালাতে GAS → **Triggers → `triggerScheduledPosts` → Every 15 minutes**

> পোস্টে যায়: থাম্বনেইল ছবি + নাম + দাম + **🛍 Order Now** বাটন (`t.me/<bot>/app?startapp=<productId>`)
> Settings-এর **Bot Username** ফাঁকা থাকলে ডিফল্ট `AdBoxShopBot` — সেট করে দিন।

## ৫. সেলার শর্তাবলী (`config/sellerTerms`)
Admin → **Notices** → **Seller Terms (EN / BN)**:
- **ডিফল্ট টার্ম বসান** বাটনে ৭ ধারা করে ইংরেজি ও বাংলা দুটোই বসে (সম্পাদনযোগ্য)
- HTML সাপোর্ট (b, br, ul, li, a) · **Preview** বাটনে একসাথে দুই ভাষা
- **Save** → `config/sellerTerms { en, bn }`
- সেলার পেজে ভাষা সুইচ; যেই ভাষা খালি সেটা "এখনো যোগ করা হয়নি" দেখায়
- ইউজার আগে টার্ম পড়ে টিক না দিলে সাবমিট ব্লক — আগের লজিকই কাজ করে
