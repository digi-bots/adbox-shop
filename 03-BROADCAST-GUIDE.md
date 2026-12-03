# Telegram Broadcast + নোটিফিকেশন

## ১. অ্যাডমিন প্যানেল কি Telegram-এ অটো খুলবে?
**না** — কিন্তু এক ট্যাপ দূরে: GAS `telegramAuth` এখন `isAdmin` फেরত দেয় (`ADMIN_CHAT_ID` বা `config/adminTelegramIds`), মিললে Profile → Web Access-এ **🛡️ Admin Panel খুলুন** বাটন দেখায়।

চালু করতে: GAS Script Properties → `ADMIN_CHAT_ID` = আপনার numeric Telegram id।

## ২. অ্যাডমিন নোটিফিকেশন (এখনই কাজ করে)
নতুন অর্ডার · ওয়ালেট অর্ডার · ডিপোজিট · উইথড্র · extra info · সেলার সাবমিশন · দৈনিক রিপোর্ট · **নতুন সাপোর্ট টিকিট** → সব `ADMIN_CHAT_ID`-তে।
শর্ত: `ADMIN_CHAT_ID` সঠিক + বটে একবার `/start`।

## ৩. ব্রডকাস্ট
Admin Panel → **Notices** → **Telegram Broadcast**:
- **Refresh count** → মোট / রিচেবল / নন-রিচেবল
- Message + **Broadcast করুন** → ২৫ জনের চাঙ্কে, প্রোগ্রেস বার, ব্যর্থ তালিকা
- **আমাকে টেস্ট পাঠান** → শুধু `ADMIN_CHAT_ID`
- বাদ যায়: `banned` / `merged` / `notifyOptOut`

**সীমা:** যারা বট ব্লক করেছে বা কখনো Telegram-এ অ্যাপ খোলেনি — তাদের কাছে যাবে না (Telegram-এর নিয়ম)। অ্যাপের ভেতরে সবাইকে দেখাতে **Global Notice** ব্যবহার করুন (এখন জিজ্ঞেস করবে "Telegram-এও পাঠাবেন?")।
