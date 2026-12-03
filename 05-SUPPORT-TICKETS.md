# ইউনিক সাপোর্ট সিস্টেম (TKT কোড ভিত্তিক)

## ধারণা
সব সাপোর্ট কথা **একটি ইউনিক কোডে** বাঁধা — কোড ছাড়া কেউ অন্যের টিকিট দেখতে/উত্তর দিতে পারে না।

```
সমস্যা → টিকিট খোলে → কোড পায়  TKT-XXXXYY
        ↓                          ↓
   Admin Panel-এ inbox        ইউজার পরে কোড দিয়ে থ্রেড খোলে
        ↓                          ↓
   উত্তর → Telegram DM + নোটিশ ←──┘
```

## ইউজার (অ্যাপের ভেতরে)
**Profile → Contact Support** →
- বিষয় + সমস্যা লিখে **টিকিট খুলুন** → স্ক্রিনে কোড দেখাবে (Copy বাটন সহ)
- **টিকিট ট্র্যাক করুন** বক্সে কোড দিয়ে থ্রেড খুলুন, সেখানে উত্তর দিন
- `?ticket=TKT-XXXX` দিয়ে সরাসরি লিংকও কাজ করে (নোটিশ থেকে খোলার জন্য)
- একটা টিকিটে সর্বোচ্চ ৫টি খোলা রাখা যায় (স্প্যাম ঠেকাতে)

## অ্যাডমিন (প্যানেলে)
Sidebar → **Support** (নতুন, badge-এ খোলা টিকিটের সংখ্যা) →
- ফিল্টার: Open / Closed / সব + কোড বা ইউজার দিয়ে সার্চ
- টিকিটে ক্লিক → পুরো থ্রেড → উত্তর লিখে পাঠান → ইউজার **Telegram DM + অ্যাপ নোটিশ** পায়
- **Close** → ইউজারকে "সমাধান হয়েছে" নোটিশ; আবার **Reopen** করা যায়

## কোড ফরম্যাট
`TKT-` + timestamp(base36) শেষ ৪ + র‍্যান্ডম ২ → যেমন `TKT-8K3ZQ7` — পড়ে বলার মতো, brute-force কঠিন

## কোথায় সংরক্ষিত
```
support_tickets/
  TKT-8K3ZQ7/
    code, uid, userLabel, telegramId, subject, status(open|closed),
    createdAt, updatedAt, unreadForAdmin, unreadForUser
    messages/
      -MF...: { from: user|admin, uid, text, at }
```
**rules:** রুট `support_tickets` শুধু admin পড়তে/লিখতে পারে; `$code` নিজের টিকিট হলে ইউজারও পড়তে পারে — অর্থাৎ অন্য কারও টিকিট **কেউ পড়তে পারে না**।

## নোটিফিকেশন
| ইভেন্ট | অ্যাডমিন পায় | ইউজার পায় |
|---|---|---|
| নতুন টিকিট | ✅ Telegram-এ (কোড সহ) | — |
| ইউজার উত্তর দিল | ✅ Telegram | — |
| অ্যাডমিন উত্তর দিল | — | ✅ Telegram DM + অ্যাপ নোটিশ |
| টিকিট বন্ধ | — | ✅ নোটিশ + TG |

## চালু করতে
1. GAS → নতুন `Code.gs` → **New version** deploy
2. GitHub-এ `index.html`, `my-adminpanel.html`, `database.rules.json` আপলোড
3. **Firebase → Rules → আবার Publish** (`support_tickets` নোড নতুন)
