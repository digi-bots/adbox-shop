---
title: "রাউন্ড ২৭ — Wallet-first গাইড, ডেলিভারি যাত্রা ও অ্যাডমিন Top Products"
tags:
  - adbox
  - round-27
  - wallet
  - telegram-mini-app
  - admin
status: verified
---

# রাউন্ড ২৭ — Wallet-first গাইড, ডেলিভারি যাত্রা ও অ্যাডমিন Top Products

> [!success] ফলাফল
> `/start`-এর welcome copy ও `/guide` এখন ID wallet-এ আগে deposit, admin approval, তারপর wallet balance থেকে order করার পথ শেখায়। Auto এবং manual/service delivery আলাদা করে বোঝানো হয়েছে। হোমে অ্যাডমিনের ⭐ চিহ্নিত পণ্যের আলাদা **Top Products** অংশ এসেছে; আগের sales-count-ভিত্তিক **Top Selling** অপরিবর্তিত।

> [!important] Checkout scope
> Wallet-first নির্দেশনা যোগ করা হয়েছে, কিন্তু **আগের direct/manual checkout রাখা হয়েছে**—wallet-only করার বিষয়ে আলাদা নিশ্চিতকরণ পাওয়া যায়নি। Manual checkout লুকানো বা `buy()`-এ নিষিদ্ধ করা হয়নি। Wallet বেছে অর্ডার করলে wallet থেকে টাকা কাটে; manual payment বেছে দিলে payment verification-এর জন্য অর্ডার pending থাকে।

## १. ব্যবহারকারীর Wallet-first যাত্রা

1. Telegram থেকে অ্যাকাউন্ট/ID তৈরি হয়; আলাদা password registration লাগে না।
2. Profile → **Deposit** খুলে amount ও method বাছুন।
3. দেখানো নম্বরে টাকা পাঠিয়ে sender number ও TrxID দিয়ে deposit request জমা দিন।
4. Deposit শুরুতে **Pending** থাকে। শুধু টাকা পাঠালেই wallet credit হয় না—admin-কে transaction যাচাই করে approve করতে হবে।
5. Approval-এর পর টাকা ওই Telegram ID-এর wallet-এ যোগ হয়; notification-ও যায়।
6. পণ্য/প্যাকেজ বেছে checkout-এ **Wallet** ব্যবহার করলে order amount wallet balance থেকে কাটা হয়। Balance কম থাকলে checkout deposit modal খোলে, ঘাটতির পরিমাণ বসায়, এবং approval-এর পর wallet credit না হওয়া পর্যন্ত order submit করে না।
7. Order ID, status ও delivery **My Orders**-এ দেখা যায়; Telegram-এও update আসে।

> [!note] Deposit আর order এক জিনিস নয়
> Deposit request হলো wallet-এ টাকা যোগ করার অনুরোধ। Product order আলাদা ধাপ; approved balance থাকলে সেই balance দিয়ে order করতে হবে।

### Existing manual checkout

Direct/manual payment UI এবং API support অক্ষত আছে। ব্যবহারকারী checkout-এ manual method দেখলে সেখানে payment details জমা দিতে পারবেন; সেই order wallet payment-এর মতো তাৎক্ষণিক paid/complete নয়—admin payment review করবে। `/guide` wallet-first পথটিকে প্রধান নির্দেশনা করেছে; প্রতিটি পণ্যের order-এ সরাসরি bKash/Nagad পাঠাতে হবে—এমন কথা আর বলে না।

## २. Delivery journey

| ধরন | অর্ডারের পর কী হয় | ব্যবহারকারী কোথায় দেখবেন |
|---|---|---|
| **Auto delivery** | Wallet order-এ নিরাপদ delivery link ও auto delivery থাকলে order তৎক্ষণাৎ complete হয়। | `My Orders`-এ link এবং Telegram-এ notification। |
| **Manual delivery** | Link না থাকলে বা product-টি manual হলে wallet charge-এর পর order `Pending` থাকে; admin product/file প্রস্তুত করে link যোগ করেন। | `My Orders` ও Telegram; admin update-এর পর order `Completed` হয়। |
| **Service / custom work** | `Pending`/`Processing` status-এ কাজ চলে; ETA ও কাজের ধরন অনুযায়ী সময় লাগে। | `My Orders` status, delivery link, Telegram notification। |
| **Manual checkout payment review** | Manual payment details submit করলে order payment verification-এর অপেক্ষায় থাকে; এটি delivery type থেকে আলাদা। | Approval/review ও delivery update `My Orders`/Telegram-এ। |

Guide এবং order confirmation এখন instant link delivery ও admin-processed delivery-কে আলাদা করে। Manual/service order-এ user-কে `My Orders` ও Telegram দেখতে বলা হয়; instant delivery ধরে নেওয়া হয় না।

## Digital Products category: প্রতি product/brand-এর আলাদা section

- `All` view আগের মতো compact, multi-column product grid-ই থাকে—সব category group-সহ thumbnail, product name, package count ও starting price দেখায়; expanded package rows দেখায় না।
- নির্দিষ্ট category (যেমন **Subscriptions**) চাপলে শুধু সেই category-র product-গুলো থাকে এবং layout বদলে **প্রতিটি product/brand/item-এর জন্য একটি করে full-width section** দেখায়।
- প্রতিটি section-এর header-এ নিজস্ব thumbnail, product/brand-এর নাম এবং package count/rating metadata থাকে; ঠিক তার নিচে ওই item-এর package/plan-গুলো clickable row-তে থাকে। এক item-এর package অন্য item-এর সঙ্গে মিশে যায় না।
- কোনো package row চাপলে product details modal খুলে ঠিক সেই plan-টি আগে থেকেই selected থাকে; সেখান থেকে details দেখে order করা যায়।
- এই expanded section layout শুধু নির্বাচিত category-তে প্রযোজ্য; `All`-এর compact grid অক্ষত। ENG mode-এ package label English, BAN mode-এ Bengali। Category heading এবং section header fixed header-এর আড়ালে যায় না।

উদাহরণ: **Subscriptions**-এ ৭টি আলাদা product/brand section এবং মোট ১৬টি package row দেখা যায়। Netflix-এর ১/৩/৬ মাসের plan Netflix-এর নিজস্ব section-এ থাকে; Spotify/YouTube/Canva-র plan তাদের নিজস্ব section-এর নিচে থাকে।

## ३. Homepage: admin-starred Top Products

- Admin → **Products**-এ প্রতিটি product row-তে ⭐ toggle আছে।
- Star অন করলে product-টি হোমের নতুন **Top Products** section-এ আসে; star off করলে সরে যায়।
- `adminSetTopProduct` action `saveProduct` permission পরীক্ষা করে, flag/timestamp update করে এবং audit log লেখে।
- Public store projection-এ `topProduct` ও `topProductAt` পাঠানো হয়।
- Home section কেবল starred, public/live product দেখায়; `draft`, `hidden`, `tgOnly` বাদ পড়ে। Star time আগে, tie হলে sold count দিয়ে সাজায়।
- আগের **Top Selling** page আলাদা এবং আগের মতো `soldCount` দিয়ে সাজানো—এটি admin star-এর উপর নির্ভরশীল নয়।

> [!tip] Admin workflow
> Product list-এ ⭐ চাপুন → save সফল হলে curated homepage list সাথে সাথে refresh হয়। পরের public-store load-এ একই flag আবার পড়ে।

## ४. ENG / BAN

- সাইটের default ভাষা English-ই রাখা হয়েছে।
- ENG-এ section title **Top Products** এবং caption **Admin picks**।
- BAN mode-এ title **টপ প্রোডাক্টস** ও caption **অ্যাডমিন নির্বাচিত**।
- Top Products renderer language বদলের পরও বর্তমান ভাষার label পুনরায় আঁকে।

## ५. সংশ্লিষ্ট ফাইল

- [[index.html]] — homepage section, admin star button, wallet checkout note, low-balance deposit route, selected-category full-width product/brand sections with package rows, compact `All` grid, direct package preselection, English/BAN labels ও welcome copy।
- [[api/data.js]] — public top-product fields, permission-checked/audited `adminSetTopProduct`, wallet/manual buy behavior ও order wait notes।
- [[api/tg.js]] — `/start` welcome copy এবং ৮-ভাগের `/guide`।
- `/home/user/work/mock.js` — `adminSetTopProduct` mock ও local static assets serve করার handler।
- `/home/user/verify/v2-tests.js` — manual এবং wallet checkout, guide, delivery, featured-product API/permission, selected-category item sections ও compact `All` grid tests।
- `/home/user/work/shot27.js` — Playwright mock-runtime smoke test; `All` compact grid, selected category-র full-width section/package counts, ENG/BAN labels ও plan-tap selection যাচাই করে।

রাউন্ড ২৬-এর guide [[ROUND-26-GUIDE]] অপরিবর্তিত; catalog-এ থাকা ২৮টি category, ১১২টি product, ১৯৩টি package ও ১৪১টি SVG art-ও এই রাউন্ডে বদলানো হয়নি।

## ६. যাচাই

- `node --check` — `api/data.js`, `api/tg.js`, test file, mock এবং Playwright script: **pass**।
- `index.html`-এর inline JavaScript `vm.Script` দিয়ে parse: **pass**।
- `node /home/user/verify/v2-tests.js`: **716 pass, 0 fail**।
- `node /home/user/work/shot27.js` — mock browser runtime: **0 console/page/HTTP errors**; English package label-এ কোনো Bengali text অবশিষ্ট নেই।
  - ENG home-এ starred products দেখা গেছে; Top Selling sales-sort আলাদা আছে।
  - Manual payment-এর step 1 → step 2 → enabled submit এবং `paymentType: manual` API request দেখা গেছে।
  - Wallet কম থাকলে deposit modal-এ ৳890 shortage suggestion; balance থাকলে `paymentType: wallet` request দেখা গেছে।
  - Admin star toggle-এ API flag বদলেছে এবং product homepage list-এ এসেছে।
  - BAN mode-এ Top Products heading/caption এবং package label বাংলায় এসেছে।
  - `All` view-তে compact multi-column product grid থাকে; full-width brand sections বা expanded package rows থাকে না।
  - Subscriptions filter-এ ৭টি product-এর জন্য ৭টি পৃথক full-width section এবং মোট ১৬টি package row; প্রত্যেক section-এ নিজের package-গুলো থাকে। প্রথম plan চাপলে modal-এ সেই plan preselected হয়েছে।
  - Category pick-এর পর category heading fixed header-এর আড়ালে ঢাকেনি।

### Runtime screenshots

![[round-27-screens/v2-270-home-top-products.png]]

![[round-27-screens/v2-272-checkout-wallet-and-manual.png]]

![[round-27-screens/v2-273-admin-top-product-toggle.png]]

![[round-27-screens/v2-274-wallet-deposit-first.png]]

![[round-27-screens/v2-275-home-top-products-bn.png]]

![[round-27-screens/v2-276-category-packages-separated.png]]

![[round-27-screens/v2-277-category-packages-separated-bn.png]]

![[round-27-screens/v2-278-all-compact-grid.png]]

## ७. Release files

- Source project: `adbox-v2/`
- Archive: `adbox-v2-features-1-27.zip`
- Previous archive `adbox-v2-features-1-26.zip` এবং [[ROUND-26-GUIDE]] সংরক্ষিত থাকবে।

## ८. Rollback

শুধু রাউন্ড ২৭-এর homepage block/renderer, star control/API, selected-category full-width product/brand section ও package-row renderer/label helper এবং নতুন welcome/guide/checkout copy revert করলেই হবে। Wallet purchase, manual checkout, delivery queue, compact `All` view, catalog ও আগের round-এর behavior অক্ষত রাখতে হবে।
