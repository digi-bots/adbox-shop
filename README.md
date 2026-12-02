# AdBox Shop — Telegram Mini-App Storefront

A complete, secured, self-hostable digital-products storefront that runs inside **Telegram** and in any **browser**.
Buyers purchase scripts/code; delivery is **hybrid**:

- **Wallet balance → instant auto-delivery** (the vault link is stored server-side and released only to the buyer, delivered via in-app notice + Telegram DM).
- **Manual payment (bKash/Nagad/…) → pending order → admin approves & delivers** the link/code from the admin panel. Buyer gets a Telegram DM + in-app notice.

Everything money-related (order totals, coupons, wallet debits, commissions, withdraws) is computed and applied **server-side** in Google Apps Script — the client can never set its own price, coupon discount, or balance.

## Repository layout

| File | Purpose |
|---|---|
| `index.html` | Customer storefront (single self-contained file). Shop, cart/checkout, wallet, orders, reviews, wishlist, seller marketplace, affiliate coupons, notices. |
| `my-adminpanel.html` | Enterprise **Admin Control Panel** (single self-contained file). Dashboard, orders, products & vault, users, deposits, withdraws, sellers, coupons, notices, settings, audit logs. |
| `gas/Code.gs` | Google Apps Script backend — the only writer of balances/orders/commissions; also the Telegram bot bridge (initData verify, buyer DMs, admin alerts, back-office jobs). |
| `database.rules.json` | Firebase Realtime Database **security rules**. Deploy these — without them the database is open. |
| `vercel.json` | Vercel static-hosting config (works out of the box). |
| `.gitignore` | Ignores env files and build output. |

## Architecture

```
Telegram Mini App / Browser
        │  (Firebase Auth: email/password, synthetic tg_<id>@adbox-shop.app)
        ▼
   Firebase RTDB ◄───────────── Google Apps Script (backend)
   (rules-gated)                      │  sign-in as BACKEND_EMAIL (must be admin)
        ▲                             │  Telegram Bot API (DMs, admin alerts, channel posts)
        └────────── client REST ──────┘
```

- **Auth**: Firebase Auth (email/password). Telegram users are auto-provisioned by GAS after cryptographically verifying Telegram `initData` (HMAC with the bot token). Browser users sign up with username+password → synthetic email `username@adbox-shop.app`. A Telegram account can be connected later from Profile → Web Access.
- **Delivery**: `product_vault/<id>` holds the real Drive link / license code. **Admin-only** read in rules; buyers receive it only via GAS into their own `purchased_links/<uid>` node (30-day expiry, re-requestable from Orders → Completed).
- **Money**: `walletBalance`, commissions, seller earnings, withdraws — all debited/credited inside GAS with an audit entry (`wallet_ledger`) and an admin-chat ping.
- **Admin**: `my-adminpanel.html` is public on the internet, but every page requires (a) a Firebase session and (b) membership in RTDB `admins/<uid>`. All privileged mutations are additionally re-checked server-side (`isAdminUid_`).

## Setup — step by step

### 1. Create the Firebase project
1. Go to https://console.firebase.google.com → **Add project** (e.g. `adbox-shop`).
2. **Authentication** → *Sign-in method* → enable **Email/Password**.
3. **Realtime Database** → *Create database* → start in **locked mode** (this repo ships the rules).
   Choose the region closest to you.
4. On the database's **Rules** tab, paste the full contents of `database.rules.json` → **Publish**. (Or use the CLI: `firebase deploy --only database`.)
5. Copy the client config: Project settings → *Your apps* → Web app (`</>`) → **Firebase SDK snippet: Config**.
   You will get `apiKey`, `authDomain`, `databaseURL`, `projectId`, `messagingSenderId`, `appId`, `storageBucket`.

### 2. Create the backend + admin accounts
1. In **Authentication → Users → Add user**, create:
   - a **backend** account, e.g. `adbox.backend@adbox-shop.app` with a strong password → this is `BACKEND_EMAIL` / `BACKEND_PASSWORD`.
   - an **admin** account, e.g. `you@gmail.com` (the one you'll sign into `my-adminpanel.html` with).
2. In **Realtime Database → Data**, add a node:
   ```json
   admins
   ```
   and inside it, for **each** account above, a child `<their Auth UID>: true`.
   Get the UIDs from Authentication → Users. Example:
   ```json
   {
     "admins": {
       "N3nJZbQm…backendUid": true,
       "Kq81xLm2…adminUid": true
     }
   }
   ```
   ⚠️ This is the **only** way to make the first admin — by design no client can self-grant `admins/` (the old self-bootstrap hole is closed in `database.rules.json`).
3. (Optional but recommended) Database → Rules tab → **Rules Playground** is not required; the rules file is complete.

#### One-time fixes if you upgraded from an earlier copy

- `database.rules.json` had `$tgId` / `$uid` referenced in parent `.read` rules — Firebase refuses to publish that ("Unknown variable"). Fixed: the wildcard conditions now live inside `$tgId` / `$uid` child rules. **Publish the rules again.**
- `my-adminpanel.html` now also renders the first-run setup screen (it previously fell through to "Firebase error"), so an unfilled `firebaseConfig` shows a friendly setup page in **both** files.
- `gas/Code.gs` gained `startAccountLink`, `linkAccount`, `unlinkAccount`, `swapSession` — redeploy as a **New version** or the Web Access link button will answer `Unknown action`.
- The Telegram-side warning text in `AUTH_EMAIL_DOMAIN` changed to the Script Property `AUTH_EMAIL_DOMAIN` (default `adbox-shop.app`); set it if you use a different synthetic domain.

#### Identity model — web + Telegram, with explicit linking & merging

Two entry points, one Firebase Auth user per person *once linked*:

| Entry point | Firebase Auth user | RTDB record |
|---|---|---|
| Browser signup `rafiq` | `rafiq@adbox-shop.app` | `users/<uid>` |
| Telegram app open (tg id `123456789`) | `tg_123456789@<domain>` (created by GAS) | `users/<uid>` |

**Linking (Profile → Web Access → *Telegram যুক্ত করুন*)**

- Only offered inside Telegram, because it needs a fresh signed `initData`.
- `startAccountLink` (GAS) decides server-side:
  - **`link`** – nobody owns this Telegram id yet → the signed-in account is adopted. Its password is set to `telegramLinkedPassword_(uid)` (HMAC of bot token + uid), so GAS can always re-derive it for in-app auto sign-in.
  - **`same`** – the account *is* the Telegram account → links repaired, nothing moved.
  - **`merge`** – a different account owns this Telegram id → that account survives; the signed-in one is merged into it:
    - `wallet_ledger` unioned and the **balance recomputed** as Σcredits − Σdebits (never summed, so no double counting);
    - `orders/*` re-pointed (`userId → keep`, `mergedFrom` kept for audit) — order history from both accounts survives;
    - `purchased_links`, `notices`, `wishlist`, `savedMethods`, `claimedCoupons`, `claimedCampaigns`, `referralTimestamps` copied;
    - `reviews/*` whose `buyerId` was the old uid re-pointed;
    - old record marked `status: 'merged'`, `mergedInto: <keep>`, its Firebase user **disabled** — it can never sign in again, but stays for audit.
  - The client then calls `swapSession` with a **one-time token** (CacheService, TTL 120s, deleted on first use) to sign into the surviving account and reload.
  - Refusals are explicit: if either side is already linked to a *different* Telegram/account, nothing is modified.

**Unlink** → new random password is generated and shown once; `telegram_links`/`uid_to_telegram` removed; `telegramId` cleared.

**Consequences to keep in mind**

- Password change is blocked in the UI for Telegram-linked accounts (`userState.telegramId`): the TG password is derived, so changing it would silently break in-app auto-login.
- A user who ignores the link prompt keeps getting two accounts (TG-first is still the smoothest path — recommend it in your onboarding copy).
- `telegram_links/*` and `uid_to_telegram/*` are **admin-write-only**; a user may read only their own mapping (needed to display link status). Publishing the rules again is mandatory after upgrading.

#### What is `AUTH_EMAIL_DOMAIN` (and is `BACKEND_EMAIL` pasted there?)

**No.** `AUTH_EMAIL_DOMAIN` is *not* the backend email — never put `BACKEND_EMAIL` / `BACKEND_PASSWORD` in any HTML file.

Firebase Auth only speaks **email + password**, but this shop lets users log in with a plain *username*. So the app builds a throwaway address by appending a domain:

- user types `rafiq` → app signs in as `rafiq@adbox-shop.app`
- Telegram user id `123456789` → GAS signs in as `tg_123456789@adbox-shop.app`

Rules for that domain:

| Point | Detail |
|---|---|
| Where it lives | `index.html` → `const AUTH_EMAIL_DOMAIN = "adbox-shop.app";` (line ~827). GAS reads the same value from the `AUTH_EMAIL_DOMAIN` Script Property (fallback `adbox-shop.app`). |
| Can I use `gmail.com`? | **No.** Use a domain you *don't* own mail for — a made-up one like `adbox-shop.app`, `myshop.local` style is fine. Real domains can collide with real inboxes and you can never send password resets. |
| Do I need DNS / a real website? | No. Firebase never sends mail to it; the address is only an internal key. Keep "Email enumeration protection" as you like — nothing is emailed. |
| Must the two match? | **Yes.** If `index.html` says `adbox-shop.app` and GAS says something else, browser signup works but Telegram login creates accounts under a different domain, and the two never see each other's data. Change it **before** creating users — changing it later orphans every existing account. |
| Where do real admin emails go? | `my-adminpanel.html` logs in with the **full real email** (`you@gmail.com`) — that panel does *not* use `AUTH_EMAIL_DOMAIN`. |

### 3. Create the Telegram bot
1. In Telegram, message **@BotFather** → `/newbot` → name it (e.g. `AdBox Shop`) → you get `BOT_TOKEN` (`123456:ABC-…`).
2. Get your own chat id: message **@userinfobot** (or add your bot to a channel and use the channel id `-100…`). This is `ADMIN_CHAT_ID`.
3. After the app is deployed, in @BotFather: `/mybots` → *Bot Settings* → **Menu Button** → *Configure menu button* → set the WebApp URL to your `index.html` URL. Do the same for the **Mini App** (BotFather → *Bot Settings → Mini App*, or `/newapp` for a separate Mini App link).

### 4. Set up the Apps Script backend
1. https://script.google.com → **New project** → replace `Code.gs` with the contents of `gas/Code.gs`. Rename the project (e.g. "AdBox Backend").
2. **Project Settings → Script Properties** → add:
   | Property | Value |
   |---|---|
   | `BOT_TOKEN` | from BotFather (step 3) |
   | `FIREBASE_API_KEY` | the same `apiKey` from step 1.5 |
   | `FIREBASE_DB_URL` | your `databaseURL` **without trailing slash** |
   | `BACKEND_EMAIL` | step 2.1 backend email |
   | `BACKEND_PASSWORD` | step 2.1 backend password |
   | `ADMIN_CHAT_ID` | step 3.2 chat/channel id |
   | `IMGBB_API_KEY` | step 5 ImgBB key (used via authenticated GAS proxy — **never shipped to clients**) |
   | `USDT_RATE` | optional, default `125` (৳ per $1) |
   | `AUTH_EMAIL_DOMAIN` | optional, default `adbox-shop.app` — **must equal** `AUTH_EMAIL_DOMAIN` in `index.html` |
3. **Deploy → New deployment → Web app** → *Execute as: **Me***, *Who has access: **Anyone*** → Deploy → copy the `…/exec` URL (this is `GAS_URL`).
   ⚠️ Every time you change `Code.gs`, you must **Deploy → Manage deployments → Edit → New version** (or Redeploy) for changes to take effect. "Anyone" is required because Telegram clients call it without Google auth — every privileged action still verifies the Firebase `idToken` and admin membership server-side.
4. (Optional) **Triggers** (clock icon): attach time-driven triggers —
   `triggerScheduledPosts` → every 15 min (posts due scheduled posts to your channel),
   `triggerDailyReport` → day timer ~18:00 (admin-chat sales report),
   `triggerBoostSales` → day timer ~12:00 (marketing blast).

### 5. Create an ImgBB key (for image uploads)
Free key at https://api.imgbb.com/ → add it as **`IMGBB_API_KEY`** in the GAS **Script Properties** (step 4.2). All uploads go through the authenticated `uploadImage` GAS action (idToken-verified, 30/hour cap), so the key never reaches any client.

### 6. Fill in the placeholders
Same values in **both** `index.html` and `my-adminpanel.html` (13 placeholders each) — the ImgBB key is **not** pasted anywhere (it lives only in GAS Script Properties):

| File | Placeholder | Replace with |
|---|---|---|
| index.html / my-adminpanel.html | `PASTE_API_KEY` | Firebase `apiKey` |
| index.html / my-adminpanel.html | `YOUR_PROJECT.firebaseapp.com` | Firebase `authDomain` |
| index.html / my-adminpanel.html | `YOUR_PROJECT-default-rtdb.firebaseio.com` | Firebase host (from `databaseURL`, minus `https://`) |
| index.html / my-adminpanel.html | `YOUR_PROJECT_ID` | Firebase `projectId` |
| index.html / my-adminpanel.html | `PASTE_SENDER_ID` | Firebase `messagingSenderId` |
| index.html / my-adminpanel.html | `PASTE_APP_ID` | Firebase `appId` |
| index.html / my-adminpanel.html | `PASTE_GAS_WEB_APP_URL` | the `…/exec` URL from step 4.3 |
| index.html only | `adbox-shop.app` (in `AUTH_EMAIL_DOMAIN`) | optional: your own synthetic domain — keep it identical to the GAS `AUTH_EMAIL_DOMAIN` property |

Quick sed (Linux/macOS):

```bash
sed -i 's/PASTE_API_KEY/AIza…/g; s/YOUR_PROJECT-default-rtdb/your-project-default-rtdb/g; s/YOUR_PROJECT\.firebaseapp\.com/your-project.firebaseapp.com/g; s/YOUR_PROJECT_ID/your-project-id/g; s/PASTE_SENDER_ID/123456789/g; s/PASTE_APP_ID/1:123…:web:abc…/g; s/PASTE_GAS_WEB_APP_URL/https:\/\/script.google.com\/macros\/s\/…\/exec/g' index.html my-adminpanel.html
```

## Deployment

### Option A — Vercel (from GitHub) ✅ recommended
1. Commit & push this folder to a GitHub repo (branch `main`).
2. https://vercel.com → sign in with GitHub → **Add New → Project** → **Import** your `adbox-shop` repo.
3. Framework Preset: **Other** (fully static, no build). Build command & output directory: **leave empty**. → **Deploy**.
4. Live in ~30 seconds at `https://<project>.vercel.app` — `my-adminpanel.html` will be at `/my-adminpanel.html`.
5. Every later `git push` to `main` auto-redeploys (Git integration). Preview deployments are created for branches/PRs automatically.
6. `vercel.json` ships sane defaults (static + `nosniff` + `Referrer-Policy`). ⚠️ **`X-Frame-Options` is deliberately absent** — the app must be embeddable in Telegram's Mini App iframe and inside Blogger/blogspot iframes; a restrictive `X-Frame-Options` would break both.
7. Telegram Mini App URL = your deployed URL (BotFather → Bot Settings → Menu Button / Mini App). Custom domain: Project → Settings → Domains.

### Option B — GitHub Pages
Repo → Settings → Pages → Source: *main* branch root → Save. App at `https://<user>.github.io/<repo>/`.

### Option C — Blogger (as a standalone page)
1. Blogger → your blog → **Pages → New Page**.
2. Switch the editor to **HTML view**, paste the **entire** `index.html` contents → Publish. Repeat with `my-adminpanel.html` for the panel.
3. The pages are self-contained (inline CSS/JS). External CDN links (Firebase SDK, Font Awesome, Inter font, telegram-web-app.js) must be reachable — Blogger allows these.
4. ⚠️ Blogger pages are public URLs — that's fine: the storefront is public anyway, and `my-adminpanel.html` is protected by Firebase Auth + RTDB `admins/` (never by obscurity alone, never by Blogger).

Deploy to **both** GitHub/Vercel and Blogger if you like — they share the same Firebase backend; just keep `GAS_URL` and the config in sync in every pasted copy.

## Admin panel modules (`my-adminpanel.html`)

- **Dashboard** — live KPIs (today/total revenue, pending orders/deposits/withdraws/sellers, users), 14-day revenue chart, quick actions, recent orders.
- **Orders** — filter/search, full order view (incl. extra info the buyer submitted), **Deliver** (prefilled from vault, editable) via GAS `adminDeliverOrder` → buyer gets TG DM + notice; **Reject** (wallet orders auto-refund) via GAS `adminOrderStatus`.
- **Products & Vault** — catalog CRUD; hidden vault link per product (`product_vault/<id>`, admin-only); thumbnail URL or ImgBB upload.
- **Users** — search/filter, profile view with recent orders, **ban/unban** (GAS `adminUserStatus`), **wallet adjust** with mandatory reason (GAS `adminWalletAdjust`, logged to `wallet_ledger`).
- **Deposits** — pending/approved/rejected tabs; approve → wallet credit; reject → note. (GAS `adminDepositStatus`)
- **Withdraws** — pending/paid/rejected tabs; **reject auto-refunds** the wallet. (GAS `adminWithdrawStatus`)
- **Sellers** — review submissions (approve → publishes product + vault link; reject with reason), per-seller **Release earnings** (GAS `adminReleaseSellerEarnings`), verified badge toggle.
- **Coupons** — create/disable/delete fixed or percentage coupons with global usage cap + expiry (enforced server-side); **referral campaigns** (unlock coupon after N valid referrals, claimed via `claimCoupon`).
- **Notices** — broadcast to all users (`notices_global`) or a single user (TG DM included) with level/type/link.
- **Settings** — store name, support handle, currency symbol/code, min deposit/withdraw, seller platform fee, direct & lifetime commission %, USDT rate, withdraw on/off, maintenance mode, deposit payment methods (name/number/instructions).
- **Audit Logs** — every admin action (deliver, adjust, ban, coupon…) with uid/email/time.
- **My Account** — change own password (re-authentication required), session info.

Fully responsive: sidebar → hamburger drawer below 1024 px; KPI cards collapse 4 → 2 → 2; tables scroll horizontally on phones.

## How the security model fits together

1. **RTDB rules** deny everything by default; per-node grants let self users touch only safe fields, admins (RTDB `admins/`) manage everything. `product_vault` is admin-only, period.
2. **Wallet & orders** have **no client write path at all** — only the GAS backend (signed-in backend admin) can move money, and every privileged call checks the caller's Firebase `idToken` + RTDB admin membership.
3. **Telegram** identity is proven by `initData` HMAC-SHA256 verification inside GAS — spoofing a Telegram user is not feasible without the bot token.
4. **Coupons** are validated atomically server-side: per-user single use, global cap, expiry, product scope, referral-unlock state.
5. **Image uploads** happen through GAS (`uploadImage`, idToken-verified, hourly cap); the ImgBB key exists only in Script Properties.
6. **Firebase API keys in the HTML are public by design** (they identify your project, they grant nothing by themselves). Access control = RTDB rules + Firebase Auth. Harden further: restrict the API key to your domains + required APIs in Google Cloud Console → Credentials, enable **Firebase App Check**, and keep `admins/` empty except your UIDs.
7. **Delivery links** live only in the vault and in the buyer's own `purchased_links/` (frontend never downloads other users' deliveries; rules enforce it).
8. The admin panel is **not** "hidden URL" security — it requires auth + admin membership, and all actions are additionally re-verified in GAS + written to `audit_logs`.

## What you must NOT commit
- Real `firebaseConfig` values if the repo is public (use placeholders or Vercel env-driven copies; Vercel static files are public by nature — that's expected for a storefront, the data stays safe via rules+auth, not via config secrecy).
- `BOT_TOKEN`, `BACKEND_PASSWORD`, ImgBB key — all live in GAS Script Properties / local copies only.
- `.env*` files are git-ignored by default here.

## Coupon & referral quick reference

- Coupon fields: `discountType: 'fixed'|'percentage'`, `discountAmount`, `maxUses` (0 = unlimited), `expiresAt` (ms epoch, 0 = never), `active`, `usedBy: {uid: true}`, `isReferralCode`, `productIds` (optional scope).
- Referral flow: campaign in `config/referralCoupons: [{id, code, target, createdAt}]` → users refer friends → each referral lands in the referrer's `referralTimestamps` → after `target` **valid (unused, post-campaign)** referrals, the user unlocks the coupon via the app → `claimCoupon` (GAS) stamps them spent → single-use purchase via `createOrder` (GAS).
- Wallet instant delivery requires the product to carry a vault link **and** no buyer extra-info requirement; otherwise it's a pending order for the admin to deliver manually.

## Known limitations / notes
- Scalability: admin list views fetch whole user subtrees (`users/*`); fine up to low thousands of users. Paginate/aggregate via GAS for larger scale.
- `USDT_RATE` in GAS Script Properties overrides the default 125 ৳/USDT everywhere (deposit instructions, reports). The storefront reads it from `config.usdtRate` when present.
- Client-side coupon preview is indicative only — the charge is what GAS computes.
- Notices and purchased links expire after 30 days.
- Apps Script has daily quotas (URL fetch, execution time) — fine for typical shop volumes; the 6-minute wall applies only to trigger jobs.
- If you change `Code.gs`, **redeploy** the web app (Manage deployments → edit → new version). A code change without redeploy is silently ignored.
- Placeholders not yet replaced? The pages now render a friendly "Firebase setup দরকার" screen instead of an infinite loader — follow it or the steps above.

## Troubleshooting
### Rules-publish errors (copy-paste these)
| Firebase console error | Cause | Fix |
|---|---|---|
| `Unknown variable '$uid'` / `'$tgId'` / `'$someKey'` | a `$wildcard` was referenced inside a `.read`/`.write` on a node **above** the one that declares it. Wildcards only exist inside their own subtree. | move that condition into the child (`"$uid": { ".read": "... $uid ..." }`); keep the parent as a coarse "admin only" check |
| `Expected a JSON object` / syntax error at line 1 | comments (`//`) or trailing commas were added | paste the shipped file verbatim — it is strict JSON |
| Publish OK but data unreadable | rules fine, client not signed in | verify Email/Password auth is enabled and the user is logged in |

- **"Permission denied" on signup/deposit** → rules not published, or `users/` node structure mismatch; re-paste `database.rules.json` exactly.
- **Admin panel says "Access Denied"** → your UID is not in RTDB `admins/<uid> = true`. Copy your UID from Authentication → Users.
- **Orders deliver but buyer never gets TG DM** → `BOT_TOKEN` missing/wrong, buyer hasn't started the bot (users must press **Start** in the bot chat once), or `ADMIN_CHAT_ID` wrong (use the numeric `-100…` form for channels).
- **"Invalid session" from GAS** → `idToken` expired; re-login. If universal, check `FIREBASE_API_KEY`.
- **Synthetic email login fails for web users** → signup writes username; ensure `username` rules pass (3–20 chars, `[a-z0-9_]`).
- **CORS / fetch fails on Blogger** → GAS Web App access must be "Anyone"; don't set it to "Anyone with Google account".
- **Vault link visible to someone?** Rules make `product_vault` admin-only; the frontend never reads it except the admin panel (admin-authenticated).

## File-level checklist after "Done"
- [ ] `database.rules.json` published
- [ ] `admins/<backendUid> = true` **and** `admins/<yourUid> = true` in RTDB
- [ ] GAS Script Properties set; Web App deployed; `GAS_URL` pasted in both HTML files
- [ ] Firebase web config pasted in both HTML files
- [ ] `IMGBB_API_KEY` added in GAS Script Properties (not in HTML)
- [ ] First login to `my-adminpanel.html` works; change the password in *My Account*
- [ ] Test order: wallet → instant delivery; manual → approve → buyer got link + TG DM

---
MIT-style: use it, change it, ship it. Built for **AdBox Shop** — keep the door open for your community. 🛒
