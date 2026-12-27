# Svarna Atelier store

## Go live
Your site shows a "Store owner" notice instead of products until steps 1 to 4 are done.

1. Create a project at supabase.com. In SQL Editor, run `setup.sql`.
   (Already ran `schema.sql` before? Run only `upgrade.sql`.)
2. In Authentication: turn off new sign-ups, enable TOTP (authenticator app) and add your admin user.
   Then in SQL Editor: `insert into admins select id from auth.users where email = 'YOU@example.com';`
3. In `app.js`, paste your Project URL and anon (publishable) key. Never the service_role key.
4. Upload ALL files to your GitHub repository, replacing the old ones. Wait a minute, then hard-refresh.
5. Sign in at `/secure-management-portal.html`, scan the QR code, and set delivery charges under "settings".

Supplier referral link: your site address followed by `?ref=CODE` (the code appears once you set a supplier to Approved).

## Before real orders
- The 47 products are demonstration listings with Unsplash stock photos and made-up prices. Replace them.
- "Svarna Atelier" is a temporary name. Check it is free to use, or change it under "settings".
- Fill in the policy pages under "content" (rows of kind `page`).
- A public repository shows the admin page address. Your password, the 6-digit code and the database rules are what protect it.

## Not built
Customer accounts, a customer list, drag-and-drop ordering (use the sort number), several photos per product,
reviews, social links, file upload for banner and slide images (paste an image address), charts,
order notes and tracking, payout history, password reset screen, sitemap and product structured data.
