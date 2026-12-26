# Jewellery store: core build

Static site + Supabase (Postgres, Auth, Storage). No build step.

## Setup
1. Create a Supabase project. In SQL Editor, run `schema.sql`.
2. Authentication: turn off new user sign-ups, enable TOTP MFA, require strong passwords, add your admin user.
3. SQL Editor: `insert into admins select id from auth.users where email = 'YOU@example.com';`
4. Delivery charges: `update settings set delivery_fee = 99, free_above = 1999;` (example values).
5. Put the Project URL and anon/publishable key in `app.js`, and set your brand name. Never use the service_role key.
6. Deploy this folder to Vercel or Netlify, then add your domain in the host's domain settings.
7. Open `/secure-management-portal.html`, sign in and scan the QR code.

Backups: use Supabase backups (plan-dependent) or schedule `pg_dump`.

## Test before launch
- Place an order: total is right, WhatsApp opens with all items.
- Signed out, orders cannot be read with the anon key.
- Confirming an order lowers stock; cancelling restores it.
- A user not in `admins` sees no orders.
- Check 360, 390, 768, 1024 and 1440px widths.

## Not built yet
Slideshow, featured collections, product pages and SEO files, variants, multiple images, price filter and sorting, wishlist, recently viewed, reviews, newsletter, policy pages, other homepage sections, supplier form, referrals and commissions, customer records, charts, internal notes and tracking, settings and category screens, delete product, password reset screen, full audit log.
