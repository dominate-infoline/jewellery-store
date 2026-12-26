-- Run once in the Supabase SQL editor
create table admins (user_id uuid primary key references auth.users on delete cascade);
create table categories (id int generated always as identity primary key, name text unique not null, sort int not null default 0);
insert into categories(name) values ('Rings'),('Earrings'),('Necklaces'),('Pendants'),('Bracelets'),('Bangles'),('Chains'),('Anklets'),('Bridal Jewellery'),('Artificial Jewellery'),('Gold-Plated Jewellery'),('Silver Jewellery');
update categories set sort = id;
create table products (
  id uuid primary key default gen_random_uuid(),
  category_id int not null references categories,
  name text not null, description text not null default '',
  price numeric(10,2) not null check (price > 0), mrp numeric(10,2),
  stock int not null default 0 check (stock >= 0),
  image_url text, featured boolean not null default false, active boolean not null default true);
create table settings (id int primary key default 1 check (id = 1), delivery_fee numeric not null default 0, free_above numeric not null default 0);
insert into settings default values;
create table orders (
  id uuid primary key default gen_random_uuid(),
  order_no text unique not null default 'JW-' || upper(left(replace(gen_random_uuid()::text,'-',''),10)),
  name text not null, mobile text not null, email text,
  address text not null, city text not null, state text not null, pin text not null, note text,
  payment_method text not null check (payment_method in ('Cash on Delivery','UPI','Bank Transfer')),
  payment_status text not null default 'Pending' check (payment_status in ('Pending','Verified')),
  status text not null default 'Pending Confirmation' check (status in ('Pending Confirmation','Confirmed','Processing','Shipped','Delivered','Cancelled')),
  subtotal numeric not null default 0, delivery numeric not null default 0, total numeric not null default 0,
  verified_by uuid, verified_at timestamptz, created_at timestamptz not null default now(),
  check (length(name||address||city||state||coalesce(email,'')||coalesce(note,'')) < 1200));
create table order_items (
  id bigint generated always as identity primary key,
  order_id uuid not null references orders on delete cascade,
  product_id uuid not null references products,
  name text not null, qty int not null check (qty between 1 and 20), price numeric not null);
create index on orders (mobile, created_at);
create index on order_items (order_id);

-- Admin = listed in admins AND passed two-factor login
create function is_admin() returns boolean language sql stable security definer set search_path = public as
$$ select coalesce(auth.jwt()->>'aal','') = 'aal2' and exists (select 1 from admins where user_id = auth.uid()) $$;

do $$ declare t text; begin
  foreach t in array array['admins','categories','products','settings','orders','order_items'] loop
    execute format('alter table %I enable row level security', t);
    execute format('revoke all on %I from anon, authenticated', t);
  end loop;
  foreach t in array array['categories','products','settings'] loop
    execute format('create policy admin_all on %I for all to authenticated using (is_admin()) with check (is_admin())', t);
    execute format('grant select on %I to anon, authenticated', t);
    execute format('grant insert, update on %I to authenticated', t);
  end loop;
end $$;
create policy public_read on categories for select using (true);
create policy public_read on products for select using (active);
create policy public_read on settings for select using (true);
create policy admin_read on orders for select to authenticated using (is_admin());
create policy admin_edit on orders for update to authenticated using (is_admin()) with check (is_admin());
create policy admin_read on order_items for select to authenticated using (is_admin());
grant select on orders, order_items to authenticated;
grant update (status, payment_status) on orders to authenticated;

-- Stock moves only when an order is confirmed or cancelled; payment checks are stamped
create function order_guard() returns trigger language plpgsql as $$
declare d int := 0;
begin
  if new.status <> old.status then
    if old.status = 'Cancelled' or new.status = 'Pending Confirmation' then raise exception 'Status change not allowed'; end if;
    if old.status = 'Pending Confirmation' and new.status <> 'Cancelled' then d := -1; end if;
    if old.status <> 'Pending Confirmation' and new.status = 'Cancelled' then d := 1; end if;
    update products p set stock = p.stock + d * i.qty from order_items i
      where i.order_id = new.id and i.product_id = p.id and d <> 0;
  end if;
  if new.payment_status <> old.payment_status then new.verified_by := auth.uid(); new.verified_at := now(); end if;
  return new;
end $$;
create trigger order_guard before update on orders for each row execute function order_guard();

-- The only way the public can write: prices and totals come from the database
create function place_order(c jsonb, items jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare o orders; r record; sub numeric; s settings;
begin
  if coalesce(trim(c->>'name'),'') = '' or coalesce(trim(c->>'city'),'') = '' or coalesce(trim(c->>'state'),'') = ''
     or length(coalesce(trim(c->>'address'),'')) < 10
     or coalesce(c->>'mobile','') !~ '^[6-9][0-9]{9}$'
     or coalesce(c->>'pin','') !~ '^[1-9][0-9]{5}$'
     or coalesce(jsonb_array_length(items),0) not between 1 and 20
  then raise exception 'Please check your details'; end if;
  -- ponytail: per-mobile throttle only; add CAPTCHA / IP limits before heavy traffic
  if (select count(*) from orders where mobile = c->>'mobile' and created_at > now() - interval '1 hour') >= 5
  then raise exception 'Too many orders. Please try later.'; end if;

  insert into orders (name,mobile,email,address,city,state,pin,note,payment_method)
  values (trim(c->>'name'), c->>'mobile', c->>'email', c->>'address', c->>'city', c->>'state', c->>'pin', c->>'note', c->>'pay')
  returning * into o;

  for r in select (x->>'id')::uuid pid, sum((x->>'qty')::int)::int qty from jsonb_array_elements(items) x group by 1 loop
    insert into order_items (order_id,product_id,name,qty,price)
      select o.id, id, name, r.qty, price from products where id = r.pid and active and stock >= r.qty;
    if not found then raise exception 'An item is not available in that quantity'; end if;
  end loop;

  select sum(qty * price) into sub from order_items where order_id = o.id;
  select * into s from settings;
  update orders set subtotal = sub,
    delivery = case when s.free_above > 0 and sub >= s.free_above then 0 else s.delivery_fee end
    where id = o.id returning * into o;
  update orders set total = subtotal + delivery where id = o.id returning * into o;
  return to_jsonb(o) || jsonb_build_object('items', (select jsonb_agg(to_jsonb(i)) from order_items i where i.order_id = o.id));
end $$;
grant execute on function place_order to anon, authenticated;

-- Product images: 2 MB max, images only, admin upload only
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('products','products',true,2097152,array['image/jpeg','image/png','image/webp']);
create policy admin_upload on storage.objects for insert to authenticated with check (bucket_id = 'products' and public.is_admin());
