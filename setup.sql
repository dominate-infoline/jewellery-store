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

-- Run after schema.sql
alter table products add material text not null default '', add tags text not null default '', add sort int not null default 0;
alter table settings add brand text not null default 'Svarna Atelier';
alter table orders add ref_code text;
insert into categories(name,sort) values ('Jewellery Sets',13) on conflict do nothing;
create table content (id int generated always as identity primary key, kind text not null check (kind in ('announce','slide','banner','editorial','collection','occasion','style','page')), title text not null, subtitle text not null default '', image_url text not null default '', link text not null default '#all' check (link ~ '^(#|https://)'), sort int not null default 0, active boolean not null default true);
create table suppliers (id uuid primary key default gen_random_uuid(), app_no text unique not null default 'SA-'||upper(left(replace(gen_random_uuid()::text,'-',''),8)), name text not null, mobile text not null, whatsapp text not null, email text not null, city text not null, state text not null, address text not null, social text, experience text, reason text not null, status text not null default 'Pending' check (status in ('Pending','Approved','Rejected')), ref_code text generated always as (case when status='Approved' then upper(left(replace(id::text,'-',''),8)) end) stored unique, paid numeric not null default 0 check (paid>=0), notes text not null default '', created_at timestamptz not null default now());
do $$ declare t text; begin
 foreach t in array array['content','suppliers'] loop
  execute format('alter table %I enable row level security',t);
  execute format('revoke all on %I from anon, authenticated',t);
  execute format('create policy admin_all on %I for all to authenticated using (is_admin()) with check (is_admin())',t);
  execute format('grant select,insert,update,delete on %I to authenticated',t);
 end loop; end $$;
create policy public_read on content for select using (active);
grant select on content to anon;
grant delete on products, categories to authenticated;
create function apply_supplier(a jsonb) returns text language plpgsql security definer set search_path=public as $$
declare n text; begin
 if coalesce(a->>'mobile','') !~ '^[6-9][0-9]{9}$' or coalesce(a->>'email','') !~ '^\S+@\S+\.\S+$' or length(a::text)>3000 or a->>'terms' is null or a->>'privacy' is null
   or exists(select 1 from unnest(array['name','whatsapp','city','state','address','reason']) k where coalesce(trim(a->>k),'')='')
 then raise exception 'Please check your details'; end if;
 if exists(select 1 from suppliers where mobile=a->>'mobile' and created_at>now()-interval '1 day') then raise exception 'We already have your application'; end if;
 insert into suppliers(name,mobile,whatsapp,email,city,state,address,social,experience,reason)
 values (a->>'name',a->>'mobile',a->>'whatsapp',a->>'email',a->>'city',a->>'state',a->>'address',a->>'social',a->>'experience',a->>'reason') returning app_no into n;
 return n; end $$;
create function set_ref(o uuid, code text) returns void language sql security definer set search_path=public as
$$ update orders set ref_code=code where id=o and ref_code is null and created_at>now()-interval '5 minutes' and exists(select 1 from suppliers s where s.ref_code=code) $$;
grant execute on function apply_supplier, set_ref to anon, authenticated;
create view commissions with (security_invoker=on) as
select s.id,s.name,s.ref_code,count(o.id) orders,round(coalesce(sum(o.subtotal),0)*0.05,2) earned,s.paid from suppliers s
left join orders o on o.ref_code=s.ref_code and o.status<>'Cancelled' and case when o.payment_method='Cash on Delivery' then o.status='Delivered' else o.payment_status='Verified' end
where s.status='Approved' group by s.id;
revoke all on commissions from anon; grant select on commissions to authenticated;
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Solitaire Halo Ring','Solitaire Halo Ring, gold-plated finish. Demonstration listing.',1499,1899.0,10,'Gold-Plated','bestsellers,minimal,wedding','https://images.unsplash.com/photo-1605100804763-247f67b3557e?auto=format&fit=crop&q=70&w=900',0);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Rose Stone Statement Ring','Rose Stone Statement Ring, rose gold finish. Demonstration listing.',1799,2299.0,10,'Rose Gold','festive,new,statement','https://images.unsplash.com/photo-1603561591411-07134e71a2a9?auto=format&fit=crop&q=70&w=900',1);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Classic Gold Band','Classic Gold Band, gold-plated finish. Demonstration listing.',2099,2699.0,10,'Gold-Plated','floral,gifts-him,special,trending','https://images.unsplash.com/photo-1606800052052-a08af7148866?auto=format&fit=crop&q=70&w=900',2);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Twin Promise Bands','Twin Promise Bands, silver finish. Demonstration listing.',2399,3099.0,10,'Silver','anniversary,classic,everyday,gifts-him','https://images.unsplash.com/photo-1627293509201-cd0c780043e6?auto=format&fit=crop&q=70&w=900',3);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Silver Solitaire Ring','Silver Solitaire Ring, silver finish. Demonstration listing.',1499,1899.0,10,'Silver','bestsellers,everyday,premium,traditional','https://images.unsplash.com/photo-1589674781759-c21c37956a44?auto=format&fit=crop&q=70&w=900',4);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Interlocking Gold Bands','Interlocking Gold Bands, gold-plated finish. Demonstration listing.',1799,2299.0,10,'Gold-Plated','birthday,festive,geometric,gifts-him','https://images.unsplash.com/photo-1622398925373-3f91b1e275f5?auto=format&fit=crop&q=70&w=900',5);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Heirloom Gem Ring','Heirloom Gem Ring, gold-plated finish. Demonstration listing.',2099,2699.0,10,'Gold-Plated','contemporary,gifts-her,new,party','https://images.unsplash.com/photo-1512163143273-bde0e3cc7407?auto=format&fit=crop&q=70&w=900',6);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Rings'),'Stacked Silver Rings','Stacked Silver Rings, silver finish. Demonstration listing.',2399,3099.0,10,'Silver','bestsellers,minimal,wedding','https://images.unsplash.com/photo-1550368566-f9cc32d7392d?auto=format&fit=crop&q=70&w=900',7);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Twisted Gold Hoops','Twisted Gold Hoops, gold-plated finish. Demonstration listing.',999,1299.0,10,'Gold-Plated','bestsellers,festive,new,statement','https://images.unsplash.com/photo-1617038220319-276d3cfab638?auto=format&fit=crop&q=70&w=900',8);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Blue Stone Silver Drops','Blue Stone Silver Drops, silver finish. Demonstration listing.',1299,1699.0,10,'Silver','floral,special,trending','https://images.unsplash.com/photo-1535632066927-ab7c9ab60908?auto=format&fit=crop&q=70&w=900',9);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Coral Shore Earrings','Coral Shore Earrings, gold-plated finish. Demonstration listing.',1599,2099.0,10,'Gold-Plated','anniversary,classic,everyday','https://images.unsplash.com/photo-1764181106586-1ca290a3a395?auto=format&fit=crop&q=70&w=900',10);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Midnight Drop Earrings','Midnight Drop Earrings, silver finish. Demonstration listing.',1899,2499.0,10,'Silver','everyday,new,premium,traditional','https://images.unsplash.com/photo-1693212793204-bcea856c75fe?auto=format&fit=crop&q=70&w=900',11);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Seashell Earrings','Seashell Earrings, gold-plated finish. Demonstration listing.',999,1299.0,10,'Gold-Plated','bestsellers,birthday,festive,geometric','https://images.unsplash.com/photo-1778182553300-7593326ca29d?auto=format&fit=crop&q=70&w=900',12);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Round Stone Studs','Round Stone Studs, silver finish. Demonstration listing.',1299,1699.0,10,'Silver','contemporary,gifts-her,party','https://images.unsplash.com/photo-1787520309842-6a8e4b7cdd7f?auto=format&fit=crop&q=70&w=900',13);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Pave Gold Hoops','Pave Gold Hoops, gold-plated finish. Demonstration listing.',1599,2099.0,10,'Gold-Plated','bestsellers,minimal,wedding','https://images.unsplash.com/photo-1777999745582-781ebbd8c7b9?auto=format&fit=crop&q=70&w=900',14);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Earrings'),'Pearl Drop Earrings','Pearl Drop Earrings, silver finish. Demonstration listing.',1899,2499.0,10,'Silver','festive,new,statement','https://images.unsplash.com/photo-1590166223826-12dee1677420?auto=format&fit=crop&q=70&w=900',15);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'Abstract Pearl Necklace','Abstract Pearl Necklace, gold-plated finish. Demonstration listing.',2499,3199.0,10,'Gold-Plated','bestsellers,floral,new,special,trending','https://images.unsplash.com/photo-1786052337650-9e1c0dd01f5e?auto=format&fit=crop&q=70&w=900',16);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'Jewel Tone Necklace','Jewel Tone Necklace, silver finish. Demonstration listing.',2799,3599.0,10,'Silver','anniversary,classic,everyday','https://images.unsplash.com/photo-1786052337822-39b7cf4f073b?auto=format&fit=crop&q=70&w=900',17);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'Moon Layered Necklace','Moon Layered Necklace, gold-plated finish. Demonstration listing.',3099,3999.0,10,'Gold-Plated','everyday,premium,traditional','https://images.unsplash.com/photo-1599643478518-a784e5dc4c8f?auto=format&fit=crop&q=70&w=900',18);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'Crown Charm Necklace','Crown Charm Necklace, silver finish. Demonstration listing.',3399,4399.0,10,'Silver','birthday,festive,geometric','https://images.unsplash.com/photo-1685970731194-e27b477e87ba?auto=format&fit=crop&q=70&w=900',19);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'White Blossom Necklace','White Blossom Necklace, gold-plated finish. Demonstration listing.',2499,3199.0,10,'Gold-Plated','bestsellers,contemporary,gifts-her,party','https://images.unsplash.com/photo-1685970731571-72ede0cb26ea?auto=format&fit=crop&q=70&w=900',20);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Necklaces'),'Everyday Gold Necklace','Everyday Gold Necklace, gold-plated finish. Demonstration listing.',2799,3599.0,10,'Gold-Plated','bestsellers,minimal,new,wedding','https://images.unsplash.com/photo-1620656798579-1984d9e87df7?auto=format&fit=crop&q=70&w=900',21);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Pendants'),'Silver Heart Pendant','Silver Heart Pendant, silver finish. Demonstration listing.',1299,1699.0,10,'Silver','festive,new,statement','https://images.unsplash.com/photo-1589128777073-263566ae5e4d?auto=format&fit=crop&q=70&w=900',22);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Pendants'),'Gold Circle Pendant','Gold Circle Pendant, gold-plated finish. Demonstration listing.',1599,2099.0,10,'Gold-Plated','floral,special,trending','https://images.unsplash.com/photo-1773929345739-94db8a4ccd0c?auto=format&fit=crop&q=70&w=900',23);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Pendants'),'Rose Crystal Pendant','Rose Crystal Pendant, rose gold finish. Demonstration listing.',1899,2499.0,10,'Rose Gold','anniversary,bestsellers,classic,everyday','https://images.unsplash.com/photo-1763256614589-199db7a3bd51?auto=format&fit=crop&q=70&w=900',24);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Pendants'),'Gold Bar Pendant','Gold Bar Pendant, gold-plated finish. Demonstration listing.',2199,2899.0,10,'Gold-Plated','everyday,premium,traditional','https://images.unsplash.com/photo-1787520543189-8ce72b56ea19?auto=format&fit=crop&q=70&w=900',25);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Pendants'),'Silver Drop Pendant','Silver Drop Pendant, silver finish. Demonstration listing.',1299,1699.0,10,'Silver','birthday,festive,geometric,new','https://images.unsplash.com/photo-1635767798638-3e25273a8236?auto=format&fit=crop&q=70&w=900',26);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bracelets'),'Beaded Bracelet','Beaded Bracelet, artificial finish. Demonstration listing.',1799,2299.0,10,'Artificial','contemporary,gifts-her,party','https://images.unsplash.com/photo-1629224316810-9d8805b95e76?auto=format&fit=crop&q=70&w=900',27);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bracelets'),'Gold Link Bracelet','Gold Link Bracelet, gold-plated finish. Demonstration listing.',2099,2699.0,10,'Gold-Plated','bestsellers,minimal,wedding','https://images.unsplash.com/photo-1602173574767-37ac01994b2a?auto=format&fit=crop&q=70&w=900',28);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bracelets'),'Stone Studded Bracelet','Stone Studded Bracelet, silver finish. Demonstration listing.',2399,3099.0,10,'Silver','festive,new,statement','https://images.unsplash.com/photo-1611598935678-c88dca238fce?auto=format&fit=crop&q=70&w=900',29);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bracelets'),'Two Tone Bracelets','Two Tone Bracelets, gold-plated finish. Demonstration listing.',2699,3499.0,10,'Gold-Plated','floral,special,trending','https://images.unsplash.com/photo-1692249444938-1d39b550a441?auto=format&fit=crop&q=70&w=900',30);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bracelets'),'Charm Bracelet Pair','Charm Bracelet Pair, silver finish. Demonstration listing.',1799,2299.0,10,'Silver','anniversary,classic,everyday,new','https://images.unsplash.com/photo-1679156271456-d6068c543ee7?auto=format&fit=crop&q=70&w=900',31);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bangles'),'Festive Bangle Stack','Festive Bangle Stack, artificial finish. Demonstration listing.',2199,2899.0,10,'Artificial','bestsellers,everyday,premium,traditional','https://images.unsplash.com/photo-1723144290967-b9a692207d04?auto=format&fit=crop&q=70&w=900',32);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bangles'),'Gold Kada Pair','Gold Kada Pair, gold-plated finish. Demonstration listing.',2499,3199.0,10,'Gold-Plated','birthday,festive,geometric','https://images.unsplash.com/photo-1690175867343-2af70ea57537?auto=format&fit=crop&q=70&w=900',33);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bangles'),'Celebration Bangles','Celebration Bangles, artificial finish. Demonstration listing.',2799,3599.0,10,'Artificial','contemporary,gifts-her,party','https://images.unsplash.com/photo-1723144290281-de6d80a79028?auto=format&fit=crop&q=70&w=900',34);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bangles'),'Heritage Bangle Set','Heritage Bangle Set, artificial finish. Demonstration listing.',3099,3999.0,10,'Artificial','bestsellers,minimal,wedding','https://images.unsplash.com/photo-1648395862836-03514a44400e?auto=format&fit=crop&q=70&w=900',35);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Anklets'),'Slim Gold Anklet','Slim Gold Anklet, gold-plated finish. Demonstration listing.',899,1199.0,10,'Gold-Plated','bestsellers,festive,new,statement','https://images.unsplash.com/photo-1744722091259-ed1cf11ac97f?auto=format&fit=crop&q=70&w=900',36);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Anklets'),'Henna Day Payal','Henna Day Payal, silver finish. Demonstration listing.',1199,1599.0,10,'Silver','floral,special,trending','https://images.unsplash.com/photo-1760163287823-8786a65fd269?auto=format&fit=crop&q=70&w=900',37);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Anklets'),'Everyday Anklet','Everyday Anklet, gold-plated finish. Demonstration listing.',1499,1899.0,10,'Gold-Plated','anniversary,classic,everyday','https://images.unsplash.com/photo-1764420068424-9f28e8df9ca5?auto=format&fit=crop&q=70&w=900',38);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Anklets'),'Silver Chain Anklet','Silver Chain Anklet, silver finish. Demonstration listing.',1799,2299.0,10,'Silver','everyday,gifts-him,premium,traditional','https://images.unsplash.com/photo-1635770607507-beb7d7972491?auto=format&fit=crop&q=70&w=900',39);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Chains'),'Beaded Chain','Beaded Chain, artificial finish. Demonstration listing.',1999,2599.0,10,'Artificial','bestsellers,birthday,festive,geometric,gifts-him','https://images.unsplash.com/photo-1611591437281-460bfbe1220a?auto=format&fit=crop&q=70&w=900',40);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Chains'),'Fine Silver Chain','Fine Silver Chain, silver finish. Demonstration listing.',2299,2999.0,10,'Silver','contemporary,gifts-her,gifts-him,new,party','https://images.unsplash.com/photo-1611652022419-a9419f74343d?auto=format&fit=crop&q=70&w=900',41);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bridal Jewellery'),'Bridal Tiara','Bridal Tiara, gold-plated finish. Demonstration listing.',6999,9099.0,10,'Gold-Plated','bestsellers,bridal,minimal,wedding','https://images.unsplash.com/photo-1603974372039-adc49044b6bd?auto=format&fit=crop&q=70&w=900',42);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bridal Jewellery'),'Bridal Bangle Arm Stack','Bridal Bangle Arm Stack, silver finish. Demonstration listing.',7299,9499.0,10,'Silver','bridal,festive,new,statement,wedding','https://images.unsplash.com/photo-1724720790533-160d6280fd81?auto=format&fit=crop&q=70&w=900',43);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Bridal Jewellery'),'Wedding Band Set','Wedding Band Set, gold-plated finish. Demonstration listing.',7599,9899.0,10,'Gold-Plated','bestsellers,bridal,floral,gifts-him,special,trending,wedding','https://images.unsplash.com/photo-1615655114865-4cc1bda5901e?auto=format&fit=crop&q=70&w=900',44);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Jewellery Sets'),'Gift Ring Set','Gift Ring Set, silver finish. Demonstration listing.',4499,5799.0,10,'Silver','anniversary,classic,everyday','https://images.unsplash.com/photo-1608508644127-ba99d7732fee?auto=format&fit=crop&q=70&w=900',45);
insert into products(category_id,name,description,price,mrp,stock,material,tags,image_url,sort) values ((select id from categories where name='Jewellery Sets'),'Signature Gold Set','Signature Gold Set, gold-plated finish. Demonstration listing.',4799,6199.0,10,'Gold-Plated','everyday,new,premium,traditional','https://images.unsplash.com/photo-1617038260897-41a1f14a8ca0?auto=format&fit=crop&q=70&w=900',46);
insert into content(kind,title,subtitle,image_url,link,sort) values ('announce','The new collection is here. Order and confirm on WhatsApp.','','','#t/new',0);
insert into content(kind,title,subtitle,image_url,link,sort) values ('slide','Light, worn close','Layered gold for every day.','https://images.unsplash.com/photo-1620656798579-1984d9e87df7?auto=format&fit=crop&q=70&w=900','#c/Necklaces',1);
insert into content(kind,title,subtitle,image_url,link,sort) values ('slide','Dressed for the vows','Bridal pieces with presence.','https://images.unsplash.com/photo-1724720790533-160d6280fd81?auto=format&fit=crop&q=70&w=900','#t/bridal',2);
insert into content(kind,title,subtitle,image_url,link,sort) values ('slide','Rings in bloom','From quiet bands to bold stones.','https://images.unsplash.com/photo-1773142073097-166a5a379cab?auto=format&fit=crop&q=70&w=900','#c/Rings',3);
insert into content(kind,title,subtitle,image_url,link,sort) values ('slide','Silver, softly','Cool shine, easy to layer.','https://images.unsplash.com/photo-1611652022419-a9419f74343d?auto=format&fit=crop&q=70&w=900','#m/Silver',4);
insert into content(kind,title,subtitle,image_url,link,sort) values ('banner','The art of gifting','Pieces chosen for someone you love.','https://images.unsplash.com/photo-1758712508646-49eb3ced4e89?auto=format&fit=crop&q=70&w=900','#t/gifts-her',5);
insert into content(kind,title,subtitle,image_url,link,sort) values ('banner','Everyday luxury','Wear it from desk to dinner.','https://images.unsplash.com/photo-1633934542430-0905ccb5f050?auto=format&fit=crop&q=70&w=900','#t/everyday',6);
insert into content(kind,title,subtitle,image_url,link,sort) values ('banner','Jewellery that tells your story','Classics you keep returning to.','https://images.unsplash.com/photo-1590166223826-12dee1677420?auto=format&fit=crop&q=70&w=900','#t/classic',7);
insert into content(kind,title,subtitle,image_url,link,sort) values ('banner','Celebrate every moment','Festive colour and shine.','https://images.unsplash.com/photo-1588658163621-f853df4bbe86?auto=format&fit=crop&q=70&w=900','#t/festive',8);
insert into content(kind,title,subtitle,image_url,link,sort) values ('editorial','The atelier edit','Statement earrings, styled up close.','https://images.unsplash.com/photo-1652766540048-de0a878a3266?auto=format&fit=crop&q=70&w=900','#c/Earrings',9);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Bestsellers','','https://images.unsplash.com/photo-1605100804763-247f67b3557e?auto=format&fit=crop&q=70&w=900','#t/bestsellers',10);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','New arrivals','','https://images.unsplash.com/photo-1603561591411-07134e71a2a9?auto=format&fit=crop&q=70&w=900','#t/new',11);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Trending now','','https://images.unsplash.com/photo-1606800052052-a08af7148866?auto=format&fit=crop&q=70&w=900','#t/trending',12);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Everyday elegance','','https://images.unsplash.com/photo-1627293509201-cd0c780043e6?auto=format&fit=crop&q=70&w=900','#t/everyday',13);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Premium','','https://images.unsplash.com/photo-1589674781759-c21c37956a44?auto=format&fit=crop&q=70&w=900','#t/premium',14);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Festive','','https://images.unsplash.com/photo-1622398925373-3f91b1e275f5?auto=format&fit=crop&q=70&w=900','#t/festive',15);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Bridal','','https://images.unsplash.com/photo-1603974372039-adc49044b6bd?auto=format&fit=crop&q=70&w=900','#t/bridal',16);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Gifts for her','','https://images.unsplash.com/photo-1512163143273-bde0e3cc7407?auto=format&fit=crop&q=70&w=900','#t/gifts-her',17);
insert into content(kind,title,subtitle,image_url,link,sort) values ('collection','Gifts for him','','https://images.unsplash.com/photo-1635770607507-beb7d7972491?auto=format&fit=crop&q=70&w=900','#t/gifts-him',18);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Wedding','','https://images.unsplash.com/photo-1605100804763-247f67b3557e?auto=format&fit=crop&q=70&w=900','#t/wedding',19);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Birthday','','https://images.unsplash.com/photo-1622398925373-3f91b1e275f5?auto=format&fit=crop&q=70&w=900','#t/birthday',20);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Anniversary','','https://images.unsplash.com/photo-1627293509201-cd0c780043e6?auto=format&fit=crop&q=70&w=900','#t/anniversary',21);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Festive','','https://images.unsplash.com/photo-1603561591411-07134e71a2a9?auto=format&fit=crop&q=70&w=900','#t/festive',22);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Party','','https://images.unsplash.com/photo-1512163143273-bde0e3cc7407?auto=format&fit=crop&q=70&w=900','#t/party',23);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Everyday wear','','https://images.unsplash.com/photo-1589674781759-c21c37956a44?auto=format&fit=crop&q=70&w=900','#t/everyday',24);
insert into content(kind,title,subtitle,image_url,link,sort) values ('occasion','Special occasions','','https://images.unsplash.com/photo-1606800052052-a08af7148866?auto=format&fit=crop&q=70&w=900','#t/special',25);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Minimal','','https://images.unsplash.com/photo-1605100804763-247f67b3557e?auto=format&fit=crop&q=70&w=900','#t/minimal',26);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Classic','','https://images.unsplash.com/photo-1627293509201-cd0c780043e6?auto=format&fit=crop&q=70&w=900','#t/classic',27);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Contemporary','','https://images.unsplash.com/photo-1512163143273-bde0e3cc7407?auto=format&fit=crop&q=70&w=900','#t/contemporary',28);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Floral','','https://images.unsplash.com/photo-1606800052052-a08af7148866?auto=format&fit=crop&q=70&w=900','#t/floral',29);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Geometric','','https://images.unsplash.com/photo-1622398925373-3f91b1e275f5?auto=format&fit=crop&q=70&w=900','#t/geometric',30);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Statement','','https://images.unsplash.com/photo-1603561591411-07134e71a2a9?auto=format&fit=crop&q=70&w=900','#t/statement',31);
insert into content(kind,title,subtitle,image_url,link,sort) values ('style','Traditional','','https://images.unsplash.com/photo-1589674781759-c21c37956a44?auto=format&fit=crop&q=70&w=900','#t/traditional',32);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','About Us','Message us on WhatsApp for details.','','#all',33);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','Contact','Message us on WhatsApp for details.','','#all',34);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','Shipping Policy','Message us on WhatsApp for details.','','#all',35);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','Return Policy','Message us on WhatsApp for details.','','#all',36);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','Privacy Policy','Message us on WhatsApp for details.','','#all',37);
insert into content(kind,title,subtitle,image_url,link,sort) values ('page','Terms','Message us on WhatsApp for details.','','#all',38);
