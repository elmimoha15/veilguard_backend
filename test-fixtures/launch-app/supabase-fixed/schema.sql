-- Launch Check fixture: the same app after pasting the fix prompt.
-- veilguard-fixture rows: orders=1240, customers=0, posts=30, invoices=55, profiles=12

create table public.orders (
  id uuid primary key,
  user_id uuid,
  email text,
  total numeric
);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select using (auth.uid() = user_id);

create table public.customers (
  id uuid primary key,
  user_id uuid,
  phone text,
  address text
);
alter table public.customers enable row level security;
create policy "own customer row" on public.customers for select using (auth.uid() = user_id);

-- Still public: the owner chose that for posts.
create table public.posts (
  id uuid primary key,
  title text,
  body text
);
alter table public.posts enable row level security;
create policy "posts public" on public.posts for select to anon, authenticated using (true);

create table public.invoices (
  id uuid primary key,
  owner uuid,
  amount numeric
);
alter table public.invoices enable row level security;
create policy "own invoices" on public.invoices for select using (auth.uid() = owner);

create table public.profiles (
  id uuid primary key,
  full_name text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (auth.uid() = id);
