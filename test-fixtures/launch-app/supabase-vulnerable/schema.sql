-- Launch Check fixture: a Supabase app with tables a stranger can read.
-- Counts are what a stranger could read (used only in mock mode, never real data).
-- veilguard-fixture rows: orders=1240, customers=0, posts=30, invoices=55, profiles=12

-- OPEN WITH ROWS: RLS never turned on.
create table public.orders (
  id uuid primary key,
  user_id uuid,
  email text,
  total numeric
);

-- OPEN AND EMPTY: RLS on, but a policy lets everyone read it.
create table public.customers (
  id uuid primary key,
  user_id uuid,
  phone text,
  address text
);
alter table public.customers enable row level security;
create policy "customers readable" on public.customers for select using (true);

-- OPEN, NOT PERSONAL: a blog table the owner may want public.
create table public.posts (
  id uuid primary key,
  title text,
  body text
);
alter table public.posts enable row level security;
create policy "posts public" on public.posts for select to anon, authenticated using (true);

-- LOCKED: owner only.
create table public.invoices (
  id uuid primary key,
  owner uuid,
  amount numeric
);
alter table public.invoices enable row level security;
create policy "own invoices" on public.invoices for select using (auth.uid() = owner);

-- LOCKED: signed in users only.
create table public.profiles (
  id uuid primary key,
  full_name text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (auth.uid() = id);
