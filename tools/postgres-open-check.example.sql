-- Small invented database for the test of templates/sme-ops/postgres-open-check.sql (.github/workflows/ci.yml).
-- The check must report every table whose name starts with open_, and no table whose name starts with closed_.
create role anon nologin;
create role authenticated nologin;
create schema auth;
grant usage on schema public, auth to anon, authenticated;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;

-- row level security was never switched on
create table public.open_orders (id int primary key, user_id uuid, memo text);

-- the rule asks only for a login, so every member reads the rows of all others
create table public.open_to_members (id int primary key, user_id uuid, memo text);
alter table public.open_to_members enable row level security;
create policy members on public.open_to_members for select to authenticated using (auth.uid() is not null);

-- a good rule, and an old loose one that was forgotten beside it
create table public.open_forgotten_rule (id int primary key, user_id uuid, memo text);
alter table public.open_forgotten_rule enable row level security;
create policy owner on public.open_forgotten_rule for select to authenticated using (auth.uid() = user_id);
create policy old on public.open_forgotten_rule for select using (true);

-- only the owner
create table public.closed_orders (id int primary key, user_id uuid, memo text);
alter table public.closed_orders enable row level security;
create policy owner on public.closed_orders to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- switched on without a rule: nobody gets in
create table public.closed_no_rule (id int primary key, memo text);
alter table public.closed_no_rule enable row level security;

grant select, insert, update, delete on all tables in schema public to anon, authenticated;
