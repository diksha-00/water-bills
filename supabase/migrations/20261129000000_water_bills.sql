-- Water Bills database (applied automatically by the Supabase GitHub integration,
-- or paste this whole file into Supabase Dashboard -> SQL Editor -> Run).
--
-- No passcode is stored in this file (the repo is public). The first person to open
-- the app is asked to create the passcode; after that it can only be changed from the
-- SQL Editor with:  select public.wb_set_passcode('new-passcode');
--
-- Safety: tables have Row Level Security on with NO policies, so the public website
-- key cannot touch them directly. The app only uses the functions below, which check
-- the passcode first.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.wb_months (
  id         text primary key,            -- e.g. '2026-11'
  data       jsonb not null,              -- { month, rate, rows: [...] }
  updated_at timestamptz not null default now()
);

create table if not exists public.wb_settings (
  id            int primary key default 1 check (id = 1),
  passcode_hash text not null
);

alter table public.wb_months   enable row level security;
alter table public.wb_settings enable row level security;
revoke all on public.wb_months, public.wb_settings from anon, authenticated;

-- passcode check (slows down wrong guesses)
create or replace function public.wb_ok(p_code text)
returns boolean
language plpgsql security definer set search_path = public, extensions
as $$
declare h text;
begin
  select passcode_hash into h from wb_settings where id = 1;
  if h is not null and p_code is not null and h = crypt(p_code, h) then
    return true;
  end if;
  perform pg_sleep(1);
  return false;
end $$;

-- check passcode only (used by the login screen)
create or replace function public.wb_check(p_code text)
returns boolean
language sql security definer set search_path = public
as $$ select wb_ok(p_code) $$;

-- load every month: returns { "2026-10": {...}, "2026-11": {...} }
create or replace function public.wb_load(p_code text)
returns jsonb
language plpgsql security definer set search_path = public
as $$
begin
  if not wb_ok(p_code) then raise exception 'wrong passcode' using errcode = '28P01'; end if;
  return coalesce((select jsonb_object_agg(id, data) from wb_months), '{}'::jsonb);
end $$;

-- save one month
create or replace function public.wb_save(p_code text, p_id text, p_data jsonb)
returns timestamptz
language plpgsql security definer set search_path = public
as $$
declare ts timestamptz := now();
begin
  if not wb_ok(p_code) then raise exception 'wrong passcode' using errcode = '28P01'; end if;
  if p_id !~ '^\d{4}-\d{2}$' then raise exception 'bad month id'; end if;
  insert into wb_months (id, data, updated_at) values (p_id, p_data, ts)
  on conflict (id) do update set data = excluded.data, updated_at = ts;
  return ts;
end $$;

-- set or change the passcode (only from the SQL Editor; not callable from the website)
create or replace function public.wb_set_passcode(p_new text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
begin
  if length(p_new) < 8 then raise exception 'passcode must be at least 8 characters'; end if;
  insert into wb_settings (id, passcode_hash) values (1, crypt(p_new, gen_salt('bf')))
  on conflict (id) do update set passcode_hash = excluded.passcode_hash;
end $$;

revoke all on function public.wb_ok(text), public.wb_set_passcode(text) from public, anon, authenticated;
revoke all on function public.wb_check(text), public.wb_load(text), public.wb_save(text, text, jsonb) from public;
grant execute on function public.wb_check(text), public.wb_load(text), public.wb_save(text, text, jsonb) to anon, authenticated;

-- first-run: is a passcode set yet?
create or replace function public.wb_has_passcode()
returns boolean
language sql security definer set search_path = public
as $$ select exists (select 1 from wb_settings where id = 1) $$;

-- first-run: create the passcode (works only while none exists)
create or replace function public.wb_first_passcode(p_new text)
returns boolean
language plpgsql security definer set search_path = public, extensions
as $$
begin
  if exists (select 1 from wb_settings where id = 1) then return false; end if;
  if p_new is null or length(p_new) < 8 then
    raise exception 'passcode must be at least 8 characters' using errcode = '22023';
  end if;
  insert into wb_settings (id, passcode_hash) values (1, crypt(p_new, gen_salt('bf')))
  on conflict (id) do nothing;
  return found;
end $$;

revoke all on function public.wb_has_passcode(), public.wb_first_passcode(text) from public;
grant execute on function public.wb_has_passcode(), public.wb_first_passcode(text) to anon, authenticated;
