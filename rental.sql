-- ============================================================================
-- rental.sql   (run once in Supabase > SQL Editor, AFTER multi-shop.sql)
--
-- Lets you rent the app: every shop has an end date and can be suspended.
-- When a shop is suspended or past its end date, its people can no longer read or
-- write anything (the database refuses), and the app signs them out. You (super
-- admin) are never locked out, and shop admins cannot change their own dates.
-- Safe to run again.
-- ============================================================================
alter table public.shops add column if not exists paid_until date;   -- last paid day, empty = no end
alter table public.shops add column if not exists note text;         -- your own note (contact, price...)

create or replace function public.shop_open(sid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select s.active and (s.paid_until is null or s.paid_until >= current_date)
                     from public.shops s where s.id = sid), false)
$$;

create or replace function public.my_shop_open() returns boolean
language sql stable security definer set search_path = public as $$
  select public.shop_open(public.my_shop())
$$;

grant execute on function public.shop_open(uuid) to authenticated;
grant execute on function public.my_shop_open()  to authenticated;

-- Rebuild the shop wall so a closed shop sees nothing.
-- (People can still read their OWN profile and shop row, so the app can tell them why.)
do $$
declare t text; rls boolean; own text;
begin
  foreach t in array array[
    'profiles','docs','doc_shares','view_grants','work_hours','shop_settings',
    'shop_events','allowed_emails','login_alerts','login_log','admin_log'
  ] loop
    if to_regclass('public.' || t) is null then continue; end if;
    select relrowsecurity into rls from pg_class where oid = ('public.' || t)::regclass;
    if not rls then continue; end if;
    own := case when t = 'profiles' then ' or id = auth.uid()' else '' end;
    execute format('drop policy if exists shop_wall on public.%I', t);
    execute format($p$create policy shop_wall on public.%I as restrictive for all to authenticated
        using      ((shop_id = (select public.my_shop()) and (select public.my_shop_open())) or (select public.is_super())%s)
        with check ((shop_id = (select public.my_shop()) and (select public.my_shop_open())) or (select public.is_super())%s)$p$, t, own, own);
  end loop;
end $$;

notify pgrst, 'reload schema';

-- Check: your shops and their end dates
select name, active, paid_until from public.shops order by created_at;
