-- ============================================================================
-- shop-delete.sql   (run once in Supabase > SQL Editor; safe to run again)
--
-- Lets YOU (super admin only) delete a shop for good: the shop, all its users
-- (their sign-in accounts too), and every receipt, invoice and setting it had.
-- It refuses to delete your own shop or any shop that has a super admin.
-- It cannot be undone. All or nothing: if anything fails, nothing is deleted.
-- ============================================================================
create or replace function public.admin_delete_shop(target uuid)
returns void language plpgsql security definer
set search_path to 'public', 'auth' as $function$
declare
  me record;
  t text;
  pass int;
  ids uuid[];
begin
  select * into me from public.profiles where id = auth.uid();
  if me.id is null or me.role <> 'manager' or not coalesce(me.is_super, false)
     or coalesce(me.blocked, false) then
    raise exception 'Super admin only';
  end if;
  if target is null or not exists (select 1 from public.shops where id = target) then
    raise exception 'Shop not found';
  end if;
  if target = me.shop_id then
    raise exception 'You cannot delete your own shop';
  end if;
  if exists (select 1 from public.profiles where shop_id = target and coalesce(is_super, false)) then
    raise exception 'That shop has a super admin';
  end if;

  -- 1) everything the shop owns (receipts, invoices, settings, logs ...)
  for pass in 1..4 loop
    for t in
      select c.table_name::text
      from information_schema.columns c
      join information_schema.tables tb
        on tb.table_schema = c.table_schema and tb.table_name = c.table_name
      where c.table_schema = 'public' and c.column_name = 'shop_id'
        and tb.table_type = 'BASE TABLE'
        and c.table_name not in ('shops', 'profiles')
    loop
      begin
        execute format('delete from public.%I where shop_id = $1', t) using target;
      exception when foreign_key_violation then
        null;  -- another pass removes it once what points at it is gone
      end;
    end loop;
  end loop;

  -- 2) its people: profiles first, then their sign-in accounts
  select array_agg(id) into ids from public.profiles where shop_id = target;
  delete from public.profiles where shop_id = target;
  if ids is not null then
    delete from auth.users where id = any(ids);
  end if;

  -- 3) the shop itself
  delete from public.shops where id = target;
end;
$function$;

revoke all on function public.admin_delete_shop(uuid) from public, anon;
grant execute on function public.admin_delete_shop(uuid) to authenticated;

notify pgrst, 'reload schema';

-- Check: should say true
select proname, prosecdef as runs_with_owner_rights
from pg_proc
where pronamespace = 'public'::regnamespace and proname = 'admin_delete_shop';
