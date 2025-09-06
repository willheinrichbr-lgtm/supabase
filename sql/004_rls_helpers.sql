-- Helper function to check project access without triggering RLS recursion
create or replace function public.can_access_project(p_project uuid, p_user uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  if p_project is null then
    return true;
  end if;
  -- owner or member
  if exists (select 1 from public.projects p where p.id = p_project and p.created_by = p_user) then
    return true;
  end if;
  if exists (select 1 from public.project_members m where m.project_id = p_project and m.user_id = p_user) then
    return true;
  end if;
  return false;
end;
$$;

revoke all on function public.can_access_project(uuid, uuid) from public;
grant execute on function public.can_access_project(uuid, uuid) to anon, authenticated;

-- Simplify project_members select policy to avoid recursion
do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='project_members' and policyname='pm_select_access') then
    drop policy pm_select_access on public.project_members;
  end if;
  create policy pm_select_self_or_admin on public.project_members for select
    using (auth.is_admin() or user_id = auth.uid());
end $$;

-- Rewrite transaction policies to use helper
do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_select_access') then
    drop policy transactions_select_access on public.transactions;
  end if;
  create policy transactions_select_access on public.transactions for select
    using (
      auth.is_admin() or user_id = auth.uid() or public.can_access_project(project_id, auth.uid())
    );
end $$;

do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_insert_access') then
    drop policy transactions_insert_access on public.transactions;
  end if;
  create policy transactions_insert_access on public.transactions for insert
    with check (
      user_id = auth.uid() and (
        auth.is_admin() or public.can_access_project(project_id, auth.uid())
      )
    );
end $$;

