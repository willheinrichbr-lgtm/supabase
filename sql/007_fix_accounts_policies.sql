do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_select_access') then
    drop policy accounts_select_access on public.accounts;
  end if;
  if exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_insert_manage') then
    drop policy accounts_insert_manage on public.accounts;
  end if;
  if exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_update_manage') then
    drop policy accounts_update_manage on public.accounts;
  end if;
  if exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_delete_manage') then
    drop policy accounts_delete_manage on public.accounts;
  end if;
end $$;

create policy accounts_select_access on public.accounts for select
  using (public.can_access_project(project_id, auth.uid()) or auth.is_admin());

create policy accounts_insert_manage on public.accounts for insert
  with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

create policy accounts_update_manage on public.accounts for update
  using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin())
  with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

create policy accounts_delete_manage on public.accounts for delete
  using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

