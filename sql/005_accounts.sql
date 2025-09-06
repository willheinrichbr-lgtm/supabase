-- Function to check management rights (owner or supervisor or admin)
create or replace function public.can_manage_project(p_project uuid, p_user uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.is_admin() then
    return true;
  end if;
  if exists (select 1 from public.projects p where p.id = p_project and p.created_by = p_user) then
    return true;
  end if;
  if exists (select 1 from public.project_members m where m.project_id = p_project and m.user_id = p_user and m.role = 'supervisor') then
    return true;
  end if;
  return false;
end;
$$;

revoke all on function public.can_manage_project(uuid, uuid) from public;
grant execute on function public.can_manage_project(uuid, uuid) to anon, authenticated;

-- Accounts table (chart of accounts) per project
create table if not exists public.accounts (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null references public.projects(id) on delete cascade,
  code text not null,
  name text not null,
  type text not null check (type in ('revenue','expense','asset','liability','equity')),
  parent_id uuid references public.accounts(id) on delete set null,
  created_at timestamptz not null default now(),
  unique(project_id, code)
);

alter table public.accounts enable row level security;

-- Policies for accounts
do $$ begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_select_access') then
    create policy accounts_select_access on public.accounts for select
      using (public.can_access_project(project_id, auth.uid()) or auth.is_admin());
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_insert_manage') then
    create policy accounts_insert_manage on public.accounts for insert
      with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_update_manage') then
    create policy accounts_update_manage on public.accounts for update
      using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin())
      with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='accounts' and policyname='accounts_delete_manage') then
    create policy accounts_delete_manage on public.accounts for delete
      using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());
  end if;
end $$;

create index if not exists accounts_project_code_idx on public.accounts(project_id, code);

-- Helper to validate that an account belongs to a project, for transaction inserts
create or replace function public.account_belongs_to_project(aid uuid, pid uuid)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (select 1 from public.accounts a where a.id = aid and a.project_id = pid);
$$;

revoke all on function public.account_belongs_to_project(uuid, uuid) from public;
grant execute on function public.account_belongs_to_project(uuid, uuid) to anon, authenticated;

-- Alter transactions to add account_id and strengthen insert check
do $$ begin
  if not exists (
    select 1 from information_schema.columns 
    where table_schema='public' and table_name='transactions' and column_name='account_id'
  ) then
    alter table public.transactions add column account_id uuid references public.accounts(id) on delete set null;
  end if;
end $$;

-- Recreate insert policy with account/project validation
do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_insert_access') then
    drop policy transactions_insert_access on public.transactions;
  end if;
  create policy transactions_insert_access on public.transactions for insert
    with check (
      user_id = auth.uid() and (
        auth.is_admin() or public.can_access_project(project_id, auth.uid())
      ) and (
        account_id is null or public.account_belongs_to_project(account_id, project_id)
      )
    );
end $$;
