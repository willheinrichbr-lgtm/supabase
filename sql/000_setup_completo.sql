-- ============================================================================
-- SETUP COMPLETO — Backend financeiro (Integração Setup)
-- ============================================================================
-- Script consolidado e idempotente. Leva um projeto Supabase (novo ou já
-- parcialmente migrado) ao estado final equivalente a aplicar 001..007 em
-- ordem. Pode ser colado inteiro no SQL Editor do Supabase Studio ou rodado
-- via psql. Rodar mais de uma vez não causa erro nem duplica objetos.
--
-- Conteúdo:
--   Tabelas: projects, project_members, accounts (plano de contas),
--            transactions (com project_id e account_id)
--   Funções: auth.is_admin, can_access_project, can_manage_project,
--            account_belongs_to_project, list_users
--   Views:   v_cashflow_daily, v_cashflow_company_daily
--   RLS:     políticas finais (versões de 004/005/007)
-- ============================================================================

create extension if not exists pgcrypto;

-- ----------------------------------------------------------------------------
-- Funções auxiliares
-- ----------------------------------------------------------------------------

-- Admin é determinado pelo JWT: user_metadata.role = 'admin'
create or replace function auth.is_admin() returns boolean language sql stable as $$
  select coalesce(((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'), false);
$$;

-- ----------------------------------------------------------------------------
-- Tabelas
-- ----------------------------------------------------------------------------

create table if not exists public.projects (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  description text,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.project_members (
  project_id uuid not null references public.projects(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('supervisor','member')),
  created_at timestamptz not null default now(),
  primary key (project_id, user_id)
);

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

create table if not exists public.transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount numeric(14,2) not null check (amount > 0),
  description text not null,
  category text not null,
  type text not null check (type in ('income','expense')),
  date date not null,
  created_at timestamptz not null default now(),
  project_id uuid references public.projects(id) on delete set null,
  account_id uuid references public.accounts(id) on delete set null
);

-- Colunas adicionadas em migrações posteriores (para bases que já tinham a
-- tabela transactions no formato antigo)
do $$ begin
  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='transactions' and column_name='project_id'
  ) then
    alter table public.transactions add column project_id uuid references public.projects(id) on delete set null;
  end if;
  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='transactions' and column_name='account_id'
  ) then
    alter table public.transactions add column account_id uuid references public.accounts(id) on delete set null;
  end if;
end $$;

alter table public.projects enable row level security;
alter table public.project_members enable row level security;
alter table public.accounts enable row level security;
alter table public.transactions enable row level security;

-- ----------------------------------------------------------------------------
-- Funções de acesso (security definer, sem recursão de RLS)
-- ----------------------------------------------------------------------------

-- Leitura: dono ou membro do projeto (project_id null = transação pessoal)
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

-- Gestão: dono, supervisor ou admin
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

-- Valida vínculo conta -> projeto ao inserir transação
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

-- Busca de usuários por e-mail (id + email) para a UI de membros
create or replace function public.list_users(q text)
returns table(id uuid, email text)
language sql
security definer
set search_path = public
as $$
  select u.id, u.email
  from auth.users u
  where ($1 is null or $1 = '' or u.email ilike '%' || $1 || '%')
  order by u.email asc
  limit 50;
$$;

revoke all on function public.list_users(text) from public;
grant execute on function public.list_users(text) to authenticated;

-- ----------------------------------------------------------------------------
-- Políticas RLS (estado final — drop e recria para convergir qualquer base)
-- ----------------------------------------------------------------------------

-- projects
drop policy if exists projects_select_access on public.projects;
create policy projects_select_access on public.projects for select
  using (
    auth.is_admin()
    or created_by = auth.uid()
    or exists (
      select 1 from public.project_members m
      where m.project_id = projects.id and m.user_id = auth.uid()
    )
  );

drop policy if exists projects_insert_self on public.projects;
create policy projects_insert_self on public.projects for insert
  with check (created_by = auth.uid() or auth.is_admin());

drop policy if exists projects_update_owner_supervisor on public.projects;
create policy projects_update_owner_supervisor on public.projects for update
  using (auth.is_admin() or created_by = auth.uid())
  with check (auth.is_admin() or created_by = auth.uid());

drop policy if exists projects_delete_owner on public.projects;
create policy projects_delete_owner on public.projects for delete
  using (auth.is_admin() or created_by = auth.uid());

-- project_members (select simplificado de 004, sem recursão)
drop policy if exists pm_select_access on public.project_members;
drop policy if exists pm_select_self_or_admin on public.project_members;
create policy pm_select_self_or_admin on public.project_members for select
  using (auth.is_admin() or user_id = auth.uid());

drop policy if exists pm_insert_owner on public.project_members;
create policy pm_insert_owner on public.project_members for insert
  with check (
    auth.is_admin() or exists (
      select 1 from public.projects p where p.id = project_members.project_id and p.created_by = auth.uid()
    )
  );

drop policy if exists pm_delete_owner on public.project_members;
create policy pm_delete_owner on public.project_members for delete
  using (
    auth.is_admin() or exists (
      select 1 from public.projects p where p.id = project_members.project_id and p.created_by = auth.uid()
    )
  );

-- transactions (versões finais de 004 + validação de conta de 005)
drop policy if exists transactions_select_own on public.transactions;
drop policy if exists transactions_insert_own on public.transactions;
drop policy if exists transactions_select_access on public.transactions;
create policy transactions_select_access on public.transactions for select
  using (
    auth.is_admin() or user_id = auth.uid() or public.can_access_project(project_id, auth.uid())
  );

drop policy if exists transactions_insert_access on public.transactions;
create policy transactions_insert_access on public.transactions for insert
  with check (
    user_id = auth.uid() and (
      auth.is_admin() or public.can_access_project(project_id, auth.uid())
    ) and (
      account_id is null or public.account_belongs_to_project(account_id, project_id)
    )
  );

-- accounts (versões de 007)
drop policy if exists accounts_select_access on public.accounts;
create policy accounts_select_access on public.accounts for select
  using (public.can_access_project(project_id, auth.uid()) or auth.is_admin());

drop policy if exists accounts_insert_manage on public.accounts;
create policy accounts_insert_manage on public.accounts for insert
  with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

drop policy if exists accounts_update_manage on public.accounts;
create policy accounts_update_manage on public.accounts for update
  using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin())
  with check (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

drop policy if exists accounts_delete_manage on public.accounts;
create policy accounts_delete_manage on public.accounts for delete
  using (public.can_manage_project(project_id, auth.uid()) or auth.is_admin());

-- ----------------------------------------------------------------------------
-- Índices
-- ----------------------------------------------------------------------------

create index if not exists transactions_user_date_idx on public.transactions(user_id, date);
create index if not exists transactions_project_date_idx on public.transactions(project_id, date);
create index if not exists accounts_project_code_idx on public.accounts(project_id, code);

-- ----------------------------------------------------------------------------
-- Views de relatório
-- ----------------------------------------------------------------------------

create or replace view public.v_cashflow_daily as
select
  project_id,
  date::date as day,
  sum(case when type='income' then amount else 0 end) as income,
  sum(case when type='expense' then amount else 0 end) as expense,
  sum(case when type='income' then amount else -amount end) as net
from public.transactions
group by project_id, day;

create or replace view public.v_cashflow_company_daily as
select
  day,
  sum(income) as income,
  sum(expense) as expense,
  sum(net) as net
from public.v_cashflow_daily
group by day;
