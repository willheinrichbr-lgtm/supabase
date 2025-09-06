-- Helper to detect admin based on JWT user_metadata.role
create or replace function auth.is_admin() returns boolean language sql stable as $$
  select coalesce(((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'), false);
$$;

-- Projects and membership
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

alter table public.projects enable row level security;
alter table public.project_members enable row level security;

-- Project policies
do $$ begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='projects' and policyname='projects_select_access') then
    create policy projects_select_access on public.projects for select
      using (
        auth.is_admin()
        or created_by = auth.uid()
        or exists (
          select 1 from public.project_members m
          where m.project_id = projects.id and m.user_id = auth.uid()
        )
      );
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='projects' and policyname='projects_insert_self') then
    create policy projects_insert_self on public.projects for insert
      with check (created_by = auth.uid() or auth.is_admin());
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='projects' and policyname='projects_update_owner_supervisor') then
    create policy projects_update_owner_supervisor on public.projects for update
      using (
        auth.is_admin() or created_by = auth.uid()
      )
      with check (
        auth.is_admin() or created_by = auth.uid()
      );
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='projects' and policyname='projects_delete_owner') then
    create policy projects_delete_owner on public.projects for delete
      using (auth.is_admin() or created_by = auth.uid());
  end if;
end $$;

-- Project members policies
do $$ begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='project_members' and policyname='pm_select_access') then
    create policy pm_select_access on public.project_members for select
      using (
        auth.is_admin() or user_id = auth.uid() or exists (
          select 1 from public.projects p where p.id = project_members.project_id and p.created_by = auth.uid()
        )
      );
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='project_members' and policyname='pm_insert_owner') then
    create policy pm_insert_owner on public.project_members for insert
      with check (
        auth.is_admin() or exists (
          select 1 from public.projects p where p.id = project_members.project_id and p.created_by = auth.uid()
        )
      );
  end if;
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='project_members' and policyname='pm_delete_owner') then
    create policy pm_delete_owner on public.project_members for delete
      using (
        auth.is_admin() or exists (
          select 1 from public.projects p where p.id = project_members.project_id and p.created_by = auth.uid()
        )
      );
  end if;
end $$;

-- Extend transactions with project_id and refine RLS
do $$ begin
  if not exists (
    select 1 from information_schema.columns 
    where table_schema='public' and table_name='transactions' and column_name='project_id'
  ) then
    alter table public.transactions add column project_id uuid references public.projects(id) on delete set null;
  end if;
end $$;

-- Replace previous policies on transactions with project-aware rules
-- Drop old policies if present
do $$ begin
  if exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_select_own') then
    drop policy transactions_select_own on public.transactions;
  end if;
  if exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_insert_own') then
    drop policy transactions_insert_own on public.transactions;
  end if;
end $$;

-- Project-aware select: members, owners, or admins can see
create policy if not exists transactions_select_access on public.transactions for select
  using (
    auth.is_admin()
    or user_id = auth.uid()
    or exists (
      select 1 from public.projects p where p.id = transactions.project_id and p.created_by = auth.uid()
    )
    or exists (
      select 1 from public.project_members m where m.project_id = transactions.project_id and m.user_id = auth.uid()
    )
  );

-- Insert: must be member/owner/admin and user_id must match
create policy if not exists transactions_insert_access on public.transactions for insert
  with check (
    user_id = auth.uid() and (
      auth.is_admin()
      or project_id is null -- allow personal transactions when no project
      or exists (
        select 1 from public.projects p where p.id = transactions.project_id and p.created_by = auth.uid()
      )
      or exists (
        select 1 from public.project_members m where m.project_id = transactions.project_id and m.user_id = auth.uid()
      )
    )
  );

create index if not exists transactions_project_date_idx on public.transactions(project_id, date);

-- Reporting views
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

