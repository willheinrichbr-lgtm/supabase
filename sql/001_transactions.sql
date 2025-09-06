-- Create basic transactions table and RLS policies
create extension if not exists pgcrypto;

create table if not exists public.transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount numeric(14,2) not null check (amount > 0),
  description text not null,
  category text not null,
  type text not null check (type in ('income','expense')),
  date date not null,
  created_at timestamptz not null default now()
);

alter table public.transactions enable row level security;

-- Select: a user reads only own transactions
do $$ begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'transactions' and policyname = 'transactions_select_own'
  ) then
    create policy transactions_select_own
      on public.transactions
      for select
      using (auth.uid() = user_id);
  end if;
end $$;

-- Insert: a user inserts only as himself
do $$ begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'transactions' and policyname = 'transactions_insert_own'
  ) then
    create policy transactions_insert_own
      on public.transactions
      for insert
      with check (auth.uid() = user_id);
  end if;
end $$;

create index if not exists transactions_user_date_idx on public.transactions(user_id, date);

