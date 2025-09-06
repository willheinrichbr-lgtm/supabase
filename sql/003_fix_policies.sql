do $$ begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_select_access') then
    create policy transactions_select_access on public.transactions for select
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
  end if;
end $$;

do $$ begin
  if not exists (select 1 from pg_policies where schemaname='public' and tablename='transactions' and policyname='transactions_insert_access') then
    create policy transactions_insert_access on public.transactions for insert
      with check (
        user_id = auth.uid() and (
          auth.is_admin()
          or project_id is null 
          or exists (
            select 1 from public.projects p where p.id = transactions.project_id and p.created_by = auth.uid()
          )
          or exists (
            select 1 from public.project_members m where m.project_id = transactions.project_id and m.user_id = auth.uid()
          )
        )
      );
  end if;
end $$;

