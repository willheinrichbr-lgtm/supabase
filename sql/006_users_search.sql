-- Allow authenticated clients to search users by email (id + email only)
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

