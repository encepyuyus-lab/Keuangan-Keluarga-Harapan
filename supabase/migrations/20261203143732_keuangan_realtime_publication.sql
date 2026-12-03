do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'keuangan_akun_data'
  ) then
    alter publication supabase_realtime add table public.keuangan_akun_data;
  end if;
end
$$;
