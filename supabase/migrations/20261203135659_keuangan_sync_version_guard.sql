begin;

alter table public.keuangan_akun_data
  add column if not exists version bigint not null default 1;

drop policy if exists "User can insert own finance data" on public.keuangan_akun_data;
drop policy if exists "User can read own finance data" on public.keuangan_akun_data;
drop policy if exists "User can update own finance data" on public.keuangan_akun_data;

create policy "Authenticated users can insert own finance data"
on public.keuangan_akun_data
for insert
to authenticated
with check ((select auth.uid()) = user_id);

create policy "Authenticated users can read own finance data"
on public.keuangan_akun_data
for select
to authenticated
using ((select auth.uid()) = user_id);

create policy "Authenticated users can update own finance data"
on public.keuangan_akun_data
for update
to authenticated
using ((select auth.uid()) = user_id)
with check ((select auth.uid()) = user_id);

revoke all on table public.keuangan_akun_data from anon, public;
grant select, insert, update on table public.keuangan_akun_data to authenticated;
grant usage on schema public to authenticated;

create or replace function public.save_keuangan_payload(
  p_full_name text,
  p_phone text,
  p_payload jsonb,
  p_expected_version bigint
)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $function$
declare
  v_uid uuid := (select auth.uid());
  v_version bigint;
  v_updated_at timestamptz;
  v_payload jsonb;
begin
  if v_uid is null then
    raise exception 'Authentication required' using errcode = '28000';
  end if;

  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'Payload must be a JSON object' using errcode = '22023';
  end if;

  if p_expected_version = 0 then
    insert into public.keuangan_akun_data (
      user_id, full_name, phone, payload, updated_at, version
    )
    values (
      v_uid,
      nullif(btrim(p_full_name), ''),
      nullif(btrim(p_phone), ''),
      p_payload,
      clock_timestamp(),
      1
    )
    on conflict (user_id) do nothing
    returning version, updated_at, payload
      into v_version, v_updated_at, v_payload;

    if found then
      return jsonb_build_object(
        'status', 'saved',
        'version', v_version,
        'updated_at', v_updated_at,
        'payload', v_payload
      );
    end if;
  end if;

  select d.version, d.updated_at, d.payload
    into v_version, v_updated_at, v_payload
  from public.keuangan_akun_data as d
  where d.user_id = v_uid
  for update;

  if not found then
    return jsonb_build_object(
      'status', 'conflict',
      'version', 0,
      'updated_at', null,
      'payload', null
    );
  end if;

  if p_expected_version is null or p_expected_version <> v_version then
    return jsonb_build_object(
      'status', 'conflict',
      'version', v_version,
      'updated_at', v_updated_at,
      'payload', v_payload
    );
  end if;

  update public.keuangan_akun_data as d
  set
    full_name = coalesce(nullif(btrim(p_full_name), ''), d.full_name),
    phone = coalesce(nullif(btrim(p_phone), ''), d.phone),
    payload = p_payload,
    updated_at = clock_timestamp(),
    version = d.version + 1
  where d.user_id = v_uid
  returning d.version, d.updated_at, d.payload
    into v_version, v_updated_at, v_payload;

  return jsonb_build_object(
    'status', 'saved',
    'version', v_version,
    'updated_at', v_updated_at,
    'payload', v_payload
  );
end;
$function$;

revoke all on function public.save_keuangan_payload(text, text, jsonb, bigint) from public, anon;
grant execute on function public.save_keuangan_payload(text, text, jsonb, bigint) to authenticated;

commit;
