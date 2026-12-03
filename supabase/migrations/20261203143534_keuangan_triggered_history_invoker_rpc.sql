begin;

create or replace function public.capture_keuangan_data_history()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if (select auth.uid()) is null or (select auth.uid()) <> old.user_id then
    raise exception 'Not authorized to change this finance record' using errcode = '42501';
  end if;

  if new.user_id <> old.user_id then
    raise exception 'Finance record owner cannot be changed' using errcode = '42501';
  end if;

  insert into public.keuangan_akun_data_history (
    user_id, version, full_name, phone, payload, changed_at
  )
  values (
    old.user_id, old.version, old.full_name, old.phone, old.payload, old.updated_at
  )
  on conflict (user_id, version) do nothing;

  new.version := old.version + 1;
  new.updated_at := clock_timestamp();
  return new;
end;
$function$;

revoke all on function public.capture_keuangan_data_history() from public, anon, authenticated;

drop trigger if exists trg_keuangan_data_history on public.keuangan_akun_data;
create trigger trg_keuangan_data_history
before update on public.keuangan_akun_data
for each row
execute function public.capture_keuangan_data_history();

drop policy if exists "Authenticated users can insert own finance history" on public.keuangan_akun_data_history;
revoke all on table public.keuangan_akun_data_history from public, anon;
grant select on table public.keuangan_akun_data_history to authenticated;

grant select, insert, update on table public.keuangan_akun_data to authenticated;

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
  v_full_name text;
  v_phone text;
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

  select d.version, d.updated_at, d.payload, d.full_name, d.phone
    into v_version, v_updated_at, v_payload, v_full_name, v_phone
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

  if v_payload is not distinct from p_payload
     and v_full_name is not distinct from nullif(btrim(p_full_name), '')
     and v_phone is not distinct from nullif(btrim(p_phone), '') then
    return jsonb_build_object(
      'status', 'saved',
      'version', v_version,
      'updated_at', v_updated_at,
      'payload', v_payload
    );
  end if;

  update public.keuangan_akun_data as d
  set
    full_name = coalesce(nullif(btrim(p_full_name), ''), d.full_name),
    phone = coalesce(nullif(btrim(p_phone), ''), d.phone),
    payload = p_payload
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
