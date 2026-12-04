create table if not exists public.keuangan_recovery_emails (
  user_id uuid primary key references auth.users(id) on delete cascade,
  recovery_email text,
  verified_at timestamptz,
  pending_email text,
  verification_token_hash text,
  verification_expires_at timestamptz,
  verification_requested_at timestamptz,
  reset_token_hash text,
  reset_expires_at timestamptz,
  reset_requested_at timestamptz,
  reset_consumed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.keuangan_recovery_emails enable row level security;
revoke all on table public.keuangan_recovery_emails from anon, authenticated;
grant all on table public.keuangan_recovery_emails to service_role;

create index if not exists keuangan_recovery_email_verification_token_idx
  on public.keuangan_recovery_emails (verification_token_hash)
  where verification_token_hash is not null;

create index if not exists keuangan_recovery_email_reset_token_idx
  on public.keuangan_recovery_emails (reset_token_hash)
  where reset_token_hash is not null;

comment on table public.keuangan_recovery_emails is
  'Private email recovery configuration and one-time token state. Access only through the password recovery Edge Function using service_role.';
