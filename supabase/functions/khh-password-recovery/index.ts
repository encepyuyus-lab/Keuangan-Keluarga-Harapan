import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const APP_URL = "https://encepyuyus-lab.github.io/Keuangan-Keluarga-Harapan/";
const TABLE = "keuangan_recovery_emails";
const APP_DATA_TABLE = "keuangan_akun_data";

const secretKeys = (() => {
  try { return JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}"); }
  catch { return {}; }
})();
const serviceKey =
  secretKeys.default ??
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  Deno.env.get("SUPABASE_SECRET_KEY") ??
  "";

const admin = createClient(SUPABASE_URL, serviceKey, {
  auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false }
});

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

function json(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function normalizePhone(input: unknown): string {
  let digits = String(input ?? "").replace(/\D/g, "");
  if (digits.startsWith("00")) digits = digits.slice(2);
  if (digits.startsWith("62")) digits = "0" + digits.slice(2);
  else if (digits.startsWith("8")) digits = "0" + digits;
  return digits;
}

function normalizeEmail(input: unknown): string {
  return String(input ?? "").trim().toLowerCase();
}

function maskEmail(email: string): string {
  const [name, domain] = email.split("@");
  if (!name || !domain) return "";
  const shown = name.length <= 2 ? name[0] : name.slice(0, 2);
  return shown + "•••@" + domain;
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

function newToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sendEmail(to: string, subject: string, html: string) {
  const endpoint = (Deno.env.get("KHH_GMAIL_WEBAPP_URL") ?? "").trim();
  const token = (Deno.env.get("KHH_GMAIL_WEBAPP_TOKEN") ?? "").trim();
  if (!endpoint || !token) throw new Error("GMAIL_MAILER_NOT_CONFIGURED");

  let url: URL;
  try { url = new URL(endpoint); }
  catch { throw new Error("GMAIL_MAILER_INVALID_URL"); }
  if (url.protocol !== "https:" || url.hostname !== "script.google.com" ||
      !url.pathname.startsWith("/macros/s/") || !url.pathname.endsWith("/exec")) {
    throw new Error("GMAIL_MAILER_INVALID_URL");
  }

  const response = await fetch(url.toString(), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, to, subject, html })
  });
  const responseText = await response.text();
  let result: { ok?: boolean } | null = null;
  try { result = JSON.parse(responseText); } catch { result = null; }
  if (!response.ok || !result?.ok) {
    throw new Error("GMAIL_MAILER_DELIVERY_FAILED");
  }
}

async function requireSignedInUser(req: Request) {
  const header = req.headers.get("Authorization") ?? "";
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;
  const { data, error } = await admin.auth.getUser(token);
  if (error || !data.user) return null;
  return data.user;
}

async function requestEmailVerification(req: Request, body: Record<string, unknown>) {
  const user = await requireSignedInUser(req);
  if (!user) return json({ error: "UNAUTHORIZED", message: "Sesi login tidak valid. Silakan masuk kembali." }, 401);

  const email = normalizeEmail(body.email);
  if (!isValidEmail(email)) return json({ error: "INVALID_EMAIL", message: "Masukkan alamat email yang valid." }, 400);

  const { data: existing, error: readError } = await admin
    .from(TABLE)
    .select("recovery_email, verified_at, verification_requested_at")
    .eq("user_id", user.id)
    .maybeSingle();
  if (readError) return json({ error: "STORAGE_ERROR", message: "Tidak dapat memeriksa pengaturan email pemulihan." }, 500);

  const lastSent = existing?.verification_requested_at ? Date.parse(existing.verification_requested_at) : 0;
  if (lastSent && Date.now() - lastSent < 60_000) {
    return json({ error: "RATE_LIMITED", message: "Tunggu satu menit sebelum meminta tautan verifikasi lagi." }, 429);
  }

  const token = newToken();
  const tokenHash = await sha256Hex(token);
  const expiresAt = new Date(Date.now() + 20 * 60_000).toISOString();
  const now = new Date().toISOString();

  let saveError = null;
  const emailChange = {
    pending_email: email,
    verification_token_hash: tokenHash,
    verification_expires_at: expiresAt,
    verification_requested_at: now,
    updated_at: now
  };
  if (existing) {
    const result = await admin.from(TABLE).update(emailChange).eq("user_id", user.id);
    saveError = result.error;
  } else {
    const result = await admin.from(TABLE).insert({
      user_id: user.id,
      recovery_email: null,
      verified_at: null,
      ...emailChange
    });
    saveError = result.error;
  }
  if (saveError) return json({ error: "STORAGE_ERROR", message: "Tidak dapat menyimpan permintaan verifikasi." }, 500);

  const link = new URL(APP_URL);
  link.searchParams.set("khh-verify-email", token);
  try {
    await sendEmail(
      email,
      "Verifikasi Email Pemulihan - Keuangan Keluarga",
      `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#173b2b">
        <div style="background:#064e3b;padding:24px;border-radius:16px;color:#fff">
          <h2 style="margin:0">Keuangan Keluarga</h2>
          <p style="margin:8px 0 0;color:#d1fae5">Verifikasi email pemulihan akun</p>
        </div>
        <p>Anda meminta alamat email ini digunakan untuk pemulihan akun Keuangan Keluarga.</p>
        <p><a href="${link.toString()}" style="display:inline-block;background:#047857;color:#fff;text-decoration:none;padding:13px 20px;border-radius:10px;font-weight:bold">Verifikasi Email</a></p>
        <p>Tautan berlaku selama 20 menit dan hanya dapat digunakan sekali. Abaikan email ini bila Anda tidak merasa memintanya.</p>
      </div>`
    );
  } catch (error) {
    await admin.from(TABLE).update({
      pending_email: null,
      verification_token_hash: null,
      verification_expires_at: null
    }).eq("user_id", user.id);
    const message = error instanceof Error && error.message === "GMAIL_MAILER_NOT_CONFIGURED"
      ? "Pengirim Gmail belum disambungkan. Administrator perlu mengatur KHH_GMAIL_WEBAPP_URL dan KHH_GMAIL_WEBAPP_TOKEN di Supabase."
      : "Email belum dapat dikirim melalui Gmail. Periksa deployment Apps Script dan konfigurasi pengirim.";
    return json({ error: "EMAIL_NOT_SENT", message }, 503);
  }

  return json({ ok: true, message: "Tautan verifikasi dikirim. Periksa kotak masuk dan folder Spam." });
}

async function verifyRecoveryEmail(body: Record<string, unknown>) {
  const token = String(body.token ?? "").trim();
  if (!/^[a-f0-9]{64}$/i.test(token)) {
    return json({ error: "INVALID_TOKEN", message: "Tautan verifikasi tidak valid atau sudah kedaluwarsa." }, 400);
  }

  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();
  const { data: row, error } = await admin
    .from(TABLE)
    .select("user_id, pending_email, verification_expires_at")
    .eq("verification_token_hash", tokenHash)
    .gt("verification_expires_at", now)
    .maybeSingle();

  if (error || !row?.pending_email) {
    return json({ error: "INVALID_TOKEN", message: "Tautan verifikasi tidak valid atau sudah kedaluwarsa." }, 400);
  }

  const { data: updated, error: updateError } = await admin
    .from(TABLE)
    .update({
      recovery_email: row.pending_email,
      verified_at: now,
      pending_email: null,
      verification_token_hash: null,
      verification_expires_at: null,
      updated_at: now
    })
    .eq("user_id", row.user_id)
    .eq("verification_token_hash", tokenHash)
    .gt("verification_expires_at", now)
    .select("user_id")
    .maybeSingle();

  if (updateError || !updated) {
    return json({ error: "INVALID_TOKEN", message: "Tautan verifikasi sudah digunakan atau kedaluwarsa." }, 400);
  }
  return json({ ok: true, message: "Email pemulihan berhasil diverifikasi." });
}

async function getRecoveryStatus(req: Request) {
  const user = await requireSignedInUser(req);
  if (!user) return json({ error: "UNAUTHORIZED", message: "Sesi login tidak valid. Silakan masuk kembali." }, 401);

  const { data, error } = await admin
    .from(TABLE)
    .select("recovery_email, verified_at, pending_email")
    .eq("user_id", user.id)
    .maybeSingle();
  if (error) return json({ error: "STORAGE_ERROR", message: "Tidak dapat membaca status email pemulihan." }, 500);

  return json({
    ok: true,
    verified: Boolean(data?.recovery_email && data?.verified_at),
    masked_email: data?.recovery_email && data?.verified_at ? maskEmail(data.recovery_email) : null,
    pending: Boolean(data?.pending_email)
  });
}

async function getRecoveryEmailHint(body: Record<string, unknown>) {
  const phone = normalizePhone(body.phone);
  if (phone.length < 8) return json({ ok: true, available: false, hint: null });

  const { data: accounts, error: accountError } = await admin
    .from(APP_DATA_TABLE)
    .select("user_id")
    .eq("phone", phone)
    .limit(2);
  if (accountError || !accounts || accounts.length !== 1) {
    return json({ ok: true, available: false, hint: null });
  }

  const { data: recovery, error: recoveryError } = await admin
    .from(TABLE)
    .select("recovery_email, verified_at")
    .eq("user_id", accounts[0].user_id)
    .maybeSingle();
  if (recoveryError || !recovery?.verified_at || !recovery.recovery_email) {
    return json({ ok: true, available: false, hint: null });
  }

  const email = normalizeEmail(recovery.recovery_email);
  if (!isValidEmail(email)) return json({ ok: true, available: false, hint: null });
  return json({ ok: true, available: true, hint: maskEmail(email) });
}

async function requestPasswordReset(body: Record<string, unknown>) {
  const phone = normalizePhone(body.phone);
  // Resolve the destination only from the recovery email previously verified by this account.
  // Keep the response generic to avoid revealing account existence.
  const generic = {
    ok: true,
    message: "Jika akun dengan nomor HP ini memiliki email pemulihan terverifikasi, tautan reset akan dikirim ke alamat tersebut."
  };
  if (phone.length < 8) return json(generic);

  const { data: accounts, error: accountError } = await admin
    .from(APP_DATA_TABLE)
    .select("user_id")
    .eq("phone", phone)
    .limit(2);
  if (accountError || !accounts || accounts.length !== 1) return json(generic);

  const userId = accounts[0].user_id;
  const { data: recovery, error: recoveryError } = await admin
    .from(TABLE)
    .select("recovery_email, verified_at, reset_requested_at")
    .eq("user_id", userId)
    .maybeSingle();
  if (recoveryError || !recovery?.verified_at || !recovery.recovery_email) return json(generic);

  const email = normalizeEmail(recovery.recovery_email);
  if (!isValidEmail(email)) return json(generic);

  const lastSent = recovery.reset_requested_at ? Date.parse(recovery.reset_requested_at) : 0;
  if (lastSent && Date.now() - lastSent < 60_000) return json(generic);

  const token = newToken();
  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 20 * 60_000).toISOString();

  const { data: updated, error: saveError } = await admin
    .from(TABLE)
    .update({
      reset_token_hash: tokenHash,
      reset_expires_at: expiresAt,
      reset_requested_at: now,
      reset_consumed_at: null,
      updated_at: now
    })
    .eq("user_id", userId)
    .eq("recovery_email", recovery.recovery_email)
    .not("verified_at", "is", null)
    .select("user_id")
    .maybeSingle();

  if (saveError || !updated) return json(generic);

  const link = new URL(APP_URL);
  link.searchParams.set("khh-reset-password", token);
  try {
    await sendEmail(
      email,
      "Tautan Atur Ulang Kata Sandi - Keuangan Keluarga",
      `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#173b2b">
        <div style="background:#064e3b;padding:24px;border-radius:16px;color:#fff">
          <h2 style="margin:0">Keuangan Keluarga</h2>
          <p style="margin:8px 0 0;color:#d1fae5">Pemulihan kata sandi</p>
        </div>
        <p>Kami menerima permintaan untuk mengatur ulang kata sandi akun Anda.</p>
        <p><a href="${link.toString()}" style="display:inline-block;background:#047857;color:#fff;text-decoration:none;padding:13px 20px;border-radius:10px;font-weight:bold">Atur Kata Sandi Baru</a></p>
        <p>Tautan berlaku selama 20 menit dan hanya dapat digunakan sekali. Jika Anda tidak meminta pemulihan, abaikan email ini.</p>
      </div>`
    );
  } catch {
    await admin.from(TABLE).update({
      reset_token_hash: null,
      reset_expires_at: null,
      reset_consumed_at: null
    }).eq("user_id", userId).eq("reset_token_hash", tokenHash);
    return json({ error: "EMAIL_NOT_SENT", message: "Email belum dapat dikirim melalui Gmail. Periksa deployment Apps Script dan konfigurasi pengirim." }, 503);
  }

  return json(generic);
}

async function completePasswordReset(body: Record<string, unknown>) {
  const token = String(body.token ?? "").trim();
  const password = String(body.password ?? "");
  if (!/^[a-f0-9]{64}$/i.test(token)) {
    return json({ error: "INVALID_TOKEN", message: "Tautan reset tidak valid atau sudah kedaluwarsa." }, 400);
  }
  if (password.length < 8 || password.length > 128) {
    return json({ error: "WEAK_PASSWORD", message: "Kata sandi baru harus minimal 8 karakter." }, 400);
  }

  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();
  const { data: candidate, error: findError } = await admin
    .from(TABLE)
    .select("user_id")
    .eq("reset_token_hash", tokenHash)
    .gt("reset_expires_at", now)
    .is("reset_consumed_at", null)
    .maybeSingle();

  if (findError || !candidate) {
    return json({ error: "INVALID_TOKEN", message: "Tautan reset tidak valid atau sudah kedaluwarsa. Minta tautan baru." }, 400);
  }

  // Atomically consume the one-time token before changing the password.
  const { data: consumed, error: consumeError } = await admin
    .from(TABLE)
    .update({
      reset_token_hash: null,
      reset_expires_at: null,
      reset_consumed_at: now,
      updated_at: now
    })
    .eq("user_id", candidate.user_id)
    .eq("reset_token_hash", tokenHash)
    .gt("reset_expires_at", now)
    .is("reset_consumed_at", null)
    .select("user_id")
    .maybeSingle();

  if (consumeError || !consumed) {
    return json({ error: "INVALID_TOKEN", message: "Tautan reset sudah digunakan atau kedaluwarsa." }, 400);
  }

  const { error: updateError } = await admin.auth.admin.updateUserById(candidate.user_id, { password });
  if (updateError) {
    return json({ error: "PASSWORD_UPDATE_FAILED", message: "Kata sandi belum berhasil diubah. Minta tautan reset baru." }, 500);
  }

  return json({ ok: true, message: "Kata sandi berhasil diubah. Silakan masuk menggunakan nomor HP dan kata sandi baru." });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "METHOD_NOT_ALLOWED", message: "Metode permintaan tidak didukung." }, 405);
  if (!SUPABASE_URL || !serviceKey) {
    return json({ error: "SERVER_NOT_CONFIGURED", message: "Layanan pemulihan belum dikonfigurasi di Supabase." }, 503);
  }

  let body: Record<string, unknown>;
  try { body = await req.json(); }
  catch { return json({ error: "INVALID_REQUEST", message: "Permintaan tidak valid." }, 400); }

  const action = String(body.action ?? "");
  try {
    switch (action) {
      case "request-email-verification":
        return await requestEmailVerification(req, body);
      case "verify-email":
        return await verifyRecoveryEmail(body);
      case "recovery-status":
        return await getRecoveryStatus(req);
      case "recovery-email-hint":
        return await getRecoveryEmailHint(body);
      case "request-password-reset":
        return await requestPasswordReset(body);
      case "complete-password-reset":
        return await completePasswordReset(body);
      default:
        return json({ error: "UNKNOWN_ACTION", message: "Permintaan tidak dikenal." }, 400);
    }
  } catch {
    return json({ error: "RECOVERY_ERROR", message: "Terjadi kendala pada proses pemulihan. Silakan coba kembali." }, 500);
  }
});
