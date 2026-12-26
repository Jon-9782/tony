// My Day: Google sign-in and read-only calendar/email data for the family app.
// Runs as the "google" edge function in the "My Day Family" Supabase project.
// Secret (set in the Supabase dashboard): GOOGLE_CLIENT_SECRET. The client ID is public and lives here.
import { createClient } from "jsr:@supabase/supabase-js@2";

const env = (k: string) => Deno.env.get(k) ?? "";
const CLIENT_ID = env("GOOGLE_CLIENT_ID") || "100028072717-4sg3jfb33b5h9283eeb7qaemsu86lgf0.apps.googleusercontent.com";
const db = createClient(env("SUPABASE_URL"), env("SUPABASE_SERVICE_ROLE_KEY"), {
  auth: { persistSession: false, autoRefreshToken: false },
});
const SITE = "https://jon-9782.github.io";
const DONE = SITE + "/tony/day/connected.html";
const REDIRECT = env("SUPABASE_URL") + "/functions/v1/google/callback";
const SCOPE_CAL = "https://www.googleapis.com/auth/calendar.readonly";
const SCOPE_MAIL = "https://www.googleapis.com/auth/gmail.metadata";
const DAY = 864e5;

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha = async (s: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const ub = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// Tokens are encrypted with a key derived from the Google client secret, which is not kept in the database.
let keyP: Promise<CryptoKey> | null = null;
const key = () =>
  keyP ??= crypto.subtle.digest("SHA-256", new TextEncoder().encode("myday-token-key:" + env("GOOGLE_CLIENT_SECRET")))
    .then((k) => crypto.subtle.importKey("raw", k, "AES-GCM", false, ["encrypt", "decrypt"]));
async function seal(t: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key(), new TextEncoder().encode(t)));
  return b64(iv) + "." + b64(ct);
}
async function unseal(s: string) {
  const [i, c] = s.split(".");
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: ub(i) }, await key(), ub(c)));
}

const cors = (_req: Request) => ({
  "access-control-allow-origin": SITE,
  "access-control-allow-headers": "content-type, x-device",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-max-age": "86400",
});
const json = (req: Request, o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...cors(req), "content-type": "application/json", "cache-control": "no-store" } });
const go = (where: string) => new Response(null, { status: 302, headers: { location: where, "cache-control": "no-store" } });

async function token(params: Record<string, string>) {
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT_ID, client_secret: env("GOOGLE_CLIENT_SECRET"), ...params }),
  });
  // deno-lint-ignore no-explicit-any
  const j: any = await r.json().catch(() => ({}));
  return { ok: r.ok, j };
}

// deno-lint-ignore no-explicit-any
async function access(row: any): Promise<string | null> {
  if (row.needs_reauth) return null;
  if (row.access_token && row.expires_at && new Date(row.expires_at).getTime() > Date.now() + 60000) {
    return await unseal(row.access_token);
  }
  const { ok, j } = await token({ grant_type: "refresh_token", refresh_token: await unseal(row.refresh_token) });
  if (!ok) {
    if (j.error === "invalid_grant") {
      await db.from("g_accounts").update({ needs_reauth: true, access_token: null }).eq("id", row.id);
      return null;
    }
    throw new Error("refresh failed: " + (j.error || "unknown"));
  }
  await db.from("g_accounts").update({
    access_token: await seal(j.access_token),
    expires_at: new Date(Date.now() + (Number(j.expires_in) || 3600) * 1000).toISOString(),
    last_used: new Date().toISOString(),
  }).eq("id", row.id);
  return j.access_token;
}

// deno-lint-ignore no-explicit-any
async function gget(tok: string, url: string): Promise<any> {
  const r = await fetch(url, { headers: { authorization: "Bearer " + tok } });
  if (!r.ok) throw new Error("google " + r.status + " " + url.split("?")[0]);
  return r.json();
}

async function events(tok: string, from: string, to: string) {
  const list = await gget(tok, "https://www.googleapis.com/calendar/v3/users/me/calendarList?minAccessRole=reader&maxResults=250");
  // deno-lint-ignore no-explicit-any
  const cals = (list.items || []).filter((c: any) => c.selected && !c.hidden && !/#holiday@group\.v\.calendar\.google\.com$/.test(c.id)).slice(0, 25);
  const out: Record<string, unknown>[] = [];
  // deno-lint-ignore no-explicit-any
  await Promise.all(cals.map(async (c: any) => {
    try {
      const q = new URLSearchParams({ timeMin: from, timeMax: to, singleEvents: "true", orderBy: "startTime", maxResults: "250" });
      const r = await gget(tok, `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(c.id)}/events?${q}`);
      for (const e of r.items || []) {
        if (e.status === "cancelled") continue;
        // deno-lint-ignore no-explicit-any
        if ((e.attendees || []).some((a: any) => a.self && a.responseStatus === "declined")) continue;
        const all = !!e.start?.date;
        const s = all ? e.start.date : e.start?.dateTime, en = all ? e.end?.date : e.end?.dateTime;
        if (!s || !en) continue;
        out.push({
          t: e.summary || "", a: all,
          s: all ? s : new Date(s).toISOString(), e: all ? en : new Date(en).toISOString(),
          c: c.summaryOverride || c.summary || "", l: e.location || "",
        });
      }
    } catch (x) {
      console.error(String(x));
    }
  }));
  return out;
}

// Unread mail in the Primary tab: sender, subject and date only (the gmail.metadata permission cannot read bodies).
async function mail(tok: string) {
  const base = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
  const rows = async (query: string) => {
    const l = await gget(tok, `${base}?${query}`);
    // deno-lint-ignore no-explicit-any
    const ms = await Promise.all((l.messages || []).map((m: any) => gget(tok, `${base}/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject`)));
    // deno-lint-ignore no-explicit-any
    return ms.map((m: any) => {
      // deno-lint-ignore no-explicit-any
      const h = (n: string) => (m.payload?.headers || []).find((x: any) => String(x.name).toLowerCase() === n)?.value || "";
      return { id: String(m.threadId), f: h("from"), s: h("subject"), d: new Date(Number(m.internalDate)).toISOString(), labels: (m.labelIds || []) as string[] };
    });
  };
  let r = await rows("labelIds=INBOX&labelIds=UNREAD&labelIds=CATEGORY_PERSONAL&maxResults=15");
  if (!r.length) {
    // Accounts without inbox tabs: take unread inbox mail and drop anything Gmail filed under another category.
    r = (await rows("labelIds=INBOX&labelIds=UNREAD&maxResults=30")).filter((x) => !x.labels.some((l) => /^CATEGORY_(PROMOTIONS|SOCIAL|UPDATES|FORUMS)$/.test(l)));
  }
  const seen = new Set<string>();
  return r.filter((x) => !seen.has(x.id) && seen.add(x.id)).slice(0, 12).map(({ id, f, s, d }) => ({ id, f, s, d }));
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const path = url.pathname.split("/google")[1] || "/";
  if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
  try {
    if (req.method === "GET" && path === "/start") {
      const state = url.searchParams.get("state") || "", dh = url.searchParams.get("dh") || "";
      if (!/^[a-f0-9]{32}$/.test(state) || !/^[a-f0-9]{64}$/.test(dh)) return go(DONE + "#no-link");
      if (!env("GOOGLE_CLIENT_SECRET")) return go(DONE + "#no-setup");
      await db.from("g_states").delete().lt("created_at", new Date(Date.now() - 3600e3).toISOString());
      const { error } = await db.from("g_states").insert({ state, device_hash: dh });
      if (error) return go(DONE + "#no-link");
      const q = new URLSearchParams({
        client_id: CLIENT_ID, redirect_uri: REDIRECT, response_type: "code",
        scope: `openid email ${SCOPE_CAL} ${SCOPE_MAIL}`, access_type: "offline", prompt: "consent select_account", state,
      });
      return go("https://accounts.google.com/o/oauth2/v2/auth?" + q);
    }

    if (req.method === "GET" && path === "/callback") {
      const state = url.searchParams.get("state") || "", code = url.searchParams.get("code") || "";
      if (!/^[a-f0-9]{32}$/.test(state)) return go(DONE + "#no-link");
      const { data: st } = await db.from("g_states").delete().eq("state", state).select().maybeSingle();
      if (!st || Date.now() - new Date(st.created_at).getTime() > 3600e3) return go(DONE + "#no-expired");
      if (!code) return go(DONE + "#no-cancel");
      const { ok, j } = await token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT });
      if (!ok || !j.refresh_token || !j.id_token) { console.error("exchange failed", j.error); return go(DONE + "#no-google"); }
      let email = "";
      try {
        const p = String(j.id_token).split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
        email = String(JSON.parse(new TextDecoder().decode(ub(p + "=".repeat((4 - p.length % 4) % 4)))).email || "").toLowerCase();
      } catch { /* handled below */ }
      if (!email) return go(DONE + "#no-google");
      const scopes = String(j.scope || "");
      if (!scopes.includes(SCOPE_CAL) && !scopes.includes(SCOPE_MAIL)) return go(DONE + "#no-boxes");
      const { count } = await db.from("g_accounts").select("id", { count: "exact", head: true }).eq("device_hash", st.device_hash).neq("email", email);
      if ((count || 0) >= 6) return go(DONE + "#no-many");
      const { error } = await db.from("g_accounts").upsert({
        device_hash: st.device_hash, email, scopes, needs_reauth: false,
        refresh_token: await seal(j.refresh_token), access_token: await seal(j.access_token),
        expires_at: new Date(Date.now() + (Number(j.expires_in) || 3600) * 1000).toISOString(),
      }, { onConflict: "device_hash,email" });
      if (error) { console.error("save failed", error.message); return go(DONE + "#no-save"); }
      return go(DONE + (scopes.includes(SCOPE_CAL) && scopes.includes(SCOPE_MAIL) ? "#ok" : "#ok-part"));
    }

    if (req.method === "POST" && (path === "/data" || path === "/remove")) {
      const dev = req.headers.get("x-device") || "";
      if (!/^[a-f0-9]{64}$/.test(dev)) return json(req, { ok: false, error: "device" }, 400);
      const dh = await sha(dev);
      // deno-lint-ignore no-explicit-any
      const body: any = await req.json().catch(() => ({}));
      const { data: rows, error } = await db.from("g_accounts").select("*").eq("device_hash", dh).order("created_at");
      if (error) throw new Error(error.message);

      if (path === "/remove") {
        const row = (rows || []).find((r: any) => r.email === String(body.email || "").toLowerCase());
        if (row) {
          try {
            await fetch("https://oauth2.googleapis.com/revoke", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: await unseal(row.refresh_token) }) });
          } catch (x) { console.error(String(x)); }
          await db.from("g_accounts").delete().eq("id", row.id);
        }
        return json(req, { ok: true });
      }

      let from = new Date(body.from), to = new Date(body.to);
      if (isNaN(+from) || isNaN(+to) || to <= from) { from = new Date(); to = new Date(Date.now() + 2 * DAY); }
      if (+to - +from > 62 * DAY) to = new Date(+from + 62 * DAY);
      const accounts = await Promise.all((rows || []).map(async (row: any) => {
        const hasMail = String(row.scopes).includes(SCOPE_MAIL), hasCal = String(row.scopes).includes(SCOPE_CAL);
        const a: Record<string, unknown> = { email: row.email, events: [], threads: [], mail: hasMail, cal: hasCal };
        try {
          const tok = await access(row);
          if (!tok) return { ...a, err: "reauth" };
          const [ev, th] = await Promise.all([hasCal ? events(tok, from.toISOString(), to.toISOString()) : [], body.mail && hasMail ? mail(tok) : []]);
          a.events = ev; a.threads = th;
        } catch (x) {
          console.error(String(x));
          a.err = "net";
        }
        return a;
      }));
      return json(req, { ok: true, accounts });
    }
    return json(req, { ok: false, error: "not found" }, 404);
  } catch (x) {
    console.error(String(x));
    return json(req, { ok: false, error: "server" }, 500);
  }
});
