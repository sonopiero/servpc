********************************************************************************
NOME attibuito alla function "invito-utenti" pubblicata
********************************************************************************
import { createClient } from "npm:@supabase/supabase-js@2";

const allowedRoles = new Set([
  "operator", "admin", "coordinator", "volunteer", "freelancer",
  "referent"
]);

Deno.serve(async (req: Request) => {
  const origin = Deno.env.get("APP_ORIGIN") || "";
  const headers = {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
    "Content-Type": "application/json"
  };
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers });

  if (!origin) return reply(503, { error: "Configurare APP_ORIGIN nei segreti della funzione." });
  if (req.headers.get("Origin") !== origin)
    return reply(403, { error: "Origine non autorizzata." });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers });
  if (req.method !== "POST") return reply(405, { error: "Metodo non consentito." });

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const secret = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !secret) return reply(503, { error: "Configurazione server incompleta." });

    const authHeader = req.headers.get("Authorization") || "";
    if (!authHeader.startsWith("Bearer "))
      return reply(401, { error: "Sessione richiesta." });

    const admin = createClient(url, secret, {
      auth: { persistSession: false, autoRefreshToken: false }
    });
    // Verifica il token con Auth: non fidarsi di un JWT decodificato nel browser.
    const { data: identity, error: authError } =
      await admin.auth.getUser(authHeader.slice(7));
    if (authError || !identity.user)
      return reply(401, { error: "Sessione non valida o scaduta." });

    const { data: caller, error: callerError } = await admin.from("profiles")
      .select("role,active").eq("id", identity.user.id).maybeSingle();
    if (callerError) return reply(500, { error: "Impossibile verificare i permessi." });
    if (!caller?.active || !["admin", "coordinator"].includes(caller.role))
      return reply(403, { error: "Creazione riservata ad amministratore e coordinatore attivi." });

    let body;
    try { body = await req.json(); }
    catch { return reply(400, { error: "Richiesta JSON non valida." }); }
    if (!body || typeof body !== "object")
      return reply(400, { error: "Richiesta non valida." });

    const clean = (value: unknown) => typeof value === "string" ? value.trim() : "";
    const email = clean(body.email);
    const first = clean(body.first_name);
    const last = clean(body.last_name);
    const phone = clean(body.phone);
    // Un coordinatore non  può scegliere un ruolo diverso, neppure manipolando la richiesta.
    const role = caller.role === "coordinator" ? "volunteer" : clean(body.role);
    if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return reply(400, { error: "Email non valida." });
    if (!first || !last || first.length > 60 || last.length > 60 || phone.length > 30)
      return reply(400, { error: "Nome, cognome o telefono non validi." });
    if (!allowedRoles.has(role) || typeof body.active !== "boolean")
      return reply(400, { error: "Ruolo o stato non validi." });

    const redirectTo = Deno.env.get("INVITE_REDIRECT_URL");
    const { data: invited, error: inviteError } =
      await admin.auth.admin.inviteUserByEmail(email, {
        ...(redirectTo ? { redirectTo } : {}),
        // Anche eventuali trigger ricevono il ruolo già autorizzato.
        data: { first_name: first, last_name: last, role }
      });
    if (inviteError || !invited.user) {
      console.error("Invito Auth non riuscito:", inviteError?.code);
      return reply(400, {
        error: "Invito non riuscito. Verifica che l'email non appartenga già a un account e controlla la configurazione email di Auth."
      });
    }

    const id = invited.user.id;
    // Compatibile con trigger che creano automaticamente profiles.
    const { error: profileError } = await admin.from("profiles").upsert({
      id, first_name: first, last_name: last, phone: phone || null,
      role, active: body.active, updated_at: new Date().toISOString()
    }, { onConflict: "id" });

    if (profileError) {
      console.error("Salvataggio profilo non riuscito:", profileError.code);
      // Auth e profiles non sono un'unica transazione. Non inviare nuovamente l'invito.
      return reply(409, {
        partial: true,
        authUserId: id,
        error: "Account Auth creato e invito richiesto, ma profilo non completato. Non ripetere la creazione: un amministratore deve aggiornare l'elenco e modificare o collegare il profilo con questo ID."
      });
    }
    return reply(201, { ok: true, id, role });
  } catch (error) {
    console.error("Errore gestione-utenti:", error instanceof Error ? error.name : "unknown");
    return reply(500, { error: "Errore server. Verificare i log della funzione senza condividere chiavi o token." });
  }
});
