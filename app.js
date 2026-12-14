"use strict";
/*
 * Secure Email Gateway — DEMO ONLY.
 * Fake data only. Do not enter patient information / PHI. No email is sent.
 * Not HIPAA certified.
 *
 * KEY RULE: no encryption keys, tokens, or passwords are hardcoded anywhere
 * in this repo. Demo message keys are generated ephemerally in the browser
 * per message with WebCrypto (crypto.subtle.generateKey), kept only in
 * memory for the demo session, never exported to storage, never committed.
 * See README.md / SECURITY.md for production key management (AWS KMS
 * envelope encryption, vault/HSM, Secrets Manager — never keys in code).
 */

// ---------- small helpers ----------
const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const now = () => new Date().toLocaleTimeString();

// ---------- tabs ----------
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".panel").forEach((p) =>
      p.classList.toggle("active", p.id === "tab-" + btn.dataset.tab));
  });
});

// ============================================================
// Domain checker — live DNS-over-HTTPS, decision in plain English
// ============================================================
function parseDomain(input) {
  let v = String(input || "").trim().toLowerCase();
  if (v.includes("@")) v = v.split("@").pop();
  v = v.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(v) || v.includes("..")) return null;
  return v;
}

async function doh(name, type) {
  const url = "https://cloudflare-dns.com/dns-query?name=" +
    encodeURIComponent(name) + "&type=" + encodeURIComponent(type);
  const res = await fetch(url, { headers: { Accept: "application/dns-json" } });
  if (!res.ok) throw new Error("DNS lookup failed (" + res.status + ")");
  const data = await res.json();
  return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ""));
}

async function fetchMtaStsPolicy(domain) {
  // Browsers may block this with CORS; that is expected for many domains and
  // is reported honestly instead of guessed.
  try {
    const res = await fetch("https://mta-sts." + domain + "/.well-known/mta-sts.txt");
    if (!res.ok) return { fetched: false, reason: "HTTP " + res.status };
    return { fetched: true, text: await res.text() };
  } catch (e) {
    return { fetched: false, reason: "could not fetch from browser (often CORS)" };
  }
}

async function checkDomain(domain) {
  const [mx, txt, dmarc, mtaStsTxt, tlsRpt] = await Promise.all([
    doh(domain, "MX"), doh(domain, "TXT"),
    doh("_dmarc." + domain, "TXT"),
    doh("_mta-sts." + domain, "TXT"),
    doh("_smtp._tls." + domain, "TXT"),
  ]);
  const policy = mtaStsTxt.some((r) => r.includes("v=STSv1"))
    ? await fetchMtaStsPolicy(domain) : { fetched: false, reason: "no MTA-STS record" };
  const policyMode = policy.fetched
    ? ((policy.text.match(/mode:\s*(\w+)/i) || [])[1] || "unknown").toLowerCase() : null;
  return {
    domain, mx,
    nullMx: mx.length > 0 && mx.every((r) => /^0\s+\.?$/.test(r.trim())),
    spf: txt.filter((r) => r.startsWith("v=spf1")),
    dmarc: dmarc.filter((r) => r.startsWith("v=DMARC1")),
    mtaStsTxt: mtaStsTxt.filter((r) => r.includes("v=STSv1")),
    tlsRpt: tlsRpt.filter((r) => r.includes("v=TLSRPTv1")),
    policy, policyMode,
  };
}

function decide(r, keyOnFile, policy) {
  let score = 0;
  if (r.mx.length && !r.nullMx) score += 20;
  if (r.spf.length) score += 15;
  if (r.dmarc.length) score += /p=(reject|quarantine)/.test(r.dmarc[0]) ? 20 : 12;
  if (r.mtaStsTxt.length) score += 15;
  if (r.policyMode === "enforce") score += 20;
  else if (r.policyMode === "testing") score += 10;
  if (r.tlsRpt.length) score += 10;

  if (!r.mx.length || r.nullMx) return { score: Math.min(score, 20), kind: "bad",
    title: "Cannot receive email",
    text: "This domain publishes no usable mail servers (or a null MX record). " +
      "A gateway must block the send and alert the clinic — never fall back to plaintext." };
  if (keyOnFile) return { score, kind: "good",
    title: "Direct encrypted delivery — PGP / S/MIME",
    text: "A recipient key is on file, so the message itself can be locked for that person " +
      "and sent direct. Only the recipient can unlock it." };
  if (r.policyMode === "enforce") return { score, kind: "good",
    title: "Direct encrypted delivery — enforced TLS",
    text: "This domain publishes an enforced MTA-STS policy: senders must use a locked TLS " +
      "tunnel and validate the certificate, or not deliver. The gateway sends direct, " +
      "verifies the handshake at send time, and falls back to portal pickup on failure." };
  if (policy === "strict") return { score, kind: "portal",
    title: "Secure portal pickup (strict policy)",
    text: "Under a strict sender policy, opportunistic TLS is not enough. The gateway holds " +
      "the encrypted message and the recipient picks it up in the portal after MFA login. " +
      "The notification email contains no patient information." };
  return { score, kind: "mid",
    title: "Attempt TLS, with portal fallback",
    text: "Mail servers exist, but there is no enforced MTA-STS policy the browser could " +
      "confirm. A real gateway attempts a locked TLS tunnel at send time; if the handshake " +
      "fails or is downgraded, it holds the message for portal pickup instead of sending in clear." };
}

function evidenceHtml(r) {
  const lines = [
    "MX        " + (r.mx.join(" | ") || "(none)"),
    "SPF       " + (r.spf.join(" | ") || "(none)"),
    "DMARC     " + (r.dmarc.join(" | ") || "(none)"),
    "MTA-STS   " + (r.mtaStsTxt.join(" | ") || "(none)") +
      (r.policyMode ? "  [policy mode: " + r.policyMode + "]"
        : "  [policy: " + r.policy.reason + "]"),
    "TLS-RPT   " + (r.tlsRpt.join(" | ") || "(none)"),
  ];
  return '<div class="evidence">' + esc(lines.join("\n")) + "</div>";
}

async function runCheck(domain) {
  const out = $("#checker-result");
  out.innerHTML = '<div class="card">Checking ' + esc(domain) + " …</div>";
  try {
    const r = await checkDomain(domain);
    const d = decide(r, $("#key-on-file").checked, $("#policy").value);
    out.innerHTML =
      '<div class="verdict ' + d.kind + '"><div class="score">' + d.score + '/100</div>' +
      "<h2>" + esc(d.title) + " — " + esc(domain) + "</h2><p>" + esc(d.text) + "</p>" +
      "<h3>Evidence (live public DNS)</h3>" + evidenceHtml(r) +
      "<p class=\"note\">Reminder: this page cannot run the SMTP TLS handshake. " +
      "A production gateway verifies it at send time and never sends PHI in clear.</p></div>";
  } catch (e) {
    out.innerHTML = '<div class="card error">Check failed: ' + esc(e.message) +
      ". Check the domain spelling and your connection, then try again.</div>";
  }
}

$("#checker-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const domain = parseDomain($("#domain-input").value);
  if (!domain) {
    $("#checker-result").innerHTML =
      '<div class="card error">Please enter a valid domain or email address, e.g. gmail.com</div>';
    return;
  }
  runCheck(domain);
});
document.querySelectorAll(".preset").forEach((b) =>
  b.addEventListener("click", () => { $("#domain-input").value = b.dataset.domain; runCheck(b.dataset.domain); }));

// ============================================================
// End-to-end demo — ephemeral WebCrypto keys, simulated delivery
// ============================================================
const SCENARIOS = {
  portal:        { to: "patient.fake@gmail.com", route: "portal",
    why: "Patient on a consumer mailbox: clinic policy forces portal pickup for patients, " +
         "so no PHI ever sits in a consumer inbox." },
  direct:        { to: "clinician.fake@outlook.com", route: "direct-tls",
    why: "Partner organisation with enforced transport policy: direct delivery through a " +
         "locked TLS tunnel, handshake verified at send time." },
  pgp:           { to: "partner.fake@example-hospital.org", route: "pgp",
    why: "Recipient key on file (simulated): the message itself is locked for that " +
         "recipient and sent direct." },
  fallback:      { to: "patient.fake@yahoo.com", route: "portal",
    why: "TLS handshake failed / was downgraded at send time (simulated): gateway holds " +
         "the encrypted message for portal pickup instead of sending in clear." },
  undeliverable: { to: "nobody@example.com", route: "blocked",
    why: "Domain cannot receive email (null/no MX): gateway blocks the send and alerts " +
         "the clinic. Never a plaintext fallback." },
};

let audit = [];
let demoState = null; // {key, iv, ciphertext, code, route} — memory only, never stored

function logEvent(event, detail) {
  audit.push({ at: now(), event, detail });
  const el = $("#audit-log");
  if (el) el.innerHTML = audit.map((a) =>
    "<li><time>" + esc(a.at) + "</time><strong>" + esc(a.event) + "</strong> — " +
    esc(a.detail) + "</li>").join("");
}

async function encryptText(plaintext) {
  // Ephemeral per-message key: generated here, kept in memory only,
  // never exported, stored, logged, or committed anywhere.
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  const digest = await crypto.subtle.digest("SHA-256", ciphertext);
  const fingerprint = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
  return { key, iv, ciphertext, fingerprint };
}

async function decryptText(state) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: state.iv }, state.key, state.ciphertext);
  return new TextDecoder().decode(plain);
}

$("#scenario").addEventListener("change", (ev) => {
  $("#recipient").value = SCENARIOS[ev.target.value].to;
});

$("#compose-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  audit = [];
  const scenario = SCENARIOS[$("#scenario").value];
  const to = $("#recipient").value.trim();
  const subject = $("#subject").value.trim();
  const body = $("#body").value.trim();
  const flow = $("#e2e-flow");

  const enc = await encryptText(JSON.stringify({ subject, body }));
  // Ephemeral simulated phone code, generated per demo message.
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  demoState = { ...enc, code, route: scenario.route, to };

  flow.innerHTML =
    '<div class="card"><h2>2 · Gateway encrypts &amp; decides</h2>' +
    "<p><strong>Route:</strong> " + esc(scenario.route) + "</p><p>" + esc(scenario.why) + "</p>" +
    "<p>Encrypted with AES-256-GCM using an ephemeral key generated in your browser for " +
    "this message only. The key is never displayed, stored, or sent anywhere.</p>" +
    '<div class="evidence">ciphertext (base64, truncated): ' +
    esc(b64(enc.ciphertext).slice(0, 96)) + "…\nSHA-256 fingerprint: " + esc(enc.fingerprint) + "</div>" +
    '<div id="delivery"></div>' +
    "<h2>5 · Audit log (clinic view)</h2><ul class=\"audit\" id=\"audit-log\"></ul></div>";

  logEvent("message_composed", "Fake demo message to " + to);
  logEvent("message_encrypted", "AES-256-GCM, ephemeral per-message key, fingerprint " + enc.fingerprint);
  logEvent("route_decided", scenario.route + " — " + scenario.why);

  const delivery = $("#delivery");
  if (scenario.route === "blocked") {
    logEvent("send_blocked", "Undeliverable domain; clinic alerted; no plaintext fallback");
    delivery.innerHTML = '<p class="error">Blocked. No notification sent, no message delivered. ' +
      "The clinic is alerted to verify the address.</p>";
    return;
  }

  if (scenario.route === "direct-tls" || scenario.route === "pgp") {
    logEvent("delivered_direct", "Simulated direct delivery to recipient inbox");
    delivery.innerHTML =
      '<div class="sim"><span class="tag">Simulated inbox</span>' +
      "<p>Secure message delivered directly to <strong>" + esc(to) + "</strong>.</p>" +
      '<button class="primary" id="read-btn" type="button">Open &amp; decrypt (demo)</button>' +
      '<div id="read-out"></div></div>';
    $("#read-btn").addEventListener("click", () => showMessage("#read-out"));
    return;
  }

  // Portal route: simulated no-PHI notification + simulated SMS code.
  logEvent("notification_sent", "Simulated no-PHI notification email (no email actually sent)");
  delivery.innerHTML =
    '<div class="sim"><span class="tag">Simulated notification email</span>' +
    "<p>To: " + esc(to) + "<br>Subject: You have a secure message<br>" +
    "Body: Please log in to the secure portal to view your message. " +
    "(No patient information in this email.)</p></div>" +
    '<div class="sim"><span class="tag">Simulated SMS</span>' +
    "<p>Your demo portal code is <strong>" + esc(code) + "</strong> " +
    "(in production this arrives by SMS/authenticator app, never on this page).</p></div>" +
    "<h2>4 · Portal login (MFA)</h2>" +
    '<form id="login-form"><label for="portal-password">Portal password ' +
    "(demo: choose any 8+ characters; it is not stored)</label>" +
    '<input id="portal-password" type="password" autocomplete="new-password" required>' +
    '<label for="portal-code">Phone code</label>' +
    '<input id="portal-code" inputmode="numeric" autocomplete="one-time-code" required>' +
    '<button class="primary" type="submit">Log in &amp; decrypt</button>' +
    '<div id="login-out" aria-live="polite"></div></form>';

  $("#login-form").addEventListener("submit", async (e2) => {
    e2.preventDefault();
    const pw = $("#portal-password").value;
    const entered = $("#portal-code").value.trim();
    if (pw.length < 8 || entered !== demoState.code) {
      logEvent("login_failed", "Wrong code or short password; attempt recorded");
      $("#login-out").innerHTML =
        '<p class="error">Login failed. Check the simulated SMS code above and use an ' +
        "8+ character demo password. This failed attempt was audit-logged.</p>";
      return;
    }
    logEvent("portal_login_mfa_ok", "Password + phone code verified (demo)");
    await showMessage("#login-out");
  });
});

async function showMessage(selector) {
  const msg = JSON.parse(await decryptText(demoState));
  logEvent("message_viewed", "Recipient decrypted and viewed the fake demo message");
  document.querySelector(selector).innerHTML =
    '<div class="card"><h3>' + esc(msg.subject) + "</h3><p>" + esc(msg.body) + "</p>" +
    '<form id="reply-form"><label for="reply-body">Secure reply (fake data only)</label>' +
    '<textarea id="reply-body" rows="3" required>Thank you, I have read the demo message.</textarea>' +
    '<button class="primary" type="submit">Encrypt &amp; send reply (demo)</button></form>' +
    '<div id="reply-out"></div></div>';

  $("#reply-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const replyText = $("#reply-body").value.trim();
    const replyEnc = await encryptText(replyText); // fresh ephemeral key for the reply
    logEvent("reply_encrypted", "Reply encrypted with a fresh ephemeral key, fingerprint " +
      replyEnc.fingerprint);
    const clinicView = await decryptText(replyEnc);
    logEvent("reply_received_by_clinic", "Clinic decrypted reply in audit view (demo)");
    $("#reply-out").innerHTML =
      '<div class="evidence">reply ciphertext (base64, truncated): ' +
      esc(b64(replyEnc.ciphertext).slice(0, 96)) + "…</div>" +
      '<p class="ok">Clinic received reply:</p><p>' + esc(clinicView) + "</p>" +
      "<p>End of demo flow. Reload the page to reset — nothing was stored or sent.</p>";
  });
}
