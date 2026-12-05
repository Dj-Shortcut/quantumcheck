(() => {
  const T = {
    nl: {},
    en: {
      eyebrow: "Post-quantum security scanner", title: "Is your website quantum-ready?",
      lead: "Check whether your domain supports post-quantum TLS key exchange. We perform real TLS 1.3 handshakes with hybrid ML-KEM groups.",
      scan: "Scan domain", try: "Try:", kex: "Key exchange", conn: "Connection", cert: "Certificate",
      rescan: "Scan again", share: "Copy link",
      q1: "Why does this matter?", a1: "Attackers can record encrypted traffic today and decrypt it later once powerful quantum computers exist (\"harvest now, decrypt later\"). Post-quantum key exchange protects your traffic against that today.",
      q2: "What is X25519MLKEM768?", a2: "A hybrid method: classical X25519 combined with ML-KEM-768 (NIST FIPS 203). The connection stays secure as long as either one is unbroken. Chrome, Firefox, Safari and Edge already use it by default.",
      q3: "How do I enable it?", a3: "Often an update is enough: OpenSSL 3.5+, nginx or Apache built on it, Caddy 2.10+, Go 1.24+, or a CDN such as Cloudflare. Then check again with this scanner.",
      foot: "QuantumCheck only tests the public TLS handshake on port 443. Nothing is stored except a short-lived cache of the result."
    }
  };
  const M = {
    nl: { scanning: "Bezig met scannen van", ready: "Quantum-ready", partial: "Gedeeltelijk quantum-ready", not_ready: "Niet quantum-ready", unreachable: "Niet bereikbaar",
      readyT: "Deze server onderhandelt standaard een hybride post-quantum sleuteluitwisseling met moderne browsers.",
      partialT: "De server ondersteunt post-quantum sleuteluitwisseling, maar kiest standaard nog een klassieke groep als de browser beide aanbiedt.",
      not_readyT: "De server ondersteunt geen post-quantum sleuteluitwisseling. Verkeer is kwetsbaar voor 'harvest now, decrypt later'.",
      yes: "Ondersteund", no: "Niet ondersteund", tls13: "TLS 1.3", version: "Versie", cipher: "Cipher suite", group: "Gekozen groep",
      hrr: "HelloRetryRequest", alpn: "ALPN", ip: "IP-adres", subj: "Onderwerp", issuer: "Uitgever", key: "Sleutel", sig: "Handtekening",
      exp: "Verloopt", valid: "Geldig", days: "dagen", none: "geen", certpq: "Certificaathandtekeningen zijn nog klassiek: post-quantum certificaten (ML-DSA) worden nog door geen enkele browser ondersteund.",
      pq: "post-quantum", classic: "klassiek", scanned: "Gescand", in: "in", copied: "Link gekopieerd", err: "Scan mislukt", yesS: "ja", noS: "nee", hrrNote: "extra round-trip nodig" },
    en: { scanning: "Scanning", ready: "Quantum-ready", partial: "Partially quantum-ready", not_ready: "Not quantum-ready", unreachable: "Unreachable",
      readyT: "This server negotiates hybrid post-quantum key exchange with modern browsers by default.",
      partialT: "The server supports post-quantum key exchange, but still prefers a classical group when the browser offers both.",
      not_readyT: "The server does not support post-quantum key exchange. Traffic is exposed to 'harvest now, decrypt later'.",
      yes: "Supported", no: "Not supported", tls13: "TLS 1.3", version: "Version", cipher: "Cipher suite", group: "Negotiated group",
      hrr: "HelloRetryRequest", alpn: "ALPN", ip: "IP address", subj: "Subject", issuer: "Issuer", key: "Key", sig: "Signature",
      exp: "Expires", valid: "Valid", days: "days", none: "none", certpq: "Certificate signatures are still classical: post-quantum certificates (ML-DSA) aren't supported by any browser yet.",
      pq: "post-quantum", classic: "classical", scanned: "Scanned", in: "in", copied: "Link copied", err: "Scan failed", yesS: "yes", noS: "no", hrrNote: "extra round trip needed" }
  };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  let lang = localStorage.getItem("qc-lang") || ((navigator.language || "nl").toLowerCase().startsWith("nl") ? "nl" : "en");
  let last = null;

  document.querySelectorAll("[data-i18n]").forEach((el) => (T.nl[el.dataset.i18n] = el.textContent));
  function applyLang() {
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => (el.textContent = T[lang][el.dataset.i18n] || el.textContent));
    $("lang").textContent = lang === "nl" ? "EN" : "NL";
    if (last) render(last);
  }
  $("lang").onclick = () => { lang = lang === "nl" ? "en" : "nl"; localStorage.setItem("qc-lang", lang); applyLang(); };

  function status(html, err) { const s = $("status"); s.hidden = false; s.className = "status" + (err ? " err" : ""); s.innerHTML = html; }

  async function run(domain, fresh) {
    domain = domain.trim(); if (!domain) return;
    $("domain").value = domain; $("go").disabled = true; $("result").hidden = true;
    status(`<span class="spinner"></span>${esc(M[lang].scanning)} <b>${esc(domain)}</b>…`);
    try {
      const r = await fetch(`/api/scan?domain=${encodeURIComponent(domain)}${fresh ? "&fresh=1" : ""}`);
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      history.replaceState(null, "", `?d=${encodeURIComponent(j.domain)}`);
      if (!j.reachable) throw new Error(j.error || M[lang].unreachable);
      last = j; $("status").hidden = true; render(j);
    } catch (e) {
      status(`${esc(M[lang].err)}: ${esc(e.message)}`, true);
    } finally { $("go").disabled = false; }
  }

  function row(label, sub, ok, pillText) {
    return `<li><span>${esc(label)}${sub ? `<small>${esc(sub)}</small>` : ""}</span><span class="pill ${ok === true ? "y" : ok === false ? "n" : "i"}">${esc(pillText)}</span></li>`;
  }
  function dl(pairs) { return pairs.filter((p) => p[1] !== undefined && p[1] !== "").map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join(""); }

  function render(r) {
    const m = M[lang];
    const v = $("verdict"); v.className = "verdict " + r.verdict;
    $("vdomain").textContent = r.domain; $("vtitle").textContent = m[r.verdict]; $("vtext").textContent = m[r.verdict + "T"] || "";
    $("score").textContent = r.score;
    requestAnimationFrame(() => ($("ringbar").style.strokeDashoffset = 327 - (327 * r.score) / 100));
    let g = row(m.tls13, "", r.tls13, r.tls13 ? m.yes : m.no);
    for (const x of r.groups) g += row(x.name, x.postQuantum ? m.pq : m.classic, x.supported, x.supported ? m.yes : m.no);
    $("groups").innerHTML = g;
    const n = r.negotiated || {};
    $("conn").innerHTML = dl([[m.version, n.version], [m.cipher, n.cipherSuite], [m.group, n.group ? `${n.group} (${n.postQuantum ? m.pq : m.classic})` : ""],
      [m.hrr, n.version ? (n.helloRetryRequest ? `${m.yesS}, ${m.hrrNote}` : m.noS) : ""], [m.alpn, n.alpn], [m.ip, r.ip]]);
    const c = r.certificate;
    $("cert").innerHTML = c ? dl([[m.subj, c.subject], [m.issuer, c.issuer], [m.key, c.keyAlgorithm], [m.sig, c.signatureAlgorithm],
      [m.exp, `${new Date(c.notAfter).toLocaleDateString(lang)} (${c.daysLeft} ${m.days})`], [m.valid, c.valid ? m.yesS : `${m.noS}: ${c.validationError}`]]) +
      (c.postQuantum ? "" : `<dt></dt><dd style="color:var(--mut);font-size:12px">${esc(m.certpq)}</dd>`) : `<dd>${m.none}</dd>`;
    $("meta").textContent = `${m.scanned} ${new Date(r.scannedAt).toLocaleString(lang)} ${m.in} ${(r.durationMs / 1000).toFixed(1)}s`;
    $("result").hidden = false;
  }

  $("form").onsubmit = (e) => { e.preventDefault(); run($("domain").value); };
  $("rescan").onclick = () => last && run(last.domain, true);
  $("share").onclick = async () => { try { await navigator.clipboard.writeText(location.href); $("share").textContent = M[lang].copied; setTimeout(applyLang, 1500); } catch {} };
  document.querySelectorAll(".examples a").forEach((a) => (a.onclick = (e) => { e.preventDefault(); run(a.textContent); }));

  applyLang();
  const d = new URLSearchParams(location.search).get("d");
  if (d) run(d);
})();
