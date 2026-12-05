# QuantumCheck

**NL:** Is je website klaar voor quantumcomputers? QuantumCheck test of een domein post-quantum TLS-sleuteluitwisseling ondersteunt (zoals X25519MLKEM768).

**EN:** Is your website quantum-ready? QuantumCheck checks whether a domain supports post-quantum TLS key exchange (such as X25519MLKEM768). [English summary below.](#english)

**Live:** https://quantumcheck.shortcut-computerguy.workers.dev

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white) ![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20Containers-F38020?logo=cloudflare&logoColor=white)  ![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)

## Wat wordt getest (echte TLS-handshakes op poort 443)
- TLS 1.3-ondersteuning
- Per groep, met alleen die groep aangeboden: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256
- Wat de server kiest als een moderne browser-achtige client PQ + klassiek aanbiedt (incl. HelloRetryRequest)
- Certificaat: uitgever, sleuteltype, handtekening, geldigheid

Oordeel: `ready` (PQ wordt standaard gekozen), `partial` (PQ wordt ondersteund maar niet standaard gekozen), `not_ready`.

## Projectstructuur
    main.go, scanner.go   Go-scanner en HTTP-server
    web/                  frontend (HTML, CSS, JS)
    src/worker.js         Cloudflare Worker die /api/* naar de container stuurt
    wrangler.jsonc        Cloudflare-configuratie
    Dockerfile            container voor de scanner

## Lokaal draaien
    go run .            # Go 1.26+, open http://localhost:8080

## API
    GET /api/scan?domain=example.com[&fresh=1]

## Beveiliging
- Alleen poort 443, alleen publieke IP's (geen interne adressen / SSRF)
- Rate limit 12 scans/minuut per IP, max 20 gelijktijdige scans, resultaten 10 min gecachet

## Deployen op Cloudflare (Workers + Containers)
Workers kunnen zelf geen TLS-groepen kiezen, dus de Go-scanner draait als Cloudflare Container;
de frontend komt uit Workers Static Assets (`web/`) en `/api/*` gaat naar de container.

Nodig: Cloudflare Workers Paid-abonnement (5 USD/maand, Containers zit erin), Docker Desktop lokaal.

Automatisch: Cloudflare Workers Builds is aan deze repo gekoppeld, dus elke push naar `main` wordt vanzelf gebouwd en gedeployd.

Handmatig:

    npm install
    npx wrangler login
    npx wrangler deploy

Eigen domein (moet als zone in hetzelfde Cloudflare-account staan): zet in `wrangler.jsonc`
`"routes": [{ "pattern": "jouwdomein.nl", "custom_domain": true }]` en deploy opnieuw.

## Elders deployen
Dezelfde Dockerfile draait ook op Fly.io (`fly.toml`), Render, Railway of een VPS.

## English

QuantumCheck performs real TLS handshakes on port 443 to see whether a server supports post-quantum hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), which group it prefers when a browser-like client offers both PQ and classic groups, and which certificate it serves. The result is `ready`, `partial` or `not_ready`.

- Run locally: `go run .` (Go 1.26+), then open http://localhost:8080
- API: `GET /api/scan?domain=example.com`
- Deploy: every push to `main` is built and deployed by Cloudflare Workers Builds (Worker + Cloudflare Container). The Dockerfile also runs on Fly.io, Render, Railway or any VPS.
- Safety: port 443 only, public IPs only (SSRF protection), rate limited and cached.

## Licentie / License

GNU Affero General Public License v3.0 (AGPL-3.0), zie [LICENSE](LICENSE).

**NL:** Je mag de code gebruiken, aanpassen en delen. Draai je een aangepaste versie als website of dienst, dan moet je de broncode van die versie ook beschikbaar maken voor de gebruikers.

**EN:** You may use, modify and share this code. If you run a modified version as a website or service, you must make its source code available to its users.
