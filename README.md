# QuantumCheck

Scanner die test of een domein post-quantum TLS-sleuteluitwisseling ondersteunt.

## Wat wordt getest (echte TLS-handshakes op poort 443)
- TLS 1.3-ondersteuning
- Per groep, met alleen die groep aangeboden: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256
- Wat de server kiest als een moderne browser-achtige client PQ + klassiek aanbiedt (incl. HelloRetryRequest)
- Certificaat: uitgever, sleuteltype, handtekening, geldigheid

Oordeel: `ready` (PQ wordt standaard gekozen), `partial` (PQ wordt ondersteund maar niet standaard gekozen), `not_ready`.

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

    npm install
    npx wrangler login
    npx wrangler deploy

Eigen domein (moet als zone in hetzelfde Cloudflare-account staan): zet in `wrangler.jsonc`
`"routes": [{ "pattern": "jouwdomein.nl", "custom_domain": true }]` en deploy opnieuw.

## Elders deployen
Dezelfde Dockerfile draait ook op Fly.io (`fly.toml`), Render, Railway of een VPS.
