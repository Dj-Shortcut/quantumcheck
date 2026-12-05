// Cloudflare Worker: static files come from ./web (Workers Static Assets);
// everything else (/api/scan, /healthz) goes to the Go scanner container,
// because Workers themselves can't choose TLS key-exchange groups.
import { Container, getContainer } from "@cloudflare/containers";

export class Scanner extends Container {
  defaultPort = 8080;
  sleepAfter = "15m";
  enableInternet = true;
  envVars = { TRUST_PROXY: "1" };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/") && url.pathname !== "/healthz") {
      return new Response("Not found", { status: 404 });
    }
    return getContainer(env.SCANNER).fetch(request);
  },
};
