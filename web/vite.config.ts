import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

// Production CSP (03_Web_Vault.md section 8). Sent as a response header by the static host (see public/_headers) and
// repeated here as a meta tag. A meta tag cannot carry frame-ancestors, so that directive is header-only.
//
// - No inline script, no inline style, no eval (only 'wasm-unsafe-eval' so WebAssembly can compile).
// - No third-party origin. connect-src is this origin plus the sync worker origin, and nothing else.
export function productionCsp(syncOrigin: string, extraConnect = ""): string {
  return [
    "default-src 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    "form-action 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    ["connect-src 'self'", extraConnect, syncOrigin].filter((part) => part !== "").join(" "),
    "worker-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "manifest-src 'self'",
  ].join("; ");
}

/** Dev only: the same policy plus the Vite HMR socket. Nothing else is loosened. */
function developmentCsp(syncOrigin: string): string {
  return productionCsp(syncOrigin, "ws://127.0.0.1:5191");
}

function cspPlugin(syncOrigin: string): Plugin {
  return {
    name: "rightpass-csp",
    transformIndexHtml: {
      order: "pre",
      handler(html, ctx) {
        const policy = ctx.server ? developmentCsp(syncOrigin) : productionCsp(syncOrigin);
        const tag = `<meta http-equiv="Content-Security-Policy" content="${policy}" />`;
        return html.replace("<head>", `<head>\n    ${tag}`);
      },
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  // The sync worker origin, for example https://api.example.com. Empty means no network access at all.
  const syncOrigin = (env.VITE_SYNC_ORIGIN ?? "").trim();
  if (syncOrigin !== "" && !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(syncOrigin)) {
    throw new Error("VITE_SYNC_ORIGIN must be a bare https origin, for example https://api.example.com");
  }
  return {
    plugins: [react(), cspPlugin(syncOrigin)],
    resolve: {
      alias: {
        // The wasm-bindgen package built from the Rust vault core. See README "Producing the wasm package".
        "rp-wasm": fileURLToPath(new URL("./pkg/rp_wasm.js", import.meta.url)),
        // Desktop wording, a plain object with no imports. Shared so web and desktop say the same thing.
        "@desktop/copy": fileURLToPath(new URL("../src/copy.ts", import.meta.url)),
      },
    },
    server: {
      // The desktop copy file sits one level up.
      fs: { allow: [fileURLToPath(new URL("..", import.meta.url))] },
    },
    worker: { format: "es" },
    build: {
      target: "es2022",
      sourcemap: false,
      // Nothing inlined into the HTML or JS as data: assets stay separate, hashed files.
      assetsInlineLimit: 0,
      cssCodeSplit: false,
      modulePreload: { polyfill: false },
    },
  };
});
