import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

// Served by Credence at /console (and through Portico on the same origin). `npm run dev -- --config web/vite.config.ts`
// proxies the API to a running dev stack.
export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  base: "/console/",
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true },
  server: { proxy: { "/v1": "http://127.0.0.1:8400", "/_portico": "http://127.0.0.1:8400" } },
});
