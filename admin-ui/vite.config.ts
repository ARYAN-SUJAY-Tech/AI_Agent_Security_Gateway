import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Served by the gateway at /admin (ADR 0012). No inline scripts or styles are
// emitted, so the strict Content-Security-Policy holds.
export default defineConfig({
  base: "/admin/",
  plugins: [react()],
  build: {
    outDir: "dist",
    // Keep light-dark() as written: the themes rely on it.
    cssTarget: ["chrome123", "firefox120", "safari17.5"],
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8100", "/admin/config.json": "http://127.0.0.1:8100" },
  },
});
