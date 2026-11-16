import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { configDefaults, defineConfig } from "vitest/config";

// The two build modes are packaging variants only: same source, same base,
// same assets. Only the output directory differs (spec 11.1).
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  build: {
    outDir: mode === "standalone" ? "dist-standalone" : "dist-embedded",
    emptyOutDir: true,
    // Never inline assets as data: URIs: CSP font-src falls back to default-src 'self', which refuses data: fonts.
    assetsInlineLimit: 0,
  },
  // Dev only (scripts/dev.sh): one origin for the UI, /api and /auth. The backend's PUBLIC_URL is this origin, so the
  // Dex redirect, the login cookie and the CSRF origin check all agree. 127.0.0.1 avoids localhost resolving to ::1;
  // changeOrigin stays false because CSRF protection compares Origin with the forwarded Host.
  server: {
    port: Number(process.env.LG_DEV_WEB_PORT ?? 5173),
    strictPort: true,
    proxy: Object.fromEntries(
      ["/api", "/auth"].map((p) => [
        p,
        { target: `http://127.0.0.1:${process.env.LG_DEV_APP_PORT ?? 8080}`, changeOrigin: false },
      ]),
    ),
  },
  test: { exclude: [...configDefaults.exclude, "e2e/**"], environment: "jsdom", setupFiles: ["./src/setup-tests.ts"] },
}));
