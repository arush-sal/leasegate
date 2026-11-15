import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { defineConfig } from "vitest/config";

// The two build modes are packaging variants only: same source, same base,
// same assets. Only the output directory differs (spec 11.1).
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  build: {
    outDir: mode === "standalone" ? "dist-standalone" : "dist-embedded",
    emptyOutDir: true,
  },
  // Dev only: same-origin /api/v1 and the /auth login flow are proxied to a local backend.
  server: { proxy: { "/api": "http://localhost:8080", "/auth": "http://localhost:8080" } },
  test: { environment: "jsdom", setupFiles: ["./src/setup-tests.ts"] },
}));
