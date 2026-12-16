import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Porta fixa do Tauri (devUrl em src-tauri/tauri.conf.json).
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  test: {
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      include: ['src/lib/**', 'src/components/**'],
      thresholds: { statements: 75, branches: 41, functions: 63, lines: 74 },
    },
    
    globals: true,
    environment: "jsdom",
    setupFiles: ["./tests/setup.ts"],
    include: ["tests/**/*.test.{ts,tsx}", "src/**/*.test.{ts,tsx}"],
  },
});
