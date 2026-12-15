import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
export default defineConfig({
  base: "./",
  plugins: [react()],
  build: { outDir: "../../dist/demo", emptyOutDir: true },
  server: { host: "127.0.0.1", port: 1421, strictPort: true },
});
