import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "FILE_SECURITY_");
  return {
    base: "/file-security/",
    plugins: [react()],
    server: { proxy: { "/file-api/inspect": {
      target: "http://127.0.0.1:8001",
      rewrite: () => "/v1/files/inspect",
      headers: { Authorization: `Bearer ${env.FILE_SECURITY_API_KEY ?? ""}` },
    } } },
  };
});
