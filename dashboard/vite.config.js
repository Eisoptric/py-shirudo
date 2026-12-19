import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes into the operator package, which serves the files.
// `npm run dev` proxies the API to a running operator.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "../op/src/pyshirudo_op/interface/static", emptyOutDir: true },
  server: {
    host: "127.0.0.1", port: 5173, strictPort: true,
    proxy: { "/api": {
      target: "http://127.0.0.1:8780", changeOrigin: true,
      configure(proxy) {
        proxy.on("proxyReq", (out, req) => {
          if (req.headers.origin === "http://127.0.0.1:5173") {
            out.setHeader("Origin", "http://127.0.0.1:8780");
          }
        });
      },
    } },
  },
});
