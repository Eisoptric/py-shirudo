import { existsSync } from "node:fs";
import { defineConfig } from "vite";
import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes into the operator package, which serves the files.
// `npm run dev` proxies the API to a running operator.
const local = (name) => fileURLToPath(new URL(name, import.meta.url));
const personal = "./private/ai-dashboard/";
const art = personal + "public/art/";
const ready =
  [
    "login.webp",
    "watch.webp",
    "guard.webp",
    "archive.webp",
    "chess.webp",
    "icons.webp",
    "rest.webp",
    "fleur.svg",
  ].every((file) => existsSync(local(art + file))) &&
  ["scenes.js", "illustrated.css"].every((file) => existsSync(local(personal + "src/appearance/" + file)));

export default defineConfig(({ mode }) => {
  if (mode === "personal" && !ready) throw new Error("Missing private/ai-dashboard artwork or theme source");
  const illustrated = ready && mode !== "classic";
  return {
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        "@": local("./src"),
        "@appearance": local(illustrated ? "./src/appearance/Personal.jsx" : "./src/appearance/Classic.jsx"),
        "@personal": local(personal + "src/appearance"),
        "/art": local(art.slice(0, -1)),
      },
    },
    build: {
      assetsInlineLimit: 0,
      outDir: "../op/src/depend_shirudo_op/interface/static",
      emptyOutDir: true,
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (id.includes("/node_modules/")) {
              return /\/node_modules\/(react|react-dom|scheduler)\//.test(id) ? "react" : "ui";
            }
          },
        },
      },
    },
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      proxy: {
        "/api": {
          target: "http://127.0.0.1:8782",
          changeOrigin: true,
          configure(proxy) {
            proxy.on("proxyReq", (out, req) => {
              if (req.headers.origin === "http://127.0.0.1:5173") {
                out.setHeader("Origin", "http://127.0.0.1:8782");
              }
            });
          },
        },
      },
    },
  };
});
