import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// `npm run dev` serves the interface with hot reload against a running
// `NexNetwork.exe --web 127.0.0.1:8787` (or NEX_BACKEND): API calls are
// proxied there, and the page gets that run's API token.
const backend = process.env.NEX_BACKEND ?? "http://127.0.0.1:8787";

function backendToken(): Plugin {
  return {
    name: "nex-backend-token",
    apply: "serve",
    async transformIndexHtml(html) {
      try {
        const page = await (await fetch(backend + "/")).text();
        const script = /<script>window\.__NEX_WEB__=[^<]*<\/script>/.exec(page);
        if (script) return html.replace("</head>", script[0] + "\n</head>");
      } catch {
        // The backend is not running: the page shows its own error.
      }
      return html;
    },
  };
}

// go:embed needs a tracked file in dist on a fresh clone, so the build puts
// the placeholder back after emptying the folder.
function keepPlaceholder(): Plugin {
  return {
    name: "nex-keep-placeholder",
    apply: "build",
    closeBundle() {
      writeFileSync(fileURLToPath(new URL("dist/.gitkeep", import.meta.url)), "");
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss(), backendToken(), keepPlaceholder()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
  },
  server: {
    proxy: { "/api": { target: backend, changeOrigin: true } },
  },
});
