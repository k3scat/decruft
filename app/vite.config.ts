import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// The entry script applies the theme and language from Settings: nothing paints before it has run, so neither
// flashes. Vite drops the attribute from index.html, so it is added to the built page.
const renderBlocking: Plugin = {
  name: "render-blocking",
  apply: "build",
  transformIndexHtml: (html) => html.replace('<script type="module"', '<script type="module" blocking="render"'),
};

export default defineConfig({
  plugins: [react(), renderBlocking],
  clearScreen: false,
  server: { port: 5173, strictPort: true },
});
