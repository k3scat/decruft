import { createRoot } from "react-dom/client";
import App from "./App";
import { I18nProvider, storedLanguage, systemLanguage } from "./i18n";
import { applyTheme, storedTheme } from "./Settings";
import "./styles.css";

// Before the first render, so that neither the colours nor the fonts change once it shows.
applyTheme(storedTheme());
document.documentElement.lang = storedLanguage() ?? systemLanguage();

createRoot(document.getElementById("root")!).render(
  <I18nProvider>
    <App />
  </I18nProvider>,
);
