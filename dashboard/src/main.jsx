import "./theme.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import { LangProvider } from "./i18n.jsx";
import "./styles.css";
import { AppearanceProvider } from "@appearance";

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <LangProvider>
      <AppearanceProvider>
        <App />
      </AppearanceProvider>
    </LangProvider>
  </StrictMode>
);
