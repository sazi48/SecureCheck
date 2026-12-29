import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import "./index.css";
import App from "./App.tsx";
import "./desktop.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter basename={import.meta.env.MODE === "portfolio" ? window.location.pathname.replace(/index\.html$/, "") : "/"}>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
