import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import App from "./App";
import AlertWindow from "./components/AlertWindow";
import "./styles.css";

const alertView = getCurrentWindow().label === "alert";

createRoot(document.getElementById("root")!).render(
  <StrictMode>{alertView ? <AlertWindow /> : <App />}</StrictMode>,
);
