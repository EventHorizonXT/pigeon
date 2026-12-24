import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { installVisualViewportSync } from "./lib/viewport";
import "./styles.css";

installVisualViewportSync();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
