import "./polyfills";
import "./index.css";

// Dynamic import ensures Buffer polyfill executes before hoisted Solana/Anchor ESM modules.
Promise.all([import("react"), import("react-dom/client"), import("./App")]).then(
  ([{ StrictMode }, { createRoot }, { default: App }]) => {
    const rootEl = document.getElementById("root");
    if (!rootEl) return;
    createRoot(rootEl).render(
      <StrictMode>
        <App />
      </StrictMode>
    );
  }
);
