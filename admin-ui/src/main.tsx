import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { AuthProvider, loadConfig } from "./auth";
import "./styles.css";

const root = createRoot(document.getElementById("root") as HTMLElement);

loadConfig()
  .then((config) => {
    if (!config.configured) {
      root.render(
        <main className="centered">
          <h1>Admin console not configured</h1>
          <p>
            Set <code>ADMIN_LOGIN=local</code> for built-in accounts, or <code>ADMIN_OIDC_ISSUER</code>, <code>ADMIN_OIDC_AUDIENCE</code>, <code>ADMIN_OIDC_JWKS_URL</code> and{" "}
            <code>ADMIN_UI_CLIENT_ID</code> on the gateway (see docs/admin-ui.md).
          </p>
        </main>,
      );
      return;
    }
    root.render(
      <StrictMode>
        <AuthProvider config={config}>
          <App />
        </AuthProvider>
      </StrictMode>,
    );
  })
  .catch(() => {
    root.render(
      <main className="centered">
        <h1>Gateway unreachable</h1>
        <p>Could not load the console configuration.</p>
      </main>,
    );
  });
