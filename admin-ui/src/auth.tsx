// Administrator sign-in: OIDC Authorization Code + PKCE against the
// customer's identity provider (public client, no client secret). Tokens live
// in sessionStorage for this tab only; the strict CSP blocks injected scripts.

import { User, UserManager, WebStorageStateStore } from "oidc-client-ts";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export interface UiConfig {
  configured: boolean;
  authority: string;
  client_id: string;
  scope: string;
  token: "access_token" | "id_token";
  extra_query_params: Record<string, string>;
  redirect_path: string;
}

interface AuthState {
  config: UiConfig;
  user: User | null;
  signIn: (returnTo?: string) => Promise<void>;
  signOut: () => Promise<void>;
  getToken: () => Promise<string>;
  completeSignIn: () => Promise<string>;
}

const AuthContext = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthProvider");
  return value;
}

export async function loadConfig(): Promise<UiConfig | { configured: false; code: string; hint?: string }> {
  const response = await fetch("/admin/config.json", { cache: "no-store", credentials: "omit" });
  return (await response.json()) as UiConfig | { configured: false; code: string; hint?: string };
}

export function AuthProvider({ config, children }: { config: UiConfig; children: ReactNode }) {
  const manager = useMemo(
    () =>
      new UserManager({
        authority: config.authority,
        client_id: config.client_id,
        redirect_uri: `${window.location.origin}${config.redirect_path}`,
        post_logout_redirect_uri: `${window.location.origin}/admin/`,
        response_type: "code",
        scope: config.scope,
        extraQueryParams: config.extra_query_params,
        userStore: new WebStorageStateStore({ store: window.sessionStorage }),
        stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
        automaticSilentRenew: false,
        loadUserInfo: false,
      }),
    [config],
  );
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    void manager.getUser().then((stored) => setUser(stored && !stored.expired ? stored : null));
  }, [manager]);

  const signIn = useCallback(
    async (returnTo?: string) => {
      await manager.signinRedirect({ state: { returnTo: returnTo ?? window.location.pathname } });
    },
    [manager],
  );

  const signOut = useCallback(async () => {
    await manager.removeUser();
    setUser(null);
    window.sessionStorage.clear();
  }, [manager]);

  const getToken = useCallback(async () => {
    const current = await manager.getUser();
    const token = current && !current.expired ? (config.token === "id_token" ? current.id_token : current.access_token) : null;
    if (!token) {
      await signIn();
      throw new Error("Signing in");
    }
    return token;
  }, [manager, config.token, signIn]);

  const completeSignIn = useCallback(async () => {
    const signedIn = await manager.signinRedirectCallback();
    setUser(signedIn);
    const state = signedIn.state as { returnTo?: string } | undefined;
    const target = state?.returnTo ?? "/admin/";
    // Only same-app paths: never redirect off-site after sign-in.
    return target.startsWith("/admin") ? target : "/admin/";
  }, [manager]);

  const value = useMemo(
    () => ({ config, user, signIn, signOut, getToken, completeSignIn }),
    [config, user, signIn, signOut, getToken, completeSignIn],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
