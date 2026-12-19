// Administrator sign-in. Two modes, chosen by the server (ADMIN_LOGIN):
// - "oidc": Authorization Code + PKCE against the customer's identity provider
//   (public client, no client secret);
// - "local": built-in email and password accounts (ADR 0013).
// Tokens live in sessionStorage for this tab only; the strict CSP blocks
// injected scripts.

import { User, UserManager, WebStorageStateStore } from "oidc-client-ts";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export interface LocalConfig {
  configured: true;
  mode: "local";
}

export interface OidcConfig {
  configured: true;
  mode: "oidc";
  authority: string;
  client_id: string;
  scope: string;
  token: "access_token" | "id_token";
  extra_query_params: Record<string, string>;
  redirect_path: string;
}

export type UiConfig = LocalConfig | OidcConfig;

interface AuthState {
  mode: UiConfig["mode"];
  signedIn: boolean;
  /** Built-in sign-in only: store the session the server just opened. */
  openLocalSession: (session: LocalSession) => void;
  signIn: (returnTo?: string) => Promise<void>;
  signOut: () => Promise<void>;
  getToken: () => Promise<string>;
  completeSignIn: () => Promise<string>;
}

export interface LocalSession {
  token: string;
  expires_at: string;
}

const LOCAL_SESSION_KEY = "asg.session";

export function readLocalSession(raw: string | null, now: number): LocalSession | null {
  try {
    const stored = JSON.parse(raw ?? "null") as Partial<LocalSession> | null;
    if (typeof stored?.token !== "string" || typeof stored.expires_at !== "string") return null;
    return Date.parse(stored.expires_at) > now ? { token: stored.token, expires_at: stored.expires_at } : null;
  } catch {
    return null;
  }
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
  return config.mode === "local" ? (
    <LocalAuthProvider>{children}</LocalAuthProvider>
  ) : (
    <OidcAuthProvider config={config}>{children}</OidcAuthProvider>
  );
}

function LocalAuthProvider({ children }: { children: ReactNode }) {
  const load = () => readLocalSession(window.sessionStorage.getItem(LOCAL_SESSION_KEY), Date.now());
  const [signedIn, setSignedIn] = useState(() => load() !== null);

  const clear = useCallback(() => {
    window.sessionStorage.clear();
    setSignedIn(false);
  }, []);

  const value = useMemo<AuthState>(
    () => ({
      mode: "local",
      signedIn,
      openLocalSession: (session) => {
        window.sessionStorage.setItem(LOCAL_SESSION_KEY, JSON.stringify(session));
        setSignedIn(true);
      },
      signIn: async () => clear(),
      signOut: async () => {
        const session = load();
        clear();
        if (session) {
          // End the session on the server too; signing out locally never fails.
          await fetch("/api/v1/auth/local/logout", {
            method: "POST",
            headers: { Authorization: `Bearer ${session.token}` },
            credentials: "omit",
          }).catch(() => undefined);
        }
      },
      getToken: async () => {
        const session = load();
        if (!session) {
          clear(); // shows the sign-in form
          throw new Error("Signing in");
        }
        return session.token;
      },
      completeSignIn: async () => "/admin/",
    }),
    [signedIn, clear],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function OidcAuthProvider({ config, children }: { config: OidcConfig; children: ReactNode }) {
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

  const value = useMemo<AuthState>(
    () => ({
      mode: "oidc",
      signedIn: user !== null,
      openLocalSession: () => undefined,
      signIn,
      signOut,
      getToken,
      completeSignIn,
    }),
    [user, signIn, signOut, getToken, completeSignIn],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
