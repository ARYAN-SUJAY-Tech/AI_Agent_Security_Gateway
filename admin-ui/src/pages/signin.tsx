// Built-in sign-in (ADMIN_LOGIN=local). A temporary password opens no session:
// the server asks for a new password first.

import { useState, type FormEvent } from "react";

import { ApiError, createClient } from "../api";
import { Logo } from "../brand";
import { useAuth, type LocalSession } from "../auth";

const client = createClient(async () => "");

function explain(error: unknown): string {
  if (!(error instanceof ApiError)) return "The gateway could not be reached.";
  switch (error.code) {
    case "INVALID_LOGIN":
      return "Wrong email or password, or too many attempts. After several failures, wait up to 15 minutes.";
    case "LOGIN_BUSY":
      return "The gateway is busy. Try again in a few seconds.";
    default:
      return error.message;
  }
}

export function LocalSignIn() {
  const { openLocalSession } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [next, setNext] = useState<{ password: string; repeat: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (next && next.password !== next.repeat) {
      setError("The two new passwords differ.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const opened = next
        ? await client.request<LocalSession>("POST", "/api/v1/auth/local/password", {
            body: { email, current_password: password, new_password: next.password },
          })
        : await client.request<LocalSession>("POST", "/api/v1/auth/local/login", { body: { email, password } });
      openLocalSession(opened.data);
    } catch (failure) {
      setBusy(false);
      if (failure instanceof ApiError && failure.code === "PASSWORD_CHANGE_REQUIRED") {
        setNext({ password: "", repeat: "" });
      } else {
        setError(explain(failure));
      }
    }
  }

  return (
    <main className="centered">
      <h1 className="sign-in-title">
        <Logo />
      </h1>
      <p>Sign in to the security gateway for your AI agents.</p>
      <form onSubmit={submit} className="stack">
        {next ? (
          <>
            <p>Choose your own password to finish signing in. Use at least 12 characters.</p>
            <label>
              New password
              <input
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={128}
                value={next.password}
                onChange={(e) => setNext({ ...next, password: e.target.value })}
              />
            </label>
            <label>
              Repeat new password
              <input
                type="password"
                autoComplete="new-password"
                required
                value={next.repeat}
                onChange={(e) => setNext({ ...next, repeat: e.target.value })}
              />
            </label>
          </>
        ) : (
          <>
            <label>
              Email
              <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
          </>
        )}
        <button type="submit" className="primary" disabled={busy}>
          {next ? "Save and sign in" : "Sign in"}
        </button>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
      </form>
    </main>
  );
}
