import { useState } from "react";

export function Logo() {
  return (
    <span className="brand">
      <svg viewBox="0 0 32 32" aria-hidden="true">
        <path fill="currentColor" d="M16 1h5v10h-5zM16 21h5v10h-5zM2 5h10v4H2zM2 23h10v4H2z" />
        <path className="pass" d="M2 14h28v4H2z" />
      </svg>
      ZEVYX
    </span>
  );
}

export function ThemeButton() {
  const root = document.documentElement;
  const [dark, setDark] = useState(() =>
    root.dataset.theme ? root.dataset.theme === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches,
  );
  function toggle() {
    const next = dark ? "light" : "dark";
    root.dataset.theme = next;
    setDark(!dark);
    try {
      localStorage.setItem("theme", next);
    } catch {
      // Storage is blocked: the choice lasts until reload.
    }
  }
  return (
    <button type="button" className="theme" aria-label={dark ? "Use light theme" : "Use dark theme"} onClick={toggle}>
      <svg viewBox="0 0 18 18" width="16" height="16" aria-hidden="true">
        <circle cx="9" cy="9" r="8" fill="none" stroke="currentColor" strokeWidth="2" />
        <path fill="currentColor" d="M9 1a8 8 0 0 1 0 16z" />
      </svg>
    </button>
  );
}
