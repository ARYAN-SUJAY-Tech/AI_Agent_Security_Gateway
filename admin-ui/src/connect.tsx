import { useState } from "react";

import { snippets } from "./snippets";

export function ConnectGuide({ url, token }: { url: string; token: string }) {
  const options = snippets(url, token);
  const [selected, setSelected] = useState("python");
  const snippet = options.find((option) => option.id === selected) ?? options[0];
  if (!snippet) return null;
  return (
    <div className="connect">
      <h3>Connect your agent</h3>
      <div className="row">
        {options.map((option) => (
          <button
            key={option.id}
            type="button"
            aria-pressed={option.id === snippet.id}
            onClick={() => setSelected(option.id)}
          >
            {option.label}
          </button>
        ))}
      </div>
      <p className="muted">{snippet.hint}</p>
      <pre data-testid="snippet">{snippet.code}</pre>
      <button type="button" onClick={() => void navigator.clipboard.writeText(snippet.code)}>
        Copy code
      </button>
    </div>
  );
}
