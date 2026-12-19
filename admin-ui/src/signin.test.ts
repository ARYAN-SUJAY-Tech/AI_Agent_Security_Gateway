import { describe, expect, it } from "vitest";

import { readLocalSession } from "./auth";
import { snippets } from "./snippets";

describe("built-in session storage", () => {
  const now = Date.parse("2026-12-19T10:00:00Z");
  it("accepts only an unexpired, well-formed session", () => {
    const stored = { token: "asg_admin_x", expires_at: "2026-12-19T11:00:00+00:00" };
    expect(readLocalSession(JSON.stringify(stored), now)).toEqual(stored);
    expect(readLocalSession(JSON.stringify({ ...stored, expires_at: "2026-12-19T09:00:00Z" }), now)).toBeNull();
    for (const bad of [null, "", "{", "{}", '{"token":1}', '{"token":"x","expires_at":"soon"}']) {
      expect(readLocalSession(bad, now)).toBeNull();
    }
  });
});

describe("connection snippets", () => {
  const url = "https://gw.example.com/mcp/";
  it("puts the address and credential in every snippet", () => {
    for (const snippet of snippets(url, "asg_live_abc")) {
      expect(snippet.code).toContain(url);
      expect(snippet.code).toContain("Bearer asg_live_abc");
    }
  });
  it("produces valid JSON", () => {
    const json = snippets(url, "t").find((snippet) => snippet.id === "json");
    const parsed = JSON.parse(json?.code ?? "") as { mcpServers: Record<string, { url: string }> };
    expect(parsed.mcpServers["security-gateway"]?.url).toBe(url);
  });
});
