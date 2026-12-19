// Ready-made client configuration for a newly issued agent credential.

export interface Snippet {
  id: string;
  label: string;
  hint: string;
  code: string;
}

export function snippets(url: string, token: string): Snippet[] {
  const authorization = `Bearer ${token}`;
  return [
    {
      id: "python",
      label: "Python",
      hint: "Official MCP SDK (pip install mcp). Keep the credential in an environment variable in real code.",
      code: `import asyncio

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

URL = ${JSON.stringify(url)}
HEADERS = {"Authorization": ${JSON.stringify(authorization)}}


async def main():
    http = httpx2.AsyncClient(headers=HEADERS)
    async with http, Client(streamable_http_client(URL, http_client=http)) as client:
        for tool in (await client.list_tools()).tools:
            print(tool.name)


asyncio.run(main())
`,
    },
    {
      id: "json",
      label: "JSON config",
      hint: "For MCP clients configured with an mcpServers file. Key names can vary between clients.",
      code: `${JSON.stringify(
        { mcpServers: { "security-gateway": { type: "http", url, headers: { Authorization: authorization } } } },
        null,
        2,
      )}\n`,
    },
    {
      id: "claude-code",
      label: "Claude Code",
      hint: "Run in a terminal.",
      code: `claude mcp add --transport http security-gateway ${url} \\\n  --header "Authorization: ${authorization}"\n`,
    },
  ];
}
