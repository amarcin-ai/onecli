import { afterEach, describe, expect, it, vi } from "vitest";
import { mcp, parseServerUrl, resourceMetadataHint } from "./mcp";

const method = mcp.connectionMethod;
if (method.type !== "oauth" || !method.prepareAuthorize) {
  throw new Error("mcp must be a per-connection OAuth app");
}
const { prepareAuthorize, buildAuthUrl, exchangeCode } = method;

const REDIRECT = "https://onecli.test/v1/apps/mcp/callback";
const CIMD = "https://onecli.test/v1/apps/mcp/client-metadata.json";

const json = (body: unknown, init?: ResponseInit) =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
    ...init,
  });

/** A fake MCP server at https://wiki.test/mcp, its own authorization server. */
const mockServer = (as: Record<string, unknown>) => {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = input.toString();
      calls.push({ url, init });
      if (url === "https://wiki.test/mcp") {
        return new Response(null, {
          status: 401,
          headers: {
            "WWW-Authenticate":
              'Bearer resource_metadata="https://wiki.test/.well-known/oauth-protected-resource/mcp"',
          },
        });
      }
      if (
        url === "https://wiki.test/.well-known/oauth-protected-resource/mcp"
      ) {
        return json({
          resource: "https://wiki.test/mcp",
          authorization_servers: ["https://wiki.test"],
          scopes_supported: ["read", "write"],
        });
      }
      if (url === "https://wiki.test/.well-known/oauth-authorization-server") {
        return json({
          authorization_endpoint: "https://wiki.test/oauth/authorize",
          token_endpoint: "https://wiki.test/oauth/token",
          ...as,
        });
      }
      if (url === "https://wiki.test/oauth/register") {
        return json({ client_id: "dcr-client" }, { status: 201 });
      }
      if (url === "https://wiki.test/oauth/token") {
        return json({
          access_token: "at",
          refresh_token: "rt",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "read write",
        });
      }
      return new Response(null, { status: 404 });
    }),
  );
  return calls;
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("parseServerUrl", () => {
  it("accepts https and drops the fragment", () => {
    expect(parseServerUrl(" https://wiki.test/mcp#x ").toString()).toBe(
      "https://wiki.test/mcp",
    );
  });

  it.each(["http://wiki.test/mcp", "https://u:p@wiki.test/mcp", "", "nope"])(
    "rejects %s",
    (raw) => {
      expect(() => parseServerUrl(raw)).toThrow();
    },
  );
});

describe("resourceMetadataHint", () => {
  it("extracts the resource_metadata URL", () => {
    expect(
      resourceMetadataHint(
        'Bearer error="invalid_token", resource_metadata="https://a.test/.well-known/oauth-protected-resource"',
      ),
    ).toBe("https://a.test/.well-known/oauth-protected-resource");
    expect(resourceMetadataHint('Bearer realm="x"')).toBeNull();
    expect(resourceMetadataHint(null)).toBeNull();
  });
});

describe("prepareAuthorize", () => {
  it("uses the client ID metadata document when the server supports it", async () => {
    const calls = mockServer({
      client_id_metadata_document_supported: true,
      registration_endpoint: "https://wiki.test/oauth/register",
    });
    const flow = await prepareAuthorize({
      input: { url: "https://wiki.test/mcp" },
      redirectUri: REDIRECT,
      clientMetadataUrl: CIMD,
    });
    expect(flow).toMatchObject({
      server_url: "https://wiki.test/mcp",
      resource: "https://wiki.test/mcp",
      client_id: CIMD,
      token_endpoint: "https://wiki.test/oauth/token",
      scope: "read write",
    });
    expect(calls.some((c) => c.url.endsWith("/oauth/register"))).toBe(false);
  });

  it("falls back to dynamic client registration", async () => {
    mockServer({ registration_endpoint: "https://wiki.test/oauth/register" });
    const flow = await prepareAuthorize({
      input: { url: "https://wiki.test/mcp" },
      redirectUri: REDIRECT,
      clientMetadataUrl: CIMD,
    });
    expect(flow.client_id).toBe("dcr-client");
  });

  it("prefers a pre-registered client", async () => {
    mockServer({ client_id_metadata_document_supported: true });
    const flow = await prepareAuthorize({
      input: { url: "https://wiki.test/mcp", client_id: "mine" },
      redirectUri: REDIRECT,
      clientMetadataUrl: CIMD,
    });
    expect(flow.client_id).toBe("mine");
  });

  it("resolves endpoints given relative to the issuer", async () => {
    mockServer({
      client_id_metadata_document_supported: true,
      authorization_endpoint: "/auth/authorize",
      token_endpoint: "/auth/token",
    });
    const flow = await prepareAuthorize({
      input: { url: "https://wiki.test/mcp" },
      redirectUri: REDIRECT,
      clientMetadataUrl: CIMD,
    });
    expect(flow).toMatchObject({
      authorization_endpoint: "https://wiki.test/auth/authorize",
      token_endpoint: "https://wiki.test/auth/token",
    });
  });

  it("fails when no client can be obtained", async () => {
    mockServer({});
    await expect(
      prepareAuthorize({
        input: { url: "https://wiki.test/mcp" },
        redirectUri: REDIRECT,
        clientMetadataUrl: CIMD,
      }),
    ).rejects.toThrow(/client ID/);
  });
});

describe("authorize and exchange", () => {
  it("sends PKCE and resource, and scopes the token to the server", async () => {
    mockServer({ client_id_metadata_document_supported: true });
    const flow = await prepareAuthorize({
      input: { url: "https://wiki.test/mcp" },
      redirectUri: REDIRECT,
      clientMetadataUrl: CIMD,
    });

    const auth = new URL(
      buildAuthUrl({
        appCredentials: {},
        redirectUri: REDIRECT,
        scopes: [],
        state: "s",
        flow,
      }),
    );
    expect(auth.origin + auth.pathname).toBe(
      "https://wiki.test/oauth/authorize",
    );
    expect(auth.searchParams.get("code_challenge_method")).toBe("S256");
    expect(auth.searchParams.get("code_challenge")).toHaveLength(43);
    expect(auth.searchParams.get("resource")).toBe("https://wiki.test/mcp");
    expect(auth.searchParams.get("client_id")).toBe(CIMD);

    const result = await exchangeCode({
      appCredentials: {},
      callbackParams: { code: "c" },
      redirectUri: REDIRECT,
      flow,
    });
    expect(result.credentials).toMatchObject({
      access_token: "at",
      refresh_token: "rt",
      token_endpoint: "https://wiki.test/oauth/token",
      client_id: CIMD,
      host: "wiki.test",
      path: "/mcp",
    });
    expect(result.metadata).toMatchObject({ host: "wiki.test" });
  });

  it("rejects an expired connect session", async () => {
    await expect(
      exchangeCode({
        appCredentials: {},
        callbackParams: { code: "c" },
        redirectUri: REDIRECT,
      }),
    ).rejects.toThrow(/expired/);
  });
});
