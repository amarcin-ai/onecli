import { createHash, randomBytes } from "crypto";
import type { AppDefinition } from "./types";

/**
 * Remote MCP server: OAuth per the MCP authorization spec, for any server URL.
 *
 * Nothing is configured up front. At authorize time the server is discovered
 * (RFC 9728 protected-resource metadata, then RFC 8414 / OIDC authorization
 * server metadata) and a client is obtained: OneCLI's Client ID Metadata
 * Document when the server supports it, else dynamic client registration
 * (RFC 7591), else a client the user pre-registered. The flow uses PKCE S256
 * and the RFC 8707 `resource` parameter. The token endpoint, client and server
 * host/path are stored with the connection; the gateway refreshes and injects
 * from them.
 */

interface ProtectedResourceMetadata {
  resource?: string;
  authorization_servers?: string[];
  scopes_supported?: string[];
}

interface AuthServerMetadata {
  authorization_endpoint?: string;
  token_endpoint?: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  code_challenge_methods_supported?: string[];
  client_id_metadata_document_supported?: boolean;
}

interface TokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  scope?: string;
  error?: string;
  error_description?: string;
}

const TIMEOUT_MS = 10_000;

/** Parse and validate a user-supplied server URL: https only, no credentials. */
export const parseServerUrl = (raw: string | undefined): URL => {
  let url: URL;
  try {
    url = new URL((raw ?? "").trim());
  } catch {
    throw new Error("Enter the MCP server URL, e.g. https://example.com/mcp");
  }
  if (url.protocol !== "https:") {
    throw new Error("The MCP server URL must use https");
  }
  if (url.username || url.password) {
    throw new Error("The MCP server URL must not contain credentials");
  }
  url.hash = "";
  return url;
};

const getJson = async <T>(url: string): Promise<T | null> => {
  const res = await fetch(url, {
    headers: { Accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  }).catch(() => null);
  if (!res?.ok) return null;
  return (await res.json().catch(() => null)) as T | null;
};

/** Well-known URL with the resource/issuer path appended (RFC 9728 §3, RFC 8414 §3). */
const wellKnown = (base: URL, suffix: string): string => {
  const path = base.pathname === "/" ? "" : base.pathname.replace(/\/$/, "");
  return `${base.origin}/.well-known/${suffix}${path}`;
};

/** The `resource_metadata` URL from a 401's WWW-Authenticate challenge. */
export const resourceMetadataHint = (header: string | null): string | null =>
  header?.match(/resource_metadata="([^"]+)"/i)?.[1] ?? null;

const discoverResource = async (
  server: URL,
): Promise<ProtectedResourceMetadata | null> => {
  // An unauthenticated request answers 401 with a pointer to the metadata.
  const probe = await fetch(server, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  }).catch(() => null);
  const candidates = [
    resourceMetadataHint(probe?.headers.get("www-authenticate") ?? null),
    wellKnown(server, "oauth-protected-resource"),
    `${server.origin}/.well-known/oauth-protected-resource`,
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    const url = parseServerUrl(candidate);
    if (url.origin !== server.origin) continue;
    const metadata = await getJson<ProtectedResourceMetadata>(url.toString());
    // RFC 9728 §3.3: the metadata must describe this resource.
    const described = metadata?.resource?.replace(/\/$/, "");
    if (described && !server.toString().startsWith(described)) continue;
    if (metadata?.authorization_servers?.length) return metadata;
  }
  return null;
};

const discoverAuthServer = async (issuer: URL): Promise<AuthServerMetadata> => {
  const path = issuer.pathname.replace(/\/$/, "");
  const candidates = [
    wellKnown(issuer, "oauth-authorization-server"),
    wellKnown(issuer, "openid-configuration"),
    `${issuer.origin}${path}/.well-known/openid-configuration`,
  ];
  for (const candidate of candidates) {
    const metadata = await getJson<AuthServerMetadata>(candidate);
    if (metadata?.authorization_endpoint && metadata.token_endpoint) {
      // Some servers (Home Assistant) publish endpoints relative to the issuer.
      const resolve = (endpoint?: string) =>
        endpoint ? new URL(endpoint, issuer).toString() : undefined;
      return {
        ...metadata,
        authorization_endpoint: resolve(metadata.authorization_endpoint),
        token_endpoint: resolve(metadata.token_endpoint),
        registration_endpoint: resolve(metadata.registration_endpoint),
      };
    }
  }
  throw new Error(`No OAuth authorization server metadata at ${issuer.origin}`);
};

const registerClient = async (
  registrationEndpoint: string,
  redirectUri: string,
): Promise<{ clientId: string; clientSecret?: string }> => {
  const res = await fetch(parseServerUrl(registrationEndpoint), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(clientMetadata(undefined, redirectUri)),
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const body = (await res.json().catch(() => ({}))) as {
    client_id?: string;
    client_secret?: string;
    error_description?: string;
  };
  if (!res.ok || !body.client_id) {
    throw new Error(
      `Client registration failed: ${body.error_description ?? res.status}`,
    );
  }
  return { clientId: body.client_id, clientSecret: body.client_secret };
};

/** OneCLI's client metadata (RFC 7591 fields), as registered or as a CIMD. */
export const clientMetadata = (
  clientId: string | undefined,
  redirectUri: string,
): Record<string, unknown> => ({
  ...(clientId ? { client_id: clientId } : {}),
  client_name: "OneCLI",
  client_uri: "https://onecli.sh",
  redirect_uris: [redirectUri],
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  token_endpoint_auth_method: "none",
});

const pkceChallenge = (verifier: string): string =>
  createHash("sha256").update(verifier).digest("base64url");

export const mcp: AppDefinition = {
  id: "mcp",
  name: "Remote MCP server",
  icon: "/icons/mcp.svg",
  darkIcon: "/icons/mcp-light.svg",
  description:
    "Any remote MCP server that supports OAuth. Enter its URL to connect.",
  labelHint: 'e.g. "outline", "work wiki"',
  connectionMethod: {
    type: "oauth",
    connectInput: {
      name: "url",
      label: "MCP server URL",
      placeholder: "https://example.com/mcp",
    },
    prepareAuthorize: async ({ input, redirectUri, clientMetadataUrl }) => {
      const server = parseServerUrl(input.url);
      const resource = await discoverResource(server);
      // Servers predating RFC 9728 are their own authorization server.
      const issuer = parseServerUrl(
        resource?.authorization_servers?.[0] ?? server.origin,
      );
      const as = await discoverAuthServer(issuer);

      let clientId = input.client_id?.trim();
      let clientSecret = input.client_secret?.trim() || undefined;
      if (!clientId && as.client_id_metadata_document_supported) {
        clientId = clientMetadataUrl;
      } else if (!clientId && as.registration_endpoint) {
        ({ clientId, clientSecret } = await registerClient(
          as.registration_endpoint,
          redirectUri,
        ));
      }
      if (!clientId) {
        throw new Error(
          "This server does not support automatic client registration. Enter a client ID registered with it.",
        );
      }

      const scopes = resource?.scopes_supported ?? as.scopes_supported ?? [];
      return {
        server_url: server.toString(),
        resource: resource?.resource ?? server.toString(),
        authorization_endpoint: parseServerUrl(
          as.authorization_endpoint,
        ).toString(),
        token_endpoint: parseServerUrl(as.token_endpoint).toString(),
        client_id: clientId,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
        scope: scopes.join(" "),
        code_verifier: randomBytes(32).toString("base64url"),
      };
    },
    buildAuthUrl: ({ flow = {}, redirectUri, state }) => {
      const url = new URL(flow.authorization_endpoint!);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", flow.client_id!);
      url.searchParams.set("redirect_uri", redirectUri);
      url.searchParams.set("state", state);
      url.searchParams.set(
        "code_challenge",
        pkceChallenge(flow.code_verifier!),
      );
      url.searchParams.set("code_challenge_method", "S256");
      url.searchParams.set("resource", flow.resource!);
      if (flow.scope) url.searchParams.set("scope", flow.scope);
      return url.toString();
    },
    exchangeCode: async ({ flow = {}, callbackParams, redirectUri }) => {
      if (!flow.token_endpoint || !flow.code_verifier) {
        throw new Error("The connect session expired. Please try again.");
      }
      const res = await fetch(flow.token_endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: callbackParams.code ?? "",
          redirect_uri: redirectUri,
          client_id: flow.client_id!,
          code_verifier: flow.code_verifier,
          resource: flow.resource!,
          ...(flow.client_secret ? { client_secret: flow.client_secret } : {}),
        }),
        redirect: "error",
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      const token = (await res.json().catch(() => ({}))) as TokenResponse;
      if (!res.ok || !token.access_token) {
        throw new Error(
          token.error_description ??
            `Token exchange failed: ${token.error ?? res.status}`,
        );
      }

      const server = new URL(flow.server_url!);
      const credentials: Record<string, unknown> = {
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        token_type: token.token_type,
        expires_at: token.expires_in
          ? Math.floor(Date.now() / 1000) + token.expires_in
          : undefined,
        token_endpoint: flow.token_endpoint,
        client_id: flow.client_id,
        client_secret: flow.client_secret,
        resource: flow.resource,
        // The gateway injects only on this host and path.
        host: server.host,
        path: server.pathname,
      };
      return {
        credentials,
        scopes: (token.scope ?? flow.scope ?? "").split(" ").filter(Boolean),
        metadata: {
          name: `${server.host}${server.pathname.replace(/\/$/, "")}`,
          host: server.host,
          // Named after `connectInput`, so re-authenticating finds it.
          url: server.toString(),
        },
      };
    },
  },
  available: true,
};
