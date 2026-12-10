import { notFound } from "next/navigation";
import { getApp } from "@onecli/api/apps/registry";
import { checkAppConfigExists } from "@/lib/actions/app-config";
import { ConnectFlow } from "../_components/connect-flow";

interface Props {
  params: Promise<{ provider: string }>;
  searchParams: Promise<{
    status?: string;
    message?: string;
    connectionId?: string;
    /** The freshly-created connection (the callback's success redirect) —
     * distinct from `connectionId`, which means "re-authenticate". */
    connected?: string;
    agent_name?: string;
    projectId?: string;
    orgId?: string;
    /** Prefill for an app's `connectInput` (e.g. an MCP server URL). */
    url?: string;
  }>;
}

export default async function ConnectPage({ params, searchParams }: Props) {
  const { provider } = await params;
  const {
    status,
    message,
    connectionId,
    connected,
    agent_name,
    projectId,
    orgId,
    url,
  } = await searchParams;

  const app = getApp(provider);
  if (!app || !app.available) notFound();

  // Check if platform defaults are available (server-only env var check)
  let hasEnvDefaults = false;
  if (app.configurable) {
    const defaults = Object.values(app.configurable.envDefaults ?? {});
    hasEnvDefaults =
      defaults.length > 0 && defaults.every((envVar) => !!process.env[envVar]);
  }

  // Check if user has custom AppConfig (org-scoped when the popup carries an
  // orgId — the org connect flow resolves org-level credentials).
  let hasAppConfig = false;
  try {
    hasAppConfig = await checkAppConfigExists(provider, orgId);
  } catch {
    // Auth may not be resolved; treat as false
  }

  // Apps that discover their OAuth client at connect time need no config.
  const connectsWithoutConfig =
    app.connectionMethod.type === "oauth" &&
    !!app.connectionMethod.prepareAuthorize;
  const connectInput =
    app.connectionMethod.type === "oauth"
      ? app.connectionMethod.connectInput
      : undefined;

  // An app may offer an API-key alternate alongside its primary OAuth flow.
  const apiKeyMethod = app.additionalMethods?.find((m) => m.type === "api_key");
  const apiKeyFields =
    apiKeyMethod && apiKeyMethod.type === "api_key"
      ? apiKeyMethod.fields
      : undefined;

  return (
    <ConnectFlow
      app={{
        id: app.id,
        name: app.name,
        icon: app.icon,
        darkIcon: app.darkIcon,
        connectionType: app.connectionMethod.type,
        labelHint: app.labelHint,
        fields:
          app.connectionMethod.type === "api_key" ||
          app.connectionMethod.type === "credentials_import"
            ? app.connectionMethod.fields
            : undefined,
        fileImport:
          app.connectionMethod.type === "credentials_import"
            ? app.connectionMethod.fileImport
            : undefined,
        apiKeyFields,
        connectInput,
      }}
      connectInputValue={url}
      hasDefaults={hasEnvDefaults || hasAppConfig || connectsWithoutConfig}
      status={status === "success" || status === "error" ? status : undefined}
      errorMessage={message}
      connectionId={connectionId}
      connectedId={connected}
      agentName={agent_name}
      projectId={projectId}
      orgId={orgId}
    />
  );
}
