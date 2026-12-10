"use client";

import type { ReactNode } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { z } from "zod";
import { Button } from "@onecli/ui/components/button";
import { Input } from "@onecli/ui/components/input";
import { Label } from "@onecli/ui/components/label";
import { IS_CLOUD } from "@/lib/env";
import { API_ORIGIN, getAuthToken, getProjectId } from "@/lib/api-fetch";
import { ConnectLayout } from "./connect-layout";
import { ConnectSuccess } from "./connect-success";
import { CredentialsFlow } from "./credentials-flow";

type FlowState = "ready" | "redirecting" | "success" | "error";

const connectInputSchema = z.url({
  protocol: /^https$/,
  error: "Enter an https URL",
});

interface ConnectFlowProps {
  app: {
    id: string;
    name: string;
    icon: string;
    darkIcon?: string;
    connectionType: string;
    labelHint?: string;
    fields?: {
      name: string;
      label: string;
      description?: string;
      placeholder: string;
      secret?: boolean;
      optional?: boolean;
      group?: string;
      helpUrl?: string;
      helpLabel?: string;
    }[];
    fileImport?: {
      label: string;
      accept: string;
      keyMap: Record<string, string>;
    };
    apiKeyFields?: {
      name: string;
      label: string;
      description?: string;
      placeholder: string;
      secret?: boolean;
      optional?: boolean;
      group?: string;
      helpUrl?: string;
      helpLabel?: string;
    }[];
    /** A value the OAuth flow needs from the user first (e.g. a server URL). */
    connectInput?: { name: string; label: string; placeholder: string };
  };
  /** Prefill for `app.connectInput`. */
  connectInputValue?: string;
  hasDefaults: boolean;
  status?: "success" | "error";
  errorMessage?: string;
  connectionId?: string;
  /** The freshly-CREATED connection (the OAuth callback's `connected` param) —
   * handed to the parent window on success so it can offer agent access.
   * Distinct from `connectionId`, which means "re-authenticate this existing
   * connection". */
  connectedId?: string;
  agentName?: string;
  preContent?: ReactNode;
  hiddenFields?: Record<string, string>;
  projectId?: string;
  orgId?: string;
}

export const ConnectFlow = ({
  app,
  connectInputValue,
  hasDefaults,
  status,
  errorMessage,
  connectionId,
  connectedId,
  agentName,
  preContent,
  hiddenFields,
  projectId: explicitProjectId,
  orgId,
}: ConnectFlowProps) => {
  const [state, setState] = useState<FlowState>(
    status === "success" ? "success" : status === "error" ? "error" : "ready",
  );
  const [error, setError] = useState(errorMessage ?? "");
  const [countdown, setCountdown] = useState(3);
  const redirectedRef = useRef(false);
  const [mode, setMode] = useState<"oauth" | "apikey">("oauth");
  // The credentials flow reports the connection it created client-side (the
  // OAuth path delivers the same via the `connected` redirect param).
  const [createdConnectionId, setCreatedConnectionId] = useState<
    string | undefined
  >(undefined);
  const hasApiKeyAlternate = !!app.apiKeyFields?.length;
  // Re-authenticating reuses the input the connection was created with.
  const connectInput = connectionId ? undefined : app.connectInput;
  const [inputValue, setInputValue] = useState(connectInputValue ?? "");
  const [inputError, setInputError] = useState("");

  const doRedirect = useCallback(async () => {
    if (redirectedRef.current) return;
    const params = new URLSearchParams();
    if (connectInput) {
      const parsed = connectInputSchema.safeParse(inputValue.trim());
      if (!parsed.success) {
        setInputError(parsed.error.issues[0]?.message ?? "Invalid value");
        return;
      }
      params.set(connectInput.name, parsed.data);
    }
    redirectedRef.current = true;
    setState("redirecting");
    if (connectionId) params.set("connectionId", connectionId);
    if (agentName) params.set("agent_name", agentName);

    const token = await getAuthToken();
    if (token) params.set("_token", token);
    const projectId = explicitProjectId || getProjectId();
    if (projectId) params.set("_project", projectId);
    if (orgId) params.set("_org", orgId);

    const qs = params.toString();
    const authorizeUrl = `${API_ORIGIN}/v1/apps/${app.id}/authorize${qs ? `?${qs}` : ""}`;
    window.location.href = authorizeUrl;
  }, [
    app.id,
    connectionId,
    agentName,
    explicitProjectId,
    orgId,
    connectInput,
    inputValue,
  ]);

  // Countdown timer for auto-redirect
  useEffect(() => {
    if (state !== "ready" || !hasDefaults) return;
    if (app.connectionType !== "oauth") return;
    // When an API-key alternate is offered, let the user choose instead of
    // auto-redirecting to OAuth.
    if (hasApiKeyAlternate) return;
    // The user confirms an input (an agent may have suggested it).
    if (connectInput) return;

    setCountdown(3);
    const interval = setInterval(() => {
      setCountdown((prev) => {
        if (prev <= 1) {
          clearInterval(interval);
          doRedirect();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);

    return () => clearInterval(interval);
  }, [
    state,
    hasDefaults,
    app.connectionType,
    hasApiKeyAlternate,
    connectInput,
    doRedirect,
  ]);

  if (state === "success") {
    return (
      <ConnectLayout
        appName={app.name}
        appIcon={app.icon}
        appDarkIcon={app.darkIcon}
        variant="success"
      >
        <ConnectSuccess
          appName={app.name}
          appIcon={app.icon}
          provider={app.id}
          agentName={agentName}
          connectedId={connectedId ?? createdConnectionId}
        />
      </ConnectLayout>
    );
  }

  // API key alternate for an OAuth-primary app (e.g. Attio) when the user
  // chose "Use an API key instead".
  if (mode === "apikey" && app.apiKeyFields?.length && state !== "error") {
    return (
      <CredentialsFlow
        app={{ ...app, connectionType: "api_key" }}
        fields={app.apiKeyFields}
        method="api_key"
        connectionId={connectionId}
        preContent={preContent}
        hiddenFields={hiddenFields}
        projectId={explicitProjectId}
        orgId={orgId}
        onBack={() => setMode("oauth")}
        onSuccess={(connection) => {
          setCreatedConnectionId(connection?.id);
          setState("success");
        }}
        onError={(msg) => {
          setError(msg);
          setState("error");
        }}
      />
    );
  }

  // Credentials flow — render form instead of OAuth redirect
  if (
    (app.connectionType === "api_key" ||
      app.connectionType === "credentials_import") &&
    app.fields &&
    state !== "error"
  ) {
    return (
      <CredentialsFlow
        app={app}
        fields={app.fields}
        fileImport={app.fileImport}
        connectionId={connectionId}
        preContent={preContent}
        hiddenFields={hiddenFields}
        projectId={explicitProjectId}
        orgId={orgId}
        onSuccess={(connection) => {
          setCreatedConnectionId(connection?.id);
          setState("success");
        }}
        onError={(msg) => {
          setError(msg);
          setState("error");
        }}
      />
    );
  }

  if (state === "error") {
    return (
      <ConnectLayout
        appName={app.name}
        appIcon={app.icon}
        appDarkIcon={app.darkIcon}
        variant="error"
      >
        <div className="flex flex-col items-center gap-5 py-4">
          <div className="text-center">
            <p className="text-sm font-medium">Connection failed</p>
            <p className="mt-1.5 max-w-70 text-xs leading-relaxed text-muted-foreground">
              {error || "An unexpected error occurred. Please try again."}
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setError("");
              setState("ready");
            }}
          >
            Try again
          </Button>
        </div>
      </ConnectLayout>
    );
  }

  if (!hasDefaults) {
    return (
      <ConnectLayout
        appName={app.name}
        appIcon={app.icon}
        appDarkIcon={app.darkIcon}
      >
        <div className="flex flex-col items-center gap-5 py-4">
          <div className="text-center">
            <p className="text-sm font-medium">Configuration required</p>
            <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
              {app.name} needs OAuth credentials before connecting.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              try {
                window.opener?.postMessage(
                  {
                    type: "app-configure",
                    provider: app.id,
                  },
                  window.location.origin,
                );
              } catch {
                // Cross-origin or no opener
              }
              window.close();
            }}
          >
            Configure credentials
          </Button>
          {hasApiKeyAlternate && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setMode("apikey")}
            >
              Use an API key instead
            </Button>
          )}
          {!IS_CLOUD && (
            <>
              <div className="flex items-center gap-3 pt-1">
                <div className="bg-border h-px flex-1" />
                <span className="text-muted-foreground/60 text-[10px] uppercase tracking-widest">
                  or
                </span>
                <div className="bg-border h-px flex-1" />
              </div>
              <p className="text-muted-foreground text-xs">
                Skip setup with{" "}
                <a
                  href="https://app.onecli.sh"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-foreground underline decoration-foreground/20 underline-offset-2 transition-colors hover:decoration-foreground/60"
                >
                  OneCLI Cloud
                </a>
              </p>
            </>
          )}
        </div>
      </ConnectLayout>
    );
  }

  // Ready / redirecting state
  const isRedirecting = state === "redirecting";
  const showCountdown =
    state === "ready" && hasDefaults && !connectInput && countdown > 0;
  const totalSeconds = 3;
  const progress = showCountdown
    ? Math.round(((totalSeconds - countdown) / totalSeconds) * 100)
    : isRedirecting
      ? 100
      : null;

  return (
    <ConnectLayout
      appName={app.name}
      appIcon={app.icon}
      appDarkIcon={app.darkIcon}
      progress={progress}
    >
      <div className="flex flex-col items-center gap-6 py-4">
        <div className="text-center">
          <p className="text-sm text-muted-foreground">
            {isRedirecting
              ? `Redirecting to ${app.name}...`
              : `Taking you to ${app.name}`}
          </p>
          {isRedirecting ? null : (
            <p className="text-sm text-muted-foreground mt-0.5">
              {connectionId
                ? "Re-authenticate to refresh your credentials"
                : "Please authenticate to continue"}
            </p>
          )}
        </div>

        {isRedirecting ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" />
            <span>Opening {app.name}...</span>
          </div>
        ) : (
          <div className="w-full space-y-3">
            {connectInput && (
              <div className="space-y-1.5">
                <Label htmlFor={connectInput.name}>{connectInput.label}</Label>
                <Input
                  id={connectInput.name}
                  type="url"
                  placeholder={connectInput.placeholder}
                  value={inputValue}
                  onChange={(e) => {
                    setInputValue(e.target.value);
                    setInputError("");
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") doRedirect();
                  }}
                  aria-invalid={!!inputError}
                />
                {inputError && (
                  <p className="text-xs text-destructive">{inputError}</p>
                )}
              </div>
            )}
            <Button
              className="w-full"
              onClick={doRedirect}
              disabled={!!connectInput && !inputValue.trim()}
            >
              Connect to {app.name}
            </Button>
            {showCountdown && (
              <p className="text-center text-xs text-muted-foreground/60">
                Auto-connecting in {countdown}s
              </p>
            )}
            {hasApiKeyAlternate && (
              <button
                type="button"
                onClick={() => setMode("apikey")}
                className="w-full text-center text-xs text-muted-foreground underline decoration-muted-foreground/40 underline-offset-2 transition-colors hover:text-foreground hover:decoration-foreground/60"
              >
                Use an API key instead
              </button>
            )}
          </div>
        )}
      </div>
    </ConnectLayout>
  );
};
