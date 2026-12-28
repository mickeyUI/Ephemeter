import { Component, type ErrorInfo, type ReactNode } from "react";
import { api, errText, isDesktop } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import { Btn } from "./ui";

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
  componentStack: string;
  copied: boolean;
  copyError: string | null;
}

/** Redact generic `Users/<name>` segments on the client in case backend logs are unavailable. */
function redactPaths(input: string): string {
  return input.replace(/([/\\]users[/\\])(?!public\b|default\b)[^/\\"' \t\r\n:)]+/gi, "$1<USER>");
}

/**
 * React error boundary that catches unexpected UI crashes and offers a safe
 * recovery screen with a one-click Copy crash log button.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, componentStack: "", copied: false, copyError: null };

  /** Store the thrown render error so the fallback UI is displayed. */
  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  /** Capture the React component stack trace when a render crash occurs. */
  componentDidCatch(error: Error, info: ErrorInfo) {
    this.setState({ error, componentStack: info.componentStack ?? "" });
  }

  /** Assemble the UI crash report (combined with redacted backend logs when available) and copy it. */
  private handleCopy = async () => {
    const { error, componentStack } = this.state;
    const header = [
      "== UI crash ==",
      `Time: ${new Date().toISOString()}`,
      `Error: ${error?.name ?? "Error"}: ${error?.message ?? "Unknown error"}`,
      error?.stack ? `Stack:\n${error.stack}` : "",
      componentStack ? `Component stack:${componentStack}` : "",
    ]
      .filter(Boolean)
      .join("\n");

    let backendLog = "";
    if (isDesktop()) {
      try {
        backendLog = await api.getCrashLog(150);
      } catch (e) {
        backendLog = `(could not load backend logs: ${errText(e)})`;
      }
    }
    const full = redactPaths(backendLog ? `${header}\n\n${backendLog}` : header);
    try {
      await copyToClipboard(full);
      this.setState({ copied: true, copyError: null });
    } catch (e) {
      this.setState({ copyError: errText(e) });
    }
  };

  render() {
    if (!this.state.error) {
      return this.props.children;
    }
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-8 text-zinc-200">
        <div className="w-full max-w-2xl rounded-xl border border-red-800/70 bg-zinc-900 p-6 shadow-2xl">
          <h1 className="text-lg font-semibold text-zinc-100">Something went wrong in the interface</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Your network rules are still safely managed by the background service. Copy the crash log below so you can share it for debugging, then reload.
          </p>
          <pre className="mt-4 max-h-48 overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-red-300">
            {this.state.error.message}
            {this.state.componentStack ? `\n${this.state.componentStack}` : ""}
          </pre>
          {this.state.copyError && <div className="mt-2 text-xs text-red-300">{this.state.copyError}</div>}
          <div className="mt-4 flex flex-wrap gap-2">
            <Btn variant="primary" onClick={this.handleCopy}>
              {this.state.copied ? "Copied!" : "Copy crash log"}
            </Btn>
            <Btn onClick={() => window.location.reload()}>Reload app</Btn>
          </div>
        </div>
      </div>
    );
  }
}
