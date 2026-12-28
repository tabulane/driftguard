import { createHash } from "node:crypto";
import * as vscode from "vscode";
import { parseEnv } from "./env";
import { LicenseManager } from "./license";
import {
  compareEnv,
  diffAgainstBaseline,
  formatBaselineDiff,
  formatDrift,
  formatFindings,
  hashValue,
  makeBaseline,
  scanFiles,
  scanText,
  type Baseline,
} from "./scan";

const sha256 = (value: string): string =>
  createHash("sha256").update(value, "utf8").digest("hex");

export function activate(context: vscode.ExtensionContext): void {
  const license = new LicenseManager(
    {
      get: (key) => context.secrets.get(key),
      store: (key, value) => context.secrets.store(key, value),
      delete: (key) => context.secrets.delete(key),
    },
    () => vscode.workspace.getConfiguration("driftguard").get<string>("gumroadProductId", ""),
    fetch,
    () => vscode.workspace.getConfiguration("driftguard").get<string>("allAccessProductId", "")
  );

  const diagnostics = vscode.languages.createDiagnosticCollection("driftguard");
  context.subscriptions.push(diagnostics);

  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "driftguard.showLicenseStatus";
  context.subscriptions.push(statusBar);

  const refreshStatusBar = async (): Promise<void> => {
    statusBar.text = (await license.isPro()) ? "$(key) DriftGuard Pro" : "$(key) DriftGuard Free";
    statusBar.tooltip = "DriftGuard license status";
    statusBar.show();
  };
  void refreshStatusBar();
  void license.recheckStored().then(refreshStatusBar, refreshStatusBar);

  const promptUpgrade = async (reason: string): Promise<void> => {
    const purchase = await vscode.window.showWarningMessage(reason, "Buy Pro", "Enter License Key");
    if (purchase === "Buy Pro") {
      await vscode.commands.executeCommand("driftguard.openPurchasePage");
    } else if (purchase === "Enter License Key") {
      await vscode.commands.executeCommand("driftguard.activateLicense");
    }
  };

  const requirePro = async (feature: string): Promise<boolean> => {
    if (await license.isPro()) return true;
    await promptUpgrade(`${feature} is a Pro feature.`);
    return false;
  };

  const openPreview = async (content: string): Promise<void> => {
    const doc = await vscode.workspace.openTextDocument({ content, language: "plaintext" });
    await vscode.window.showTextDocument(doc, { preview: true });
  };

  const pickEnvFile = async (title: string): Promise<vscode.Uri | undefined> => {
    const picked = await vscode.window.showOpenDialog({
      canSelectFiles: true,
      canSelectFolders: false,
      canSelectMany: false,
      openLabel: title,
      filters: { "Env files": ["env", "env.*"] },
    });
    return picked?.[0];
  };

  const readUriText = async (uri: vscode.Uri): Promise<string> =>
    new TextDecoder().decode(await vscode.workspace.fs.readFile(uri));

  const relativeName = (uri: vscode.Uri): string =>
    vscode.workspace.asRelativePath(uri, false);

  const publishDiagnostics = (uri: vscode.Uri, doc: vscode.TextDocument) => {
    const findings = scanText(doc.getText());
    diagnostics.set(
      uri,
      findings.map((f) => {
        const lineIdx = f.line - 1;
        const range = new vscode.Range(lineIdx, f.column, lineIdx, doc.lineAt(lineIdx).text.length);
        const d = new vscode.Diagnostic(
          range,
          `${f.pattern} detected`,
          f.severity === "high" ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning
        );
        d.source = "DriftGuard";
        return d;
      })
    );
  };

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.uri.scheme === "file") publishDiagnostics(doc.uri, doc);
    }),
    vscode.commands.registerCommand("driftguard.scanCurrentFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showErrorMessage("Open a file first.");
        return;
      }
      publishDiagnostics(editor.document.uri, editor.document);
      const findings = scanFiles([
        { name: relativeName(editor.document.uri), text: editor.document.getText() },
      ]);
      await openPreview(formatFindings(findings));
      void vscode.window.showInformationMessage(
        findings.length === 0
          ? "No secrets detected in this file."
          : `${findings.length} potential secret(s) found (see Problems panel).`
      );
    }),
    vscode.commands.registerCommand("driftguard.scanWorkspace", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showErrorMessage("Open a workspace folder first.");
        return;
      }
      const uris = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "DriftGuard: scanning workspace...",
          cancellable: false,
        },
        async () => {
          return vscode.workspace.findFiles(
            "**/*.{ts,tsx,js,jsx,mjs,cjs,py,rb,go,java,json,yml,yaml,toml,env*}",
            "**/{node_modules,.git,dist,out,build,vendor,.venv}/**",
            500
          );
        }
      );
      const findings = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: `DriftGuard: scanning ${uris.length} file(s)...`,
          cancellable: false,
        },
        async () => {
          const all: ReturnType<typeof scanFiles> = [];
          for (const uri of uris) {
            try {
              const text = await readUriText(uri);
              if (text.includes("\u0000")) continue;
              all.push(...scanFiles([{ name: relativeName(uri), text }]));
            } catch {
              // Unreadable/binary files are skipped silently.
            }
          }
          return all;
        }
      );
      await openPreview(formatFindings(findings));
      void vscode.window.showInformationMessage(
        findings.length === 0
          ? `Scanned ${uris.length} file(s): no secrets detected.`
          : `${findings.length} potential secret(s) in ${uris.length} scanned file(s).`
      );
    }),
    vscode.commands.registerCommand("driftguard.compareEnvFiles", async () => {
      if (!(await requirePro("Comparing .env files"))) return;
      const uriA = await pickEnvFile("Select first .env file (A)");
      if (!uriA) return;
      const uriB = await pickEnvFile("Select second .env file (B)");
      if (!uriB) return;
      const [textA, textB] = await Promise.all([readUriText(uriA), readUriText(uriB)]);
      const drift = compareEnv(parseEnv(textA), parseEnv(textB));
      await openPreview(formatDrift(drift, relativeName(uriA), relativeName(uriB)));
    }),
    vscode.commands.registerCommand("driftguard.createBaseline", async () => {
      if (!(await requirePro("Baselines"))) return;
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showErrorMessage("Open a .env file first.");
        return;
      }
      const parsed = parseEnv(editor.document.getText());
      const baseline = makeBaseline(parsed, relativeName(editor.document.uri), sha256);
      await context.globalState.update("driftguard.baseline", baseline);
      // Also keep the FNV hashes usable for cross-checks in tests/tools.
      void hashValue;
      void vscode.window.showInformationMessage(
        `Baseline saved from ${baseline.sourceName} (${baseline.entries.length} key(s), values hashed).`
      );
    }),
    vscode.commands.registerCommand("driftguard.compareBaseline", async () => {
      if (!(await requirePro("Baselines"))) return;
      const baseline = context.globalState.get<Baseline>("driftguard.baseline");
      if (!baseline) {
        void vscode.window.showWarningMessage(
          "No baseline yet. Run \"DriftGuard: Create Baseline from .env\" first."
        );
        return;
      }
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showErrorMessage("Open a .env file to compare against the baseline.");
        return;
      }
      const parsed = parseEnv(editor.document.getText());
      const diff = diffAgainstBaseline(baseline, parsed, sha256);
      await openPreview(formatBaselineDiff(diff, baseline));
    }),
    vscode.commands.registerCommand("driftguard.openPurchasePage", async () => {
      const url = vscode.workspace.getConfiguration("driftguard").get<string>("purchaseUrl", "").trim();
      if (!url) {
        void vscode.window.showWarningMessage(
          "The purchase URL is not configured yet. Set driftguard.purchaseUrl (see LAUNCH_CHECKLIST.md)."
        );
        return;
      }
      await vscode.env.openExternal(vscode.Uri.parse(url));
    }),
    vscode.commands.registerCommand("driftguard.activateLicense", async () => {
      const key = await vscode.window.showInputBox({
        title: "DriftGuard Pro",
        prompt: "Paste the license key from your Gumroad receipt",
        password: true,
        ignoreFocusOut: true,
        validateInput: (value) => (value.trim() ? undefined : "License key is required."),
      });
      if (!key) return;
      const outcome = await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title: "Verifying license on Gumroad...", cancellable: false },
        () => license.verify(key, true)
      );
      if (outcome.ok) {
        void vscode.window.showInformationMessage("DriftGuard Pro is activated. Thank you!");
      } else {
        void vscode.window.showErrorMessage(`Activation failed: ${outcome.reason}`);
      }
      await refreshStatusBar();
    }),
    vscode.commands.registerCommand("driftguard.deactivateLicense", async () => {
      await license.deactivate();
      await refreshStatusBar();
      void vscode.window.showInformationMessage("License key removed from this installation.");
    }),
    vscode.commands.registerCommand("driftguard.showLicenseStatus", async () => {
      if (await license.isPro()) {
        const state = await license.getState();
        void vscode.window.showInformationMessage(
          `DriftGuard Pro is active.${state ? ` Verified at ${state.verifiedAt}.` : ""}`
        );
      } else {
        await promptUpgrade("DriftGuard is running in Free mode.");
      }
    })
  );
}

export function deactivate(): void {
  // Nothing to dispose manually; SecretStorage persists the license.
}
