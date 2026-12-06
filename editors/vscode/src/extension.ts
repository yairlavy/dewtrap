import * as os from 'node:os';
import * as vscode from 'vscode';
import { canSuppress, cleanReason, suppression } from './comments';
import { clean, docsUrl, isRuleId, level, parseReport, Severity } from './findings';
import { resolveExecutable, run } from './process';

const TIMEOUT_MS = 120_000;
const MAX_OUTPUT = 64 * 1024 * 1024;
const DEBOUNCE_MS = 500;
const LEVEL = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
};

let diagnostics: vscode.DiagnosticCollection;
let output: vscode.OutputChannel;
const timers = new Map<string, NodeJS.Timeout>();
const running = new Map<string, AbortController>();
const shown = new Map<string, vscode.Uri[]>();
let lastError = '';

export function activate(ctx: vscode.ExtensionContext): void {
  diagnostics = vscode.languages.createDiagnosticCollection('dewtrap');
  output = vscode.window.createOutputChannel('dewtrap');
  ctx.subscriptions.push(
    diagnostics,
    output,
    vscode.commands.registerCommand('dewtrap.scanWorkspace', scanAll),
    vscode.commands.registerCommand('dewtrap.explainRule', explain),
    vscode.commands.registerCommand('dewtrap.suppress', suppress),
    vscode.languages.registerCodeActionsProvider(
      { scheme: 'file' },
      { provideCodeActions },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
    ),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
      if (folder && config().get<boolean>('scanOnSave', true)) {
        schedule(folder);
      }
    }),
    vscode.workspace.onDidChangeConfiguration((e) => e.affectsConfiguration('dewtrap') && scanAll()),
    vscode.workspace.onDidGrantWorkspaceTrust(scanAll),
    vscode.workspace.onDidChangeWorkspaceFolders((e) => {
      e.removed.forEach(forget);
      e.added.forEach(schedule);
    }),
    { dispose: () => running.forEach((c) => c.abort()) },
  );
  scanAll();
}

export function deactivate(): void {
  timers.forEach(clearTimeout);
  running.forEach((c) => c.abort());
}

const config = () => vscode.workspace.getConfiguration('dewtrap');

/** The configured binary. In an untrusted workspace a workspace value is never used. */
function binary(): string | undefined {
  let name: string | undefined;
  if (vscode.workspace.isTrusted) {
    name = config().get<string>('path');
  } else {
    // VS Code already drops workspace values of restrictedConfigurations; this does not rely on it.
    const i = config().inspect<string>('path');
    name = i?.globalValue ?? i?.defaultValue;
  }
  return resolveExecutable(name || 'dewtrap');
}

function scanAll(): void {
  vscode.workspace.workspaceFolders?.filter((f) => f.uri.scheme === 'file').forEach(schedule);
}

function schedule(folder: vscode.WorkspaceFolder): void {
  const key = folder.uri.toString();
  clearTimeout(timers.get(key));
  timers.set(
    key,
    setTimeout(() => {
      timers.delete(key);
      void scan(folder);
    }, DEBOUNCE_MS),
  );
}

function forget(folder: vscode.WorkspaceFolder): void {
  const key = folder.uri.toString();
  running.get(key)?.abort();
  shown.get(key)?.forEach((u) => diagnostics.delete(u));
  shown.delete(key);
}

function problem(msg: string): void {
  output.appendLine(msg);
  if (msg !== lastError) {
    lastError = msg;
    void vscode.window.showWarningMessage(msg);
  }
}

async function scan(folder: vscode.WorkspaceFolder): Promise<void> {
  const bin = binary();
  if (!bin) {
    problem('dewtrap: cannot find the dewtrap executable; install it or set "dewtrap.path" to its absolute path');
    return;
  }
  const key = folder.uri.toString();
  running.get(key)?.abort();
  const ctl = new AbortController();
  running.set(key, ctl);
  try {
    const r = await run(bin, ['scan', '--format', 'json', '.'], {
      cwd: folder.uri.fsPath,
      timeoutMs: TIMEOUT_MS,
      maxBytes: MAX_OUTPUT,
      signal: ctl.signal,
    });
    // Exit 1 only means findings at or above fail_on.
    if (r.code !== 0 && r.code !== 1) {
      throw new Error(clean(r.stderr.trim()) || `exit code ${r.code}`);
    }
    const report = parseReport(r.stdout, config().get<Severity>('minimumSeverity', 'P3'));
    const byFile = new Map<string, { uri: vscode.Uri; list: vscode.Diagnostic[] }>();
    for (const f of report.findings) {
      const uri = vscode.Uri.joinPath(folder.uri, ...f.segments);
      const entry = byFile.get(uri.toString()) ?? { uri, list: [] };
      byFile.set(uri.toString(), entry);
      const d = new vscode.Diagnostic(
        new vscode.Range(f.line, f.character, f.line, Number.MAX_SAFE_INTEGER),
        f.message,
        LEVEL[level(f.severity)],
      );
      d.source = 'dewtrap';
      d.code = { value: f.ruleId, target: vscode.Uri.parse(docsUrl(f.ruleId)) };
      entry.list.push(d);
    }
    shown.get(key)?.forEach((u) => diagnostics.delete(u));
    byFile.forEach(({ uri, list }) => diagnostics.set(uri, list));
    shown.set(key, [...byFile.values()].map((e) => e.uri));
    report.warnings.forEach((w) => output.appendLine(`${folder.name}: ${w}`));
    lastError = '';
  } catch (e) {
    if (!ctl.signal.aborted) {
      problem(`dewtrap: cannot scan ${folder.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  } finally {
    if (running.get(key) === ctl) {
      running.delete(key);
    }
  }
}

function ruleOf(d: vscode.Diagnostic): string | undefined {
  const v = typeof d.code === 'object' ? d.code.value : d.code;
  return d.source === 'dewtrap' && isRuleId(v) ? v : undefined;
}

function provideCodeActions(
  doc: vscode.TextDocument,
  _range: vscode.Range,
  ctx: vscode.CodeActionContext,
): vscode.CodeAction[] {
  if (!canSuppress(doc.languageId)) {
    return [];
  }
  return ctx.diagnostics.flatMap((d) => {
    const id = ruleOf(d);
    if (!id) {
      return [];
    }
    const a = new vscode.CodeAction(`Suppress ${id} with a reason`, vscode.CodeActionKind.QuickFix);
    a.diagnostics = [d];
    a.command = { command: 'dewtrap.suppress', title: a.title, arguments: [doc.uri, d.range.start.line, id] };
    return [a];
  });
}

async function suppress(uri: vscode.Uri, line: number, id: string): Promise<void> {
  const reason = await vscode.window.showInputBox({
    title: `Suppress ${id}`,
    prompt: 'Why is this finding safe to ignore here?',
    validateInput: (v) => (cleanReason(v) ? undefined : 'A reason is required'),
  });
  if (!reason) {
    return;
  }
  const doc = await vscode.workspace.openTextDocument(uri);
  const ins = suppression(doc.lineAt(line).text, doc.languageId, id, reason);
  if (ins) {
    const edit = new vscode.WorkspaceEdit();
    edit.insert(uri, new vscode.Position(line, ins.offset), ins.text);
    await vscode.workspace.applyEdit(edit);
  }
}

async function explain(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  const here = editor
    ? vscode.languages
        .getDiagnostics(editor.document.uri)
        .filter((d) => d.range.start.line === editor.selection.active.line)
        .map(ruleOf)
        .find(Boolean)
    : undefined;
  const input = await vscode.window.showInputBox({
    title: 'dewtrap: Explain rule',
    prompt: 'Rule ID',
    value: here,
    validateInput: (v) => (isRuleId(v.trim().toUpperCase()) ? undefined : 'A rule ID looks like INJ-005'),
  });
  if (!input) {
    return;
  }
  const id = input.trim().toUpperCase();
  const bin = binary();
  if (!bin) {
    problem('dewtrap: cannot find the dewtrap executable; install it or set "dewtrap.path" to its absolute path');
    return;
  }
  try {
    const r = await run(bin, ['explain', '--', id], { cwd: os.tmpdir(), timeoutMs: 10_000, maxBytes: 1024 * 1024 });
    output.clear();
    output.appendLine(r.code === 0 ? r.stdout : r.stderr);
    output.appendLine(`Docs: ${docsUrl(id)}`);
    output.show(true);
  } catch (e) {
    problem(`dewtrap: cannot explain ${id}: ${e instanceof Error ? e.message : String(e)}`);
  }
}
