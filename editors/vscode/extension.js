"use strict";

const cp = require("child_process");
const vscode = require("vscode");

const LANGUAGE_ID = "h";

let outputChannel = null;
let diagCollection = null;
let client = null;

class StdioLspClient {
  constructor(command, output) {
    this.command = command;
    this.output = output;
    this.proc = null;
    this.nextId = 1;
    this.pending = new Map();
    this.buf = Buffer.alloc(0);
    this.started = false;
    this.disposed = false;
  }

  start() {
    if (this.proc || this.disposed) {
      return Promise.resolve(false);
    }
    return new Promise((resolve) => {
      let proc;
      try {
        proc = cp.spawn(this.command, [], { stdio: ["pipe", "pipe", "pipe"] });
      } catch (err) {
        this.output.appendLine(`Failed to start ${this.command}: ${err.message}`);
        resolve(false);
        return;
      }
      this.proc = proc;
      proc.stdout.on("data", (chunk) => this._onData(chunk));
      proc.stderr.on("data", (chunk) => {
        this.output.append(chunk.toString("utf8"));
      });
      proc.on("error", (err) => {
        this.output.appendLine(`hl-lsp error (${this.command}): ${err.message}`);
        this._rejectAll(err);
        if (!this.started) {
          resolve(false);
        }
      });
      proc.on("exit", (code, signal) => {
        this.output.appendLine(`hl-lsp exited (code=${code}, signal=${signal})`);
        this.proc = null;
        this.started = false;
        this._rejectAll(new Error("hl-lsp exited"));
      });

      const rootUri =
        vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders.length > 0
          ? vscode.workspace.workspaceFolders[0].uri.toString()
          : null;

      this.request("initialize", {
        processId: process.pid,
        rootUri,
        capabilities: {
          workspace: { applyEdit: true },
          textDocument: {
            publishDiagnostics: {},
            hover: { contentFormat: ["markdown", "plaintext"] },
            completion: { completionItem: { snippetSupport: false } },
            formatting: {},
            documentSymbol: {},
            definition: {},
            selectionRange: {},
            codeAction: {},
          },
        },
      })
        .then(() => {
          this.started = true;
          this.notify("initialized", {});
          for (const doc of vscode.workspace.textDocuments) {
            if (doc.languageId === LANGUAGE_ID) {
              this.didOpen(doc);
            }
          }
          resolve(true);
        })
        .catch((err) => {
          this.output.appendLine(`hl-lsp initialize failed: ${err.message}`);
          resolve(false);
        });
    });
  }

  _rejectAll(err) {
    for (const entry of this.pending.values()) {
      entry.reject(err);
    }
    this.pending.clear();
  }

  _send(obj) {
    if (!this.proc || !this.proc.stdin.writable) {
      return false;
    }
    const body = Buffer.from(JSON.stringify(obj), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    this.proc.stdin.write(Buffer.concat([header, body]));
    return true;
  }

  notify(method, params) {
    this._send({ jsonrpc: "2.0", method, params });
  }

  request(method, params) {
    if (!this.proc) {
      return Promise.reject(new Error("hl-lsp is not running"));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      if (!this._send({ jsonrpc: "2.0", id, method, params })) {
        this.pending.delete(id);
        reject(new Error("hl-lsp stdin unavailable"));
      }
    });
  }

  _onData(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      const sep = this.buf.indexOf("\r\n\r\n");
      if (sep < 0) {
        return;
      }
      const header = this.buf.slice(0, sep).toString("ascii");
      const match = /Content-Length:\s*(\d+)/i.exec(header);
      if (!match) {
        this.buf = this.buf.slice(sep + 4);
        continue;
      }
      const len = Number.parseInt(match[1], 10);
      const total = sep + 4 + len;
      if (this.buf.length < total) {
        return;
      }
      const bodyStr = this.buf.slice(sep + 4, total).toString("utf8");
      this.buf = this.buf.slice(total);
      let msg;
      try {
        msg = JSON.parse(bodyStr);
      } catch (err) {
        this.output.appendLine(`Invalid JSON-RPC message: ${err.message}`);
        continue;
      }
      this._handleMessage(msg);
    }
  }

  _handleMessage(msg) {
    if (msg.method && msg.id !== undefined) {
      if (msg.method === "workspace/applyEdit" && msg.params && msg.params.edit) {
        applyWorkspaceEdit(msg.params.edit).then(
          (applied) => this._send({ jsonrpc: "2.0", id: msg.id, result: { applied } }),
          () => this._send({ jsonrpc: "2.0", id: msg.id, result: { applied: false } })
        );
      } else {
        this._send({
          jsonrpc: "2.0",
          id: msg.id,
          error: { code: -32601, message: `Unsupported client method: ${msg.method}` },
        });
      }
      return;
    }

    if (msg.method === "textDocument/publishDiagnostics" && msg.params) {
      const uri = vscode.Uri.parse(msg.params.uri);
      const diags = (msg.params.diagnostics || []).map((d) => {
        const range = toVsRange(d.range);
        let severity = vscode.DiagnosticSeverity.Error;
        if (d.severity === 2) severity = vscode.DiagnosticSeverity.Warning;
        else if (d.severity === 3) severity = vscode.DiagnosticSeverity.Information;
        else if (d.severity === 4) severity = vscode.DiagnosticSeverity.Hint;
        const vd = new vscode.Diagnostic(range, d.message || "", severity);
        vd.source = d.source || "hl-lsp";
        return vd;
      });
      diagCollection.set(uri, diags);
      return;
    }

    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || "LSP error"));
      } else {
        entry.resolve(msg.result);
      }
    }
  }

  didOpen(doc) {
    if (!this.started) return;
    this.notify("textDocument/didOpen", {
      textDocument: {
        uri: doc.uri.toString(),
        languageId: doc.languageId,
        version: doc.version,
        text: doc.getText(),
      },
    });
  }

  didChange(doc) {
    if (!this.started) return;
    this.notify("textDocument/didChange", {
      textDocument: { uri: doc.uri.toString(), version: doc.version },
      contentChanges: [{ text: doc.getText() }],
    });
  }

  didClose(doc) {
    if (!this.started) return;
    this.notify("textDocument/didClose", {
      textDocument: { uri: doc.uri.toString() },
    });
    diagCollection.delete(doc.uri);
  }

  dispose() {
    this.disposed = true;
    const p = this.proc;
    this.proc = null;
    if (p) {
      try {
        this._send({ jsonrpc: "2.0", id: this.nextId++, method: "shutdown", params: null });
        this._send({ jsonrpc: "2.0", method: "exit", params: null });
      } catch (_) {}
      setTimeout(() => {
        try {
          p.kill();
        } catch (_) {}
      }, 250);
    }
    this._rejectAll(new Error("hl-lsp disposed"));
  }
}

function toVsRange(r) {
  if (!r || !r.start || !r.end) {
    return new vscode.Range(0, 0, 0, 0);
  }
  return new vscode.Range(r.start.line || 0, r.start.character || 0, r.end.line || 0, r.end.character || 0);
}

function toLspPosition(pos) {
  return { line: pos.line, character: pos.character };
}

function toLspRange(range) {
  return { start: toLspPosition(range.start), end: toLspPosition(range.end) };
}

function toCompletionKind(kind) {
  const map = {
    1: vscode.CompletionItemKind.Text,
    2: vscode.CompletionItemKind.Method,
    3: vscode.CompletionItemKind.Function,
    4: vscode.CompletionItemKind.Constructor,
    5: vscode.CompletionItemKind.Field,
    6: vscode.CompletionItemKind.Variable,
    7: vscode.CompletionItemKind.Class,
    8: vscode.CompletionItemKind.Interface,
    9: vscode.CompletionItemKind.Module,
    10: vscode.CompletionItemKind.Property,
    13: vscode.CompletionItemKind.Enum,
    14: vscode.CompletionItemKind.Keyword,
    20: vscode.CompletionItemKind.EnumMember,
    22: vscode.CompletionItemKind.Struct,
  };
  return map[kind] || vscode.CompletionItemKind.Text;
}

function toSymbolKind(kind) {
  const map = {
    5: vscode.SymbolKind.Class,
    6: vscode.SymbolKind.Method,
    7: vscode.SymbolKind.Property,
    8: vscode.SymbolKind.Field,
    10: vscode.SymbolKind.Enum,
    11: vscode.SymbolKind.Interface,
    12: vscode.SymbolKind.Function,
    13: vscode.SymbolKind.Variable,
    14: vscode.SymbolKind.Constant,
    22: vscode.SymbolKind.EnumMember,
    23: vscode.SymbolKind.Struct,
  };
  return map[kind] || vscode.SymbolKind.Function;
}

function toSelectionRange(sr) {
  if (!sr) return null;
  const parent = sr.parent ? toSelectionRange(sr.parent) : undefined;
  return new vscode.SelectionRange(toVsRange(sr.range), parent);
}

async function applyWorkspaceEdit(edit) {
  const we = new vscode.WorkspaceEdit();
  if (edit.changes) {
    for (const [uriStr, edits] of Object.entries(edit.changes)) {
      const uri = vscode.Uri.parse(uriStr);
      for (const e of edits) {
        we.replace(uri, toVsRange(e.range), e.newText || "");
      }
    }
  }
  return vscode.workspace.applyEdit(we);
}

function getConfig(key, fallback) {
  return vscode.workspace.getConfiguration("h").get(key, fallback);
}

async function restartClient() {
  if (client) {
    client.dispose();
    client = null;
  }
  diagCollection.clear();
  const cmd = getConfig("lsp.path", "hl-lsp");
  client = new StdioLspClient(cmd, outputChannel);
  const ok = await client.start();
  if (!ok) {
    outputChannel.appendLine(
      `Could not start '${cmd}'. Install hl-lsp via ./scripts/install.sh or set h.lsp.path in VS Code settings.`
    );
  }
}

async function showProjectionalView(modeArg) {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.languageId !== LANGUAGE_ID || !client || !client.started) {
    return;
  }
  const mode = modeArg || getConfig("proj.defaultView", "outline");
  const showIds = getConfig("proj.showNodeIds", false);
  try {
    const res = await client.request("h/projectionalView", {
      textDocument: { uri: editor.document.uri.toString() },
      mode,
      showIds,
    });
    const text = res && typeof res.text === "string" ? res.text : JSON.stringify(res, null, 2);
    const doc = await vscode.workspace.openTextDocument({
      content: text,
      language: mode === "json" ? "json" : "plaintext",
    });
    await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside, true);
  } catch (err) {
    vscode.window.showErrorMessage(`H Projectional View failed: ${err.message}`);
  }
}

async function runProjectionalEdit(op, nodeId, arg) {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.languageId !== LANGUAGE_ID || !client || !client.started) {
    return;
  }
  try {
    let effOp = op;
    let effNode = nodeId;
    let effArg = arg;
    if (!effOp) {
      effOp = await vscode.window.showInputBox({ prompt: "Projectional edit operation (e.g. wrap_if, unwrap, fill_hole)" });
      if (!effOp) return;
    }
    if (effNode === undefined || effNode === null) {
      const nidStr = await vscode.window.showInputBox({ prompt: "Target node ID", value: "0" });
      if (nidStr === undefined) return;
      effNode = Number.parseInt(nidStr, 10) || 0;
    }
    if (effArg === undefined) {
      effArg = (await vscode.window.showInputBox({ prompt: "Optional argument" })) || "";
    }
    const res = await client.request("h/projectionalEdit", {
      textDocument: { uri: editor.document.uri.toString() },
      op: effOp,
      nodeId: effNode,
      arg: effArg,
    });
    if (res && res.ok && res.edit) {
      await applyWorkspaceEdit(res.edit);
    } else if (res && res.error) {
      vscode.window.showErrorMessage(`H Projectional Edit failed: ${res.error}`);
    }
  } catch (err) {
    vscode.window.showErrorMessage(`H Projectional Edit failed: ${err.message}`);
  }
}

function activate(context) {
  outputChannel = vscode.window.createOutputChannel("H Language Server");
  diagCollection = vscode.languages.createDiagnosticCollection("h");
  context.subscriptions.push(outputChannel, diagCollection);

  restartClient();

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.languageId === LANGUAGE_ID && client) client.didOpen(doc);
    }),
    vscode.workspace.onDidChangeTextDocument((ev) => {
      if (ev.document.languageId === LANGUAGE_ID && client) client.didChange(ev.document);
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.languageId === LANGUAGE_ID && client) client.didClose(doc);
    }),
    vscode.workspace.onDidChangeConfiguration((ev) => {
      if (ev.affectsConfiguration("h.lsp.path")) {
        restartClient();
      }
    })
  );

  const selector = { language: LANGUAGE_ID, scheme: "file" };

  context.subscriptions.push(
    vscode.languages.registerHoverProvider(selector, {
      async provideHover(doc, pos) {
        if (!client || !client.started) return null;
        try {
          const res = await client.request("textDocument/hover", {
            textDocument: { uri: doc.uri.toString() },
            position: toLspPosition(pos),
          });
          if (!res || !res.contents) return null;
          const value = typeof res.contents === "string" ? res.contents : res.contents.value || "";
          if (!value) return null;
          return new vscode.Hover(new vscode.MarkdownString(value), res.range ? toVsRange(res.range) : undefined);
        } catch (_) {
          return null;
        }
      },
    }),
    vscode.languages.registerDefinitionProvider(selector, {
      async provideDefinition(doc, pos) {
        if (!client || !client.started) return null;
        try {
          const res = await client.request("textDocument/definition", {
            textDocument: { uri: doc.uri.toString() },
            position: toLspPosition(pos),
          });
          if (!res) return null;
          const items = Array.isArray(res) ? res : [res];
          return items
            .filter((loc) => loc && loc.uri)
            .map((loc) => new vscode.Location(vscode.Uri.parse(loc.uri), toVsRange(loc.range)));
        } catch (_) {
          return null;
        }
      },
    }),
    vscode.languages.registerCompletionItemProvider(
      selector,
      {
        async provideCompletionItems(doc, pos) {
          if (!client || !client.started) return [];
          try {
            const res = await client.request("textDocument/completion", {
              textDocument: { uri: doc.uri.toString() },
              position: toLspPosition(pos),
            });
            const list = Array.isArray(res) ? res : res && Array.isArray(res.items) ? res.items : [];
            return list.map((item) => {
              const ci = new vscode.CompletionItem(item.label, toCompletionKind(item.kind));
              if (item.detail) ci.detail = item.detail;
              if (item.documentation) {
                ci.documentation =
                  typeof item.documentation === "string"
                    ? item.documentation
                    : new vscode.MarkdownString(item.documentation.value || "");
              }
              return ci;
            });
          } catch (_) {
            return [];
          }
        },
      },
      "."
    ),
    vscode.languages.registerDocumentSymbolProvider(selector, {
      async provideDocumentSymbols(doc) {
        if (!client || !client.started) return [];
        try {
          const res = await client.request("textDocument/documentSymbol", {
            textDocument: { uri: doc.uri.toString() },
          });
          if (!Array.isArray(res)) return [];
          return res.map((sym) => {
            const loc = sym.location || {};
            const rng = loc.range ? toVsRange(loc.range) : toVsRange(sym.range);
            return new vscode.SymbolInformation(
              sym.name || "",
              toSymbolKind(sym.kind),
              sym.containerName || "",
              new vscode.Location(loc.uri ? vscode.Uri.parse(loc.uri) : doc.uri, rng)
            );
          });
        } catch (_) {
          return [];
        }
      },
    }),
    vscode.languages.registerDocumentFormattingEditProvider(selector, {
      async provideDocumentFormattingEdits(doc, options) {
        if (!client || !client.started) return [];
        try {
          const res = await client.request("textDocument/formatting", {
            textDocument: { uri: doc.uri.toString() },
            options: { tabSize: options.tabSize, insertSpaces: options.insertSpaces },
          });
          if (!Array.isArray(res)) return [];
          return res.map((e) => vscode.TextEdit.replace(toVsRange(e.range), e.newText || ""));
        } catch (_) {
          return [];
        }
      },
    }),
    vscode.languages.registerSelectionRangeProvider(selector, {
      async provideSelectionRanges(doc, positions) {
        if (!client || !client.started) return [];
        try {
          const res = await client.request("textDocument/selectionRange", {
            textDocument: { uri: doc.uri.toString() },
            positions: positions.map(toLspPosition),
          });
          if (!Array.isArray(res)) return [];
          return res.map(toSelectionRange).filter(Boolean);
        } catch (_) {
          return [];
        }
      },
    }),
    vscode.languages.registerCodeActionsProvider(selector, {
      async provideCodeActions(doc, range, ctx) {
        if (!client || !client.started) return [];
        try {
          const res = await client.request("textDocument/codeAction", {
            textDocument: { uri: doc.uri.toString() },
            range: toLspRange(range),
            context: {
              diagnostics: (ctx.diagnostics || []).map((d) => ({
                range: toLspRange(d.range),
                message: d.message,
              })),
            },
          });
          if (!Array.isArray(res)) return [];
          return res.map((ca) => {
            const action = new vscode.CodeAction(
              ca.title || "H Action",
              ca.kind ? vscode.CodeActionKind.Empty.append(ca.kind) : vscode.CodeActionKind.Refactor
            );
            if (ca.command) {
              action.command = {
                command: ca.command.command,
                title: ca.command.title || ca.title || "",
                arguments: ca.command.arguments || [],
              };
            }
            return action;
          });
        } catch (_) {
          return [];
        }
      },
    }),
    vscode.commands.registerCommand("h.projectionalView", showProjectionalView),
    vscode.commands.registerCommand("h.projectionalEdit", (uriArg, opArg, nodeArg, extraArg) => {
      if (typeof opArg === "string" && opArg.length > 0 && typeof nodeArg === "number") {
        return runProjectionalEdit(opArg, nodeArg, extraArg || "");
      }
      return runProjectionalEdit(undefined, undefined, undefined);
    }),
    vscode.commands.registerCommand("h.projectionalNextHole", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.document.languageId !== LANGUAGE_ID || !client || !client.started) return;
      try {
        const res = await client.request("h/projectionalHoles", {
          textDocument: { uri: editor.document.uri.toString() },
        });
        const holes = res && Array.isArray(res.holes) ? res.holes : [];
        if (holes.length === 0) {
          vscode.window.showInformationMessage("No unresolved projectional holes.");
          return;
        }
        const curLine = editor.selection.active.line + 1;
        const next = holes.find((h) => (h.line || 0) > curLine) || holes[0];
        const targetLine = Math.max(0, (next.line || 1) - 1);
        const pos = new vscode.Position(targetLine, 0);
        editor.selection = new vscode.Selection(pos, pos);
        editor.revealRange(new vscode.Range(pos, pos));
      } catch (err) {
        vscode.window.showErrorMessage(`Failed to list holes: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand("h.projectionalWrap", async () => {
      const kind = await vscode.window.showQuickPick(["if", "while", "arena", "match"], {
        placeHolder: "Select block kind to wrap around target node",
      });
      if (!kind) return;
      return runProjectionalEdit(`wrap_${kind}`, undefined, "");
    }),
    vscode.commands.registerCommand("h.projectionalUnwrap", () => runProjectionalEdit("unwrap", undefined, "")),
    vscode.commands.registerCommand("h.restartLanguageServer", restartClient)
  );
}

function deactivate() {
  if (client) {
    client.dispose();
    client = null;
  }
}

module.exports = { activate, deactivate };
