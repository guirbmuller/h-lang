# VS Code Setup for H (`.hln`)

Zero-dependency extension providing `.hln` syntax highlighting, block folding, a built-in `hl-lsp` stdio client (live diagnostics, hover signatures, go-to-definition, completion, document symbols, formatting via `hlfmt`, selection ranges, and code actions), and `hlproj` commands.

1. Copy or symlink this folder (`editors/vscode`) into `~/.vscode/extensions/h-language/`.
2. Install `hl-lsp` and `hlproj` via `./scripts/install.sh` (or set `h.lsp.path` in VS Code settings).
3. Reload VS Code and open any `.hln` file. No `npm install` step is required.

Use the Command Palette command **H: Restart Language Server** if you update `hl-lsp` or change `h.lsp.path`.

## Projectional Editing (`hlproj` + `hl-lsp`)

`hl-lsp` advertises standard LSP `textDocument/formatting`, `textDocument/selectionRange`, `textDocument/codeAction`, and `workspace/executeCommand` (`h.projectionalEdit`), plus custom requests `h/projectionalView`, `h/projectionalTree`, `h/projectionalHoles`, and `h/projectionalEdit`.

You can also run `hlproj` directly from VS Code tasks by adding entries like these to `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "H: Projectional Outline",
      "type": "shell",
      "command": "hlproj",
      "args": ["view", "--mode", "outline", "--ids", "${file}"]
    },
    {
      "label": "H: Interactive Projectional Editor",
      "type": "shell",
      "command": "hlproj",
      "args": ["edit", "${file}"]
    },
    {
      "label": "H: List Projectional Holes",
      "type": "shell",
      "command": "hlproj",
      "args": ["view", "--mode", "json", "--holes", "${file}"]
    },
    {
      "label": "H: Check No Unresolved Holes",
      "type": "shell",
      "command": "hlproj",
      "args": ["check", "${file}"]
    }
  ]
}
```
