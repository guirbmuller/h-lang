# GitHub Linguist Readiness Checklist (H)

Maintainer checklist for submitting **H** (`.hln`) to [`github-linguist/linguist`](https://github.com/github-linguist/linguist).

## Usage Threshold

Per Linguist's contribution guidelines, a new language needs substantial indexed usage in public, non-fork repositories across **independent** owners (commonly cited around 2,000 indexed files for extensions used multiple times per repo; reviewers may discount concentration under a single org).

Check current public matches (excluding forks and primary orgs):

- Web search: `https://github.com/search?q=path%3A%2F%5C.hln%24%2F+NOT+is%3Afork&type=code`
- Independent owners: `https://github.com/search?q=path%3A%2F%5C.hln%24%2F+NOT+is%3Afork+NOT+org%3Ahlangdev+NOT+user%3Abuntatoes&type=code`

Check for false-positive `.hln` files from unrelated tools when estimating real adoption.

## Existing Grammar Assets

- TextMate grammar: `editors/vscode/syntaxes/h.tmLanguage.json`
- Tree-sitter grammar: `editors/tree-sitter-h/` (`grammar.js`, `src/grammar.json`, `queries/highlights.scm`)

## Proposed `languages.yml` Entry

```yaml
H:
  type: programming
  color: "#E62429"
  extensions:
  - ".hln"
  tm_scope: source.h
  ace_mode: ruby
  language_id: # assigned by Linguist maintainers
```

Verify `tm_scope` matches the root `scopeName` in `editors/vscode/syntaxes/h.tmLanguage.json` (and whether the grammar is added as a submodule or synced repo per Linguist's current rules) before opening the PR.

## PR Checklist

1. Confirm usage threshold is met across independent public repositories.
2. Add sample `.hln` files under `samples/H/` in the Linguist fork.
3. Add any disambiguation heuristic in `lib/linguist/heuristics.yml` if `.hln` collides with another format.
4. Register the grammar repository/submodule and add the `languages.yml` entry.
5. Run Linguist's test suite (`script/test` / `bundle exec rake`) and ensure checks pass before opening the PR.
