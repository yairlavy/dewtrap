# Using dewtrap with Claude Code

dewtrap ships Claude Code skills and subagents in its own `.claude/` folder. Copy them into any repository so Claude can scan, review and fix changes, and add hooks so every edit Claude makes is scanned automatically.

## What is included

| Path | Kind | Use |
|------|------|-----|
| `skills/dewtrap-scan/SKILL.md` | skill | `/dewtrap-scan [ref]`: scan staged files or the diff vs main, summarize by severity, explain P0/P1 |
| `skills/dewtrap-triage/SKILL.md` | skill | `/dewtrap-triage [findings.json \| ref]`: try to disprove each finding, rank what survives, report all with evidence; only confirms, explains or lowers |
| `skills/dewtrap-fix/SKILL.md` | skill | `/dewtrap-fix [findings.json \| ref]`: fix findings one by one and re-scan; never suppresses without asking |
| `skills/dewtrap-setup/SKILL.md` | skill | `/dewtrap-setup`: install the binary, git hooks, CI workflow with SARIF upload, baseline. Manual only (`disable-model-invocation: true`) |
| `skills/secure-code-review/SKILL.md` | skill | `/secure-code-review [ref]`: manual checklist for what static rules miss (LLM output, prompt injection, agent permissions, CI) |
| `.claude/agents/dewtrap-reviewer.md` | subagent | read-only (Read, Grep, Glob, Bash) review of a diff; severity-ordered report |
| `.claude/agents/dewtrap-fixer.md` | subagent | applies fixes for a findings list and verifies with a re-scan |
| `.claude/agents/rule-author.md` | subagent | for dewtrap contributors: writes a new rule with bad/good fixtures and runs `cargo test` |

All of them need the `dewtrap` binary on `PATH`:

```sh
cargo install --git https://github.com/yairlavy/dewtrap dewtrap --locked
```

The skills and the hook commands below also use `jq`.

## Install into another repository

Claude Code loads project skills from `.claude/skills/<name>/SKILL.md` and project subagents from `.claude/agents/*.md`. Personal ones in `~/.claude/skills/` and `~/.claude/agents/` apply to all your projects.

### Option 1: copy (recommended for teams)

Commit the copies so everyone on the team gets them. This merges into an existing `.claude/` folder without touching your `settings.json`:

```sh
DEWTRAP=/path/to/dewtrap          # a clone of this repo
cd /path/to/your-repo
mkdir -p .claude/skills .claude/agents
cp -R "$DEWTRAP"/skills/dewtrap-scan \
      "$DEWTRAP"/skills/dewtrap-fix \
      "$DEWTRAP"/skills/dewtrap-setup \
      "$DEWTRAP"/skills/secure-code-review .claude/skills/
cp "$DEWTRAP"/.claude/agents/dewtrap-reviewer.md \
   "$DEWTRAP"/.claude/agents/dewtrap-fixer.md .claude/agents/
```

Skip `rule-author.md` unless the repository is dewtrap itself or a fork of it.

### Option 2: symlink (one machine, always up to date)

Link into your personal folders so every project sees them, and `git pull` in the dewtrap clone updates them:

```sh
mkdir -p ~/.claude/skills ~/.claude/agents
for s in dewtrap-scan dewtrap-fix dewtrap-setup secure-code-review; do
  ln -s "$DEWTRAP/skills/$s" ~/.claude/skills/$s
done
ln -s "$DEWTRAP/.claude/agents/dewtrap-reviewer.md" ~/.claude/agents/
ln -s "$DEWTRAP/.claude/agents/dewtrap-fixer.md" ~/.claude/agents/
```

Don't commit symlinks that point outside the repository; teammates won't have the target.

### Check it worked

Start Claude Code in the repo and type `/` (the four skills should be listed), then run `/agents` (the two subagents should be listed). Try `/dewtrap-scan`.

## Hooks: scan what Claude writes

Hooks run shell commands at points in Claude Code's lifecycle. Put this in `.claude/settings.json` (shared with the team, committed) or `.claude/settings.local.json` (just you). If the file already has a `"hooks"` key, merge the two event entries into it.

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "f=$(jq -r '.tool_input.file_path // empty'); [ -n \"$f\" ] && [ -f \"$f\" ] && command -v dewtrap >/dev/null || exit 0; out=$(dewtrap scan \"$f\" --format json --fail-on P1 2>&1); rc=$?; [ $rc -eq 1 ] && { echo \"dewtrap found P0/P1 issues in $f. Fix them before continuing:\" >&2; echo \"$out\" >&2; exit 2; }; [ $rc -eq 2 ] && { echo \"dewtrap error: $out\" >&2; exit 1; }; exit 0",
            "timeout": 60
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "[ \"$(jq -r '.stop_hook_active')\" = true ] && exit 0; command -v dewtrap >/dev/null || exit 0; cd \"$CLAUDE_PROJECT_DIR\" || exit 0; out=$(dewtrap scan --staged --fail-on P1 2>&1); rc=$?; [ $rc -eq 1 ] && { echo \"dewtrap: staged changes have P0/P1 findings. Fix them (see /dewtrap-fix) before finishing:\" >&2; echo \"$out\" >&2; exit 2; }; [ $rc -eq 2 ] && { echo \"dewtrap error: $out\" >&2; exit 1; }; exit 0",
            "timeout": 120
          }
        ]
      }
    ]
  }
}
```

How it behaves:

- **PostToolUse on `Edit|Write`.** After Claude edits or writes a file, the hook reads `tool_input.file_path` from the JSON Claude Code sends on stdin and scans that one file. On findings at P1 or above, dewtrap exits 1 and the hook exits **2**, which sends the findings (stderr) back to Claude so it fixes them in the same turn. The edit itself is not undone; PostToolUse runs after the tool.
- **Stop.** When Claude is about to finish its turn, the hook scans staged content. On findings it exits 2, which keeps Claude working with the findings as the reason. `stop_hook_active` is `true` when Claude is already continuing because of a stop hook; the hook then lets it stop, so it can't loop forever.
- **dewtrap errors** (exit 2) become hook exit 1: a non-blocking error shown to you, not to Claude.
- **dewtrap not installed or no file path**: the hook does nothing (exit 0), so the config is safe to commit before everyone has the binary.

Notes:

- `--staged` only sees what is staged. Claude's edits are usually unstaged until you `git add` them, so the Stop hook mainly guards what you are about to commit; the PostToolUse hook covers files as Claude writes them. To have Stop check unstaged work too, replace `--staged` with `--diff HEAD` if your dewtrap version scans working-tree changes for `--diff`.
- The Stop hook uses text output, which is easier for Claude to read; the PostToolUse hook uses JSON so Claude gets `rule_id`, `line` and `fix` fields directly.
- A repo with a baseline can add `--baseline "$CLAUDE_PROJECT_DIR/.dewtrap-baseline"` to both scan commands (escape the quotes as `\"` inside the JSON string).
- `timeout` is in seconds. dewtrap on one file is normally well under a second.
- The commands are POSIX shell and need `jq`. On Windows, run Claude Code from Git Bash or WSL, or move the logic into a script.
- Review hook commands before you commit them: they run with your user's permissions. Run `/hooks` in Claude Code to see the active hooks.

## Typical flow

1. `/dewtrap-setup` once per repository.
2. Claude edits code; the PostToolUse hook flags P0/P1 issues immediately.
3. Before a commit or PR: ask Claude to "use the dewtrap-reviewer agent on this change", or run `/dewtrap-scan`.
4. `/dewtrap-fix` (or the dewtrap-fixer agent) for the real findings; decide yourself on anything it wants to baseline.
5. `/secure-code-review` for changes that touch LLM calls, agents, prompts or CI.
