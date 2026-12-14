# AgentStorageGuard

Stop a runaway build before it fills the drive. Set directory budgets, a shared
workspace budget, and a free-space reserve. Agents get a useful error instead
of a cleanup job. AgentStorageGuard never deletes or moves your files.

## Try it

Requires Python 3.10+. The process supervisor is tested on Linux and needs
POSIX process groups. No pip dependencies or background service.

1. Copy [the example policy](examples/agentstorageguard.json) into the workspace
   as .agentstorageguard.json. Set your paths and limits.
2. From that workspace or a subdirectory, run:

       python3 /path/to/AgentStorageGuard/agent_storage_guard.py check
       python3 /path/to/AgentStorageGuard/agent_storage_guard.py run -- cmake --build build

The nearest ancestor policy is used. The child runs in the directory you
started from. Check reports JSON. Exit 73 means a storage budget was reached;
otherwise run returns the child's exit code (or 2 for a guard setup error).

## Policy

| Field | Meaning |
| --- | --- |
| directories | Required: non-overlapping relative directories and their limits. |
| total_limit | Optional: combined cap for all those directories. |
| min_free | Optional: reserve for the filesystem containing the workspace. |
| poll_seconds | Time between scans during a guarded command (default 1 second). |
| build_commands | Optional: argument prefixes the agent hooks redirect to the guard. |

Sizes are bytes as integers or strings such as "8 GiB". The guard measures
allocated blocks where available. Hard-linked files count once in the shared
total. Nested symlinks are not counted as their targets, and configured roots
cannot use symlinks or cross filesystems.

Concurrent agents using the same workspace see the same on-disk totals. They
do not receive reservations or separate slices. If several builds cross a
shared budget, each guarded job may stop. Put independent worktrees under an
explicit common policy if you want their outputs checked together; separate
policies do not automatically share a total.

## Codex and Claude Code

This prototype includes plugin manifests and hook definitions for both hosts:

- [Codex](https://learn.chatgpt.com/docs/hooks): root plugin.json points to
  hooks/codex.json. Add the repository to a local plugin catalogue using the
  [official packaging guide](https://developers.openai.com/plugins/build/plugins),
  then review and trust the hooks. To use only the hooks, merge those entries
  into your chosen hooks.json and replace the plugin root variable with the
  absolute path to this clone.
- [Claude Code](https://code.claude.com/docs/en/hooks): .claude-plugin/plugin.json
  and hooks/hooks.json are the plugin layout. Load the clone as a local plugin,
  or merge the hook entries into your chosen settings with the absolute path
  in place of the plugin root variable.

The start hooks explain the workspace rules to the agent. Before covered Bash
tool calls, the adapters block direct commands whose first arguments match a
configured build prefix and show how to wrap the command. If no project policy
exists, the adapters do nothing. The CLI works without either agent. Test the
integration in a disposable project before trusting it on important builds.
The hooks were tested against their JSON interfaces, not installed in either
live client.

## What it doesn't promise

This is an opt-in guardrail, not an OS quota or security sandbox. It measures
after the fact and can overshoot between scans. Only the guarded process group
is supervised. A detached process, an unrecognised shell command, or tools the
host does not route through hooks are outside its coverage. For write-time
enforcement, use a filesystem quota configured by the machine owner.

Use fast disks and tune polling for large build trees. There is no telemetry,
network access, auto-cleanup, or privilege escalation in the guard.

## Tests

    python3 -m unittest discover -s tests -v

Includes concurrent builds crossing a shared cap, source preservation,
termination of a descendant that ignores SIGTERM, free-space checks,
hard links, invalid paths, and hook responses for both clients.

MIT licensed. Inspired by the workspace guard in
[Project Judas](https://github.com/SuperReaper1999/Project-Judas).
