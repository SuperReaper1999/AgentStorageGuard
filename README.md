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
| min_available_memory | Optional: Linux host memory reserve using MemAvailable. |
| hardlink_scope | Optional: `workspace` (default) or `directory` for the combined cap. |
| poll_seconds | Time between scans during a guarded command (default 1 second). |
| build_commands | Optional: argument prefixes the agent hooks redirect to the guard. |

Sizes are bytes as integers or strings such as "8 GiB". The guard measures
allocated blocks where available. The default counts a hard-linked file once
in the shared total. Use `"hardlink_scope": "directory"` for policies that sum independent
directory budgets. Links within a single directory budget always count once.
Nested symlinks are counted without following their targets. Configured roots
cannot use symlinks or cross filesystems.

Concurrent agents using the same workspace see the same on-disk totals. They
do not receive reservations or separate slices. If several builds cross a
shared budget, each guarded job may stop. Put independent worktrees under an
explicit common policy if you want their outputs checked together; separate
policies do not automatically share a total.

## Shared development machines

Keep a policy outside the project by passing both options explicitly.
Directory names are relative to the workspace. Stay inside that workspace
to preserve the child command's working directory. A missing or invalid file
stops the command. No policy is fetched or installed by a hook.

    GUARD=/path/to/AgentStorageGuard/agent_storage_guard.py
    POLICY="$HOME/.config/agent-storage-guard/example.json"
    ROOT="$PWD"
    python3 "$GUARD" --root "$ROOT" --policy "$POLICY" check
    python3 "$GUARD" --root "$ROOT" --policy "$POLICY" run -- make

Set `"min_available_memory": "4 GiB"` for a Linux workstation that needs
memory left for the desktop. The check requires a usable
`/proc/meminfo` MemAvailable entry. This host-wide reading can include
unrelated applications and does not measure cgroup headroom. It creates
no reservation. Use application-specific limits as well. Run checks on
the host for host outputs.

On Linux, sending INT, TERM or HUP to the command-line supervisor stops
its own job group. A final scan includes files written during normal job
shutdown. Jobs that leave the group, including independently launched
daemons, require separate supervision.

### Python adapters

API version 1 exposes `parse_policy(mapping)`, `snapshot(root, policy)`,
`usage(output_directory)` and `supervise(argv, check, interval, cwd=...)`.
Use a resolved Path for the root. Check for a nonempty `violations` list
in each snapshot. The callback **must raise** to prevent launch or stop the
job. It runs before launch, during the run and after normal cleanup. The
supervisor returns the raw subprocess status so an adapter can preserve
the caller's exit convention. Signal handling requires the main thread.
Keep the project policy as the single source of budgets and pin the
reviewed module in deployments.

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
memory pressure, hard links, external policies, cancellation, invalid paths,
and hook responses for both clients.

MIT licensed. Inspired by the workspace guard in
[Project Judas](https://github.com/SuperReaper1999/Project-Judas).
