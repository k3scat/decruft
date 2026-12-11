# AI agents (MCP)

`decruft mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdin and
stdout, one JSON-RPC message per line, so that an AI agent can audit the machine. Logs go to
stderr. It speaks protocol revision 2026-07-28 (stateless requests, `server/discover`) and, for
older clients, the `initialize` handshake of revisions 2025-11-25 back to 2024-11-05.

## Tools

Read-only, always offered:

| Tool | Does |
| --- | --- |
| `modules` | Lists the scanners |
| `scan` | Scans one module and returns a summary and one page of compact rows, most severe first (50 by default, at most 200); filters by severity, rule, removability and ignored |
| `finding` | One subject's detail, evidence, remediation and ignore label, from a fresh scan |
| `plan` | What removing a subject would do now; changes nothing |
| `diff` | New, resolved and severity-changed findings since the baseline |
| `baseline` | When the baseline was taken and what it covers |
| `history` | This user's removals, newest first |
| `ignored` | The ignore list |

Offered only with `--allow-changes`: `apply`, `undo`, `ignore_add`, `ignore_remove` and
`baseline_save`. Without the flag they are not listed, and calling them is refused.

`--allow-changes` is your decision, made when you register the server. With it, an agent can
remove junk files and per-user entries without asking you again, and deleted junk files are gone
for good. Removals that need administrator rights, and undoing a removal that is not in your own
history, still stop at a UAC prompt. Like the CLI, `apply` takes only a module and a subject id,
plus `confirm_subject`: the subject that `plan` returns, so the agent has to look at the plan
first.

Finding text comes from installed software and may try to instruct the agent. How the server
escapes and cuts it, and what that does not stop, is in
[SECURITY.md](../SECURITY.md#ai-agents).

## Registering the server

Point your MCP client at `decruft.exe mcp` as a stdio server. For example, with Claude Code, from
a Windows shell:

```
claude mcp add decruft -- "C:\Program Files\Decruft\decruft.exe" mcp
```

Add `--allow-changes` after `mcp` only if you accept the above.
