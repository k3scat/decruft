# Removal, history and the elevated helper

The threat model and accepted limits are in [SECURITY.md](../SECURITY.md#threat-model); this page
describes how removal behaves.

## Planning and applying

`scan` prints a subject id (`id: ...`) under every finding Decruft offers to remove, marked
`[removable]`, `[removable with administrator approval]` (a UAC prompt) or `[removal needs
administrator rights, not supported yet]`; in JSON, `remediation.available` is false in the last
case. A rule with ten or more info findings that are neither removable nor ignored, such as the
`startup` inventory, is printed once with its subjects alone; the app gathers them into one row the
same way, and `--json` has every detail.

```
decruft plan junk "c:\users\me\appdata\local\crashdumps"
decruft apply junk "c:\users\me\appdata\local\crashdumps"        # shows the plan only
decruft apply junk "c:\users\me\appdata\local\crashdumps" --yes  # removes
decruft apply drivers oem42.inf --yes                            # UAC prompt
```

Several subjects of one module can be applied at once, by id or with `--all-of <rule>`, which
selects every subject a fresh scan reports removable under that rule except those on the ignore
list; `--except <id>` leaves one out and is refused if it names nothing selected.

```
decruft apply drivers oem12.inf oem14.inf oem31.inf             # plan only
decruft apply drivers --all-of driver.package.superseded --except oem14.inf --yes
```

The plan says how many removals are permanent, how many can be undone, and how many UAC prompts
there will be: one per batch of up to 64 that need administrator rights. Each subject is removed
and recorded on its own; one that fails does not stop the rest, and once a prompt is declined the
rest is not attempted. The exit status is 1 unless every subject was removed.

## How a removal works

- **Identity only.** A request names a module and a subject id. Decruft scans again, finds that
  subject and derives what to delete from the live system. Nothing in the request is used as a
  path, registry key or command. A subject that is no longer reported is refused, and the
  protected-folder list and every other check apply again at removal time.
- **Links are never followed.** Junk is deleted by a walk that opens each entry relative to its
  parent's handle without following links, checks it through its own handle and deletes it
  through that handle, so swapping a folder for a junction mid-walk cannot redirect a deletion.
  Registry links are refused.
- **Recorded first.** The history record is on disk before anything is deleted. For an undoable
  removal it holds the saved registry key, value or certificate.
- **`PATH` entries** are the one thing edited rather than deleted: the value is rewritten in a
  single write that keeps every other entry, their order, separators and the value's type, and
  Windows is told the environment changed. The history keeps the entry and its position; undo
  puts it back there (or at the end, if the value has become shorter) and keeps whatever else
  changed meanwhile.
- **Shell extensions** are removed by deleting the handler key `<class>\shellex\<kind>\<name>`
  in the hive it lives in; the class it names stays registered.
- **Two sides that never mix.** Your own process removes only what needs no administrator rights
  and keeps its history in `%LOCALAPPDATA%\Decruft\history`. The elevated helper removes only
  what needs administrator rights and keeps its history in `%ProgramData%\Decruft\history`, which
  is created so that only SYSTEM and Administrators can change it, and refused if anyone else
  could. Each side refuses the other's subjects and restores only from its own history.

## History and undo

```
decruft history                      # your removals, newest first
decruft history --elevated           # also those made with administrator rights (UAC prompt)
decruft undo 20260101T120000.000000Z-0123456789abcdef
```

A record in your own history is restored directly; any other id goes to the helper, which
restores it only if its own history has it.

## The elevated helper

`decruft-helper.exe` is started with the `runas` verb for exactly one operation, named on its
command line so that the UAC prompt's details show it: `ping`, `apply <module> <subject_id>`,
`apply-many <module> <subject_id>...` (1 to 64 distinct ids, at most 16384 characters),
`undo <id>` or `history`. It sends one response over a named pipe and exits; it reads nothing
from the pipe. The pipe can be opened only by the user who started it, the helper accepts only
the client process that launched it, and the client checks that the pipe belongs to the helper it
started.

The helper answers `ping` and does nothing else unless it is elevated, runs as the user who
started it, and is a release build running from a folder only administrators can change. It
loads DLLs only from System32 and rebuilds its environment from machine-wide sources. Debug
builds only warn about an unsafe location. `decruft helper ping` starts it once and shows
whether it runs elevated.

For a batch, the prompt's details are one long command line: review the list in Decruft's own
plan or confirmation dialog instead. The approval cannot cover anything outside it.
