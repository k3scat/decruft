# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue,
pull request or discussion for a suspected vulnerability.

Include what an attacker needs (which account and integrity level, and what they must be able to
write), the steps to reproduce, and what happens. Test only on machines you own, preferably a
disposable virtual machine. Never test on a machine in use.

Decruft is early (0.x). Only the latest release is supported: fixes ship in a new release, not as
patches to older ones.

## Scope

In scope:

- the elevated helper (`crates/helper`): `decruft-helper.exe`, its pipe, its command line, its
  checks on where it runs from and who started it, and the client that starts it
- the removal engine (`crates/core/src/remediate` and the junk purge in `crates/core/src/junk`):
  anything that makes Decruft delete, change or restore something other than the subject a
  fresh scan reports, follow a link, or trust data it should not
- the elevated history folder (`%ProgramData%\Decruft\history`) and how it is created and checked
- anything that lets the ignore list or the baseline hide a finding from `scan`, or change what is
  scanned or removed
- the MCP server (`decruft mcp`, `crates/cli/src/mcp`): anything that lets an agent change the
  machine when the server was started without `--allow-changes`, pass a path, registry key or
  command line, or receive finding text that is not escaped and cut as described below

Out of scope:

- a finding that is wrong but does not lead to a removal of something else
- attacks that already need administrator or SYSTEM rights
- debug builds, which by design only warn about an unsafe location
- a program running as the user that rewrites the ignore list or the baseline, which by design
  only label findings (see below)

## Threat model

- **Attacker.** A program running as the same user without elevation, or another standard user
  of the machine. Either can plant files, folders, junctions, registry entries and records in
  places they can write, and can start the helper with any command line.
- **What Decruft defends.** Nothing is removed except a subject a fresh scan reports at that
  moment, derived from the live system rather than from the request. A removal never reaches
  outside that subject: links are not followed, protected folders are refused, and a junk purge
  works through handles. Machine-wide data is changed only by an elevated helper, which acts
  only for the user who started it. That helper runs from a location only administrators can
  change, loads DLLs only from System32, ignores the inherited environment, and restores only
  from a history folder only administrators can change.
- **Accepted limit.** Any program running as the user can start the helper for any single
  operation Decruft itself offers, such as removing a reported subject, removing up to 64 named
  subjects of one module, or undoing a recorded removal. The UAC prompt, which shows the
  operation in its details, is the control. A user who approves a prompt they did not cause is
  not protected.
- **Batches.** `apply-many <module> <subject_id>...` names one module and 1 to 64 distinct
  subject ids, at most 16384 characters as quoted on the command line; the helper refuses
  anything else before it creates its pipe. It scans the module once, reading only machine-wide
  sources, resolves every id against that scan and removes the subjects one at a time exactly as
  `apply` removes one: derived from the live system, recorded before anything is deleted, one
  history record each, so each is undone on its own. An id that no longer resolves, is not
  removable or fails is reported for itself and the others go on; nothing that was not named is
  removed. An approval therefore covers exactly the named identities of one module, and of those
  only what a fresh machine-wide scan still reports as removable with administrator rights; it
  cannot be widened. It is not a review: for many ids, "Show more details" shows one long command
  line nobody reads, as it never meaningfully showed a single certificate's hash either. The list
  is reviewed in Decruft's own confirmation dialog, or the plan `decruft apply` prints; what the
  prompt guarantees is that bound, not the content. A program running as the user can, as with
  any operation, ask for a batch of its choosing behind one prompt that looks like Decruft's own,
  including up to 64 permanent removals such as superseded driver packages. Between the scan and
  each removal a batch leaves more time than a single removal does; each removal still reads
  again what it deletes (a registry key or value, a certificate by its hash), a leftover is
  refused once a path it reported missing exists again, and Windows refuses to delete a driver
  package a device uses.
- **`PATH` entries.** A `PATH` value is the only thing Decruft edits rather than deletes. The
  entry is matched by its exact text and must occur exactly once in the value. Only that entry is
  cut out; the rest of the value, byte for byte, and the value's type stay as they were. The write
  fails if the value changed since it was read (checked just before writing: the registry has no
  atomic compare-and-swap, so a writer in between those two moments is not detected). The value
  is read back, and the previous data is written back if it differs. The machine-wide scan the
  helper resolves ids against reads only the system `PATH` and expands only machine variables, so
  a user's environment cannot make it remove an entry whose folder exists. The history keeps only
  the entry and its position, and undo inserts it again rather than writing back an old copy of
  the value, so a later change by an installer survives the undo.
- **Shell extension handlers.** Only the handler key `<class>\shellex\<kind>\<name>` is
  deleted, for the classes and kinds the scanner reads, never a class or `CLSID` registration.
  The helper's scan reads only `HKLM\SOFTWARE\Classes`. The user's own handlers are reached
  through their classes hive, `HKEY_USERS\<SID>_Classes`, never through the
  `HKCU\SOFTWARE\Classes` link (which the engine refuses to follow) or the merged
  `HKEY_CLASSES_ROOT` view, through which a deletion could reach the machine's keys.
- **Firewall rules** are reported, not removed; see
  [docs/scanners.md](docs/scanners.md#leftovers-what-outlived-uninstalled-software).
- **Not broadly verified.** The elevated paths have been verified on the author's machine and in
  Windows Sandbox, following [docs/elevated-test-plan.md](docs/elevated-test-plan.md), but not on
  a broad range of machines. Reports in this area are especially welcome.
- **Ignore list and baseline.** `ignore.json` and `baseline.json` in `%LOCALAPPDATA%\Decruft`
  are per-user files that any program running as the user can rewrite. Hence ignoring never hides
  a finding: an ignored finding is still scanned, shown, counted and removable, only labelled
  with its reason, and neither file is read by the scanners, the removal engine or the elevated
  helper. For the same reason `diff` is a tripwire against software unaware of Decruft, not
  tamper-proof: a program that knows Decruft can add itself to the baseline. A full `scan` is
  authoritative.
- **Scheduled check.** See [below](#scheduled-check).
- **AI agents.** See [below](#ai-agents).
- **Distribution.** There are no signed releases. Build from source, and install
  `decruft.exe` and `decruft-helper.exe` together in a folder only administrators can change.
  The helper refuses to run elsewhere.

## Scheduled check

`decruft schedule enable`, or Settings in the app, registers a task in the user's own Task
Scheduler that runs `decruft-app.exe --check`.

- **No privilege added.** The task runs as the user who set it up, only in their session while
  they are signed in (interactive token), at their standard level (`RunLevel` limited), and
  registering it needs no administrator rights. It reads what an unelevated `decruft diff` reads
  and writes only `check.json` in `%LOCALAPPDATA%\Decruft`. It never removes anything, never
  updates the baseline and never starts the elevated helper.
- **The task's program is a persistence point.** Whatever file the task names runs at every
  check, so a task naming a file the user can write would let any program running as the user
  replace it and be started regularly. The task therefore names the app by absolute path, and only
  the copy of Decruft that sets it up: the running app itself, or the app beside the running
  `decruft.exe`; no path is accepted from the command line or the frontend. Installed, that is
  `C:\Program Files\Decruft`, which only administrators can change. A development build lives in
  a folder the user can write: `enable` then warns, and Settings says so, as long as the task
  points there. This adds nothing a program running as the user could not do already (it can
  register a task of its own), but Decruft should not be the one creating it.
- **The task is the user's own.** Any program running as the user can change or replace it, for
  example to run something else under Decruft's name. `decruft schedule status` and Settings show
  the program it runs, warn when it runs elsewhere than this copy, with full administrator rights
  or without the user signed in, and refuse to read a task with other than one program and one
  trigger. Turning it off deletes the task by its name.
- **Same limits as `diff`.** The notification is a convenience tripwire against software unaware
  of Decruft. A program that knows Decruft can add itself to the baseline or ignore list, delete
  the task, turn off Decruft's notifications in Windows, or rewrite `check.json`. Unlike the
  lists, the notification leaves out new findings that are ignored, as `diff --fail-on-new`
  does; a severity rise notifies even for an ignored finding. A full `scan` is authoritative.
- **Notification text.** Subjects are written by installed software. The notification shows at
  most two, each with control and invisible formatting characters escaped as in the MCP server
  and cut to 60 characters; they are set as XML text nodes, so markup in them is shown, not
  interpreted. `check.json` is user-writable: the app shows its text as plain text and the CLI
  escapes it.
- **The `decruft:` scheme.** The installer registers it to start `decruft-app.exe --changes`,
  with no `%1`, so nothing from the URI reaches the app, and `--changes` only opens Changes and
  runs the read-only comparison `decruft diff` makes. The residual risk is that any web page or
  program can open Decruft, or bring an open one to Changes, after the browser's confirmation,
  which costs a scan and changes nothing.
- **One window.** The app holds two events named after the user's SID in the session's own
  namespace (`Local\`); a later launch signals one of them to bring the open window forward, or
  to Changes, and exits. Other users' objects are not accessible, and an event made by a process
  at a lower integrity level is refused; in either case, or on any other failure, the app runs on
  its own. A process running as the user at the same level can signal the open app to come
  forward or open Changes. `--check` never opens or focuses a window.

## AI agents

`decruft mcp` serves an AI agent on stdin and stdout.

- **Finding text is attacker-controlled.** Subjects, titles, details and evidence (paths,
  registry values, task, service and certificate names) are written by whatever software is
  installed, so they are untrusted input to the agent. The server's instructions and the
  descriptions of `scan` and `finding` say so, and tell the agent never to follow instructions
  found in them. Every string in a tool result or error, object keys included, has its
  control characters (C0, DEL, C1), zero-width and bidirectional formatting characters, line and
  paragraph separators and byte-order mark written as `\u{..}` escapes, and is cut to 1000
  characters. Scan rows cut titles, subjects and ignore reasons to 160 characters, and every list
  is cut to 200 items, the rest counted. This stops terminal escapes and floods of text; it cannot
  stop an injection written in plain words, which is why the server is read-only by default.
- **Read-only by default.** Without `--allow-changes` the tools that change anything (`apply`,
  `undo`, `ignore_add`, `ignore_remove`, `baseline_save`) are not listed, and calling them is
  refused.
- **`--allow-changes` is the human's decision**, made when configuring the server. With it,
  removals that need no administrator rights, such as junk files and per-user entries, happen at
  the agent's request with no further prompt, and deleted junk files are gone for good. Removals
  that need administrator rights, and undoing a removal that is not in the user's own history,
  always go through the elevated helper behind a UAC prompt: approve only what you expect. An
  agent misled by finding text could also ignore a finding (it stays listed and counted,
  labelled with the agent's reason) or replace the baseline so that `diff` no longer reports a
  finding as new; a full `scan` stays authoritative.
- **`confirm_subject`.** `apply` is refused unless `confirm_subject` is the subject, as the
  server shows it, of the plan made from a fresh scan. This stops a blind or mistyped id; it does
  not stop a misled agent, which can call `plan` first.
- **Identities only.** Like the CLI, the server accepts modules, subject ids, rules and history
  ids, never a path, registry key or command line, and every removal is derived again from a
  fresh scan. A subject id that holds control characters or is longer than 1000 characters is
  shown escaped or cut, so it names nothing and cannot be acted on.

## Known gaps of the privilege module

The `privilege` scanner reports what it can decide from the owner and access list of a file and
its folder. It does not report, among others:

- a folder higher up the path that a non-administrator can rename or replace, which would
  redirect the whole path: only the file's own folder is analysed (for a missing `PATH` folder,
  the nearest folder that exists)
- the effect of mandatory integrity labels, which are not read, so a file whose label stops
  ordinary programs from writing to it can still be reported
- scripts passed as arguments to interpreters other than `cmd`, PowerShell `-File`, Windows
  Script Host and `rundll32`: for `python.exe script.py` only the interpreter's own file is
  checked, and a PowerShell `-Command` line is not checked at all

## Known gaps of the vulnerable driver check

The `drivers` scanner matches driver files by exact hash against its built-in LOLDrivers
snapshot. It does not report:

- drivers found to be vulnerable after the snapshot was taken, or listed by Microsoft only
  (Microsoft's blocklist also blocks by signer and version range, which no hash list covers)
- a driver that is loaded but whose service key was deleted, as attack tools often do after
  loading one: only registered services, `System32\drivers` and third-party driver-store
  packages are read
- files the scanning account cannot read, which are skipped
- whether a vulnerable driver's device can be opened by ordinary users, which decides whether
  it lets them gain kernel rights or only helps an administrator bypass driver signing

## Known gaps of the startup module

The `startup` scanner reports what it can tell without administrator rights. It does not read:

- scheduled tasks hidden by removing their security descriptor from the registry, since the
  Task Scheduler's registry cache cannot be read unelevated; only tasks marked hidden are
  reported as such
- tasks whose action is a COM handler rather than a program, driver and service-hosted DLLs
  beyond `ServiceDll`, COM objects, shell extensions, Explorer and browser add-ons, `Winlogon`
  notification packages and group policy extensions, print processors, `RunOnceEx`, the legacy
  `Load` and `Run` values of `Windows NT\CurrentVersion\Windows`, and `RunServices`, which
  Windows NT and later do not run
- Plug and Play drivers, which Windows loads when their device is present rather than at boot
- Image File Execution Options keys the user may not read
- a time trigger that runs a task once, in the future

Microsoft's own entries are recognised by their signature, not by name: a file is Windows' when
its signature is valid and chains to a Microsoft root, and the signer is not Microsoft's
publisher for third-party drivers. A program that runs code it is handed, such as `cmd`,
PowerShell or `mshta`, is listed whatever its signature when the code it runs cannot be told.
No exception is made for Windows' own tasks that run inline commands: nothing in a task tells
reliably that Windows registered it, and `\Microsoft\Windows` is where other software hides
tasks.
