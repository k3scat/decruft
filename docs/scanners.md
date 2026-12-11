# Scanners

Each scanner is a module. A finding has a rule id, a severity (`info`, `low`, `medium`, `high`),
a subject, a description, the evidence it was based on and, when Decruft can remove the subject,
a remediation. `decruft scan --json` shows all of it. Every rule's removability is pinned by
`removability_cases` in `crates/core/src/remediate/tests.rs`.

## `certs`: trusted root certificates

Each physical root store of the machine and of the current user is read separately (registry,
third-party, group policy, enterprise, smart card, flight signing), so the scanner can tell how a
root got there. Roots are compared with the Microsoft Trusted Root Program list that Windows
caches in the registry; no network access is needed.

| Rule | Reports |
| --- | --- |
| `cert.root.private-key` | A root with a private key on this machine: whatever can read the key can issue certificates the machine trusts |
| `cert.root.distrusted-by-microsoft` | A root Microsoft has disabled; high when this copy lacks the disable date, so Windows still trusts it |
| `cert.root.not-in-program` | A root outside the Microsoft program; rated higher when installed for the current user only, which needs no administrator rights |
| `cert.root.weak-key` | RSA below 2048 bits or ECC below 256 bits |
| `cert.root.expired` | An expired root |
| `cert.trust-list.missing` | The Microsoft root list is not cached; then no root is offered for removal |

Roots in the program and in good standing are not flagged. Machine roots outside the program can
be removed with administrator rights and restored. Never offered: the roots Windows requires to
operate (matched by SHA-1, not by name), any root Microsoft vouches for, and roots deployed by
group policy, enterprise or flight signing, which Windows or the policy puts back. Current-user
roots are not offered yet.

## `leftovers`: what outlived uninstalled software

| Rule | Reports |
| --- | --- |
| `leftover.app.gone` | An installed-app entry whose install folder and uninstaller are both gone |
| `leftover.app.steam-gone` | A Steam game whose folder and library manifest are both gone |
| `leftover.app.msi-unregistered` | A Windows Installer entry for a product Windows Installer no longer knows |
| `leftover.app.folder-missing` | Info: the install folder is gone but the uninstaller remains |
| `leftover.startup.target-missing` | A `Run`/`RunOnce` value or Startup folder shortcut whose program is missing |
| `leftover.task.target-missing` | A scheduled task whose program is missing |
| `leftover.task.windows-target-missing` | Info: the same for one of Windows' own tasks (`\Microsoft\...`), with the advice to leave it alone |
| `leftover.service.binary-missing` | A service or driver whose file is missing |
| `leftover.firewall.program-missing` | Firewall rules for a program that no longer exists, one finding per program; Windows' own rules and those of packaged apps are left alone |
| `leftover.firewall.unavailable` | Info: the rules could not be listed (as when a third-party firewall stops the service), so a scan without firewall findings is not taken for a clean one |
| `leftover.path.folder-missing` | A `PATH` entry for a folder that does not exist on a connected drive: low in the system `PATH`, info in the user's |
| `leftover.shell-extension.dll-missing` | A shell extension handler (such as a context-menu handler) whose DLL is gone |
| `leftover.drive-unavailable` | Info: a path on a drive that is not connected, reported as unknown rather than missing |
| `leftover.app-data.orphaned` | Info, user scans only: a folder in `%APPDATA%`, `%LOCALAPPDATA%` (and its `Programs`), `LocalLow` or `%ProgramData%` left by software that is gone |

Not flagged: an entry whose only problem is a missing uninstaller, Burn bundles whose package
cache was emptied, Windows Installer entries the installer still knows, and command lines that
cannot be resolved unambiguously.

An application data folder is reported only when nothing in it changed for a year; it holds no
program; no installed or packaged app, service, task, startup entry, shortcut, App Paths or
`PATH` entry, firewall rule, shell extension, program Windows recorded as run, or folder on a
local fixed drive shares a word of its name or points into it; and something shows the software
was removed: a game engine log in it, or a registration naming a program or folder that no
longer exists. Software run from a share or removable drive leaves no such trace and is not
reported.

Removable and undoable: installed-app entries, `Run`/`RunOnce` values, `PATH` entries and shell
extension handlers; the current user's directly, machine-wide ones with administrator rights. A
`PATH` entry written more than once in the same value is not offered, since which copy to remove
would be a guess. Scheduled tasks, services and all-users Startup shortcuts would need a kind of
removal Decruft does not offer yet. Per-user Startup shortcuts and firewall rules are reported
only. For firewall rules this is deliberate: the only supported interfaces that delete a rule by
its unique id and recreate it faithfully are the PowerShell `NetSecurity` cmdlets, which the
helper does not run, and the COM interface removes rules by display name, which several rules can
share.

## `drivers`: driver packages and vulnerable drivers

Third-party driver packages (`oemNN.inf`) are checked against every device the machine has seen,
connected or not, and against the services that run from them. Printer and network-component
packages, and packages that cannot be installed on a device, are not judged. If device usage
cannot be read completely, the scan fails instead of guessing.

| Rule | Reports |
| --- | --- |
| `driver.package.superseded` | A package no device uses, with a newer version of the same driver in the store. Removable with administrator rights, as `pnputil /delete-driver` does; Windows refuses if a device uses it. Permanent |
| `driver.package.unused` | Info: a package no device uses and with no newer version; it may belong to a printer, a software component or a device that is not plugged in. Not offered |
| `driver.vulnerable.known` | A driver file in the LOLDrivers snapshot, matched by SHA-256 and Authenticode SHA-256 |
| `driver.vulnerable.list-checked` | Info, every scan: the list's date and how many files were checked |
| `driver.vulnerable.list-outdated` | Info: the snapshot is more than six months old |

The files compared are the image of every driver service, running or not, every `.sys` file in
`System32\drivers` and in third-party driver-store packages. Copies of one file are one finding
listing every location, named after the service and package it belongs to. It is high when the
driver is malicious, loaded or registered to start, medium when the file is only present. It is
never offered for removal: the fix is to update or uninstall the software it belongs to. No match
means no match in the list of that date. Microsoft's vulnerable driver blocklist is not bundled
(its rules by signer and version range cannot be checked by hash); whether it and memory
integrity are on is recorded as evidence.

## `junk`: temporary files and caches

The locations are defined in [`crates/core/src/junk/rules.toml`](../crates/core/src/junk/rules.toml),
one rule `junk.<id>` each: user and system temporary files, the Windows Update download and
Delivery Optimization caches, crash dumps, Windows Error Reporting files, the thumbnail and icon
cache, DirectX and AMD shader caches, Chrome, Edge and Firefox caches (not cookies, history or
passwords), and the uv, pip, npm, Cargo, Bun and NuGet caches.

Never reported: the protected folders (the Windows folder, `System32`, `WinSxS`, the Windows
Installer cache, the driver store, Program Files, ProgramData itself and its package cache, the
user profiles, `AppData`, and Documents, Desktop, Pictures, Downloads, Music and Videos wherever
they are redirected); anything reached through a junction or symbolic link; files younger than
the rule's minimum age; and per-user locations that resolve into a machine-wide folder, which
only the machine-wide rule reports.

Junk removal is permanent. Machine-wide locations need administrator rights. A per-user location
that could not be read completely is reported but not removable, since Decruft does not use
administrator rights on a user's folders.

## `privilege`: what lets an ordinary program gain administrator rights

| Rule | Reports |
| --- | --- |
| `privilege.service.binary-changeable` | A service or driver running as LocalSystem, LocalService, NetworkService, a service account or in the kernel, whose file (or `svchost` DLL) can be changed |
| `privilege.service.unquoted-path` | A service with an unquoted path containing spaces, when a program can be created at a path Windows tries first |
| `privilege.task.binary-changeable` | A task that runs as the system, a service account or with full administrator rights, whose program can be changed |
| `privilege.autorun.binary-changeable` | A program the machine-wide `Run`/`RunOnce` values start for everyone, that can be changed |
| `privilege.path.folder-changeable` | A system `PATH` folder that files can be added to |
| `privilege.path.folder-creatable` | A missing system `PATH` folder that can be created |

A file counts as changeable when someone outside the administrators, the system and the service
accounts can write to it, change its or its folder's permissions or owner, or replace it (remove
it and create a file in its folder). Removing alone is not counted: it stops a program but runs no
code. The decision uses the owner and access list of the file and its folder alone; a right a deny
entry names is never counted, and nothing is counted when a deny entry has conditions. Rights of
different groups are combined, which can overstate who can replace a file. Nothing here is
offered for removal: the fix is to correct the permissions. Known gaps:
[SECURITY.md](../SECURITY.md#known-gaps-of-the-privilege-module).

## `startup`: what starts by itself

The scanner lists services and drivers that start at boot or with Windows, trigger-started
services, enabled scheduled tasks with a recurring trigger (hidden ones included), `Run`,
`RunOnce` and policy `Run` values, Startup folder shortcuts, Active Setup components and print
monitors. Entries turned off in Task Manager are left out. For each, it finds the file that
actually runs (the DLL `rundll32` loads, the script a script host or PowerShell `-File` runs, the
program `cmd /c` runs) and says so when that cannot be told. Signatures are verified once per
file, embedded or in an installed catalog, as `WinVerifyTrust` does, with revocation checked
against cached lists only.

| Rule | Reports |
| --- | --- |
| `startup.entry.unsigned` | A program without a valid signature: high when it runs as the system, a service account or in the kernel, medium otherwise. Files that cannot carry a signature are not reported |
| `startup.entry.user-writable-location` | A program in a temporary, Downloads, desktop, Public or browser cache folder, or the Recycle Bin. Per-user installs such as `%LOCALAPPDATA%\Programs` are not reported |
| `startup.entry.script-or-inline-command` | Code written into the command line or fetched: encoded or inline PowerShell, chained `cmd`, `mshta`, `regsvr32` or `rundll32` given a script or URL, `bitsadmin` and `certutil` downloads |
| `startup.task.hidden` | Low: a hidden task that starts at boot or sign-in and runs something Microsoft did not sign for Windows |
| `startup.hijack.ifeo-debugger`, `.silent-process-exit`, `.appinit-dlls`, `.winlogon`, `.boot-execute`, `.lsa-package`, `.wmi-consumer` | High: an Image File Execution Options debugger, a silent process exit monitor, `AppInit_DLLs` (low when `LoadAppInit_DLLs` is off), non-default Winlogon `Shell`, `Userinit`, `Taskman`, `AppSetup` or `VMApplet`, `BootExecute` programs other than `autochk`, LSA packages not signed by Microsoft for Windows, WMI subscriptions that run a command or script |
| `startup.entry.present` | Info: every entry that runs something not signed by Microsoft for Windows, or whose program cannot be told, so that `diff` and the scheduled check notice a new one |

The subject id of `startup.entry.present` is where the entry is registered followed by a hash of
what it runs, with version numbers in folder names left out, so a program swapped behind an
existing name shows as new. A dotted version of three or more numbers in the registration's name,
as in `ContosoUpdaterService12.0.3456.0`, becomes `*`, so an update that renames it does not.

A missing program is a `leftovers` finding and one that non-administrators can change a
`privilege` finding; this module mentions the latter rather than repeating it. Nothing here is
offered for removal or for turning off. Known gaps:
[SECURITY.md](../SECURITY.md#known-gaps-of-the-startup-module).
