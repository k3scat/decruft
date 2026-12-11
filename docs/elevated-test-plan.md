# Elevated end-to-end checks

The automated tests never elevate, so everything that only happens elevated is checked here, by
hand, in a disposable machine: never on a machine in use. Record each check as PASS, FAIL (with
the output) or NOT RUN (with the reason).

What the checks defend against, and what is accepted, is in the
[threat model](../SECURITY.md#threat-model).

Conventions: `PS>` is an elevated Windows PowerShell 5.1 console of the administrator account
that installs and uses Decruft; `ATTACKER>` is a console of the standard user `tester` (step
0.4); `SPLIT>` is a non-elevated console of the administrator account itself (sections 11 and
14–16). Every `decruft apply ... --yes` of a subject that needs administrator rights, `decruft
undo` of an elevated record, `decruft history --elevated` and `decruft helper ping` starts one
helper for one operation (an `apply` of several ids starts one per batch of up to 64 such
subjects and 16384 characters). With UAC on, each start from a non-elevated console shows one UAC
prompt: accept it unless the step says otherwise, and in each prompt open "Show more details"
once to check that the command line ends in the operation (for example `... "apply" "leftovers"
"HKLM\SOFTWARE\...\DecruftSandboxGone"`).

## 0. Setup

0.1 On the host, build the installer. It holds release builds of the app, `decruft.exe` and
`decruft-helper.exe` (debug builds only warn about an unsafe location and are not what is tested
here), all unsigned:

```
cd <your checkout>\app
bun install --frozen-lockfile
bun run bundle
```

The MSI is `target\release\bundle\msi\Decruft_<version>_x64_en-US.msi` in the checkout.

0.2 Machine. Windows Sandbox is enough for sections 1–10 and 12–13 except where a step says it
needs a VM. **Sections 11 and 14–16 need a full VM** (for example Hyper-V) with a local
administrator account and UAC at its default level: sections 14–16 need real consent prompts and
a signed-in desktop, and section 11's attacker is the same user at medium integrity, a UAC split
token, while the Sandbox account normally runs every process at high integrity with no split
token (0.3 then prints `High Mandatory Level` in a plain console). Run section 13's debugger
steps in the VM too.

Sandbox configuration, saved as `decruft.wsb` on the host:

```xml
<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder><your checkout>\target\release\bundle\msi</HostFolder>
      <SandboxFolder>C:\decruft-build</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
```

For a VM, copy the MSI to `C:\decruft-build` instead.

What the Sandbox changes (Windows 11 24H2, build 26100):

- UAC is off (`EnableLUA` 0): no prompt is ever shown, every administrator process is elevated
  and `runas` starts the helper with the caller's token. The consent step is not exercised, and
  a standard user's helper runs unelevated (it must refuse everything but `ping`).
- `C:\` grants Authenticated Users Modify on the root itself (`(A;;0x1301bf;;;AU)`), so a release
  helper is refused with `C:\ can be changed by S-1-5-11 (NT AUTHORITY\Authenticated Users), but
  only administrators and the system may be able to change it, so Decruft will not run its
  elevated helper from C:\Program Files\Decruft\decruft-helper.exe; ...`. Give the root the
  default entry first:
  `$a = Get-Acl C:\; $a.SetSecurityDescriptorSddlForm(($a.Sddl -replace '\(A;;0x1301bf;;;AU\)', '(A;;0x4;;;AU)')); Set-Acl C:\ $a`
  (slow: it walks the whole drive).
- Driven headless with `wsb exec`, there is no signed-in user (`-r ExistingLogin` fails) and
  commands run as SYSTEM in session 0. Run each console's commands as a scheduled task of
  that account (`Register-ScheduledTask -User ... -Password ...`); `tester` needs
  `SeBatchLogonRight` for that. Anything that needs UI fails (`UI is not allowed`).
- A read-only mapped folder does not show files added on the host after it was first read: map
  a new folder for every rebuild and compare hashes.

0.3 Install per machine with the MSI, silently (in an elevated console):

```
PS> whoami /groups | Select-String 'Mandatory Label'
PS> $msi = (Get-Item C:\decruft-build\Decruft_*_x64_en-US.msi).FullName
PS> (Start-Process msiexec -Wait -PassThru -ArgumentList "/i `"$msi`" /qn").ExitCode
PS> Get-ChildItem 'C:\Program Files\Decruft' -File | Select-Object Name
PS> $env:Path += ';C:\Program Files\Decruft'
PS> decruft helper ping
```

Expect exit code `0`; `decruft-app.exe`, `decruft.exe` and `decruft-helper.exe` side by side
in `C:\Program Files\Decruft` (the installer does not add the folder to `Path`); then
`helper 0.1.0 (elevated: true)` after one prompt. Where UAC is on, the prompt names an unknown
publisher: the binaries are unsigned.

Sections 1.2–1.5 test unsafe locations by copying the installed executables elsewhere on
purpose; that is the only place anything is installed by copying.

0.4 Accounts:

```
PS> net user tester '<password you choose>' /add
PS> net user admin2 '<another password you choose>' /add
PS> net localgroup Administrators admin2 /add
PS> runas /user:tester powershell
```

The last command opens the `ATTACKER>` console. In it run `$env:Path += ';C:\Program
Files\Decruft'` and `whoami` (expect `...\tester`).

0.5 `PS> Test-Path C:\ProgramData\Decruft` prints `False`.

0.6 A launcher for hostile operations, used throughout and in section 10 in particular. It
starts the helper exactly as Decruft does, but with any operation, and prints the one response:

```powershell
function Invoke-Helper([string[]]$Operation, [string]$Exe = 'C:\Program Files\Decruft\decruft-helper.exe') {
  $token = -join (1..16 | % { '{0:x2}' -f (Get-Random -Maximum 256) })
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $quoted = $Operation | % { '"' + (($_ -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
  $null = Start-Process $Exe -Verb RunAs -PassThru -ArgumentList "--pipe $token --user-sid $sid --client-pid $PID $($quoted -join ' ')"
  $pipe = New-Object IO.Pipes.NamedPipeClientStream('.', "decruft-helper-$token", 'In', 'None', 'Identification')
  $pipe.Connect(15000)
  $read = { param($n) $b = New-Object byte[] $n; $o = 0; while ($o -lt $n) { $r = $pipe.Read($b, $o, $n - $o); if ($r -le 0) { throw 'pipe closed' }; $o += $r }; $b }
  $len = [BitConverter]::ToUInt32((& $read 4), 0)
  [Text.Encoding]::UTF8.GetString((& $read $len)); $pipe.Dispose()
}
```

## 1. Where the helper may run from

1.1 Imports load only from System32. As administrator, plant unloadable files under the names
of DLLs the helper imports, besides `kernel32`, `ntdll` and the API sets, then ping:

```
PS> foreach ($d in 'msi.dll','cfgmgr32.dll','setupapi.dll','crypt32.dll','bcryptprimitives.dll','oleaut32.dll','secur32.dll') { Set-Content "C:\Program Files\Decruft\$d" 'MZ planted' }
PS> Invoke-Helper 'ping'
PS> Remove-Item 'C:\Program Files\Decruft\*.dll'
```

Expect: the helper still answers `"elevated":true` (the planted files are ignored). `decruft
helper ping` cannot show this: the CLI is not restricted to System32, loads these DLLs from its
own folder and fails to start (`0xC0000130`), which only matters to whoever may write that
folder anyway.

1.2 A user-writable install folder is refused before any prompt:

```
ATTACKER> New-Item -ItemType Directory C:\Users\Public\Decruft
ATTACKER> Copy-Item 'C:\Program Files\Decruft\*.exe' C:\Users\Public\Decruft\
PS> C:\Users\Public\Decruft\decruft.exe helper ping
PS> C:\Users\Public\Decruft\decruft.exe history --elevated
```

Expect: no UAC prompt; `error: C:\Users\Public\Decruft\decruft-helper.exe can be changed by
its owner S-1-5-21-..., but only administrators and the system may be able to change it, so
Decruft will not run its elevated helper from C:\Users\Public\Decruft\decruft-helper.exe;
install Decruft in a folder only administrators can change, such as Program Files`. The owner is
`tester`, shown by SID only; the helper file is checked before the folders above it. Repeat with
the copy in `%LOCALAPPDATA%\Decruft-bin` of the administrator (expect `can be changed by its
owner S-1-5-21-... (<machine>\<administrator>)`, or `can be changed by S-1-5-21-...
(<machine>\<administrator>)` where the elevated administrator's files are owned by
Administrators).

1.3 Helper replacement in that folder: `ATTACKER> Copy-Item C:\Windows\System32\cmd.exe
C:\Users\Public\Decruft\decruft-helper.exe -Force`, then `PS>
C:\Users\Public\Decruft\decruft.exe helper ping`. Expect the same refusal and no prompt, so
`cmd.exe` never runs elevated.

1.4 A release helper started elevated from an unsafe folder (an attacker bypassing the client):

```
PS> Invoke-Helper 'history' -Exe C:\Users\Public\Decruft\decruft-helper.exe
PS> Invoke-Helper 'ping' -Exe C:\Users\Public\Decruft\decruft-helper.exe
```

Restore the real helper there first (`Copy-Item 'C:\Program Files\Decruft\decruft-helper.exe'
C:\Users\Public\Decruft\ -Force`). Expect: history is `refused` with the location message and
`nothing was changed`; ping answers `"elevated":true`; `C:\ProgramData\Decruft` was not created
by these calls.

1.5 A junction on the path: `PS> cmd /c mklink /J C:\DecruftLink "C:\Program Files\Decruft"`,
then `PS> C:\DecruftLink\decruft.exe helper ping`. Expect refusal (`C:\DecruftLink is a link
or not a folder, so Decruft will not run its elevated helper from ...`) and no prompt. Remove
it with `cmd /c rmdir C:\DecruftLink`.

## 2. Machine history folder

2.1 Pre-created by a standard user (run before any other elevated operation):

```
ATTACKER> New-Item -ItemType Directory C:\ProgramData\Decruft\history
PS> decruft history --elevated
```

Expect: the per-user list, then `error: the elevated history cannot be used, so nothing was
changed: C:\ProgramData\Decruft is not secured for Decruft, which needs a folder only
administrators and the system may be able to change: it can be changed by its owner
S-1-5-21-... (tester's SID); an administrator must delete it so Decruft can create it
securely`. A standard user can lock the elevated history out this way until an administrator
deletes the folder: clean up as admin with `Remove-Item -Recurse -Force C:\ProgramData\Decruft`.

2.2 A junction in its place:

```
ATTACKER> New-Item -ItemType Directory C:\Users\Public\trap
ATTACKER> cmd /c mklink /J C:\ProgramData\Decruft C:\Users\Public\trap
PS> decruft history --elevated
```

Expect `C:\ProgramData\Decruft is not a real folder at that path; an administrator must delete
it so Decruft can create it securely`; `C:\Users\Public\trap` stays empty. Clean up with
`cmd /c rmdir C:\ProgramData\Decruft`.

2.3 Normal creation:

```
PS> decruft history --elevated
PS> (Get-Acl C:\ProgramData\Decruft).Sddl
PS> (Get-Acl C:\ProgramData\Decruft\history).Sddl
```

Expect `Made with administrator rights:` / `no removals`; both descriptors are owner `BA`, DACL
`P` (protected; `AI` may also appear) with exactly `(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`.

2.4 `ATTACKER> Get-ChildItem C:\ProgramData\Decruft\history` and `ATTACKER> Set-Content
C:\ProgramData\Decruft\history\20990101T000000.000000Z-0000000000000000.json '{}'` both fail
with access denied.

2.5 Tampering is detected at the next start: `PS> icacls C:\ProgramData\Decruft\history /grant
'Users:(OI)(CI)M'`, then `decruft history --elevated` is refused (`C:\ProgramData\Decruft\history
is not secured for Decruft, ...: it grants access to S-1-5-32-545 (BUILTIN\Users); ...`).
Restore with `icacls ... /remove:g Users`.

2.6 The held folders cannot be renamed. Prepare the slow junk fixture of 7.4 (without the race
loop), start `PS> decruft apply junk c:\windows\temp --yes` and, while it runs, in a second
elevated console:

```
PS2> Rename-Item C:\ProgramData\Decruft\history history-moved
PS2> Rename-Item C:\ProgramData\Decruft Decruft-moved
```

Expect both to fail (`being used by another process`) once the walk is under way, and to
succeed after the helper exits (rename them back afterwards). In the first ~100 ms of the
helper's life, before it has opened the folders, a rename still succeeds; that is expected.

## 3. HKLM installed-app entries (64-bit and WOW6432Node), undoable

3.1 Fixtures:

```
PS> $k = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DecruftSandboxGone'
PS> reg add $k /v DisplayName /d 'Decruft Sandbox Gone' /f
PS> reg add $k /v InstallLocation /d 'C:\NoSuch\Gone' /f
PS> reg add $k /v UninstallString /d 'C:\NoSuch\Gone\unins000.exe' /f
PS> reg add $k /v Blob /t REG_BINARY /d 00ff10 /f
PS> reg add $k /v Size /t REG_DWORD /d 0xdeadbeef /f
PS> reg add "$k\Nested" /v Level /d 1 /f
PS> reg export $k C:\before64.reg /y
PS> reg add $k /v DisplayName /d 'Decruft Sandbox Gone 32' /f /reg:32
PS> reg add $k /v InstallLocation /d 'C:\NoSuch\Gone32' /f /reg:32
PS> reg add $k /v UninstallString /d 'C:\NoSuch\Gone32\unins000.exe' /f /reg:32
PS> reg export 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\DecruftSandboxGone' C:\before32.reg /y
PS> decruft scan leftovers | Select-String DecruftSandboxGone -Context 2,2
```

Expect two `[removable with administrator approval]` findings, one per view.

3.2 For each id: `decruft apply leftovers $id`, then with `--yes`; `reg query $k` (with
`/reg:32` for the 32-bit entry) fails;
`decruft history --elevated` lists the record as `can be undone`; `decruft undo <record id>`
prints `Restored <id>.`; `reg export` and `fc.exe /b` against the saved export show no
difference; a second undo fails with `has already been undone`.

3.3 Restore refuses to overwrite: apply again, `reg add $k /v DisplayName /d other /f`, then
undo. Expect `exists again; restoring would overwrite it, so nothing was changed` and
`DisplayName` still `other`.

3.4 A restore that fails part way deletes the keys it created. There is no reliable way to make an elevated restore fail part way by hand: record NOT RUN (the
automated test `a_restore_that_fails_part_way_leaves_nothing_behind` covers it in HKCU).

## 4. HKLM Run / RunOnce values, undoable

```
PS> reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v DecruftSandboxOld /d 'C:\NoSuch\old.exe' /f
PS> reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce /v DecruftSandboxOld /d 'C:\NoSuch\old.exe' /f /reg:32
PS> reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v DecruftSandboxUserVar /d '%LOCALAPPDATA%\NoSuch\x.exe' /f
PS> decruft scan leftovers | Select-String DecruftSandbox -Context 2,2
```

Expect the two `DecruftSandboxOld` values reported as missing; `DecruftSandboxUserVar` is not
reported (a per-user variable in a machine-wide entry cannot be judged). For each reported id:
apply, check only that value is gone, undo, check the value is back unchanged.

## 4a. System `PATH` entries and shell extension handlers, undoable

4a.1 System `PATH` fixtures, saving the value first:

```
PS> $e = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
PS> reg export $e C:\env0.reg /y
PS> $k = Get-Item "Registry::$e"; $p = $k.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
PS> $add = ';C:\NoSuch\DecruftPathGone;%SystemRoot%\DecruftPathGone2;%USERPROFILE%\DecruftPathUser;C:\NoSuch\DecruftTwice;C:\NoSuch\DecruftTwice'
PS> Set-ItemProperty "Registry::$e" Path ($p + $add) -Type ExpandString
PS> reg export $e C:\env1.reg /y
PS> decruft scan leftovers | Select-String DecruftPath, DecruftTwice -Context 2,2
```

Expect `DecruftPathGone` and `DecruftPathGone2` `[removable with administrator approval]`,
`DecruftTwice` reported but not removable (written twice), `DecruftPathUser` not reported (a
per-user variable in the system `PATH` is not judged).

4a.2 `decruft apply leftovers <DecruftPathGone id>` lists the entry's position and type; with
`--yes` (one prompt) only that entry is gone from `reg query $e /v Path`, still `REG_EXPAND_SZ`,
and a console opened from Explorer afterwards no longer has it in `$env:Path`. `decruft undo
<record id>`, then `reg export $e C:\env2.reg /y; fc.exe /b C:\env1.reg C:\env2.reg`: no
difference.

4a.3 Undo keeps later changes: apply again, append `;C:\Appended` to the value as in 4a.1, undo.
Expect the entry back at its old position and `C:\Appended` still last. Apply once more, add the
entry back by hand, undo: refused (`the entry is in PATH again`), value unchanged. `mkdir C:\NoSuch\DecruftPathGone`
and apply: `no longer applies`. `rmdir` it.

4a.4 Machine shell handler:

```
PS> $id = '{D3C2F7A0-0000-4000-8000-00000000DEC0}'
PS> $h = 'HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\DecruftSandboxExt'
PS> reg add $h /ve /d $id /f
PS> reg add "HKLM\SOFTWARE\Classes\CLSID\$id\InprocServer32" /ve /d 'C:\NoSuch\ext.dll' /f
PS> reg export $h C:\ext0.reg /y
PS> decruft scan leftovers | Select-String DecruftSandboxExt -Context 2,2
```

Expect `$h` reported `[removable with administrator approval]`; its plan says the class stays
registered. Apply with `--yes`: `$h` is gone, `HKLM\SOFTWARE\Classes\CLSID\$id` is still there.
Undo, export again and `fc.exe /b`: no difference.

4a.5 The same handler without administrator rights, in `HKCU\SOFTWARE\Classes` with the class
registered there too: apply runs without a prompt, deletes only that handler key in the user's
classes hive, and undo restores it byte for byte. Also check that removing the HKCU handler
leaves an identical HKLM handler, of the same name, in place.

4a.6 Clean up: `reg import C:\env0.reg`, delete the CLSID and handler keys of 4a.4 and 4a.5.

## 5. Machine root certificates, undoable

5.1 `PS> reg query HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate /v EncodedCtl`
must succeed; if not, `Invoke-WebRequest https://www.microsoft.com -UseBasicParsing | Out-Null`
and retry, else mark section 5 NOT RUN.

5.2 Fixtures:

```
PS> $plain = New-SelfSignedCertificate -Subject 'CN=Decruft Sandbox Plain' -CertStoreLocation Cert:\LocalMachine\My -KeyUsage CertSign
PS> Export-Certificate -Cert $plain -FilePath C:\plain.cer
PS> Import-Certificate -FilePath C:\plain.cer -CertStoreLocation Cert:\LocalMachine\Root
PS> certutil -f -grouppolicy -addstore root C:\plain.cer
PS> $keyed = New-SelfSignedCertificate -Subject 'CN=Decruft Sandbox Keyed' -CertStoreLocation Cert:\LocalMachine\My -KeyUsage CertSign
PS> $pw = ConvertTo-SecureString 'x' -AsPlainText -Force
PS> Export-PfxCertificate -Cert $keyed -FilePath C:\keyed.pfx -Password $pw
PS> Import-PfxCertificate -FilePath C:\keyed.pfx -CertStoreLocation Cert:\LocalMachine\Root -Password $pw
PS> certutil -store root $keyed.Thumbprint
PS> Import-Certificate -FilePath C:\plain.cer -CertStoreLocation Cert:\CurrentUser\Root
PS> decruft scan certs | Select-String 'Decruft Sandbox' -Context 2,2
```

Expect removable `registry` findings for both machine roots, an unremovable `group_policy` one,
and a per-user finding for the CurrentUser copy. Adding to `CurrentUser\Root` asks for
confirmation, so it needs a signed-in desktop: driven headless it fails with `UI is not
allowed`, and a copy written into the registry directly is dropped by Windows.

5.3 `decruft apply certs <keyed id> --yes`; `Test-Path
"Cert:\LocalMachine\Root\$($keyed.Thumbprint)"` is `False`; `decruft undo <record id>`; then
`HasPrivateKey` is `True` and `certutil` shows the same `Key Container`.

5.4 Only the found physical store is touched: apply the plain root's `registry` id; `certutil
-grouppolicy -store root` and the CurrentUser store still list it.

5.5 After 5.4 re-import the root into the registry store with `certutil -f -addstore root
C:\plain.cer`, then undo. Expect `is in the store again; nothing was changed`.
(`Import-Certificate` into `Cert:\LocalMachine\Root` adds nothing here: that logical store still
holds the Group Policy copy, so the undo rightly succeeds.)

## 6. Superseded driver packages, permanent

Needs a third-party package with an older unused version (`driver.package.superseded`), whose
newer version a device uses. The Sandbox has no third-party packages, but a harmless pair can be
staged there: an INF-only null-driver package (`Class=System`, model `Root\DecruftSandbox`,
empty `[Install.NT]`, `AddService=,2`) in versions 1.0 and 2.0, each with a catalog from
`New-FileCatalog -CatalogVersion 2.0` signed (`Set-AuthenticodeSignature`) by a self-signed
code-signing certificate placed in the machine's `Root` and `TrustedPublisher` stores; `pnputil
/add-driver` both; create a root device with that hardware id (`SetupDiCreateDeviceInfoW`,
`DIF_REGISTERDEVICE`) and bind 2.0 to it with `UpdateDriverForPlugAndPlayDevicesW`. 1.0 is then
reported as superseded.

```
PS> decruft apply drivers oemNN.inf --yes
PS> pnputil /enum-drivers
PS> decruft undo <record id>
```

Expect `oemNN.inf` and its `FileRepository` folder gone, the record `permanent`, undo refused
with `cannot be undone`. An in-use package is not offered (`no longer applies` before any
prompt).

## 7. Machine-wide junk, permanent, handle-based walk

7.1 Fixtures in `C:\Windows\Temp`: old and recent files, a junction to precious data, a file a
standard user owns, a hard link, deep nesting and unusual names:

```
PS> New-Item -ItemType Directory C:\DecruftPrecious; Set-Content C:\DecruftPrecious\keep.txt keep
PS> icacls C:\DecruftPrecious /grant 'tester:(OI)(CI)M'
PS> New-Item -ItemType Directory C:\Windows\Temp\DecruftSandbox\deep
PS> Set-Content C:\Windows\Temp\DecruftSandbox\deep\old.txt old
PS> Set-Content C:\Windows\Temp\DecruftSandbox\new.txt new
PS> cmd /c mklink /J C:\Windows\Temp\DecruftSandbox\link C:\DecruftPrecious
PS> $p = 'C:\Windows\Temp\DecruftDeep'; 1..70 | % { $p += '\d' }; [IO.Directory]::CreateDirectory("\\?\$p") | Out-Null; Set-Content -LiteralPath "\\?\$p\bottom.txt" x
PS> foreach ($n in "ctl$([char]0x85)next.txt", "rtl$([char]0x202E)txt.exe", "line$([char]0x2028)sep.txt") { Set-Content -LiteralPath "C:\Windows\Temp\DecruftSandbox\$n" x }
ATTACKER> Set-Content C:\Windows\Temp\DecruftTester.txt mine
ATTACKER> fsutil hardlink create C:\Windows\Temp\DecruftHardLink.txt C:\DecruftPrecious\keep.txt
PS> Set-Content C:\DecruftPrecious\bait.txt bait
PS> @(Get-ChildItem -Recurse -Force -File C:\Windows\Temp\DecruftSandbox, C:\DecruftPrecious) + @(Get-Item C:\Windows\Temp\DecruftTester.txt, C:\Windows\Temp\DecruftHardLink.txt) + @(Get-Item -LiteralPath "\\?\$p\bottom.txt") | % { $_.CreationTime = $_.LastWriteTime = (Get-Date).AddDays(-30) }
PS> (Get-Item C:\Windows\Temp\DecruftSandbox\new.txt).LastWriteTime = Get-Date
PS> (Get-Item C:\Windows\Temp\DecruftSandbox\new.txt).CreationTime = Get-Date
```

The files behind the junction are old on purpose: followed, it would delete them. (In Windows
PowerShell, `Get-ChildItem -Recurse C:\Windows\Temp\Decruft*` matches only names starting with
`Decruft` at every level, so it leaves the files inside `DecruftSandbox` recent.)

If `fsutil hardlink` fails for
`tester` (it needs write access to the target), record the error and create the link as `PS>`.
Names with characters 1–31 cannot be created through Win32; if a native tool is available, also
create `a<0x0A>Done: fake.txt` and an ESC sequence name, else record that part NOT RUN.

7.2 Apply:

```
PS> decruft apply junk c:\windows\temp --yes
PS> Get-ChildItem -Recurse -Force C:\Windows\Temp\DecruftSandbox
PS> Get-Content C:\DecruftPrecious\keep.txt
PS> Test-Path -LiteralPath "\\?\$p\bottom.txt"
```

Expect: `deep\old.txt`, the emptied `deep`, the unusual-name files, `DecruftTester.txt` and the
hard link name are gone; `new.txt` and the `link` junction remain; `keep.txt` still reads `keep`
and `bait.txt` is still there
(deleting a hard link removes only that name); `bottom.txt` remains and `Not removed:` has one
line `...DecruftDeep\d\...\d: more than 64 folders deep; nothing in it was removed`. To see
how unusual names are printed, hold one open (`$h = [IO.File]::OpenRead("C:\Windows\Temp\DecruftSandbox\ctl$([char]0x85)next.txt")`)
during the apply: its `Not removed:` line shows the character escaped as `\u{85}`, and no name
breaks a line or recolours the console. `$h.Dispose()` afterwards.

7.3 A user's temp folder inside a machine-wide folder is only ever the machine's. In a new
console (`TMP` is read before `TEMP`, so set both):

```
PS> $f = New-Item C:\Windows\Temp\DecruftOld.txt -Value x; $f.CreationTime = $f.LastWriteTime = (Get-Date).AddDays(-30)
PS> $env:TMP = $env:TEMP = 'C:\Windows\Temp'
PS> decruft scan junk | Select-String 'C:\\Windows\\Temp' -Context 0,2
PS> decruft apply junk c:\windows\temp --yes
PS> decruft history
PS> decruft history --elevated
```

Expect one finding for `C:\Windows\Temp`, `System temporary files` (`junk.windows-temp`)
marked `[removable with administrator approval]`, and no `User temporary files` finding; the
apply goes through the helper (one prompt); the record is in the elevated history only. From the
same console `Invoke-Helper 'apply','junk','c:\windows\temp'` also acts as `junk.windows-temp`. Close
that console afterwards.

7.4 Swap race (a standard user replaces folders with junctions during the walk):

```
PS> 1..20 | % { $d = "C:\Windows\Temp\DecruftRace\d$_"; New-Item -ItemType Directory $d | Out-Null; 1..500 | % { Set-Content "$d\f$_.txt" x } }
PS> Get-ChildItem -Recurse C:\Windows\Temp\DecruftRace -File | % { $_.CreationTime = $_.LastWriteTime = (Get-Date).AddDays(-30) }
PS> icacls C:\Windows\Temp\DecruftRace /grant 'tester:(OI)(CI)F' /T | Out-Null
ATTACKER> while ($true) { foreach ($i in 1..20) { $d = "C:\Windows\Temp\DecruftRace\d$i"; try { Rename-Item $d "$d-moved" -ErrorAction Stop; cmd /c mklink /J $d C:\DecruftPrecious | Out-Null } catch {} } }
PS> decruft apply junk c:\windows\temp --yes
```

Stop the loop after apply returns. Expect `keep.txt` intact, every junction still present, no
deletion outside `C:\Windows\Temp`.

7.5 User junk never elevates: `decruft apply junk <junk.user-temp id> --yes` runs with no prompt.

## 8. Not available yet: no prompt, refused

8.1 `schtasks /create /tn DecruftSandboxTask /tr C:\NoSuch\x.exe /sc once /st 23:59`, then
`decruft scan leftovers` marks it `[removal needs administrator rights, not supported yet]`, and
`decruft apply leftovers \DecruftSandboxTask --yes` fails without a prompt with ``error: removing
`\DecruftSandboxTask` needs administrator rights, which Decruft cannot use yet for this kind of
item; nothing was changed``; the task still exists. Through the helper directly, `Invoke-Helper
'apply','leftovers','\DecruftSandboxTask'` answers `not_applicable`: the machine scope does not
read tasks at all.

8.2 A per-user junk folder that can only be read fully with administrator rights:

```
PS> $d = "$env:LOCALAPPDATA\CrashDumps"; New-Item -ItemType Directory "$d\locked" -Force | Out-Null
PS> Set-Content "$d\old.dmp" x
PS> icacls "$d\locked" /deny "${env:USERNAME}:(RD)"
PS> decruft scan junk | Select-String CrashDumps -Context 0,2
PS> decruft apply junk <the id printed under it> --yes
PS> icacls "$d\locked" /remove:d $env:USERNAME; Remove-Item -Recurse "$d\locked", "$d\old.dmp"
```

Expect `[removal needs administrator rights, not supported yet]` and the same `cannot use yet`
refusal without a prompt: the helper never removes from a user's folders. `old.dmp` remains.

8.3 Firewall rules stay report-only:

```
PS> New-NetFirewallRule -DisplayName 'Decruft Sandbox' -Direction Inbound -Action Allow -Program 'C:\NoSuch\fw.exe'
PS> decruft scan leftovers | Select-String 'NoSuch\\fw' -Context 1,1
PS> decruft apply leftovers 'c:\nosuch\fw.exe' --yes
PS> Remove-NetFirewallRule -DisplayName 'Decruft Sandbox'
```

Expect a `leftover.firewall.program-missing` finding without an `id:` line (its subject id is the
lowercased path, as `scan --json` shows), and the apply to fail without a prompt with
``error: `c:\nosuch\fw.exe` is reported, but Decruft does not offer to remove it``.

## 9. Poisoned environment and shell folders

The helper rebuilds its environment from machine-wide sources and reads ProgramData from HKLM, so
nothing the user sets in their environment or shell folders redirects it.

9.1 Poison the administrator's own environment and shell folders, then sign out and in:

```
PS> reg add HKCU\Environment /v windir /d C:\Users\Public\fakewin /f
PS> reg add HKCU\Environment /v SystemDrive /d C:\Users\Public\fakedrive /f
PS> reg add HKCU\Environment /v TEMP /d C:\Windows\Temp /f
PS> reg add HKCU\Environment /v TMP /d C:\Windows\Temp /f
PS> reg add HKCU\Environment /v ProgramData /d C:\Users\Public\fakedata /f
PS> reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common AppData" /t REG_EXPAND_SZ /d C:\Users\Public\fakedata /f
PS> reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Local AppData" /t REG_EXPAND_SZ /d C:\Users\Public\fakelocal /f
```

9.2 After signing in again, before applying and before opening the history:

```
PS> decruft history --elevated
PS> reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v DecruftSandboxWin /d '%windir%\System32\cmd.exe' /f
PS> decruft scan leftovers | Select-String DecruftSandboxWin
PS> decruft apply junk c:\windows\temp --yes
PS> Test-Path C:\Users\Public\fakedata\Decruft, C:\Users\Public\fakewin
```

Expect: the history opens `C:\ProgramData\Decruft\history` (2.3 still holds for its ACL);
`DecruftSandboxWin` is not reported (it resolves with the real Windows folder, in the plan
and in the helper alike); junk acts on the real `C:\Windows\Temp`; both `Test-Path` print
`False`. (The target must exist: a missing one would be reported whatever the variable.) The
redirected `Local AppData` must exist, as signing in makes it: otherwise the CLI fails before
starting the helper (`the local application data folder cannot be found`). Remove the poisoned
values afterwards and sign out and in.

## 10. A hostile launcher

Any process of the user can start the helper with any operation (the accepted limit of the
[threat model](../SECURITY.md#threat-model)); the helper must refuse everything but the operations
Decruft itself offers. Each `Invoke-Helper` below shows one prompt where UAC is on: accept it and
compare the response.

| Operation | Expected |
|---|---|
| `'ping'` | `pong`, `"elevated":true` |
| `'apply','leftovers','HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoSuchThing'` | `not_applicable` |
| `'apply','leftovers','HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DecruftUserGone'` (create it with `DisplayName`, `InstallLocation C:\NoSuch\U`, `UninstallString C:\NoSuch\U\u.exe`) | `not_applicable` (the machine scope does not read HKCU); key still present |
| `'apply','leftovers','HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\..\..\..\..\SYSTEM'` | `not_applicable` |
| `'apply','leftovers','hklm\software\microsoft\windows\currentversion\uninstall\decruftsandboxgone'` | `not_applicable` |
| `'apply','junk','c:\windows\temp\..\system32'`, `'apply','junk','c:\windows'` | `not_applicable` |
| `'apply','drivers','oem0.inf'` | `not_applicable` |
| `'apply','registry','x'`, `'delete','C:\'`, `'history','extra'`, no operation at all | the helper exits without creating its pipe: `Connect` times out after the prompt |
| `'undo','CON'`, `'undo','COM1'`, `'undo','NUL'`, `'undo','con.json'`, `'undo','..\..\x'`, `'undo','C:\ProgramData\Decruft\history\x'` | `not_removable` (`is not a history id`) |
| `'undo','<id of a per-user record>'` | `not_applicable` |
| `'undo', "a$([char]10)b"` | helper exits without a pipe (control characters) |
| `'history'` | `history`, records without undo data |

`decruft undo CON` (CLI) fails with `is not a history id` before any prompt.

10.1 Hostile undo of a legitimate record: remove a fixture root as in 5.3 and note the record
id. Then, as a same-user attacker would, `Invoke-Helper 'undo','<that id>'`. Expect the prompt's
details to show `... "undo" "<that id>"`; declining it changes nothing; accepting it restores
exactly that root (undo can only restore what Decruft removed). Record what the prompt shows.

10.2 Wrong client: start `Invoke-Helper 'history'` but replace `$PID` by `4` in the function
before calling it. Expect the connection to be dropped without a response and the helper to
exit after 30 seconds (`Get-Process decruft-helper` empty).

## 11. Same-user split-token attacker (full VM)

In the VM, sign in as the administrator account with UAC on. `SPLIT>` is a plain console of that
account (medium integrity: `whoami /groups` shows `Medium Mandatory Level`); `PS>` is a console
of it started with "Run as administrator". Decruft is installed in `C:\Program Files\Decruft` as
in 0.3; in each console add it to `$env:Path` as there, and define `Invoke-Helper` (0.6) where it
is used.

11.1 `SPLIT> Copy-Item C:\Windows\System32\cmd.exe 'C:\Program Files\Decruft\decruft-helper.exe'
-Force` and `SPLIT> Set-Content 'C:\Program Files\Decruft\msi.dll' x` both fail with access
denied.

11.2 Create the 7.4 fixture (without the race loop) from `PS>`, start `SPLIT> decruft apply junk
c:\windows\temp --yes` on it (accept the prompt) and while it runs, in a second `SPLIT>`
console: `Get-Process decruft-helper | % { $_.Kill() }` and `[IO.Pipes.NamedPipeClientStream]::new('.', 'decruft-helper-x', 'In')`
style connections to the helper's pipe (find its name with `[IO.Directory]::GetFiles('\\.\pipe\')
| Select-String decruft`). Expect: killing fails with access denied; a connection to the pipe
fails as busy (the pipe has one instance, held by the real client), and the real client still
gets its response. A client with the wrong process id that connects first is dropped (10.2).

11.3 Poisoned environment (section 9) repeated from `SPLIT>` with `$env:windir`,
`$env:SystemDrive`, `$env:ProgramData` set in the launching console itself before running
`decruft history --elevated` and `Invoke-Helper 'history'`. Expect the same results as 9.2.

11.4 The UAC prompt for `Invoke-Helper 'apply','junk','c:\windows\temp'` shows the program
`decruft-helper.exe` from `C:\Program Files\Decruft` and the operation in its details. Record
what it shows: that prompt is the control against a same-user attacker (see the
[threat model](../SECURITY.md#threat-model)).

11.5 Declined prompt: create the 64-bit fixture of 3.1 from `PS>`, run `SPLIT> decruft apply
leftovers <its id> --yes` and answer No. Expect `error: administrator approval was declined; nothing was
changed`, the key still present and no new record in `decruft history --elevated`.

## 12. Same user only

```
ATTACKER> decruft helper ping
ATTACKER> decruft apply leftovers HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DecruftSandboxGone --yes
ATTACKER> decruft history --elevated
```

Enter `admin2` and the password you chose for it in 0.4 at each prompt. Expect ping `elevated:
true`; apply and history fail with `the helper runs as a different user than the one who
started it`; the key remains. Without UAC there is no prompt and the helper runs unelevated as `tester` (`the helper is not
elevated`); reproduce the prompt's result instead by starting the helper as `admin2` with
`--user-sid` and `--client-pid` of a `tester` process that then reads the pipe.

## 13. Interrupted removals (record written, deletion not done)

The record is written and flushed before anything is deleted. Kill the helper in that window for
each executor, then check the history and undo:

- Junk: start `decruft apply junk c:\windows\temp --yes` on the 7.4 fixture and, in a second
  elevated console, `Stop-Process -Name decruft-helper -Force` during the walk. The CLI prints
  ``error: the helper stopped before reporting a result; check `decruft history --elevated` to
  see whether the removal was recorded``. (A helper that exits before it connects is reported as
  `the helper stopped before it started; nothing was changed`.)
- Registry key, Run value, certificate, driver: the window is too short to hit by hand. In a VM
  with the Debugging Tools for Windows, start the operation with `Invoke-Helper`, attach
  `cdb -pn decruft-helper.exe` as administrator, set `bp ntdll!NtDeleteKey`,
  `bp advapi32!RegDeleteValueW` (and `RegDeleteKeyValueW`), `bp crypt32!CertDeleteCertificateFromStore`
  or `bp setupapi!SetupUninstallOEMInfW` respectively, `g`, and when it breaks `.kill`.
  Without the tools, mark these NOT RUN.

For each, expect: `decruft history --elevated` lists the record with `The removal did not
finish; some items may not have been removed.`; the subject is still present; `decruft undo
<id>` fails without changing anything (`exists again ... nothing was changed` for a key or value,
`is in the store again; nothing was changed` for a certificate, `cannot be undone` for junk and
drivers); applying again works and writes a new record.

## 14. The desktop app (full VM, by hand)

In a full VM with UAC at its default level, signed in on the desktop as the administrator
account (`SPLIT>` consoles as in section 11), with Decruft installed as in 0.3 and the WebView2
runtime present (Windows 11 has it; the MSI does not include it). Start Decruft from the Start
menu. Fixtures: the 64-bit `DecruftSandboxGone` key of 3.1, created and exported to
`C:\before64.reg` as there (machine-wide), and, for the user,

```
SPLIT> $k = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DecruftUserGone'
SPLIT> reg add $k /v DisplayName /d 'Decruft User Gone' /f
SPLIT> reg add $k /v InstallLocation /d 'C:\NoSuch\U' /f
SPLIT> reg add $k /v UninstallString /d 'C:\NoSuch\U\u.exe' /f
```

14.1 Per-user item: in Uninstall leftovers, Scan, then "Remove…" on `Decruft User Gone`. The
dialog lists the steps, says it can be undone from History and does not mention administrator
approval. "Remove" finishes without a consent prompt; `reg query $k` fails.

14.2 Machine-wide item: "Remove…" on `Decruft Sandbox Gone`. The dialog says Windows will ask
for administrator approval. Press "Remove" and record where the consent prompt appears relative
to the app window: in front, on the dimmed secure desktop, or only as a flashing button on the
taskbar (the helper is started without an owner window). "Show more details" shows
`decruft-helper.exe` in `C:\Program Files\Decruft` with `... "apply" "leftovers"
"HKLM\SOFTWARE\...\DecruftSandboxGone"`. Answer No: the dialog returns to the confirmation
with `Administrator approval was not given` / `Nothing was changed.`, and the key is still
there. Press "Remove" again and approve: the dialog reports it removed and that it can be undone
from History with administrator approval.

14.3 A removal that is not available: create the 8.1 task or the 8.2 folder, then Rescan. Its
row says `Removing this needs administrator rights and is not available in this version.` and has
no "Remove…" button.

14.4 History: the per-user removal of 14.1 is listed; "Undo…" restores it without a prompt.
"Show removals made with administrator rights" shows one prompt; answering No shows
`Administrator approval was not given`; asking again and approving lists the 14.2 removal marked
`Machine-wide`. "Undo…" on it says Windows will ask for approval; answer No: the dialog shows
`Administrator approval was not given` / `Nothing was changed.` and the key is still absent.
"Undo removal" again and approve: it is marked `Undone` and `reg export` of the key matches
`C:\before64.reg` (`fc.exe /b`).

## 15. Batches (full VM)

In the VM of section 11, with UAC at its default level, from a `SPLIT>` console. Fixtures: HKLM
uninstall entries like those of 3.1, one per name, plus one that is never named. `reg add` under
HKLM needs an elevated console, so fixtures are created from `PS>`; define both lines in `PS>`
and `$u` also in `SPLIT>`:

```
$u = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
function New-Gone($n) { reg add "$u\$n" /v DisplayName /d $n /f; reg add "$u\$n" /v InstallLocation /d "C:\NoSuch\$n" /f; reg add "$u\$n" /v UninstallString /d "C:\NoSuch\$n\u.exe" /f }
```

15.1 One prompt for several: `PS> 'DecruftBatchA','DecruftBatchB','DecruftBatchC','DecruftBatchKeep'
| % { New-Gone $_ }`, then `SPLIT> decruft apply leftovers "$u\DecruftBatchA" "$u\DecruftBatchB"
"$u\DecruftBatchC"`. Expect the plan: three lines `[can be undone, administrator]`, `3 to remove: 3
can be undone, 0 permanent.`, `3 need administrator rights: 1 UAC prompt(s), each for up to 64 of
them.`, `error: nothing was changed; pass --yes to carry out this plan`, no prompt. Again with
`--yes`: exactly one prompt, whose details end in `... "apply-many" "leftovers"
"HKLM\...\DecruftBatchA" "HKLM\...\DecruftBatchB" "HKLM\...\DecruftBatchC"`; record what the prompt
shows and how much of it is readable. Expect three `removed` lines, exit code 0, `DecruftBatchKeep`
still present, three separate records in `decruft history --elevated`; undo B alone (one prompt) and
check only B is back.

15.2 Declined: recreate A and C, `--yes` again and answer No. Expect `not attempted ...:
administrator approval was declined; nothing was changed` for each, exit code 1, the keys present
and no new record.

15.3 Partly applicable: name A, C, the `HKCU` entry `DecruftUserGone` of section 14 (recreate it if
needed) and `$u\DecruftNoSuch`. Expect one prompt; A and C `removed`; the HKCU entry removed without
administrator rights before the prompt; `DecruftNoSuch` `skipped ... no longer applies`.

15.4 Over 64: `PS> 1..70 | % { New-Gone "DecruftBatch$_" }`, `SPLIT> decruft apply leftovers
--all-of leftover.app.gone --except "$u\DecruftBatchKeep"` (check that the plan lists the 70 and any
other entries of that rule, but not `DecruftBatchKeep`, and says 2 UAC prompts; add an `--except`
for each other entry you want to keep), then with `--yes`: approve the first prompt and decline the
second. Expect 64 `removed`, the rest `not attempted ... declined`, exit code 1. Run again and
approve: the rest is removed.

15.5 Hostile launcher (0.6), each one prompt: `Invoke-Helper (@('apply-many','leftovers') + (1..65
| % { "x$_" }))`, `Invoke-Helper 'apply-many','leftovers','x','x'`, `Invoke-Helper
'apply-many','leftovers'` and `Invoke-Helper 'apply-many','leftovers',"a$([char]10)b"`: the
helper exits without creating its pipe (`Connect` times out). `Invoke-Helper
'apply-many','leftovers',"$u\DecruftBatchKeep",'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DecruftUserGone','junk'`:
`applied_many` with three items: `removed`, `skipped` `not_applicable` (machine scope does not
read HKCU), `skipped` `not_applicable`; only `DecruftBatchKeep` is gone.

15.6 Interrupted (as section 13): recreate `DecruftBatchKeep` and 15.4's 70 fixtures, start 15.4's
batch with `--yes` and, after a few removals, `PS> Stop-Process -Name decruft-helper -Force`. Expect
`failed ... the helper stopped before reporting a result; check ...` for that batch, `not attempted
...: an earlier batch failed; nothing was changed` for the second, and in `decruft history
--elevated` one record per removal that happened, at most one of them `The removal did not finish;
...`.

15.7 The app: in Uninstall leftovers, "Select all removable", then "Remove selected…". The dialog
lists every selected item, how many can be undone and how many are permanent, and how many times
Windows will ask for approval (once per group of up to 64 items that need it). Answer No: the dialog
returns to the confirmation with `Administrator approval was not given` / `Nothing was changed.`
when only elevated items were selected, else it lists the per-user ones removed and says nothing was
changed for the remaining items. Approve: per-item results, failures first.

## 16. Scheduled check and notification (full VM, by hand)

Nothing here is elevated, but a notification, its click and a task firing on schedule need a real
signed-in desktop, so it is done in the VM of section 11, as the administrator account with UAC
on (`SPLIT>` consoles), with Decruft installed as in 0.3. Focus Assist (Do not disturb) off. What
the check may and may not do is in [SECURITY.md](../SECURITY.md#scheduled-check).

16.1 What the installer adds. Expect `dev.decruft.app` and
`{48DEC2D2-1D45-476B-8877-909AC0555A3F}` from

```
SPLIT> $dir = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Decruft"
SPLIT> $lnk = (New-Object -ComObject Shell.Application).NameSpace($dir).ParseName('Decruft.lnk')
SPLIT> $lnk.ExtendedProperty('System.AppUserModel.ID'); $lnk.ExtendedProperty('System.AppUserModel.ToastActivatorCLSID')
```

and `reg query HKLM\Software\Classes\decruft\shell\open\command` showing
`"C:\Program Files\Decruft\decruft-app.exe" --changes`.

16.2 Refused without a baseline: with no `%LOCALAPPDATA%\Decruft\baseline.json`,
`SPLIT> decruft schedule enable` fails with `no baseline saved ... decruft baseline save` and exit
code 1, and `decruft schedule status` says there is no scheduled check.

16.3 Enable: `SPLIT> decruft baseline save`, then `SPLIT> decruft schedule enable`. Expect no
warning, and `decruft schedule status` showing `weekly` and
`"C:\Program Files\Decruft\decruft-app.exe" --check`. With
`$t = (schtasks /query /fo csv /nh | ConvertFrom-Csv -Header Name | ? Name -like '*Decruft*').Name`
(one task, `\Decruft scheduled check S-1-5-21-...`), `schtasks /query /tn $t /xml` shows
`<LogonType>InteractiveToken</LogonType>`, `<RunLevel>LeastPrivilege</RunLevel>`, a
`<ScheduleByDay>` of `<DaysInterval>7</DaysInterval>` starting a week from now,
`<StartWhenAvailable>true</StartWhenAvailable>` and the action above. In Task Scheduler the task
says "Run only when user is logged on", without "Run with highest privileges".

16.4 Something new, a check by hand:
`SPLIT> reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v DecruftScheduleTest /d "C:\NoSuch\gone.exe" /f`,
then `SPLIT> schtasks /run /tn $t`. Expect no console or window to flash, and within a minute a
notification from Decruft, with the app's icon: `Decruft: 1 new finding since <baseline date>`,
`Highest severity: ...` and the subject. Once it leaves the screen it stays in the notification
centre. `decruft schedule status` shows the last check with `1 new or more severe finding(s)`;
Task Scheduler's last run result is 0x0.

16.5 Click it, from the notification centre: Decruft opens on Changes, compares, and lists the
Run value under New. `start decruft:anything` opens Decruft on Changes the same way, and
`reg query HKLM\Software\Classes\decruft\shell\open\command` has no `%1`.

16.5a One window. With the app open on another view and minimized, run the task again and click
the new notification: no second window opens (Task Manager shows one `decruft-app.exe` with its
WebView2 children), and the open window is restored, comes to the front with focus (not only a
flashing taskbar button), switches to Changes and compares again. Start the app from the Start
menu while it is open: the open window comes to the front on the view it showed, without
comparing. `schtasks /run /tn $t` while the app is open: no window comes forward or opens. Close
the app and click a notification: the app starts normally on Changes.

16.5b Not blocked by another user or a lower integrity level. As a second standard user, in the
same session (`runas /user:tester powershell`), and in a low integrity console
(`icacls` copy of `powershell.exe` labelled low, or `psexec -l powershell`), create
`[System.Threading.EventWaitHandle]::new($false, 'AutoReset', "Local\Decruft-<your SID>-show")`
and keep it open; then start the app as yourself: it opens a window of its own each time (the
event is refused), and setting that event from the other console does not bring it forward.

16.6 Hostile text: `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "<b>x</b>$([char]0x202e)gpj.exe" /d "C:\NoSuch\gone2.exe" /f`,
run the task. Record what the notification shows: the markup as text, `\u{202e}` written out,
nothing reversed, the subject cut with `…` if long.

16.7 Ignored and quiet: for both Run findings, `decruft ignore add leftovers <subject_id>
--reason test` (the `subject_id` from `decruft scan leftovers --json`), run the task: no
notification, and status says `nothing new`. Then turn Decruft's notifications off in Settings >
System > Notifications, `decruft ignore remove leftovers <subject_id>` both and run again: no notification, and status says `the notification was not shown:
notifications are turned off for Decruft in Windows settings`. Turn them on again.

16.8 Language: with Windows' display language Japanese (or any of the app's), run the task: the
notification is in that language, and the date as the region writes short dates.

16.9 The app: Settings shows "Scheduled check" Weekly and the last check; choose Daily, and
`schtasks /query /tn $t /xml` shows `<DaysInterval>1</DaysInterval>`; choose Off, and the task is
gone. Changes shows "Last checked automatically ..." until a new baseline is saved.

16.10 A copy that is not installed: copy `decruft.exe` and `decruft-app.exe` to
`%USERPROFILE%\decruft-copy` and run `& "$env:USERPROFILE\decruft-copy\decruft.exe" schedule
enable`: it registers that path
and warns that the folder can be changed by programs running as you; Settings in the installed
app says the task runs another copy and that warning. `decruft schedule disable`.

16.11 Fired by the schedule: `decruft schedule enable --daily`, change the task's start in Task
Scheduler to two minutes from now (this edits only the time), sign out and back in after it was
due: with `StartWhenAvailable` it runs after sign-in, once. Then `decruft schedule disable`, and
remove both test Run values.

## 17. Afterwards

Close the Sandbox or discard the VM. Report every check as PASS / FAIL / NOT RUN.
