# Ignore list, baseline and scheduled check

The ignore list, the baseline and the last scheduled check are `ignore.json`, `baseline.json` and
`check.json` in `%LOCALAPPDATA%\Decruft`. Any program running as you can rewrite them, which is
why they only label and compare: see [SECURITY.md](../SECURITY.md#threat-model).

## Ignoring findings

A finding you accept, such as your company's proxy root, can go on the ignore list with a reason.
Ignored findings are labelled, never hidden: a scan lists them last, under "Ignored", with the
reason and date; every count says how many of its findings are ignored and of which severity; and
they can still be removed. `scan --hide-ignored` leaves them out of the text but still counts
them. A finding's `subject_id` and `rule` are in `decruft scan <module> --json`.

```
decruft ignore add certs "<subject_id>" --rule cert.root.not-in-program --reason "Our proxy's root"
decruft ignore list
decruft ignore remove certs "<subject_id>" --rule cert.root.not-in-program
```

`--rule` is needed only when the subject has several findings.

## Baseline and diff

A baseline is a snapshot of the findings. `diff` scans again and lists what is new, what was
resolved and what changed severity, with ignored findings labelled.

```
decruft baseline save                # every module except junk, whose findings come and go
decruft baseline show                # when it was taken and what it covers
decruft diff                         # what changed since
decruft diff --fail-on-new           # exit status 2 when a new finding is not ignored
```

`diff` exits with status 1 when a module could not be scanned or a module it was given is not
covered by the baseline; their findings are not reported as resolved. Given no modules, it
compares those the baseline covers and names the default modules it does not, such as one added
by an upgrade, without failing; `baseline show`, the scheduled check and the app name them too.
Save a new baseline to include them.

The desktop app offers the same: an "Ignore…" action on each finding, a collapsed "Ignored"
section in each module, and a Changes view to save and compare with a baseline.

## Scheduled check

The comparison can run by itself, daily or weekly, and show a Windows notification when there are
new findings that are not ignored, or findings whose severity rose. Clicking the notification
opens the app on Changes and compares again. It needs a saved baseline, changes nothing and never
replaces the baseline.

```
decruft schedule enable              # weekly, from a week after now, at this time of day
decruft schedule enable --daily
decruft schedule status              # the task, and when the last check ran and what it found
decruft schedule disable
```

The same is in the app's Settings. The check is a task in your own Task Scheduler,
`\Decruft scheduled check <your SID>`, that runs `decruft-app.exe --check` from the folder of the
`decruft.exe` or app that set it up, as you, only while you are signed in and without
administrator rights; a check missed while the machine was off runs at the next chance. The app
is used because a console program would flash a window at every run; given `--check`, it exits
before opening one. The notification is in the system's display language and needs the installed
app: Windows shows notifications only for an app with a Start menu shortcut, so a check scheduled
from a build that was not installed records its result but shows nothing. Its limits are in
[SECURITY.md](../SECURITY.md#scheduled-check).
