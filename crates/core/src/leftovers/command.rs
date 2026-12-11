//! Turns stored command lines and paths into the file they run, and checks whether it is still there.

/// Read-only view of the machine. Paths are Windows paths, compared case-insensitively.
pub trait Host {
    /// False only when Windows reports that nothing exists at `path`. A path that cannot be
    /// inspected (access denied, drive not ready) counts as existing so it is never called missing.
    fn exists(&self, path: &str) -> bool;
    /// Like [`exists`](Host::exists), but false for directories.
    fn is_file(&self, path: &str) -> bool;
    /// An environment variable; `None` when unset or meaningless in the entry's context.
    fn var(&self, name: &str) -> Option<String>;
    /// The trusted machine-wide value of one of [`MACHINE_VARIABLES`], read from where only
    /// administrators can change it; `None` for any other name.
    fn machine_var(&self, name: &str) -> Option<String>;
}

/// The file an entry runs, as far as it can be determined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The file found, which may differ from the path written in redirected or `.exe`-less forms.
    Present(String),
    /// The file is gone and its drive is present.
    Missing(String),
    /// The file is on a drive letter that does not exist right now, so whether it is gone is unknown.
    DriveAbsent(String),
    /// The file cannot be determined with confidence.
    Unknown,
}

/// For entries that run for every user or as another account: HKLM entries, tasks, services
/// and all-users shortcuts. Only the machine-wide variables are expanded, with their trusted
/// values, so neither the account that scans nor the user's environment can make such an
/// entry's program look missing; any other variable makes it undeterminable.
pub struct MachineScope<'a>(pub &'a dyn Host);

/// Variables a machine-wide entry may use.
pub const MACHINE_VARIABLES: [&str; 12] = [
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

impl Host for MachineScope<'_> {
    fn exists(&self, path: &str) -> bool {
        self.0.exists(path)
    }

    fn is_file(&self, path: &str) -> bool {
        self.0.is_file(path)
    }

    fn var(&self, name: &str) -> Option<String> {
        self.0.machine_var(name)
    }

    fn machine_var(&self, name: &str) -> Option<String> {
        self.0.machine_var(name)
    }
}

/// Extensions that name something Windows can launch, used to pick the program out of an
/// unquoted command line whose program no longer exists.
const RUNNABLE: [&str; 16] = [
    "exe", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "ps1", "msc", "cpl", "scr",
    "lnk", "msi", "pif",
];

/// Resolves a full command line, such as a `Run` value or an `UninstallString`.
pub fn command_line(line: &str, host: &dyn Host) -> Target {
    expand(line, host).map_or(Target::Unknown, |line| resolve_line(&line, host))
}

/// Resolves a program and its arguments stored separately, as in a task action or a shortcut.
pub fn program(program: &str, args: &str, host: &dyn Host) -> Target {
    let (Some(program), Some(args)) = (expand(program, host), expand(args, host)) else {
        return Target::Unknown;
    };
    let program = unquote(program.trim());
    run(program, resolve_file(program, host), &args, host)
}

/// Resolves a single file or folder path, such as `InstallLocation` or `ServiceDll`.
pub fn path(path: &str, host: &dyn Host) -> Target {
    expand(path, host).map_or(Target::Unknown, |path| {
        resolve_file(unquote(path.trim()), host)
    })
}

/// Resolves a driver's `ImagePath`. The kernel reads it as a plain path relative to the Windows
/// directory, and an empty one means `System32\drivers\<service>.sys`.
pub fn driver_image(image: &str, service: &str, host: &dyn Host) -> Target {
    let (Some(root), Some(image)) = (host.var("SystemRoot"), expand(image, host)) else {
        return Target::Unknown;
    };
    let image = match unquote(image.trim()) {
        "" => format!(r"System32\drivers\{service}.sys"),
        image => image.to_string(),
    };
    let relative = !image.starts_with('\\') && !image.contains(':');
    let absolute = match normalize(&image, host) {
        None if relative => normalize(&format!(r"{root}\{image}"), host),
        absolute => absolute,
    };
    absolute.map_or(Target::Unknown, |path| check(&path, host))
}

fn resolve_line(line: &str, host: &dyn Host) -> Target {
    let line = line.trim();
    if let Some(quoted) = line.strip_prefix('"') {
        let Some((program, args)) = quoted.split_once('"') else {
            return Target::Unknown;
        };
        return run(program, resolve_file(program.trim(), host), args, host);
    }
    let first = line.split(' ').next().unwrap_or_default();
    if normalize(first, host).is_none() {
        return run(first, search(first, host), &line[first.len()..], host);
    }
    let candidates = match unquoted_program(line, host) {
        Ok((end, found)) => {
            let program = line[..end].trim_end();
            return run(program, Target::Present(found), &line[end..], host);
        }
        Err(candidates) => candidates,
    };
    // None exists: name the missing file only when the program cannot be read any other way.
    let mut runnable = candidates.iter().filter(|path| is_runnable(path));
    match (candidates.as_slice(), runnable.next(), runnable.next()) {
        ([only], _, _) => check(only, host),
        (_, Some(program), None) => check(program, host),
        _ => Target::Unknown,
    }
}

/// Like CreateProcess, tries each space-delimited prefix of an unquoted absolute path in turn.
/// Returns where the program ends in `line` and the file found, or every prefix tried.
fn unquoted_program(line: &str, host: &dyn Host) -> Result<(usize, String), Vec<String>> {
    let mut tried = Vec::new();
    for end in line.match_indices(' ').map(|(i, _)| i).chain([line.len()]) {
        let Some(absolute) = normalize(line[..end].trim_end(), host) else {
            continue;
        };
        if let Some(found) = locate(&absolute, host, |path| host.is_file(path)) {
            return Ok((end, found));
        }
        tried.push(absolute);
    }
    Err(tried)
}

/// The files Windows tries, in order, before the program of an unquoted command line whose path
/// contains spaces: each space-delimited prefix, with `.exe` appended when it has no extension.
/// `None` when the line is quoted, not an absolute path, or its program is not found.
pub fn unquoted_candidates(line: &str, host: &dyn Host) -> Option<Vec<String>> {
    let line = expand(line, host)?;
    let line = line.trim();
    if line.starts_with('"') || normalize(line.split(' ').next()?, host).is_none() {
        return None;
    }
    let (end, _) = unquoted_program(line, host).ok()?;
    let program = line[..end].trim_end();
    let mut candidates: Vec<String> = (program.match_indices(' '))
        .filter_map(|(i, _)| normalize(program[..i].trim_end(), host))
        .map(|path| match extension(&path) {
            Some(_) => path,
            None => format!("{path}.exe"),
        })
        .collect();
    candidates.dedup();
    Some(candidates)
}

/// Follows interpreters and launchers to the file they are told to run.
fn run(program: &str, target: Target, args: &str, host: &dyn Host) -> Target {
    if !matches!(target, Target::Present(_)) {
        return target;
    }
    let name = file_name(program).to_ascii_lowercase();
    match name.strip_suffix(".exe").unwrap_or(&name) {
        "rundll32" => rundll32(args, host),
        "cmd" => cmd(args, host),
        "powershell" | "pwsh" => powershell(args, host),
        "wscript" | "cscript" => script_host(args, host),
        _ => target,
    }
}

fn rundll32(args: &str, host: &dyn Host) -> Target {
    let mut rest = args.trim_start();
    while rest.starts_with(['/', '-']) {
        rest = next_arg(rest).map_or("", |(_, after)| after).trim_start();
    }
    let dll = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').map(|(dll, _)| dll),
        // Unquoted, rundll32 stops at a space, so a path with spaces would not load as written.
        None => rest
            .split_once(',')
            .map(|(dll, _)| dll)
            .filter(|dll| !dll.contains(char::is_whitespace)),
    };
    match dll.map(str::trim) {
        Some("") | None => Target::Unknown,
        Some(dll) if extension(dll).is_none() => resolve_file(&format!("{dll}.dll"), host),
        Some(dll) => resolve_file(dll, host),
    }
}

fn cmd(args: &str, host: &dyn Host) -> Target {
    let mut rest = args;
    loop {
        let Some((arg, after)) = next_arg(rest) else {
            return Target::Unknown;
        };
        rest = after;
        if arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k") {
            break;
        }
        if !arg.starts_with('/') {
            return Target::Unknown;
        }
    }
    let inner = rest.trim();
    if inner.contains(['&', '|', '<', '>', '^']) {
        return Target::Unknown;
    }
    // cmd strips the outer pair of `""program" args"`.
    let inner = match inner.strip_prefix("\"\"") {
        Some(stripped) => stripped.strip_suffix('"').map(|s| format!("\"{s}")),
        None => Some(inner.to_string()),
    };
    inner.map_or(Target::Unknown, |inner| resolve_line(&inner, host))
}

fn powershell(args: &str, host: &dyn Host) -> Target {
    let mut rest = args;
    while let Some((arg, after)) = next_arg(rest) {
        match arg.to_ascii_lowercase().trim_start_matches(['-', '/']) {
            "file" | "f" => {
                return next_arg(after).map_or(Target::Unknown, |(script, _)| {
                    resolve_file(script.trim(), host)
                });
            }
            "command" | "c" | "encodedcommand" | "enc" | "ec" | "e" => return Target::Unknown,
            _ => rest = after,
        }
    }
    Target::Unknown
}

fn script_host(args: &str, host: &dyn Host) -> Target {
    let mut rest = args;
    while let Some((arg, after)) = next_arg(rest) {
        if !arg.starts_with("//") {
            return resolve_file(arg.trim(), host);
        }
        rest = after;
    }
    Target::Unknown
}

fn resolve_file(path: &str, host: &dyn Host) -> Target {
    if path.is_empty() {
        return Target::Unknown;
    }
    match normalize(path, host) {
        Some(absolute) => check(&absolute, host),
        None => search(path, host),
    }
}

/// A bare name is found through a search path that depends on the process that runs it, so only
/// a hit in the system directories is conclusive.
fn search(name: &str, host: &dyn Host) -> Target {
    if name.is_empty() || name.contains(['\\', '/', ':']) {
        return Target::Unknown;
    }
    let Some(root) = host.var("SystemRoot") else {
        return Target::Unknown;
    };
    ["System32", "SysWOW64", ""]
        .iter()
        .find_map(|dir| {
            let path = format!(r"{root}\{dir}\{name}").replace(r"\\", r"\");
            locate(&path, host, |path| host.exists(path))
        })
        .map_or(Target::Unknown, Target::Present)
}

pub(crate) fn check(path: &str, host: &dyn Host) -> Target {
    if let Some(found) = locate(path, host, |path| host.exists(path)) {
        Target::Present(found)
    } else if !host.exists(&path[..3]) {
        Target::DriveAbsent(path.to_string())
    } else {
        Target::Missing(path.to_string())
    }
}

/// Tries the path where Windows may actually find it: with `.exe` appended when it has no
/// extension, and in the other bitness of System32 and Program Files, since 32-bit software
/// writes paths that file-system redirection rewrites.
fn locate(path: &str, host: &dyn Host, found: impl Fn(&str) -> bool) -> Option<String> {
    let mut paths = vec![path.to_string()];
    for (native, wow) in redirected_pairs(host) {
        for (from, to) in [(&native, &wow), (&wow, &native)] {
            if let Some(rest) = strip_prefix_ci(path, from) {
                paths.push(format!("{to}{rest}"));
            }
        }
    }
    if extension(path).is_none() {
        let with_exe: Vec<_> = paths.iter().map(|path| format!("{path}.exe")).collect();
        paths.extend(with_exe);
    }
    paths.into_iter().find(|path| found(path))
}

fn redirected_pairs(host: &dyn Host) -> Vec<(String, String)> {
    let dir = |name: &str, sub: &str| host.var(name).map(|value| format!(r"{value}{sub}\"));
    [
        (
            dir("SystemRoot", r"\System32"),
            dir("SystemRoot", r"\SysWOW64"),
        ),
        (dir("ProgramW6432", ""), dir("ProgramFiles(x86)", "")),
        (
            dir("CommonProgramW6432", ""),
            dir("CommonProgramFiles(x86)", ""),
        ),
    ]
    .into_iter()
    .filter_map(|(native, wow)| Some((native?, wow?)))
    .collect()
}

/// Rewrites NT and kernel path forms to a `X:\...` path; `None` for relative, UNC and volume paths.
pub(crate) fn normalize(path: &str, host: &dyn Host) -> Option<String> {
    let path = path.replace('/', r"\");
    let path = strip_prefix_ci(&path, r"\??\")
        .or_else(|| strip_prefix_ci(&path, r"\\?\"))
        .unwrap_or(&path);
    let path = match strip_prefix_ci(path, r"\SystemRoot\") {
        Some(rest) => format!(r"{}\{rest}", host.var("SystemRoot")?),
        None => path.to_string(),
    };
    let bytes = path.as_bytes();
    if !(bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
    {
        return None;
    }
    // Sysnative is how 32-bit programs reach the 64-bit System32; it does not exist for others.
    let Some(root) = host.var("SystemRoot") else {
        return Some(path);
    };
    match strip_prefix_ci(&path, &format!(r"{root}\Sysnative\")) {
        Some(rest) => Some(format!(r"{root}\System32\{rest}")),
        None => Some(path),
    }
}

/// Replaces `%NAME%` references; `None` if any variable is unknown.
pub(crate) fn expand(text: &str, host: &dyn Host) -> Option<String> {
    let mut expanded = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(len) = after.find('%') else {
            break;
        };
        expanded.push_str(&rest[..start]);
        expanded.push_str(&host.var(&after[..len])?);
        rest = &after[len + 1..];
    }
    expanded.push_str(rest);
    Some(expanded)
}

/// Splits off the first argument, honouring double quotes, and returns it unquoted with the rest.
pub(crate) fn next_arg(text: &str) -> Option<(String, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let mut arg = String::new();
    let mut quoted = false;
    for (i, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => return Some((arg, &text[i..])),
            c => arg.push(c),
        }
    }
    Some((arg, ""))
}

fn unquote(text: &str) -> &str {
    text.strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text)
}

pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub(crate) fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('\\').map(|(parent, _)| parent)
}

fn extension(path: &str) -> Option<&str> {
    file_name(path)
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| !ext.is_empty())
}

fn is_runnable(path: &str) -> bool {
    extension(path).is_some_and(|ext| RUNNABLE.iter().any(|r| r.eq_ignore_ascii_case(ext)))
}

pub(crate) fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &text[prefix.len()..])
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    /// A machine with a few files, one connected data drive `D:` and a disconnected `E:`.
    pub struct FakeHost {
        files: HashSet<String>,
        dirs: HashSet<String>,
        vars: HashMap<String, String>,
        /// What the machine-wide variables are, as read from HKLM.
        machine: HashMap<String, String>,
    }

    impl FakeHost {
        pub fn new(files: &[&str]) -> Self {
            let vars: HashMap<String, String> = [
                ("systemroot", r"C:\Windows"),
                ("windir", r"C:\Windows"),
                ("programfiles", r"C:\Program Files"),
                ("programw6432", r"C:\Program Files"),
                ("programfiles(x86)", r"C:\Program Files (x86)"),
                ("commonprogramw6432", r"C:\Program Files\Common Files"),
                (
                    "commonprogramfiles(x86)",
                    r"C:\Program Files (x86)\Common Files",
                ),
                ("localappdata", r"C:\Users\me\AppData\Local"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
            let mut host = FakeHost {
                files: HashSet::new(),
                dirs: HashSet::new(),
                machine: vars.clone(),
                vars,
            };
            host.dirs.extend(["c:".into(), "d:".into()]);
            for file in files.iter().chain(&[
                r"C:\Windows\System32\cmd.exe",
                r"C:\Windows\System32\rundll32.exe",
                r"C:\Windows\System32\msiexec.exe",
                r"C:\Windows\System32\svchost.exe",
                r"C:\Windows\System32\shell32.dll",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ]) {
                host.add_file(file);
            }
            host
        }

        pub fn add_file(&mut self, file: &str) {
            let file = file.to_lowercase();
            let mut dir = parent(&file);
            while let Some(d) = dir {
                self.dirs.insert(d.to_string());
                dir = parent(d);
            }
            self.files.insert(file);
        }
    }

    impl Host for FakeHost {
        fn exists(&self, path: &str) -> bool {
            let path = path.to_lowercase();
            let path = path.trim_end_matches('\\');
            self.files.contains(path) || self.dirs.contains(path)
        }

        fn is_file(&self, path: &str) -> bool {
            self.files.contains(&path.to_lowercase())
        }

        fn var(&self, name: &str) -> Option<String> {
            self.vars.get(&name.to_lowercase()).cloned()
        }

        fn machine_var(&self, name: &str) -> Option<String> {
            if !MACHINE_VARIABLES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
            {
                return None;
            }
            self.machine.get(&name.to_lowercase()).cloned()
        }
    }

    fn missing(path: &str) -> Target {
        Target::Missing(path.into())
    }

    fn present(path: &str) -> Target {
        Target::Present(path.into())
    }

    #[test]
    fn quoted_and_unquoted_programs_with_arguments() {
        let host = FakeHost::new(&[r"C:\Program Files\Contoso Monitor\Contoso Monitor.exe"]);
        let line = |line| command_line(line, &host);
        let monitor = present(r"C:\Program Files\Contoso Monitor\Contoso Monitor.exe");
        assert_eq!(
            line(r#""C:\Program Files\Contoso Monitor\Contoso Monitor.exe" --startup"#),
            monitor
        );
        assert_eq!(
            line(r"C:\Program Files\Contoso Monitor\Contoso Monitor.exe --startup"),
            monitor
        );
        assert_eq!(
            line(r#""D:\Gone App\app.exe" -silent"#),
            missing(r"D:\Gone App\app.exe")
        );
        assert_eq!(
            line(r"D:\Gone App\app.exe /onboot"),
            missing(r"D:\Gone App\app.exe")
        );
        assert_eq!(line(r"D:\Gone\app"), missing(r"D:\Gone\app"));
    }

    #[test]
    fn ambiguous_unquoted_line_is_unknown() {
        let host = FakeHost::new(&[]);
        assert_eq!(command_line(r"D:\Gone App\run -x", &host), Target::Unknown);
        assert_eq!(command_line(r"D:\a.exe D:\b.exe", &host), Target::Unknown);
        assert_eq!(
            command_line(r#""D:\unterminated.exe"#, &host),
            Target::Unknown
        );
    }

    #[test]
    fn existing_directory_prefix_is_not_taken_for_the_program() {
        let mut host = FakeHost::new(&[]);
        host.add_file(r"D:\Internet\readme.txt");
        assert_eq!(
            command_line(r"D:\Internet Download Manager\IDMan.exe /onboot", &host),
            missing(r"D:\Internet Download Manager\IDMan.exe")
        );
    }

    #[test]
    fn environment_variables_are_expanded_and_unknown_ones_give_up() {
        let host = FakeHost::new(&[]);
        assert_eq!(
            command_line(r"%windir%\system32\gone.exe", &host),
            missing(r"C:\Windows\system32\gone.exe")
        );
        assert_eq!(command_line(r"%NOPE%\x.exe", &host), Target::Unknown);
        assert_eq!(
            program(r"%LOCALAPPDATA%\App\x.exe", "", &MachineScope(&host)),
            Target::Unknown
        );
    }

    #[test]
    fn machine_wide_entries_expand_only_trusted_machine_variables() {
        let mut host = FakeHost::new(&[r"C:\Windows\System32\real.exe"]);
        // The user's environment points the machine variables elsewhere.
        for name in ["windir", "systemroot", "programfiles", "systemdrive"] {
            host.vars.insert(name.into(), r"Q:\Poisoned".into());
        }
        let machine = MachineScope(&host);
        assert_eq!(
            command_line(r"%windir%\System32\real.exe", &machine),
            present(r"C:\Windows\System32\real.exe")
        );
        assert_eq!(
            command_line(r"%windir%\System32\real.exe", &host),
            Target::DriveAbsent(r"Q:\Poisoned\System32\real.exe".into())
        );
        for line in [
            r"%TEMP%\x.exe",
            r"%USERPROFILE%\x.exe",
            r"%LOCALAPPDATA%\x.exe",
            r"%ComSpec% /c x",
            r"%NOPE%\x.exe",
        ] {
            assert_eq!(command_line(line, &machine), Target::Unknown, "{line}");
        }
    }

    #[test]
    fn nt_and_kernel_path_forms() {
        let host = FakeHost::new(&[r"C:\Windows\System32\drivers\a.sys"]);
        let driver = |image| driver_image(image, "a", &host);
        let a = r"C:\Windows\System32\drivers\a.sys";
        assert_eq!(driver(r"\SystemRoot\System32\drivers\a.sys"), present(a));
        assert_eq!(
            driver(r"System32\DRIVERS\a.sys"),
            present(r"C:\Windows\System32\DRIVERS\a.sys")
        );
        assert_eq!(
            driver(r"\??\C:\Windows\system32\drivers\a.sys"),
            present(r"C:\Windows\system32\drivers\a.sys")
        );
        assert_eq!(driver(""), present(a));
        assert_eq!(driver(r"\Device\HarddiskVolume3\x.sys"), Target::Unknown);
        assert_eq!(
            driver(r"\??\D:\Game\driver\x64.sys"),
            missing(r"D:\Game\driver\x64.sys")
        );
        assert_eq!(
            driver_image("", "gone", &host),
            missing(r"C:\Windows\System32\drivers\gone.sys")
        );
    }

    #[test]
    fn redirected_system_and_program_folders_count_as_present() {
        let host = FakeHost::new(&[
            r"C:\Windows\SysWOW64\wow.exe",
            r"C:\Program Files (x86)\App\app.exe",
            r"C:\Windows\System32\native.exe",
        ]);
        assert_eq!(
            command_line(r"C:\Windows\System32\wow.exe", &host),
            present(r"C:\Windows\SysWOW64\wow.exe")
        );
        assert_eq!(
            command_line(r"C:\Program Files\App\app.exe", &host),
            present(r"C:\Program Files (x86)\App\app.exe")
        );
        assert_eq!(
            command_line(r"C:\Windows\Sysnative\native.exe", &host),
            present(r"C:\Windows\System32\native.exe")
        );
    }

    #[test]
    fn missing_drive_is_reported_as_absent_not_missing() {
        let host = FakeHost::new(&[]);
        assert_eq!(
            command_line(r#""E:\Games\steam.exe" -silent"#, &host),
            Target::DriveAbsent(r"E:\Games\steam.exe".into())
        );
        assert_eq!(
            path(r"E:\Games\x\", &host),
            Target::DriveAbsent(r"E:\Games\x\".into())
        );
    }

    #[test]
    fn bare_names_are_only_ever_present_or_unknown() {
        let host = FakeHost::new(&[]);
        assert_eq!(command_line("cmd /c echo", &host), Target::Unknown);
        assert_eq!(
            command_line("msiexec /x {1234}", &host),
            present(r"C:\Windows\System32\msiexec.exe")
        );
        assert_eq!(command_line("gone.exe", &host), Target::Unknown);
        assert_eq!(program(r"UNP\gone.exe", "", &host), Target::Unknown);
    }

    #[test]
    fn rundll32_resolves_the_dll() {
        let host = FakeHost::new(&[r"C:\Windows\System32\acproxy.dll"]);
        let run = |args| program(r"%windir%\system32\rundll32.exe", args, &host);
        let acproxy = present(r"C:\Windows\System32\acproxy.dll");
        assert_eq!(run("/d acproxy.dll,PerformAutochkOperations"), acproxy);
        assert_eq!(run("acproxy,Entry"), acproxy);
        assert_eq!(run("unknown.dll,Entry"), Target::Unknown);
        assert_eq!(run(r#""D:\My App\x.dll",Run"#), missing(r"D:\My App\x.dll"));
        assert_eq!(run(r"D:\App\x.dll,Run arg"), missing(r"D:\App\x.dll"));
        assert_eq!(run(r"D:\My App\x.dll,Run"), Target::Unknown);
        assert_eq!(
            command_line(
                r"rundll32.exe shell32.dll,Control_RunDLL D:\gone.cpl",
                &host
            ),
            present(r"C:\Windows\System32\shell32.dll")
        );
    }

    #[test]
    fn cmd_resolves_a_single_simple_command_only() {
        let host = FakeHost::new(&[]);
        let cmd = |line| command_line(line, &host);
        assert_eq!(
            cmd(r#"cmd.exe /d /c "D:\x y\run.bat" arg"#),
            missing(r"D:\x y\run.bat")
        );
        assert_eq!(
            cmd(r#"cmd /c ""D:\x y\run.bat" arg""#),
            missing(r"D:\x y\run.bat")
        );
        assert_eq!(
            cmd(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "D:\Downloads\Setup.exe""#),
            Target::Unknown
        );
        assert_eq!(cmd(r"cmd /c D:\a.bat && D:\b.bat"), Target::Unknown);
        assert_eq!(cmd(r#"cmd /c start "" "D:\x.exe""#), Target::Unknown);
    }

    #[test]
    fn script_hosts_resolve_the_script() {
        let host = FakeHost::new(&[r"C:\Windows\System32\wscript.exe"]);
        let ps = |args| {
            let powershell = r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe";
            program(powershell, args, &host)
        };
        assert_eq!(
            ps(r#"-NoProfile -ExecutionPolicy Bypass -File "D:\s\run.ps1" -x"#),
            missing(r"D:\s\run.ps1")
        );
        assert_eq!(ps(r"-Command D:\s\run.ps1"), Target::Unknown);
        assert_eq!(ps(r"-File $(Arg0)"), Target::Unknown);
        assert_eq!(
            command_line(r#"wscript.exe //B "D:\s\launch.vbs""#, &host),
            missing(r"D:\s\launch.vbs")
        );
    }

    #[test]
    fn unquoted_candidates_are_the_prefixes_windows_tries_first() {
        let host = FakeHost::new(&[
            r"C:\Program Files\My App\svc.exe",
            r"C:\Apps\v1.2 beta\run.exe",
        ]);
        let candidates = |line| unquoted_candidates(line, &host);
        let program_files = Some(vec![
            r"C:\Program.exe".to_string(),
            r"C:\Program Files\My.exe".to_string(),
        ]);
        assert_eq!(
            candidates(r"C:\Program Files\My App\svc.exe -k  x"),
            program_files
        );
        assert_eq!(candidates(r"%ProgramFiles%\My App\svc.exe"), program_files);
        assert_eq!(
            candidates(r"C:\Apps\v1.2 beta\run.exe"),
            Some(vec![r"C:\Apps\v1.2".to_string()])
        );
        assert_eq!(
            candidates(r"C:\Windows\System32\svchost.exe -k x"),
            Some(vec![])
        );
        assert_eq!(candidates(r#""C:\Program Files\My App\svc.exe""#), None);
        assert_eq!(candidates(r"C:\Program Files\Gone App\svc.exe"), None);
        assert_eq!(candidates("svchost.exe -k x"), None);
    }
}
