//! Files and folders that someone other than an administrator can change, although Windows runs
//! what they hold with administrator or SYSTEM rights.

use std::cmp::Reverse;

use serde_json::{Value, json};

use crate::leftovers::command::{self, parent};
use crate::leftovers::{
    self, Host, MachineScope, PathEntry, PathVariable, Principal, Service, StartupEntry, Target,
    Task, search_path,
};
use crate::security::{ADMINISTRATORS, Acl, SYSTEM};
use crate::{Finding, Module, Severity};

pub(crate) mod access;
#[cfg(windows)]
pub(crate) mod windows;

use access::{Change, EVERYONE, Grant, LOCAL_SERVICE, NETWORK_SERVICE};

/// Groups every administrator who signs in belongs to: Administrators, Users, INTERACTIVE and
/// Authenticated Users, and Everyone.
const GROUPS_WITH_ADMINISTRATORS: [&str; 5] = [
    ADMINISTRATORS,
    "S-1-5-32-545",
    "S-1-5-4",
    "S-1-5-11",
    EVERYONE,
];

/// Scans this machine. With [`crate::Scope::Machine`] it reads nothing and reports nothing: the
/// elevated helper never needs it.
#[cfg(windows)]
pub(crate) fn scan(scope: crate::Scope) -> std::io::Result<Vec<Finding>> {
    if scope == crate::Scope::Machine {
        return Ok(Vec::new());
    }
    Ok(audit(&windows::inventory()?, &windows::System::default()))
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub services: Vec<Service>,
    pub tasks: Vec<Task>,
    /// The `Run` and `RunOnce` values of HKLM, in both registry views.
    pub autoruns: Vec<StartupEntry>,
    pub system_path: Option<PathVariable>,
    /// SID of the current user, when that user is an administrator, elevated or not.
    pub administrator: Option<String>,
}

/// Read-only view of the machine, with the security of its files.
pub trait Inspect: Host {
    /// Owner and access list of the folder (`dir`) or file at `path`; `None` when they cannot be
    /// read, or the object is a link or not of that kind.
    fn acl(&self, path: &str, dir: bool) -> Option<Acl>;
    /// Account name of `sid`, when it is known without asking a domain controller.
    fn account(&self, sid: &str) -> Option<String>;
}

/// Applies the rules, one finding per subject, sorted most severe first.
pub fn audit(inventory: &Inventory, host: &dyn Inspect) -> Vec<Finding> {
    let administrator = inventory.administrator.as_deref();
    let mut findings: Vec<Finding> = (inventory.services.iter())
        .filter_map(|service| audit_service(service, host))
        .chain((inventory.tasks.iter()).filter_map(|task| audit_task(task, administrator, host)))
        .chain((inventory.autoruns.iter()).filter_map(|entry| audit_autorun(entry, host)))
        .chain((inventory.system_path.iter()).flat_map(|variable| audit_path(variable, host)))
        .collect();
    findings.sort_by_key(|finding| Reverse(finding.severity));
    findings
}

/// An object and who outside the administrators can make a change to it that matters.
struct Exposure {
    path: String,
    dir: bool,
    grants: Vec<Grant>,
}

fn exposure(path: &str, dir: bool, change: Change, host: &dyn Inspect) -> Option<Exposure> {
    let grants = access::untrusted(&host.acl(path, dir)?, change);
    (!grants.is_empty()).then(|| Exposure {
        path: path.into(),
        dir,
        grants,
    })
}

/// Someone other than an administrator can put their own code in `file`.
#[cfg(windows)]
pub(crate) fn changeable(file: &str, host: &dyn Inspect) -> bool {
    !file_exposures(file, host).is_empty()
}

/// Who can put their own code in `file`, through its own permissions or its folder's, as
/// [`access::file_exposure`] decides.
fn file_exposures(file: &str, host: &dyn Inspect) -> Vec<Exposure> {
    let folder = folder_of(file);
    let folder_acl = folder.as_deref().and_then(|folder| host.acl(folder, true));
    let (on_file, on_folder) =
        access::file_exposure(host.acl(file, false).as_ref(), folder_acl.as_ref());
    [(file.to_string(), false, on_file)]
        .into_iter()
        .chain(folder.map(|folder| (folder, true, on_folder)))
        .filter(|(_, _, grants)| !grants.is_empty())
        .map(|(path, dir, grants)| Exposure { path, dir, grants })
        .collect()
}

/// The folder holding `path`, `None` at a drive root.
fn folder_of(path: &str) -> Option<String> {
    let folder = parent(path.trim_end_matches('\\'))?;
    Some(match folder.len() {
        2 => format!(r"{folder}\"),
        _ => folder.to_string(),
    })
}

fn evidence<'a>(exposures: impl IntoIterator<Item = &'a Exposure>, host: &dyn Inspect) -> Value {
    json!(
        exposures
            .into_iter()
            .map(|exposure| json!({
                "path": exposure.path,
                "on": if exposure.dir { "folder" } else { "file" },
                "principals": exposure.grants.iter().map(|grant| json!({
                    "sid": grant.sid,
                    "account": host.account(&grant.sid),
                    "owner": grant.owner,
                    "rights": access::names(grant.rights, exposure.dir),
                })).collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>()
    )
}

/// Such as `C:\App\svc.exe can be changed by BUILTIN\Users (write, delete)`.
fn describe<'a>(exposures: impl IntoIterator<Item = &'a Exposure>, host: &dyn Inspect) -> String {
    let sentences: Vec<_> = exposures
        .into_iter()
        .map(|exposure| {
            let who: Vec<_> = (exposure.grants.iter())
                .map(|grant| {
                    let name = host
                        .account(&grant.sid)
                        .unwrap_or_else(|| grant.sid.clone());
                    let owner = if grant.owner { "its owner, " } else { "" };
                    let rights = access::names(grant.rights, exposure.dir).join(", ");
                    format!("{name} ({owner}{rights})")
                })
                .collect();
            let what = if exposure.dir {
                "The folder"
            } else {
                "The file"
            };
            format!(
                "{what} {} can be changed by {}.",
                exposure.path,
                who.join(" and ")
            )
        })
        .collect();
    sentences.join(" ")
}

fn finding(
    rule: &'static str,
    severity: Severity,
    title: &str,
    subject: &str,
    subject_id: &str,
    detail: String,
    evidence: Value,
) -> Finding {
    Finding {
        module: Module::Privilege,
        rule,
        severity,
        title: title.into(),
        subject: subject.into(),
        subject_id: subject_id.into(),
        detail,
        reclaimable_bytes: None,
        remediation: None,
        evidence,
    }
}

const ADVICE: &str = "Only administrators and the system should be able to change it; the \
                      permissions are usually an installer's mistake.";

/// The account a service runs as, when it is the system or a service account. `None` for an
/// ordinary account and for per-user services, which run as the user who signs in.
fn service_account(service: &Service) -> Option<String> {
    if service.per_user {
        return None;
    }
    if service.driver {
        return Some("the kernel".into());
    }
    let account = service.account.as_deref().unwrap_or_default().trim();
    let lower = account.to_ascii_lowercase();
    match lower.trim_start_matches(r".\") {
        "" | "localsystem" | r"nt authority\system" => Some("LocalSystem".into()),
        r"nt authority\localservice" | r"nt authority\local service" => Some("LocalService".into()),
        r"nt authority\networkservice" | r"nt authority\network service" => {
            Some("NetworkService".into())
        }
        virtual_account if virtual_account.starts_with(r"nt service\") => Some(account.into()),
        _ => None,
    }
}

fn audit_service(service: &Service, host: &dyn Inspect) -> Option<Finding> {
    let account = service_account(service)?;
    let machine = MachineScope(host);
    let kind = if service.driver { "driver" } else { "service" };
    let mut evidence = json!({
        "source": "service",
        "key": format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service.name),
        "type": kind,
        "start": service.start,
        "account": account,
        "image_path": service.image_path,
        "service_dll": service.service_dll,
    });
    if let Target::Present(file) = leftovers::service_target(service, &machine) {
        let exposures = file_exposures(&file, host);
        if !exposures.is_empty() {
            evidence["file"] = json!(file);
            evidence["exposed"] = self::evidence(&exposures, host);
            let runs = if service.driver {
                format!(
                    "Windows loads {file} into the kernel for the driver {}.",
                    service.name
                )
            } else {
                format!("The service {} runs {file} as {account}.", service.name)
            };
            return Some(finding(
                "privilege.service.binary-changeable",
                Severity::High,
                "Service or driver file that non-administrators can change",
                &service.display_name,
                &service.name,
                format!(
                    "{runs} {} Whoever can change it can run their own code {}. {ADVICE}",
                    describe(&exposures, host),
                    if service.driver {
                        "in the kernel".to_string()
                    } else {
                        format!("with {account} rights")
                    }
                ),
                evidence,
            ));
        }
    }
    if service.driver {
        return None;
    }
    let plantable: Vec<_> = command::unquoted_candidates(&service.image_path, &machine)?
        .into_iter()
        .filter(|candidate| !host.exists(candidate))
        .filter_map(|candidate| {
            let folder = exposure(&folder_of(&candidate)?, true, Change::AddFile, host)?;
            Some((candidate, folder))
        })
        .collect();
    let (first, _) = plantable.first()?;
    evidence["candidates"] = json!(
        plantable
            .iter()
            .map(|(candidate, folder)| json!({
                "path": candidate,
                "exposed": self::evidence([folder], host),
            }))
            .collect::<Vec<_>>()
    );
    let folders = describe(plantable.iter().map(|(_, folder)| folder), host);
    Some(finding(
        "privilege.service.unquoted-path",
        Severity::Medium,
        "Service with an unquoted path that non-administrators can plant a program in",
        &service.display_name,
        &service.name,
        format!(
            "The service {} has the unquoted path {}, so Windows tries {first} before its \
             program. {folders} A program planted there would run as {account}. Quoting the \
             path fixes this.",
            service.name, service.image_path
        ),
        evidence,
    ))
}

/// How a task runs, when that is as the system, a service account, or elevated for an
/// administrator. `None` for tasks that run as an ordinary or unelevated user, or as an account
/// or group whose rights cannot be told.
fn task_rights(
    principal: &Principal,
    administrator: Option<&str>,
    host: &dyn Inspect,
) -> Option<String> {
    let name = |sid: &str| host.account(sid).unwrap_or_else(|| sid.to_owned());
    let user = principal.user.as_deref();
    let group = principal.group.as_deref();
    if let Some(user) = user.filter(|user| [SYSTEM, LOCAL_SERVICE, NETWORK_SERVICE].contains(user))
    {
        return Some(format!("as {}", name(user)));
    }
    if principal.service_account {
        return Some("as a service account".into());
    }
    if !principal.highest {
        return None;
    }
    match (user, group) {
        (Some(user), _) if Some(user) == administrator => Some(format!(
            "with the full rights of the administrator {}",
            name(user)
        )),
        (None, Some(group)) if GROUPS_WITH_ADMINISTRATORS.contains(&group) => Some(format!(
            "with full administrator rights for every administrator among {}",
            name(group)
        )),
        _ => None,
    }
}

fn audit_task(task: &Task, administrator: Option<&str>, host: &dyn Inspect) -> Option<Finding> {
    let rights = task_rights(&task.principal, administrator, host)?;
    let machine = MachineScope(host);
    let mut files: Vec<String> = Vec::new();
    for action in &task.actions {
        if let Target::Present(file) = leftovers::launch_target(action, &machine)
            && !files.iter().any(|known| known.eq_ignore_ascii_case(&file))
        {
            files.push(file);
        }
    }
    let exposures: Vec<_> = files
        .iter()
        .flat_map(|file| file_exposures(file, host))
        .collect();
    if exposures.is_empty() {
        return None;
    }
    let disabled = if task.enabled {
        ""
    } else {
        " The task is disabled."
    };
    Some(finding(
        "privilege.task.binary-changeable",
        Severity::High,
        "Scheduled task whose program non-administrators can change",
        command::file_name(&task.path),
        &task.path,
        format!(
            "The task runs {} {rights}. {} Whoever can change it can run their own code with \
             those rights.{disabled} {ADVICE}",
            files.join(", "),
            describe(&exposures, host)
        ),
        json!({
            "source": "scheduled_task",
            "task": task.path,
            "enabled": task.enabled,
            "runs": rights,
            "actions": task.actions.iter().map(leftovers::launch_evidence).collect::<Vec<_>>(),
            "files": files,
            "exposed": evidence(&exposures, host),
        }),
    ))
}

fn audit_autorun(entry: &StartupEntry, host: &dyn Inspect) -> Option<Finding> {
    let Target::Present(file) = leftovers::launch_target(&entry.launch, &MachineScope(host)) else {
        return None;
    };
    let exposures = file_exposures(&file, host);
    if exposures.is_empty() {
        return None;
    }
    Some(finding(
        "privilege.autorun.binary-changeable",
        Severity::High,
        "Program started for every user that non-administrators can change",
        &entry.name,
        &entry.id,
        format!(
            "{} starts {file} whenever anyone signs in, administrators included. {} Whoever can \
             change it can run their own code in an administrator's session. {ADVICE}",
            entry.location,
            describe(&exposures, host)
        ),
        json!({
            "source": "startup",
            "location": entry.location,
            "name": entry.name,
            "launch": leftovers::launch_evidence(&entry.launch),
            "file": file,
            "exposed": evidence(&exposures, host),
        }),
    ))
}

fn audit_path(variable: &PathVariable, host: &dyn Inspect) -> Vec<Finding> {
    search_path::entries(&variable.value, &MachineScope(host))
        .iter()
        .filter_map(|entry| audit_path_entry(variable, entry, host))
        .collect()
}

fn audit_path_entry(
    variable: &PathVariable,
    entry: &PathEntry,
    host: &dyn Inspect,
) -> Option<Finding> {
    let path = &entry.path;
    let exists = host.exists(path);
    let (rule, severity, title, exposure) = if exists {
        if host.is_file(path) {
            return None;
        }
        (
            "privilege.path.folder-changeable",
            Severity::High,
            "System PATH folder that non-administrators can add files to",
            exposure(path, true, Change::AddFile, host)?,
        )
    } else {
        if !host.exists(&path[..3]) {
            return None;
        }
        let mut ancestor = folder_of(path)?;
        while !host.exists(&ancestor) {
            ancestor = folder_of(&ancestor)?;
        }
        if host.is_file(&ancestor) {
            return None;
        }
        (
            "privilege.path.folder-creatable",
            Severity::Medium,
            "Missing system PATH folder that non-administrators can create",
            exposure(&ancestor, true, Change::AddFolder, host)?,
        )
    };
    let missing = match exists {
        true => String::new(),
        false => format!(
            " It does not exist, and the nearest folder above it that does is {}.",
            exposure.path
        ),
    };
    let detail = format!(
        "Entry {} of the system PATH is {path}.{missing} {} Programs running as SYSTEM or as an \
         administrator search the PATH for programs and DLLs they do not find elsewhere, so a \
         file planted there can run with their rights. {ADVICE}",
        entry.position,
        describe([&exposure], host)
    );
    Some(finding(
        rule,
        severity,
        title,
        path,
        &format!(r"{}\{}", variable.location, path.to_lowercase()),
        detail,
        json!({
            "source": "path",
            "location": variable.location,
            "position": entry.position,
            "raw": entry.raw,
            "expanded": path,
            "exists": exists,
            "exposed": evidence([&exposure], host),
        }),
    ))
}

#[cfg(test)]
pub(crate) mod tests;
