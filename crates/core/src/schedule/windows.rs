use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};
use windows::Data::Xml::Dom::XmlDocument;
use windows::UI::Notifications::{
    NotificationSetting, ToastNotification, ToastNotificationManager,
};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE, HLOCAL, SYSTEMTIME,
    WAIT_OBJECT_0,
};
use windows::Win32::Globalization::{
    DATE_SHORTDATE, GetDateFormatEx, GetUserPreferredUILanguages, MUI_LANGUAGE_NAME,
};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows::Win32::Security::{
    ACE_HEADER, ACL, GetAce, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
    LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SYSTEM_MANDATORY_LABEL_ACE,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent, WaitForMultipleObjects,
};
use windows::Win32::System::Time::SystemTimeToTzSpecificLocalTime;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
use windows::core::{BSTR, HSTRING, Interface, Owned, PCWSTR, PWSTR};

use super::{APP_EXE, APP_ID, Definition, Frequency, LAUNCH_URI, Registered, task_name};
use crate::leftovers::windows::Com;
use crate::security;

const ROOT: &str = r"\";
const DESCRIPTION: &str = "Compares your findings with your Decruft baseline and shows a \
                           notification when something new appears. It changes nothing.";

/// Schedules the check for the current user, replacing their previous one, and returns the
/// program it runs: this program when it is the desktop app, else the desktop app beside it.
/// No other path can be scheduled.
pub fn enable(frequency: Frequency) -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let app = if exe
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(APP_EXE))
    {
        exe
    } else {
        super::app_beside(&exe)
    };
    if !app.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} does not exist; the scheduled check runs the desktop app, which the installer \
                 puts beside decruft.exe",
                app.display()
            ),
        ));
    }
    let scheduler = Scheduler::connect()?;
    let user = security::current_user_sid()?;
    let definition = Definition::new(&app, frequency, OffsetDateTime::now_utc());
    scheduler.register(
        &scheduler.folder(ROOT)?,
        &task_name(&user),
        &definition,
        &user,
    )?;
    Ok(app)
}

/// Removes the current user's scheduled check. Returns whether there was one.
pub fn disable() -> io::Result<bool> {
    let scheduler = Scheduler::connect()?;
    delete(
        &scheduler.folder(ROOT)?,
        &task_name(&security::current_user_sid()?),
    )
}

/// The current user's scheduled check, `None` when there is none. A task that no longer has
/// exactly one program and one daily trigger, as Decruft registers it, is an error.
pub fn status() -> io::Result<Option<Registered>> {
    let scheduler = Scheduler::connect()?;
    read(
        &scheduler.folder(ROOT)?,
        &task_name(&security::current_user_sid()?),
    )
}

struct Scheduler {
    service: ITaskService,
    // Declared last: COM is released after the service.
    _com: Option<Com>,
}

impl Scheduler {
    fn connect() -> io::Result<Scheduler> {
        let com = Com::init()?;
        let local = VARIANT::default();
        unsafe {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            service.Connect(&local, &local, &local, &local)?;
            Ok(Scheduler { service, _com: com })
        }
    }

    fn folder(&self, path: &str) -> io::Result<ITaskFolder> {
        Ok(unsafe { self.service.GetFolder(&BSTR::from(path))? })
    }

    /// Registers or replaces the task `name` in `folder`, to run as `user` only while they are
    /// signed in, with their standard rights.
    fn register(
        &self,
        folder: &ITaskFolder,
        name: &str,
        definition: &Definition,
        user: &str,
    ) -> io::Result<()> {
        let none = VARIANT::default();
        unsafe {
            let task = self.service.NewTask(0)?;
            let info = task.RegistrationInfo()?;
            info.SetAuthor(&BSTR::from("Decruft"))?;
            info.SetDescription(&BSTR::from(DESCRIPTION))?;

            let principal = task.Principal()?;
            principal.SetUserId(&BSTR::from(user))?;
            principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)?;
            principal.SetRunLevel(TASK_RUNLEVEL_LUA)?;

            let settings = task.Settings()?;
            settings.SetEnabled(definition.enabled.into())?;
            // A check missed while the machine was off runs at the next chance; on a laptop it
            // runs on battery too.
            settings.SetStartWhenAvailable(true.into())?;
            settings.SetDisallowStartIfOnBatteries(false.into())?;
            settings.SetStopIfGoingOnBatteries(false.into())?;
            settings.SetExecutionTimeLimit(&BSTR::from("PT30M"))?;

            let trigger: IDailyTrigger = task.Triggers()?.Create(TASK_TRIGGER_DAILY)?.cast()?;
            trigger.SetDaysInterval(definition.every_days)?;
            trigger.SetStartBoundary(&BSTR::from(boundary(definition.start)))?;

            let action: IExecAction = task.Actions()?.Create(TASK_ACTION_EXEC)?.cast()?;
            action.SetPath(&bstr(&definition.program))?;
            action.SetArguments(&BSTR::from(definition.arguments.as_str()))?;

            folder.RegisterTaskDefinition(
                &BSTR::from(name),
                &task,
                TASK_CREATE_OR_UPDATE.0,
                &none,
                &none,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &none,
            )?;
        }
        Ok(())
    }
}

/// A time as the Task Scheduler takes it: ISO 8601 to the second, here in UTC.
fn boundary(time: OffsetDateTime) -> String {
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    (time.to_offset(UtcOffset::UTC).format(format)).expect("a UTC time formats")
}

fn bstr(path: &Path) -> BSTR {
    BSTR::from_wide(&path.as_os_str().encode_wide().collect::<Vec<_>>())
}

fn not_found(error: &windows::core::Error) -> bool {
    error.code() == ERROR_FILE_NOT_FOUND.to_hresult()
}

fn read(folder: &ITaskFolder, name: &str) -> io::Result<Option<Registered>> {
    let task = match unsafe { folder.GetTask(&BSTR::from(name)) } {
        Err(error) if not_found(&error) => return Ok(None),
        task => task?,
    };
    let changed = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the scheduled task {name} was changed outside Decruft ({what}); turn the \
                 scheduled check off and on again"
            ),
        )
    };
    unsafe {
        let definition = task.Definition()?;
        let actions = definition.Actions()?;
        let triggers = definition.Triggers()?;
        let (mut action_count, mut trigger_count) = (0, 0);
        actions.Count(&mut action_count)?;
        triggers.Count(&mut trigger_count)?;
        if (action_count, trigger_count) != (1, 1) {
            return Err(changed(&format!(
                "{action_count} actions, {trigger_count} triggers"
            )));
        }
        let action: IExecAction = (actions.get_Item(1)?.cast()).map_err(|_| changed("action"))?;
        let trigger: IDailyTrigger =
            (triggers.get_Item(1)?.cast()).map_err(|_| changed("trigger"))?;
        let (mut program, mut arguments, mut start) = (BSTR::new(), BSTR::new(), BSTR::new());
        action.Path(&mut program)?;
        action.Arguments(&mut arguments)?;
        trigger.StartBoundary(&mut start)?;
        let mut every_days = 0;
        trigger.DaysInterval(&mut every_days)?;

        let principal = definition.Principal()?;
        let mut user = BSTR::new();
        let mut logon = TASK_LOGON_TYPE::default();
        let mut level = TASK_RUNLEVEL_TYPE::default();
        principal.UserId(&mut user)?;
        principal.LogonType(&mut logon)?;
        principal.RunLevel(&mut level)?;
        let user = user.display().to_string();
        Ok(Some(Registered {
            definition: Definition {
                program: PathBuf::from(OsString::from_wide(&program)),
                arguments: arguments.display().to_string(),
                every_days,
                start: OffsetDateTime::parse(&start.display().to_string(), &Rfc3339)
                    .map_err(|_| changed("start"))?,
                enabled: task.Enabled()?.as_bool(),
            },
            user: security::account_sid(&user).unwrap_or(user),
            interactive: logon == TASK_LOGON_INTERACTIVE_TOKEN,
            highest: level == TASK_RUNLEVEL_HIGHEST,
        }))
    }
}

fn delete(folder: &ITaskFolder, name: &str) -> io::Result<bool> {
    match unsafe { folder.DeleteTask(&BSTR::from(name), 0) } {
        Ok(()) => Ok(true),
        Err(error) if not_found(&error) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// The notification: `lines` set as text, never parsed, and a click opens [`LAUNCH_URI`].
fn toast(lines: &[String; 3]) -> windows::core::Result<XmlDocument> {
    let toast = XmlDocument::new()?;
    toast.LoadXml(&HSTRING::from(format!(
        r#"<toast activationType="protocol" launch="{LAUNCH_URI}"><visual><binding template="ToastGeneric"><text/><text/><text/></binding></visual></toast>"#
    )))?;
    let texts = toast.GetElementsByTagName(&HSTRING::from("text"))?;
    for (i, line) in (0..).zip(lines) {
        texts.GetAt(i)?.SetInnerText(&HSTRING::from(line))?;
    }
    Ok(toast)
}

/// Hands the notification to Windows under the desktop app's id. Whether it is shown is up to
/// Windows: it needs the installed Start menu shortcut, and Focus Assist can hold it back.
pub fn notify(lines: &[String; 3]) -> io::Result<()> {
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?;
    let setting = notifier.Setting()?;
    if setting != NotificationSetting::Enabled {
        let why = match setting {
            NotificationSetting::DisabledForApplication => "turned off for Decruft",
            NotificationSetting::DisabledForUser => "turned off",
            NotificationSetting::DisabledByGroupPolicy => "turned off by group policy",
            _ => "not allowed for Decruft",
        };
        return Err(io::Error::other(format!(
            "notifications are {why} in Windows settings"
        )));
    }
    notifier.Show(&ToastNotification::CreateToastNotification(&toast(lines)?)?)?;
    Ok(())
}

/// The user's display languages, most preferred first, as language tags.
pub fn languages() -> Vec<String> {
    let (mut count, mut len) = (0, 0);
    unsafe {
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, None, &mut len).is_err() {
            return Vec::new();
        }
        let mut buffer = vec![0u16; len as usize];
        let list = PWSTR(buffer.as_mut_ptr());
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, Some(list), &mut len).is_err()
        {
            return Vec::new();
        }
        (buffer.split(|&c| c == 0))
            .filter(|tag| !tag.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }
}

/// The local date of `time` as the user writes short dates; ISO 8601 if Windows cannot say.
pub fn local_date(time: OffsetDateTime) -> String {
    let utc = time.to_offset(UtcOffset::UTC);
    let system = SYSTEMTIME {
        wYear: utc.year() as u16,
        wMonth: u8::from(utc.month()).into(),
        wDay: utc.day().into(),
        wHour: utc.hour().into(),
        wMinute: utc.minute().into(),
        wSecond: utc.second().into(),
        ..SYSTEMTIME::default()
    };
    let mut local = SYSTEMTIME::default();
    let mut buffer = [0u16; 80];
    unsafe {
        if SystemTimeToTzSpecificLocalTime(None, &system, &mut local).is_ok() {
            let len = GetDateFormatEx(
                PCWSTR::null(),
                DATE_SHORTDATE,
                Some(&local),
                PCWSTR::null(),
                Some(&mut buffer),
                PCWSTR::null(),
            );
            if len > 1 {
                return String::from_utf16_lossy(&buffer[..len as usize - 1]);
            }
        }
    }
    utc.date().to_string()
}

/// The desktop app's window for the current user in this session. The first app to start holds
/// it; a later one hands its launch to that app and exits.
pub struct Instance {
    /// Signalled to bring the window forward, and to bring it forward on Changes.
    events: [Owned<HANDLE>; 2],
}

// Kernel handles can be waited on from any thread.
unsafe impl Send for Instance {}

impl Instance {
    /// Holds the window for this app, or, when another app holds it, asks that one to come forward
    /// (on Changes with `changes`) and returns `None`. An error means neither happened: the caller
    /// runs on its own.
    pub fn claim(changes: bool) -> io::Result<Option<Instance>> {
        // The session's own namespace and the user's SID keep other sessions and users apart.
        let user = security::current_user_sid()?;
        let (show, existed) = event(&format!(r"Local\Decruft-{user}-show"))?;
        let (open_changes, _) = event(&format!(r"Local\Decruft-{user}-changes"))?;
        if !existed {
            return Ok(Some(Instance {
                events: [show, open_changes],
            }));
        }
        unsafe {
            // Windows lets only the program the user just started take the foreground.
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            SetEvent(if changes { *open_changes } else { *show })?;
        }
        Ok(None)
    }

    /// Waits until a later app asks; `true` when it asks for Changes.
    pub fn wait(&self) -> io::Result<bool> {
        let handles = self.events.each_ref().map(|event| **event);
        let index = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) }.0;
        match index.wrapping_sub(WAIT_OBJECT_0.0) {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// The medium integrity level, which objects without a mandatory label count as.
const MEDIUM: u32 = 0x2000;

/// The auto-reset event `name`, and whether it existed. One made by a process below medium
/// integrity, or below this process when it runs below medium, is refused, so that such a
/// process cannot hold the name or signal through it.
fn event(name: &str) -> io::Result<(Owned<HANDLE>, bool)> {
    unsafe {
        let event = Owned::new(CreateEventW(None, false, false, &HSTRING::from(name))?);
        let existed = GetLastError() == ERROR_ALREADY_EXISTS;
        // Objects made at high integrity carry no label and read as medium, and no process can
        // label an object above its own level, so medium is the most that can be required.
        if existed && object_integrity(*event)? < process_integrity()?.min(MEDIUM) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{name} was made by a process of a lower integrity level"),
            ));
        }
        Ok((event, existed))
    }
}

/// The integrity level of a kernel object, as the RID of its mandatory label; an object without
/// one counts as medium.
fn object_integrity(object: HANDLE) -> io::Result<u32> {
    const MANDATORY_LABEL_ACE: u8 = 0x11;
    let mut sacl = std::ptr::null_mut::<ACL>();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            LABEL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(&mut sacl),
            Some(&mut descriptor),
        )
        .ok()?;
        // `sacl` points into the descriptor.
        let _free = Owned::new(HLOCAL(descriptor.0));
        if !sacl.is_null() {
            for index in 0..(*sacl).AceCount {
                let mut ace = std::ptr::null_mut();
                GetAce(sacl, index.into(), &mut ace)?;
                if (*ace.cast::<ACE_HEADER>()).AceType == MANDATORY_LABEL_ACE {
                    let ace = ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>();
                    return Ok(rid(PSID((&raw mut (*ace).SidStart).cast())));
                }
            }
        }
    }
    Ok(MEDIUM)
}

fn process_integrity() -> io::Result<u32> {
    unsafe {
        let mut token = Owned::<HANDLE>::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token)?;
        let mut len = 0;
        let _ = GetTokenInformation(*token, TokenIntegrityLevel, None, 0, &mut len);
        // u64 elements keep the buffer aligned for the pointer inside TOKEN_MANDATORY_LABEL.
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(
            *token,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr().cast()),
            len,
            &mut len,
        )?;
        Ok(rid((*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid))
    }
}

/// The last sub-authority of a SID, which for an integrity level SID is the level.
unsafe fn rid(sid: PSID) -> u32 {
    unsafe { *GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)) - 1) }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use time::macros::datetime;
    use windows::Win32::System::TaskScheduler::ITaskFolder;
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    use super::{
        MEDIUM, Scheduler, delete, event, languages, local_date, object_integrity,
        process_integrity, read, toast,
    };
    use crate::schedule::{Definition, Frequency};
    use crate::security;

    /// A folder `\DecruftTest\<unique>`, removed with what it holds, and `\DecruftTest` when
    /// nothing else is in it.
    struct TestFolder {
        folder: ITaskFolder,
        path: String,
        // Declared last: COM is released after the folder.
        scheduler: Scheduler,
    }

    impl Drop for TestFolder {
        fn drop(&mut self) {
            unsafe {
                let _ = self.folder.DeleteTask(&BSTR::from("check"), 0);
                if let Ok(root) = self.scheduler.folder(r"\") {
                    let _ = root.DeleteFolder(&BSTR::from(self.path.as_str()), 0);
                    let _ = root.DeleteFolder(&BSTR::from(r"\DecruftTest"), 0);
                }
            }
        }
    }

    #[test]
    fn a_disabled_far_future_task_is_registered_read_back_and_deleted() {
        let scheduler = Scheduler::connect().unwrap();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = format!(r"\DecruftTest\{}-{nanos}", std::process::id());
        let folder = unsafe {
            (scheduler.folder(r"\").unwrap())
                .CreateFolder(&BSTR::from(path.as_str()), &VARIANT::default())
        }
        .unwrap();
        let test = TestFolder {
            folder,
            path,
            scheduler,
        };

        let whoami =
            PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\whoami.exe");
        let mut definition =
            Definition::new(&whoami, Frequency::Weekly, datetime!(2099-01-01 12:00 UTC));
        definition.enabled = false;
        let user = security::current_user_sid().unwrap();
        assert!(read(&test.folder, "check").unwrap().is_none());
        (test.scheduler)
            .register(&test.folder, "check", &definition, &user)
            .unwrap();

        let registered = read(&test.folder, "check").unwrap().unwrap();
        assert_eq!(registered.definition, definition);
        assert_eq!(registered.user, user);
        assert!(registered.interactive);
        assert!(!registered.highest);

        assert!(delete(&test.folder, "check").unwrap());
        assert!(!delete(&test.folder, "check").unwrap());
        assert!(read(&test.folder, "check").unwrap().is_none());
    }

    #[test]
    fn an_event_is_found_by_a_second_claim_unless_a_lower_integrity_process_made_it() {
        use windows::Win32::Foundation::HLOCAL;
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows::Win32::System::Threading::CreateEventW;
        use windows::core::{HSTRING, Owned, w};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = |what| format!(r"Local\DecruftTest-{}-{nanos}-{what}", std::process::id());
        let (first, existed) = event(&name("own")).unwrap();
        assert!(!existed);
        let (_again, existed) = event(&name("own")).unwrap();
        assert!(existed);
        assert_eq!(
            object_integrity(*first).unwrap(),
            process_integrity().unwrap().min(MEDIUM)
        );

        // What a low integrity process would make: the same name, labelled low.
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("S:(ML;;NW;;;LW)"),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .unwrap();
            let _free = Owned::new(HLOCAL(descriptor.0));
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            let low = HSTRING::from(name("low"));
            let _squatted =
                Owned::new(CreateEventW(Some(&attributes), false, false, &low).unwrap());
            let error = event(&name("low")).err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn the_notification_sets_its_lines_as_text_and_opens_changes() {
        let lines = [
            "Decruft: 1 new finding".to_string(),
            "<text>bold</text> &amp; \"quoted\"".to_string(),
            "]]><toast/>".to_string(),
        ];
        let xml = toast(&lines).unwrap().GetXml().unwrap().to_string_lossy();
        assert!(
            xml.starts_with(r#"<toast activationType="protocol" launch="decruft:changes">"#),
            "{xml}"
        );
        assert!(xml.contains("<text>&lt;text&gt;bold&lt;/text&gt; &amp;amp; \"quoted\"</text>"));
        assert!(xml.contains("<text>]]&gt;&lt;toast/&gt;</text>"), "{xml}");
        assert_eq!(xml.matches("<text>").count(), 3);
    }

    #[test]
    fn languages_and_dates_come_from_windows() {
        assert!(!languages().is_empty());
        let date = local_date(datetime!(2026-12-01 12:00 UTC));
        assert!(date.contains("2026"), "{date}");
    }
}
