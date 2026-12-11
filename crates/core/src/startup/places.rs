//! Folders software is not installed to: temporary, download and shared folders.

use crate::leftovers::command::strip_prefix_ci;

/// Where to look for such folders on this machine.
#[derive(Debug, Clone, Default)]
pub struct Places {
    /// The folder holding user profiles, such as `C:\Users`.
    pub profiles: String,
    /// The Windows folder.
    pub windows: String,
    /// The current user's own folders, which may be redirected out of the profile.
    pub user: Vec<(Place, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Temp,
    Downloads,
    Desktop,
    RecycleBin,
    BrowserCache,
    Public,
}

impl Place {
    pub fn describe(self) -> &'static str {
        match self {
            Place::Temp => "a temporary folder",
            Place::Downloads => "a Downloads folder",
            Place::Desktop => "a desktop folder",
            Place::RecycleBin => "the Recycle Bin",
            Place::BrowserCache => "a browser cache",
            Place::Public => "the Public profile, which every user can write to",
        }
    }
}

/// Folders of any user's profile, below the profile folder.
const PROFILE: [(&str, Place); 3] = [
    (r"AppData\Local\Temp\", Place::Temp),
    (r"Downloads\", Place::Downloads),
    (r"Desktop\", Place::Desktop),
];

impl Places {
    /// The kind of folder `path` is in, if it is one software is not installed to.
    pub fn classify(&self, path: &str) -> Option<Place> {
        let under = |folder: &str| {
            !folder.is_empty()
                && strip_prefix_ci(path, &format!(r"{}\", folder.trim_end_matches('\\'))).is_some()
        };
        let lower = path.to_lowercase();
        let segments: Vec<&str> = lower.split('\\').collect();
        if segments.get(1) == Some(&"$recycle.bin") {
            return Some(Place::RecycleBin);
        }
        let cache = segments
            .iter()
            .any(|s| ["inetcache", "temporary internet files", "cache2"].contains(s))
            || (segments.iter())
                .skip_while(|s| **s != "user data")
                .any(|s| ["cache", "code cache"].contains(s));
        if cache {
            return Some(Place::BrowserCache);
        }
        if under(&format!(r"{}\Temp", self.windows)) {
            return Some(Place::Temp);
        }
        if let Some((place, _)) = self.user.iter().find(|(_, folder)| under(folder)) {
            return Some(*place);
        }
        let in_profile = strip_prefix_ci(path, &format!(r"{}\", self.profiles))
            .filter(|_| !self.profiles.is_empty())?;
        let (user, rest) = in_profile.split_once('\\')?;
        if user.eq_ignore_ascii_case("Public") {
            return Some(Place::Public);
        }
        PROFILE
            .iter()
            .find(|(folder, _)| strip_prefix_ci(rest, folder).is_some())
            .map(|(_, place)| *place)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places {
            profiles: r"C:\Users".into(),
            windows: r"C:\Windows".into(),
            user: vec![
                (Place::Desktop, r"C:\Users\me\OneDrive\Desktop".into()),
                (Place::Temp, r"C:\Users\ME~1\AppData\Local\Temp".into()),
            ],
        }
    }

    #[test]
    fn temporary_download_and_shared_folders_are_recognised() {
        let places = places();
        for (path, place) in [
            (r"C:\Users\me\AppData\Local\Temp\x\run.exe", Place::Temp),
            (r"c:\users\OTHER\appdata\local\temp\run.exe", Place::Temp),
            (r"C:\Users\ME~1\AppData\Local\Temp\run.exe", Place::Temp),
            (r"C:\WINDOWS\Temp\run.exe", Place::Temp),
            (r"C:\Users\me\Downloads\setup.exe", Place::Downloads),
            (r"C:\Users\me\Desktop\tool.exe", Place::Desktop),
            (r"C:\Users\me\OneDrive\Desktop\tool.exe", Place::Desktop),
            (r"D:\$Recycle.Bin\S-1-5-21-1\$R1.exe", Place::RecycleBin),
            (r"C:\Users\Public\Libraries\x.exe", Place::Public),
            (
                r"C:\Users\me\AppData\Local\Microsoft\Windows\INetCache\IE\X1\a.exe",
                Place::BrowserCache,
            ),
            (
                r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_1",
                Place::BrowserCache,
            ),
        ] {
            assert_eq!(places.classify(path), Some(place), "{path}");
        }
    }

    #[test]
    fn ordinary_install_folders_are_not() {
        let places = places();
        for path in [
            r"C:\Users\me\AppData\Local\Programs\Contoso\Contoso.exe",
            r"C:\Users\me\AppData\Roaming\Vendor\app.exe",
            r"C:\Users\me\AppData\Local\Fabrikam\Update.exe",
            r"C:\Program Files\App\app.exe",
            r"C:\Windows\System32\Tempfile.exe",
            r"C:\Users\me\DesktopTools\x.exe",
            r"C:\Users\Publisher\x.exe",
            r"D:\Cache\x.exe",
        ] {
            assert_eq!(places.classify(path), None, "{path}");
        }
    }
}
