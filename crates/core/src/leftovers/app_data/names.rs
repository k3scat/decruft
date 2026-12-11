//! Whether a folder's name and the names of software on the machine refer to the same software.

use std::collections::{BTreeMap, HashMap, HashSet};

/// Words too common in folder and software names to tie one to the other.
const GENERIC: &str = "
    and api app appdata application applications apps assistant base beta bin binaries blob
    browser build cache caches center centre chs cht cli client cloud common company compressed
    config cookies core corp corporation crash crashes crashpad data databases default
    defaultcompany demo desktop digital dlc dll documents download downloads driver drivers
    edition engine entertainment exe file files folder for framework free full game games
    global gmbh gpu gpucache group helper hong hub ico inc indexeddb install installation
    installer interactive international kong lab labs launcher limited lite llc lnk local
    locallow log logs ltd main manager media microsoft mod mods net network new official online
    package packages platform player plus pro program programs project release remote report
    reports roaming runtime save saved saves sdk service services session settings setup shared
    soft software storage studio studios sys system systems team tech technologies technology
    telemetry temp test the tool tools uninstall update updater updates url user users version
    web webview webviewdata win win32 win64 windows with x64 x86";

/// The shortest word that matches the start of a longer one, as `kettle` in `kettlepcsdk`.
const MIN_PREFIX: usize = 5;

/// The words of `name` that can identify software, lowercase. A name is split at anything but
/// letters and digits, at case changes and between letters and digits, so `ContosoDesign`,
/// `Contoso Design` and `contoso-design` share their words; with `whole`, a run of letters
/// with several parts is also kept whole. Generic words, numbers and words under three letters
/// (two in non-Latin scripts) are left out.
fn split(name: &str, whole: bool) -> Vec<String> {
    let mut words = Vec::new();
    for run in name.split(|c: char| !c.is_alphanumeric()) {
        let parts = split_run(run);
        if whole && parts.len() > 1 && !run.contains(|c: char| c.is_ascii_digit()) {
            words.push(run.to_lowercase());
        }
        words.extend(parts.into_iter().map(str::to_lowercase));
    }
    words.retain(|word| significant(word));
    words.dedup();
    words
}

pub(crate) fn words(name: &str) -> Vec<String> {
    split(name, true)
}

/// The letters and digits of `name`, lowercase; `None` when they are too few or generic.
fn squash(name: &str) -> Option<String> {
    let squashed: String = (name.chars())
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    significant(&squashed).then_some(squashed)
}

fn significant(word: &str) -> bool {
    let min = if word.is_ascii() { 3 } else { 2 };
    word.chars().count() >= min
        && !word.chars().all(|c| c.is_ascii_digit())
        && !GENERIC
            .split_ascii_whitespace()
            .any(|generic| generic == word)
}

/// Splits `ACMECam2` into `ACME`, `Cam`, `2`.
fn split_run(run: &str) -> Vec<&str> {
    let chars: Vec<(usize, char)> = run.char_indices().collect();
    let mut parts = Vec::new();
    let mut start = 0;
    for i in 1..chars.len() {
        let (at, c) = chars[i];
        let prev = chars[i - 1].1;
        let next_lower = chars.get(i + 1).is_some_and(|(_, n)| n.is_lowercase());
        let boundary = (prev.is_lowercase() && c.is_uppercase())
            || (prev.is_uppercase() && c.is_uppercase() && next_lower)
            || (prev.is_ascii_digit() != c.is_ascii_digit());
        if boundary {
            parts.push(&run[start..at]);
            start = at;
        }
    }
    parts.push(&run[start..]);
    parts.retain(|part| !part.is_empty());
    parts
}

/// Names of software, each with what it stands for. A name matches any that shares a word with
/// it or whose letters are the same (`TALKBOX` and `TALK BOX`), and with `prefixes` also one
/// with a word that starts one of its words or the other way round (`kettle` and `KETTLEPCSDK`):
/// when in doubt, two names are the same software.
pub(crate) struct Index<T> {
    words: BTreeMap<String, T>,
    squashed: HashMap<String, T>,
}

impl<T: Clone> Index<T> {
    pub(crate) fn new() -> Self {
        Index {
            words: BTreeMap::new(),
            squashed: HashMap::new(),
        }
    }

    pub(crate) fn add(&mut self, name: &str, value: &T) {
        for word in words(name) {
            self.words.entry(word).or_insert_with(|| value.clone());
        }
        if let Some(squashed) = squash(name) {
            (self.squashed.entry(squashed)).or_insert_with(|| value.clone());
        }
    }

    pub(crate) fn find(&self, name: &str, prefixes: bool) -> Option<&T> {
        (words(name).iter())
            .find_map(|word| self.find_word(word, prefixes))
            .or_else(|| squash(name).and_then(|squashed| self.squashed.get(&squashed)))
    }

    fn find_word(&self, word: &str, prefixes: bool) -> Option<&T> {
        if !prefixes || word.chars().count() < MIN_PREFIX {
            return self.words.get(word);
        }
        let longer = (self.words.range(word.to_string()..).next())
            .filter(|(indexed, _)| indexed.starts_with(word))
            .map(|(_, value)| value);
        let mut shorter = (word.char_indices().map(|(i, _)| i))
            .skip(MIN_PREFIX)
            .filter_map(|end| self.words.get(&word[..end]));
        longer.or_else(|| shorter.next())
    }
}

/// Names matched by all their words rather than any. A name is *in* an entry when each of its
/// words is one of the entry's, as `Litware` is in `litware_2.4.1_PUBLIC`, and the *same* as an
/// entry when their words are the same, as `Lumenview` and `Lumenview.exe` but not `MyPet` and
/// `PetPal.exe`.
pub(crate) struct Phrases<T> {
    entries: Vec<(HashSet<String>, T)>,
    by_word: HashMap<String, Vec<usize>>,
}

impl<T> Phrases<T> {
    pub(crate) fn new() -> Self {
        Phrases {
            entries: Vec::new(),
            by_word: HashMap::new(),
        }
    }

    pub(crate) fn add(&mut self, name: &str, value: T) {
        let words: HashSet<String> = words(name).into_iter().collect();
        for word in &words {
            let entries = self.by_word.entry(word.clone()).or_default();
            entries.push(self.entries.len());
        }
        self.entries.push((words, value));
    }

    /// An entry that has every word of `name`; the parts of a run such as `ZaPTrainer` count
    /// rather than the run, so `Trainer-ZaP` has it.
    pub(crate) fn having(&self, name: &str) -> Option<&T> {
        let mut words = split(name, false);
        if words.is_empty() {
            words = split(name, true);
        }
        self.find(&words, |entry| {
            words.iter().all(|word| entry.contains(word))
        })
    }

    /// An entry with exactly the words of `name`.
    pub(crate) fn same(&self, name: &str) -> Option<&T> {
        let words: HashSet<String> = words(name).into_iter().collect();
        let first: Vec<String> = words.iter().take(1).cloned().collect();
        self.find(&first, |entry| *entry == words)
    }

    fn find(&self, words: &[String], matches: impl Fn(&HashSet<String>) -> bool) -> Option<&T> {
        let candidates = self.by_word.get(words.first()?)?;
        (candidates.iter())
            .map(|&i| &self.entries[i])
            .find(|(entry, _)| matches(entry))
            .map(|(_, value)| value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_split_at_punctuation_case_and_digits() {
        assert_eq!(
            words("ContosoDesign"),
            ["contosodesign", "contoso", "design"]
        );
        assert_eq!(words("Contoso Design"), ["contoso", "design"]);
        assert_eq!(words("acme cam-updater"), ["acme", "cam"]);
        assert_eq!(words("ACMECam2"), ["acme", "cam"]);
        assert_eq!(words("Tailspin.net"), ["tailspin"]);
        assert_eq!(words("Fabrikam Entertainment"), ["fabrikam"]);
        assert_eq!(words("示例工作室"), ["示例工作室"]);
        for unnamed in [
            "AI",
            "pc",
            "b1",
            "da7596",
            "User Data",
            "Games",
            "setup",
            "s",
        ] {
            assert!(words(unnamed).is_empty(), "{unnamed}");
        }
    }

    #[test]
    fn any_shared_word_prefix_or_spelling_makes_names_match() {
        let mut index = Index::new();
        for name in [
            "Northwind Stormbird",
            "TALK BOX",
            "Adatum Guard",
            ".NET Runtime",
            "KETTLE",
            "Realwave Audio",
        ] {
            index.add(name, &name.to_string());
        }
        let found = |name| index.find(name, true).map(String::as_str);
        assert_eq!(found("Northwind"), Some("Northwind Stormbird"));
        assert_eq!(found("stormbird"), Some("Northwind Stormbird"));
        assert_eq!(found("Storm Network"), Some("Northwind Stormbird"));
        assert_eq!(found("talkbox"), Some("TALK BOX"));
        assert_eq!(found("Adatum Games"), Some("Adatum Guard"));
        assert_eq!(found("KETTLEPCSDK3TEMP"), Some("KETTLE"));
        for unrelated in [
            "Tailspin.net",
            "Fabrikam Entertainment",
            "Runtime",
            "RealView",
        ] {
            assert_eq!(found(unrelated), None, "{unrelated}");
        }
        assert_eq!(index.find("KETTLEPCSDK3TEMP", false), None);
    }

    #[test]
    fn phrases_match_by_all_their_words() {
        let mut phrases = Phrases::new();
        for name in [
            r"Lumenview.exe",
            "PetPal.exe",
            "10001 nadia - Little Robot",
            "litware_2.4.1_PUBLIC_20250101",
            "Contoso.Trainer.Updated-ZaP",
        ] {
            phrases.add(name, name);
        }
        let having = |name| phrases.having(name).copied();
        assert_eq!(having("Litware"), Some("litware_2.4.1_PUBLIC_20250101"));
        assert_eq!(having("ZaPTrainer"), Some("Contoso.Trainer.Updated-ZaP"));
        assert_eq!(having("robot gardener"), None);
        assert_eq!(having("Games"), None);
        let same = |name| phrases.same(name).copied();
        assert_eq!(same("Lumenview"), Some("Lumenview.exe"));
        assert_eq!(same("Litware"), None);
        assert_eq!(same("MyPet"), None);
    }
}
