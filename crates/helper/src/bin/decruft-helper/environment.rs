//! The helper's environment, rebuilt from trusted sources. The user who approves the UAC prompt
//! controls the environment the elevated process inherits (`HKCU\Environment`, or the launcher's
//! own block), so none of it is kept.

use std::io;

use decruft_core::machine;
use windows::Win32::System::Environment::SetEnvironmentStringsW;
use windows::core::PCWSTR;

/// Replaces the whole environment with the trusted machine-wide variables, a `PATH` of the
/// system folders and a `TEMP` in the Windows folder. Call before any other thread starts.
pub fn reset() -> io::Result<()> {
    let block = block(&trusted());
    unsafe { SetEnvironmentStringsW(PCWSTR(block.as_ptr())) }.ok()?;
    Ok(())
}

fn trusted() -> Vec<(String, String)> {
    let mut variables: Vec<(String, String)> = (machine::variables().iter())
        .map(|(name, value)| (name.to_string(), value.clone()))
        .collect();
    if let Some(root) = machine::variable("SystemRoot") {
        variables.push(("PATH".into(), format!(r"{root}\System32;{root}")));
        variables.push(("TEMP".into(), format!(r"{root}\Temp")));
        variables.push(("TMP".into(), format!(r"{root}\Temp")));
    }
    variables
}

/// `NAME=VALUE` strings sorted by name, each ending in NUL, with a final NUL.
fn block(variables: &[(String, String)]) -> Vec<u16> {
    let mut sorted: Vec<_> = variables.iter().collect();
    sorted.sort_by_key(|(name, _)| name.to_uppercase());
    let mut block: Vec<u16> = (sorted.iter())
        .flat_map(|(name, value)| {
            format!("{name}={value}\0")
                .encode_utf16()
                .collect::<Vec<_>>()
        })
        .collect();
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    const CHILD: &str = "DECRUFT_TEST_RESET_ENVIRONMENT";

    /// Runs again in a child process started with a poisoned environment.
    #[test]
    fn nothing_inherited_survives() {
        if std::env::var_os(CHILD).is_some() {
            reset().unwrap();
            let mut found: Vec<(String, String)> = std::env::vars().collect();
            let mut expected = trusted();
            found.sort();
            expected.sort();
            assert_eq!(found, expected);
            assert!(found.iter().all(|(_, value)| !value.contains("Poisoned")));
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "environment::tests::nothing_inherited_survives"])
            .env(CHILD, "1")
            .env("windir", r"C:\Poisoned")
            .env("SystemDrive", r"C:\Poisoned")
            .env("TEMP", r"C:\Poisoned")
            .env("ProgramData", r"C:\Poisoned")
            .env("PATH", r"C:\Poisoned;C:\Windows\System32")
            .env("LOCALAPPDATA", r"C:\Poisoned")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn the_block_is_sorted_and_terminated() {
        let block = block(&[("b".into(), "2".into()), ("A".into(), "1".into())]);
        assert_eq!(String::from_utf16(&block).unwrap(), "A=1\0b=2\0\0");
    }
}
