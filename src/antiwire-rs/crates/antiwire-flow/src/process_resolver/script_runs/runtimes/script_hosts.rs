//! What Windows itself runs scripts with, beside PowerShell: `cmd`, `cscript`, `wscript`,
//! `mshta` and `regsvr32`.

use super::super::Given;
use super::{has_extension, stem};

/// The batch file `cmd.exe` was told to run, by the command `split_cmd` found.
///
/// <https://learn.microsoft.com/windows-server/administration/windows-commands/cmd>
pub(super) fn cmd(arguments: &[String]) -> Option<Given> {
    let command = arguments.first()?;
    let first_word = |text: &str| match text.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or_default().to_owned(),
        None => text.split(' ').next().unwrap_or_default().to_owned(),
    };
    // Quotes around all of the command are no part of it.
    let unquoted = command
        .strip_prefix('"')
        .and_then(|command| command.strip_suffix('"'))
        .unwrap_or(command);
    [first_word(command), first_word(unquoted.trim())]
        .into_iter()
        .find(|file| has_extension(file, &["bat", "cmd"]))
        .map(Given::File)
}

/// `cscript` and `wscript`.
///
/// <https://learn.microsoft.com/windows-server/administration/windows-commands/cscript>
pub(super) fn script_host(arguments: &[String]) -> Option<Given> {
    let script = arguments
        .iter()
        .find(|argument| !argument.starts_with('/'))?;
    Some(Given::File(script.clone()))
}

/// The runtime of HTML applications, which also runs code given as an address.
pub(super) fn mshta(arguments: &[String]) -> Option<Given> {
    let address = arguments.first()?;
    let scheme = address.split(':').next()?.to_ascii_lowercase();
    Some(
        if matches!(scheme.as_str(), "javascript" | "vbscript" | "about") {
            Given::Inline
        } else {
            Given::File(address.clone())
        },
    )
}

/// `regsvr32`, which registers libraries. One of them, `scrobj.dll`, runs the script it is
/// given as its option, from an address too, which malware uses to run code by a program of
/// Microsoft.
///
/// <https://attack.mitre.org/techniques/T1218/010/>
pub(super) fn regsvr32(arguments: &[String]) -> Option<Given> {
    let runs_scripts = |library: &String| matches!(stem(library).as_str(), "scrobj.dll" | "scrobj");
    if !arguments.iter().any(runs_scripts) {
        return None;
    }
    arguments.iter().find_map(|argument| {
        let (option, script) = argument.split_once(':')?;
        matches!(option, "/i" | "/I" | "-i" | "-I").then(|| Given::File(script.to_owned()))
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file};

    #[test]
    fn windows_script_hosts_run_files() {
        check(
            r"C:\Windows\System32\cmd.exe",
            &[
                (&[r#""C:\my dir\a.bat""#], Some(file(r"C:\my dir\a.bat"))),
                (&[r#"""C:\my dir\a.bat" ""#], Some(file(r"C:\my dir\a.bat"))),
                (
                    &[r#""C:\my dir\a.bat" "x y""#],
                    Some(file(r"C:\my dir\a.bat")),
                ),
                (&[r#""a.cmd x y""#], Some(file("a.cmd"))),
                (&["a.cmd x"], Some(file("a.cmd"))),
                (&[r#""vite build""#], None),
                (&["echo a.bat"], None),
                (&[], None),
            ],
        );
        check(
            "cscript.exe",
            &[(
                &["//nologo", "//E:vbscript", "a.vbs", "/x"],
                Some(file("a.vbs")),
            )],
        );
        check(
            "mshta.exe",
            &[
                (&["a.hta"], Some(file("a.hta"))),
                (&[r"C:\a.hta"], Some(file(r"C:\a.hta"))),
                (
                    &["https://a.test/a.hta"],
                    Some(file("https://a.test/a.hta")),
                ),
                (&["vbscript:Execute(1)"], INLINE),
            ],
        );
        check(
            r"C:\Windows\SysWOW64\regsvr32.exe",
            &[
                (
                    &["/s", "/n", "/u", "/i:https://a.test/a.sct", "scrobj.dll"],
                    Some(file("https://a.test/a.sct")),
                ),
                (
                    &[r"-I:C:\a.sct", r"C:\Windows\System32\SCROBJ.DLL"],
                    Some(file(r"C:\a.sct")),
                ),
                (&["/s", "/i:hunter2", "a.dll"], None),
                (&["/s", "scrobj.dll"], None),
            ],
        );
    }
}
