//! PowerShell 7 and Windows PowerShell, whose options can be cut short.

use super::super::Given;
use super::super::options::looks_like_file;
use super::has_extension;

/// PowerShell 7, which takes a first argument that is no option to be a file.
///
/// <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_pwsh>
pub(super) fn powershell(arguments: &[String]) -> Option<Given> {
    powershell_given(arguments, |arguments| {
        Given::File(arguments.first().cloned().unwrap_or_default())
    })
}

/// Windows PowerShell, which takes it to be a command.
///
/// <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_powershell_exe>
pub(super) fn windows_powershell(arguments: &[String]) -> Option<Given> {
    powershell_given(arguments, powershell_command)
}

/// What the options of PowerShell say it runs, or what `without_option` makes of the
/// arguments from the first that is none.
fn powershell_given(
    mut arguments: &[String],
    without_option: fn(&[String]) -> Given,
) -> Option<Given> {
    loop {
        let (argument, rest) = arguments.split_first()?;
        // It takes a dash of any length for one, and on Windows a slash that begins no path.
        let option = match argument.strip_prefix('/') {
            Some(option) if cfg!(windows) && !looks_like_file(option) => option,
            _ => argument.trim_start_matches(['-', '\u{2013}', '\u{2014}', '\u{2015}']),
        };
        if option.len() == argument.len() {
            return Some(without_option(arguments));
        }
        let option = option.to_ascii_lowercase();
        // An option can be cut short, down to where it could be another.
        let is = |name: &str, shortest: &str| {
            name.starts_with(option.as_str()) && option.starts_with(shortest)
        };
        if is("file", "f") {
            let file = rest.first()?;
            return Some(if file == "-" {
                Given::Inline
            } else {
                Given::File(file.clone())
            });
        }
        if is("command", "c") {
            return Some(powershell_command(rest));
        }
        if is("encodedcommand", "e")
            || option == "ec"
            || option == "commandwithargs"
            || option == "cwa"
        {
            return Some(Given::Inline);
        }
        let takes_value = is("windowstyle", "w")
            || is("executionpolicy", "ex")
            || is("workingdirectory", "wo")
            || is("outputformat", "o")
            || is("inputformat", "inp")
            || is("configurationname", "config")
            || is("configurationfile", "config")
            || is("custompipename", "cus")
            || is("settingsfile", "settings")
            || is("psconsolefile", "p")
            || matches!(option.as_str(), "ep" | "wd" | "of" | "if");
        // Only Windows PowerShell is given a version, which is a number.
        let is_version = is("version", "v")
            && rest
                .first()
                .is_some_and(|version| version.starts_with(|digit: char| digit.is_ascii_digit()));
        arguments = &rest[usize::from((takes_value || is_version) && !rest.is_empty())..];
    }
}

/// The script a PowerShell command is, when all it does is call one.
fn powershell_command(command: &[String]) -> Given {
    // What Windows 10 puts before the script that "Run with PowerShell" starts.
    const EXPLORER: &str = "if((Get-ExecutionPolicy ) -ne 'AllSigned') \
                            { Set-ExecutionPolicy -Scope Process Bypass };";
    let command = command.join(" ");
    let command = command.trim();
    let command = command.strip_prefix(EXPLORER).unwrap_or(command);
    let command = command.trim_start_matches(['&', ' ']);
    let command = command.strip_prefix(". ").unwrap_or(command);
    let (script, rest) = match command.chars().next() {
        Some(quote @ ('\'' | '"')) => command[1..].split_once(quote).unwrap_or_default(),
        _ => command.split_once(' ').unwrap_or((command, "")),
    };
    if has_extension(script, &["ps1"]) && !rest.contains([';', '|', '&', '\n']) {
        Given::File(script.to_owned())
    } else {
        Given::Inline
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file};

    #[test]
    fn powershell_runs_files_and_commands() {
        check(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            &[
                (
                    &["-NoProfile", "-ep", "Bypass", "-File", "a.ps1", "x"],
                    Some(file("a.ps1")),
                ),
                (
                    &["-nop", "-w", "hidden", "-f", "a.ps1"],
                    Some(file("a.ps1")),
                ),
                (&["\u{2013}file", "a.ps1"], Some(file("a.ps1"))),
                (&["-Version", "2.0", "a.ps1"], Some(file("a.ps1"))),
                (&[r".\a.ps1", "-x", "1"], Some(file(r".\a.ps1"))),
                (
                    &["-Command", r"& 'C:\my dir\a.ps1' -x"],
                    Some(file(r"C:\my dir\a.ps1")),
                ),
                (
                    &[
                        "-Command",
                        "if((Get-ExecutionPolicy ) -ne 'AllSigned') { Set-ExecutionPolicy \
                         -Scope Process Bypass }; & 'C:\\a.ps1'",
                    ],
                    Some(file(r"C:\a.ps1")),
                ),
                (&["-c", "./a.ps1; iwr https://a.test"], INLINE),
                (&["-c", "iwr https://a.test/a.ps1"], INLINE),
                (&["iwr", "https://a.test"], INLINE),
                (&["-enc", "AAAA"], INLINE),
                (&["-e", "AAAA"], INLINE),
                (&["-File", "-"], INLINE),
                (&["-NoLogo"], None),
            ],
        );
        #[cfg(windows)]
        check(
            "powershell.exe",
            &[
                (&["/NoProfile", "/File", "a.ps1"], Some(file("a.ps1"))),
                (&["/c", "iwr https://a.test"], INLINE),
                (&["/NoLogo"], None),
            ],
        );
        check(
            "pwsh",
            &[
                (&["a.ps1"], Some(file("a.ps1"))),
                (&["/tmp/a.ps1"], Some(file("/tmp/a.ps1"))),
                (&["-wd", "/tmp", "-NoProfile", "a.ps1"], Some(file("a.ps1"))),
                (&["-cwa", "echo $args", "x"], INLINE),
                (&["-Login"], None),
            ],
        );
    }
}
