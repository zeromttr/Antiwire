//! `AutoHotkey` and `AutoIt`, which automate Windows.

use super::super::Given;

/// <https://www.autohotkey.com/docs/v2/Scripts.htm#cmd>
pub(super) fn autohotkey(arguments: &[String]) -> Option<Given> {
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let Some(switch) = argument.strip_prefix('/') else {
            // Standard input, or a script within the program itself.
            return Some(if argument.starts_with('*') {
                Given::Inline
            } else {
                Given::File(argument.clone())
            });
        };
        if matches!(switch.to_ascii_lowercase().as_str(), "include" | "ilib") {
            arguments.next();
        }
    }
    None
}

/// <https://www.autoitscript.com/autoit3/docs/intro/running.htm>
pub(super) fn autoit(arguments: &[String]) -> Option<Given> {
    let argument = arguments.iter().find(|argument| {
        !argument.starts_with('/') || argument.eq_ignore_ascii_case("/AutoIt3ExecuteLine")
    })?;
    Some(if argument.starts_with('/') {
        Given::Inline
    } else {
        Given::File(argument.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INLINE, check, file};

    #[test]
    fn autohotkey_and_autoit_run_files() {
        for program in [
            r"C:\Program Files\AutoHotkey\v2\AutoHotkey64.exe",
            r"C:\Program Files\AutoHotkey\v2\AutoHotkey64_UIA.exe",
            r"C:\Program Files\AutoHotkey\v1\AutoHotkeyU64.exe",
            "AutoHotkeyUX.exe",
        ] {
            check(
                program,
                &[
                    (&["a.ahk", "x"], Some(file("a.ahk"))),
                    (
                        &["/CP65001", "/restart", "/include", "b.ahk", "a.ahk"],
                        Some(file("a.ahk")),
                    ),
                    (&["*"], INLINE),
                    (&[], None),
                ],
            );
        }
        check(
            "AutoIt3_x64.exe",
            &[
                (&["a.au3", "x"], Some(file("a.au3"))),
                (
                    &["/ErrorStdOut", "/AutoIt3ExecuteScript", "a.a3x"],
                    Some(file("a.a3x")),
                ),
                (&["/AutoIt3ExecuteLine", "MsgBox(0, '', '')"], INLINE),
            ],
        );
    }
}
