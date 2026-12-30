//! Splits Windows command lines, which are one string there, into arguments.

/// The arguments of `line`, the program's name first, as programs built with Microsoft's C
/// runtime split it.
///
/// <https://learn.microsoft.com/cpp/c-language/parsing-c-command-line-arguments>
pub(super) fn split(line: &str) -> Vec<String> {
    let (program, mut rest) = split_program(line);
    let mut arguments: Vec<String> = program.into_iter().collect();
    loop {
        rest = rest.trim_start_matches(is_blank);
        if rest.is_empty() {
            return arguments;
        }
        let (argument, after) = split_argument(rest);
        arguments.push(argument);
        rest = after;
    }
}

/// The name of the program and the command `cmd.exe` was given on `line`, which it reads by
/// rules of its own: what follows `/c` or `/k`, as it stands.
pub(super) fn split_cmd(line: &str) -> Vec<String> {
    let (program, rest) = split_program(line);
    let command = rest.match_indices('/').find_map(|(at, _)| {
        let command = rest[at + 1..].strip_prefix(['c', 'C', 'k', 'K'])?;
        Some(command.trim().to_owned())
    });
    program.into_iter().chain(command).collect()
}

/// The name of the program `line` starts with, in which only quotes mean something, and what
/// follows it.
fn split_program(line: &str) -> (Option<String>, &str) {
    let line = line.trim_start_matches(is_blank);
    let mut quoted = false;
    let end = line
        .find(|character| {
            quoted ^= character == '"';
            is_blank(character) && !quoted
        })
        .unwrap_or(line.len());
    let program = line[..end].replace('"', "");
    ((!line.is_empty()).then_some(program), &line[end..])
}

/// The first argument of `text`, which starts with it, and what follows it.
fn split_argument(text: &str) -> (String, &str) {
    let mut argument = String::new();
    let mut quoted = false;
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        if is_blank(character) && !quoted {
            break;
        }
        let after_slashes = rest.trim_start_matches('\\');
        let slashes = rest.len() - after_slashes.len();
        if let Some(after_quote) = after_slashes.strip_prefix('"') {
            // Backslashes escape only before a quote: two are one, and one left over makes the
            // quote a character of the argument.
            argument.extend(std::iter::repeat_n('\\', slashes / 2));
            rest = after_quote;
            if slashes % 2 == 1 {
                argument.push('"');
            } else if quoted && let Some(after_pair) = after_quote.strip_prefix('"') {
                argument.push('"');
                rest = after_pair;
            } else {
                quoted = !quoted;
            }
        } else if slashes > 0 {
            argument.push_str(&rest[..slashes]);
            rest = after_slashes;
        } else {
            argument.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    (argument, rest)
}

fn is_blank(character: char) -> bool {
    matches!(character, ' ' | '\t')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_split_as_the_c_runtime_does() {
        for (line, expected) in [
            // The examples Microsoft documents.
            (r#"x "abc" d e"#, &["x", "abc", "d", "e"][..]),
            (r#"x a\\b d"e f"g h"#, &["x", r"a\\b", "de fg", "h"]),
            (r#"x a\\\"b c d"#, &["x", r#"a\"b"#, "c", "d"]),
            (r#"x a\\\\"b c" d e"#, &["x", r"a\\b c", "d", "e"]),
            (r#"x a"b"" c d"#, &["x", r#"ab" c d"#]),
            // Backslashes mean nothing in the name of the program.
            (
                r#""C:\Program Files\bun\bun.exe"  C:\a\b.ts"#,
                &[r"C:\Program Files\bun\bun.exe", r"C:\a\b.ts"],
            ),
            (r#""C:\dir\" x"#, &[r"C:\dir\", "x"]),
            (r#"x "" y"#, &["x", "", "y"]),
            ("x\t\"unclosed and long", &["x", "unclosed and long"]),
            ("x \u{4e2d}\u{6587}.js", &["x", "\u{4e2d}\u{6587}.js"]),
            ("", &[]),
            ("   ", &[]),
        ] {
            assert_eq!(split(line), expected, "{line}");
        }
    }

    #[test]
    fn cmd_is_given_what_follows_its_switch_as_it_stands() {
        let command = |line| split_cmd(line).get(1).cloned();
        for (line, expected) in [
            (
                r#"C:\WINDOWS\system32\cmd.exe /c ""C:\my dir\x.bat" ""#,
                r#"""C:\my dir\x.bat" ""#,
            ),
            (r#""cmd.exe" /d /s /C "vite build""#, r#""vite build""#),
            ("cmd /k build.cmd a b", "build.cmd a b"),
        ] {
            assert_eq!(command(line).as_deref(), Some(expected), "{line}");
        }
        assert_eq!(command("cmd.exe"), None);
        assert_eq!(command("cmd.exe /d"), None);
    }
}
