//! Reads the options most runtimes take, which are written as `getopt` has them.

use super::Given;

/// The options of a runtime that reads them as `getopt` does, by what they are given. An
/// option in none of these takes nothing.
pub(super) struct Options {
    /// Letters of the options given code to run.
    pub(super) code: &'static str,
    /// Letters of those given the script.
    pub(super) file: &'static str,
    /// Letters of those given a module to run.
    pub(super) module: &'static str,
    /// Letters of those given something else, in the same argument or the next.
    pub(super) value: &'static str,
    /// Letters of those given something else, or nothing, in the same argument.
    pub(super) attached: &'static str,
    /// Names of those given code.
    pub(super) long_code: &'static [&'static str],
    /// Names of those given the script.
    pub(super) long_file: &'static [&'static str],
    /// Names of those given a task.
    pub(super) long_task: &'static [&'static str],
    /// Names of those given something else, in the same argument or the next.
    pub(super) long_value: &'static [&'static str],
    /// Names of those given nothing, beside the ones [`FLAGS`] tells. What follows an option in
    /// no list is only taken for the script when it looks like a file.
    pub(super) long_flag: &'static [&'static str],
}

/// What the names of options that are given nothing begin with, in every runtime here.
const FLAGS: [&str; 9] = [
    "allow-",
    "deny-",
    "disable-",
    "enable-",
    "experimental-",
    "inspect",
    "no-",
    "unstable",
    "watch",
];

pub(super) const NO_OPTIONS: Options = Options {
    code: "",
    file: "",
    module: "",
    value: "",
    attached: "",
    long_code: &[],
    long_file: &[],
    long_task: &[],
    long_value: &[],
    long_flag: &[],
};

impl Options {
    /// What the options say is run, or else what `first` makes of the first argument that is
    /// no option and those after it.
    pub(super) fn given_or(
        &self,
        mut arguments: &[String],
        first: impl FnOnce(&str, &[String]) -> Option<Given>,
    ) -> Option<Given> {
        // The last argument was an option not known here, which may be given the next.
        let mut open = false;
        while let Some((argument, rest)) = arguments.split_first() {
            arguments = rest;
            let next = |rest: &[String]| rest.first().cloned();
            if argument == "-" {
                return Some(Given::Inline);
            }
            if argument == "--" {
                let (argument, rest) = arguments.split_first()?;
                return first(argument, rest);
            }
            if let Some(long) = argument.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_owned())),
                    None => (long, None),
                };
                if self.long_code.contains(&name) {
                    return Some(Given::Inline);
                }
                if self.long_file.contains(&name) {
                    let file = value.or_else(|| next(rest))?;
                    return Some(Given::File(file));
                }
                if self.long_task.contains(&name) {
                    let task = value.or_else(|| next(rest))?;
                    return Some(Given::Task(task));
                }
                let takes_next = value.is_none() && self.long_value.contains(&name);
                let is_flag = self.long_flag.contains(&name)
                    || FLAGS.iter().any(|flag| name.starts_with(flag));
                open = value.is_none() && !takes_next && !is_flag;
                arguments = &rest[usize::from(takes_next && !rest.is_empty())..];
                continue;
            }
            if let Some(letters) = argument.strip_prefix('-') {
                open = false;
                for (at, letter) in letters.char_indices() {
                    // What follows is the value of the letter before.
                    if matches!(letter, '=' | ':') {
                        break;
                    }
                    let attached = &letters[at + letter.len_utf8()..];
                    let value = || {
                        if attached.is_empty() {
                            next(rest)
                        } else {
                            Some(attached.to_owned())
                        }
                    };
                    if self.code.contains(letter) {
                        return Some(Given::Inline);
                    }
                    if self.file.contains(letter) {
                        return Some(Given::File(value()?));
                    }
                    if self.module.contains(letter) {
                        return Some(Given::Module(value()?));
                    }
                    if self.value.contains(letter) {
                        arguments = &rest[usize::from(attached.is_empty() && !rest.is_empty())..];
                        break;
                    }
                    if self.attached.contains(letter) {
                        break;
                    }
                }
                continue;
            }
            if std::mem::take(&mut open) && !looks_like_file(argument) {
                continue;
            }
            return first(argument, rest);
        }
        None
    }

    /// The script, for a runtime that is given a file or runs what its options say.
    pub(super) fn given(&self, arguments: &[String]) -> Option<Given> {
        self.given_or(arguments, |file, _| Some(Given::File(file.to_owned())))
    }
}

/// Whether `argument` can be told to be a file from its look alone.
pub(super) fn looks_like_file(argument: &str) -> bool {
    argument.contains(['.', '/', '\\'])
}
