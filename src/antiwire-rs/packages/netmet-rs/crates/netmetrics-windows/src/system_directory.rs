//! The Windows system directory, and which programs are of it.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

/// The system directory, as Windows reports it. The environment is not asked: whoever
/// starts this process chooses its variables.
/// <https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemdirectoryw>
#[expect(unsafe_code, reason = "calls GetSystemDirectoryW")]
pub(crate) fn system_directory() -> Result<PathBuf, String> {
    let mut buffer = [0_u16; 260];
    // SAFETY: the buffer is a live, writable slice, and the binding passes its length.
    let written = unsafe { GetSystemDirectoryW(Some(&mut buffer)) };
    // The call returns 0 on failure, and the size it needs when the buffer is too small.
    match usize::try_from(written) {
        Ok(length) if length > 0 && length < buffer.len() => {
            Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
        }
        _ => Err(format!(
            "GetSystemDirectoryW returned {written}: {}",
            std::io::Error::last_os_error()
        )),
    }
}

/// The file name of the program at `executable`, when it is directly in the system
/// directory. The path is taken as spelled, so one that leads there by a `..`, a link or a
/// device name is not of it.
#[must_use]
pub fn system_program(executable: &str) -> Option<&str> {
    static DIRECTORY: OnceLock<Option<String>> = OnceLock::new();
    let (directory, program) = executable.rsplit_once('\\')?;
    DIRECTORY
        .get_or_init(|| system_directory().ok()?.into_os_string().into_string().ok())
        .as_ref()
        .is_some_and(|system| system.eq_ignore_ascii_case(directory))
        .then_some(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_of_the_system_is_directly_in_its_directory() {
        let system = system_directory()
            .unwrap()
            .into_os_string()
            .into_string()
            .unwrap();
        for (path, program) in [
            (format!(r"{system}\svchost.exe"), Some("svchost.exe")),
            (
                format!(r"{}\DNS.EXE", system.to_uppercase()),
                Some("DNS.EXE"),
            ),
            (format!(r"{system}\drivers\svchost.exe"), None),
            (format!(r"{system}\..\system32\svchost.exe"), None),
            (r"C:\Users\me\svchost.exe".to_owned(), None),
            ("svchost.exe".to_owned(), None),
        ] {
            assert_eq!(system_program(&path), program, "{path}");
        }
    }
}
