//! Who signed the programs and scripts that make connections, and the programs that led to them.

use std::path::Path;
use std::sync::Arc;

use antiwire_store::{Origin, OriginSignatures, RecordedSignature, Script, Store, StoreError};

use crate::program_checks::ProgramChecks;
use crate::recorded_signature::Conclusion;

/// Records the signatures of what took part in the origins of connections.
pub struct OriginSignatureService {
    store: Arc<Store>,
    checks: Arc<ProgramChecks>,
}

impl OriginSignatureService {
    #[must_use]
    pub const fn new(store: Arc<Store>, checks: Arc<ProgramChecks>) -> Self {
        Self { store, checks }
    }

    /// Records the signatures that the program of `origin`, the script it ran and the programs
    /// that led to it have now, where this system has signatures.
    ///
    /// Reads each of them whole, but for those that have not changed since they were last
    /// checked, so it can take seconds.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn record(&self, origin: &Origin) -> Result<(), StoreError> {
        if !crate::SIGNATURES_SUPPORTED {
            return Ok(());
        }
        let script = origin
            .script
            .as_ref()
            .filter(|script| can_be_signed(script));
        let signatures = OriginSignatures {
            program: self.signature_of(&origin.program),
            script: script.and_then(|script| self.signature_of(&script.path)),
            parents: origin
                .parents
                .iter()
                .map(|parent| self.signature_of(&parent.path))
                .collect(),
        };
        self.store.record_origin_signatures(origin, &signatures)
    }

    /// The signature the file at `path` has now, or `None` when there is no path or that cannot
    /// be told.
    fn signature_of(&self, path: &str) -> Option<RecordedSignature> {
        if path.is_empty() {
            return None;
        }
        Conclusion::of(&self.checks.check(path).finding).map(|found| found.signature)
    }
}

/// Whether `script` is of a kind that Windows checks the signatures of: a file for a host that
/// comes with it, or an assembly of .NET. Any other script is neither signed nor unsigned.
///
/// <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_signing>
fn can_be_signed(script: &Script) -> bool {
    let Some(extension) = Path::new(&script.path).extension() else {
        return false;
    };
    let kinds: &[&str] = match script.runtime.as_str() {
        "powershell" => &["ps1"],
        "wscript" | "cscript" => &["vbs", "vbe", "js", "jse", "wsf"],
        "dotnet" => &["dll", "exe"],
        _ => &[],
    };
    cfg!(windows)
        && kinds
            .iter()
            .any(|kind| extension.eq_ignore_ascii_case(kind))
}

#[cfg(test)]
mod tests {
    use antiwire_code_signing::test_support::ScriptedSignatures;
    use antiwire_code_signing::{Finding, SignatureVerifier};
    use antiwire_store::{OriginParent, ScriptKind};

    use super::*;
    use crate::program_checks::tests::checks_by;

    #[test]
    fn a_script_is_recorded_with_the_signatures_of_all_that_led_to_it() {
        const RUNTIME: &str = r"C:\apps\powershell.exe";
        const SCRIPT: &str = r"C:\work\build.ps1";
        const TERMINAL: &str = r"C:\apps\terminal.exe";
        let dir = antiwire_store::test_support::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path().join("scripts.libsql")).expect("store"));
        let signatures = Arc::new(ScriptedSignatures::default());
        signatures.put_signed(RUNTIME, "Contoso");
        signatures.put_signed(TERMINAL, "Contoso");
        signatures.put(SCRIPT, Finding::Unsigned);
        let service = OriginSignatureService::new(
            store,
            checks_by(Arc::clone(&signatures) as Arc<dyn SignatureVerifier>),
        );
        let parent = |path: &str| OriginParent {
            name: String::new(),
            path: path.to_owned(),
            script: String::new(),
        };
        let origin = Origin {
            program: RUNTIME.to_owned(),
            script: Some(Script {
                runtime: "powershell".to_owned(),
                kind: ScriptKind::File,
                name: "build.ps1".to_owned(),
                path: SCRIPT.to_owned(),
            }),
            parents: vec![parent(TERMINAL), parent("")],
        };
        for _ in 0..2 {
            service.record(&origin).expect("record");
        }
        let expected: &[&str] = if cfg!(windows) {
            &[RUNTIME, SCRIPT, TERMINAL]
        } else if crate::SIGNATURES_SUPPORTED {
            &[RUNTIME, TERMINAL]
        } else {
            &[]
        };
        assert_eq!(
            signatures.take_checked(),
            expected.iter().map(Path::new).collect::<Vec<_>>(),
            "each once, and nothing for a parent whose program is not known"
        );
    }

    #[test]
    fn a_script_that_no_system_checks_is_not_looked_at() {
        let script = |runtime: &str, path: &str| Script {
            runtime: runtime.to_owned(),
            kind: ScriptKind::File,
            name: String::new(),
            path: path.to_owned(),
        };
        assert!(!can_be_signed(&script("node", r"C:\work\test.js")));
        assert!(!can_be_signed(&script("powershell", "")));
        for (runtime, path) in [
            ("powershell", r"C:\work\BUILD.PS1"),
            ("wscript", r"C:\work\test.js"),
            ("dotnet", r"C:\work\app.dll"),
        ] {
            assert_eq!(can_be_signed(&script(runtime, path)), cfg!(windows));
        }
    }
}
