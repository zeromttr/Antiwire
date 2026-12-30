//! The scripts connections were made by to their wire form.

use super::signer_changes::status_to_proto;
use antiwire_proto::{
    Script as ProtoScript, ScriptKind as ProtoKind, ScriptParent as ProtoParent,
    ScriptRun as ProtoRun,
};
use antiwire_services::signer_name;
use antiwire_store::{RecordedScriptRun, RecordedSignature, Script, ScriptKind};

pub(super) fn script_run_to_proto(recorded: &RecordedScriptRun) -> ProtoRun {
    let RecordedScriptRun { run, signatures } = recorded;
    let status = |signature: Option<&RecordedSignature>| status_to_proto(signature).into();
    let signer =
        |signature: Option<&RecordedSignature>| signature.and_then(signer_name).unwrap_or_default();
    let (script, program) = (signatures.script.as_ref(), signatures.program.as_ref());
    ProtoRun {
        script: Some(script_to_proto(&run.script)),
        script_signature_status: status(script),
        script_signer: signer(script),
        program_signature_status: status(program),
        program_signer: signer(program),
        parents: run
            .parents
            .iter()
            .zip(&signatures.parents)
            .map(|(parent, signature)| ProtoParent {
                name: parent.name.clone(),
                path: parent.path.clone(),
                script: parent.script.clone(),
                signature_status: status(signature.as_ref()),
                signer: signer(signature.as_ref()),
            })
            .collect(),
    }
}

pub(super) fn script_to_proto(script: &Script) -> ProtoScript {
    ProtoScript {
        name: script.name.clone(),
        path: script.path.clone(),
        runtime: script.runtime.clone(),
        kind: kind_to_proto(script.kind).into(),
    }
}

fn kind_to_proto(kind: ScriptKind) -> ProtoKind {
    match kind {
        ScriptKind::File => ProtoKind::File,
        ScriptKind::Module => ProtoKind::Module,
        ScriptKind::Task => ProtoKind::Task,
        ScriptKind::Package => ProtoKind::Package,
        ScriptKind::Inline => ProtoKind::Inline,
    }
}

#[cfg(test)]
mod tests {
    use antiwire_proto::SignatureStatus as ProtoStatus;
    use antiwire_store::{ScriptParent, ScriptRun, ScriptSignatures, SignatureStatus};

    use super::*;

    #[test]
    fn a_recorded_script_keeps_the_signature_of_each_that_took_part() {
        let signed = |status| {
            Some(RecordedSignature {
                status,
                signer_key: None,
            })
        };
        let parent = |name: &str| ScriptParent {
            name: name.to_owned(),
            path: format!("/apps/{name}"),
            script: "build.ps1".to_owned(),
        };
        let recorded = RecordedScriptRun {
            run: ScriptRun {
                program: "/apps/bun".to_owned(),
                script: Script {
                    runtime: "bun".to_owned(),
                    kind: ScriptKind::File,
                    name: "test.mjs".to_owned(),
                    path: "/work/test.mjs".to_owned(),
                },
                parents: vec![parent("pwsh"), parent("terminal")],
            },
            signatures: ScriptSignatures {
                program: signed(SignatureStatus::Invalid),
                script: None,
                parents: vec![signed(SignatureStatus::Unsigned), None],
            },
        };
        let proto = script_run_to_proto(&recorded);
        let script = proto.script.as_ref().expect("the script");
        assert_eq!(
            (script.name.as_str(), script.kind()),
            ("test.mjs", ProtoKind::File)
        );
        assert_eq!(proto.script_signature_status(), ProtoStatus::Unspecified);
        assert_eq!(proto.program_signature_status(), ProtoStatus::Invalid);
        let parents: Vec<_> = proto
            .parents
            .iter()
            .map(|parent| (parent.name.as_str(), parent.signature_status()))
            .collect();
        assert_eq!(
            parents,
            [
                ("pwsh", ProtoStatus::Unsigned),
                ("terminal", ProtoStatus::Unspecified)
            ]
        );
        assert_eq!(proto.parents[0].script, "build.ps1");
    }
}
