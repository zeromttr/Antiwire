//! What connections came from to its wire form.

use std::collections::HashMap;
use std::sync::Arc;

use super::signer_changes::status_to_proto;
use antiwire_proto::{
    Origin as ProtoOrigin, OriginParent as ProtoParent, Script as ProtoScript,
    ScriptKind as ProtoKind,
};
use antiwire_services::signer_name;
use antiwire_store::{RecordedOrigin, RecordedSignature, Script, ScriptKind};

/// The origins of a page of connections, each once: many share one, and a page can be of
/// thousands.
#[derive(Default)]
pub(super) struct PageOrigins<'a> {
    /// The place of each. The connections of one page that came from the same share one value.
    places: HashMap<*const RecordedOrigin, u32>,
    listed: Vec<&'a RecordedOrigin>,
}

impl<'a> PageOrigins<'a> {
    /// The place of `origin` among them, counted from 1, or 0 for none.
    pub(super) fn place_of(&mut self, origin: Option<&'a Arc<RecordedOrigin>>) -> u32 {
        origin.map_or(0, |origin| {
            *self.places.entry(Arc::as_ptr(origin)).or_insert_with(|| {
                self.listed.push(origin);
                u32::try_from(self.listed.len()).unwrap_or(0)
            })
        })
    }

    pub(super) fn into_proto(self) -> Vec<ProtoOrigin> {
        self.listed.into_iter().map(origin_to_proto).collect()
    }
}

fn origin_to_proto(recorded: &RecordedOrigin) -> ProtoOrigin {
    let RecordedOrigin { origin, signatures } = recorded;
    let status = |signature: Option<&RecordedSignature>| status_to_proto(signature).into();
    let signer =
        |signature: Option<&RecordedSignature>| signature.and_then(signer_name).unwrap_or_default();
    let (script, program) = (signatures.script.as_ref(), signatures.program.as_ref());
    ProtoOrigin {
        script: origin.script.as_ref().map(script_to_proto),
        script_signature_status: status(script),
        script_signer: signer(script),
        program_signature_status: status(program),
        program_signer: signer(program),
        parents: origin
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
    use antiwire_store::{Origin, OriginParent, OriginSignatures, SignatureStatus};

    use super::*;

    #[test]
    fn a_recorded_origin_keeps_the_signature_of_each_that_took_part() {
        let signed = |status| {
            Some(RecordedSignature {
                status,
                signer_key: None,
            })
        };
        let parent = |name: &str| OriginParent {
            name: name.to_owned(),
            path: format!("/apps/{name}"),
            script: "build.ps1".to_owned(),
        };
        let recorded = RecordedOrigin {
            origin: Origin {
                program: "/apps/bun".to_owned(),
                script: Some(Script {
                    runtime: "bun".to_owned(),
                    kind: ScriptKind::File,
                    name: "test.mjs".to_owned(),
                    path: "/work/test.mjs".to_owned(),
                }),
                parents: vec![parent("pwsh"), parent("terminal")],
            },
            signatures: OriginSignatures {
                program: signed(SignatureStatus::Invalid),
                script: None,
                parents: vec![signed(SignatureStatus::Unsigned), None],
            },
        };
        let proto = origin_to_proto(&recorded);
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

    #[test]
    fn an_origin_is_sent_once_for_all_the_connections_of_a_page() {
        let origin = |program: &str| {
            Arc::new(RecordedOrigin {
                origin: Origin {
                    program: program.to_owned(),
                    script: None,
                    parents: vec![OriginParent {
                        name: program.to_owned(),
                        path: String::new(),
                        script: String::new(),
                    }],
                },
                signatures: OriginSignatures {
                    parents: vec![None],
                    ..OriginSignatures::default()
                },
            })
        };
        let (one, other) = (origin("one"), origin("other"));
        let mut page = PageOrigins::default();
        let places = [Some(&one), None, Some(&other), Some(&one)].map(|it| page.place_of(it));
        assert_eq!(places, [1, 0, 2, 1]);
        let sent = page.into_proto();
        let names: Vec<_> = sent.iter().map(|it| it.parents[0].name.as_str()).collect();
        assert_eq!(names, ["one", "other"]);
        assert_eq!(sent[0].script, None);
    }
}
