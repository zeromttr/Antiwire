//! The applications with live connections to their wire form.

use std::cmp::Ordering;

use super::origins::script_to_proto;
use antiwire_events::{ActiveApplicationSample, ActiveScriptSample, ActiveTraffic};
use antiwire_proto::{ActiveApplication, ActiveScript};

/// Busiest right now first; connection count breaks ties between idle ones.
fn busiest_first(a: &ActiveTraffic, b: &ActiveTraffic) -> Ordering {
    (b.download_rate + b.upload_rate)
        .cmp(&(a.download_rate + a.upload_rate))
        .then_with(|| b.connection_count.cmp(&a.connection_count))
}

pub(crate) fn active_applications_to_proto(
    mut applications: Vec<ActiveApplicationSample>,
) -> Vec<ActiveApplication> {
    applications.sort_by(|a, b| {
        busiest_first(&a.traffic, &b.traffic).then_with(|| a.app_name.cmp(&b.app_name))
    });
    applications
        .into_iter()
        .map(|app| ActiveApplication {
            app_name: app.app_name,
            app_path: app.app_path,
            connection_count: app.traffic.connection_count,
            download_rate: app.traffic.download_rate,
            upload_rate: app.traffic.upload_rate,
            top_destinations: app.traffic.top_destinations,
            destination_count: app.traffic.destination_count,
            newest_opened_at: app.traffic.newest_opened_at,
            scripts: active_scripts_to_proto(app.scripts),
        })
        .collect()
}

fn active_scripts_to_proto(mut scripts: Vec<ActiveScriptSample>) -> Vec<ActiveScript> {
    fn place(part: &ActiveScriptSample) -> Option<(&str, &str)> {
        let script = part.script.as_ref()?;
        Some((&script.name, &script.path))
    }
    scripts.sort_by(|a, b| {
        busiest_first(&a.traffic, &b.traffic).then_with(|| place(a).cmp(&place(b)))
    });
    scripts
        .into_iter()
        .map(|part| ActiveScript {
            script: part.script.as_ref().map(script_to_proto),
            connection_count: part.traffic.connection_count,
            download_rate: part.traffic.download_rate,
            upload_rate: part.traffic.upload_rate,
            top_destinations: part.traffic.top_destinations,
            destination_count: part.traffic.destination_count,
            newest_opened_at: part.traffic.newest_opened_at,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use antiwire_store::{Script, ScriptKind};

    use super::*;

    #[test]
    fn the_busiest_come_first_and_ties_keep_one_order() {
        let traffic = |download_rate, connection_count| ActiveTraffic {
            download_rate,
            connection_count,
            ..ActiveTraffic::default()
        };
        let part = |name: Option<&str>, traffic| ActiveScriptSample {
            script: name.map(|name| Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::File,
                name: name.to_owned(),
                path: String::new(),
            }),
            traffic,
        };
        let app = |name: &str, traffic, scripts| ActiveApplicationSample {
            app_name: name.to_owned(),
            traffic,
            scripts,
            ..ActiveApplicationSample::default()
        };
        let scripts = vec![
            part(Some("b.mjs"), traffic(0, 1)),
            part(None, traffic(5, 1)),
            part(Some("a.mjs"), traffic(0, 1)),
        ];
        let sent = active_applications_to_proto(vec![
            app("idle", traffic(0, 2), Vec::new()),
            app("bun", traffic(5, 3), scripts),
            app("busier", traffic(9, 1), Vec::new()),
        ]);
        let names: Vec<_> = sent.iter().map(|app| app.app_name.as_str()).collect();
        assert_eq!(names, ["busier", "bun", "idle"]);
        let scripts: Vec<_> = sent[1]
            .scripts
            .iter()
            .map(|part| part.script.as_ref().map(|script| script.name.as_str()))
            .collect();
        assert_eq!(scripts, [None, Some("a.mjs"), Some("b.mjs")]);
    }
}
