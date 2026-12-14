//! Packet capture control, streaming, and downloads.

use crate::proto_bridge::{
    capture_device_to_proto, capture_frame_to_proto, capture_status_to_proto, CaptureId,
};
use crate::reply::{blocking, done, refused};
use crate::stream::{spawn_stream, StreamSink};
use antiwire_capture::{
    AppFilter, AppFlowSource, CaptureError, CaptureOptions, CaptureSession, CaptureStartup,
    FlowTuple,
};
use antiwire_events::ActiveConnectionCounter;
use antiwire_tuning::{
    CAPTURE_APP_FLOW_HOLD, CAPTURE_APP_FLOW_REFRESH, CAPTURE_APP_HOLD_MEMORY_BUDGET,
    CAPTURE_STATS_SAMPLE_MIN_INTERVAL_MS, IPC_DOWNLOAD_STREAM_CAPACITY, IPC_PACKET_STREAM_CAPACITY,
    IPC_STATUS_STREAM_CAPACITY,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

/// Packet capture.
pub(crate) struct CaptureApi {
    pub(crate) capture: Arc<CaptureSession>,
    pub(crate) active_connections: Arc<dyn ActiveConnectionCounter>,
    pub(crate) shutdown: CancellationToken,
}

#[allow(clippy::result_large_err)] // `tonic::Status` is required by the gRPC surface.
impl CaptureApi {
    pub(super) async fn handle_list_capture_devices(
        &self,
        _request: Request<antiwire_proto::Empty>,
    ) -> Result<Response<antiwire_proto::CaptureDevicesResponse>, Status> {
        let capture = Arc::clone(&self.capture);
        let devices = blocking("capture discovery", move || capture.discover_devices()).await?;
        let available = !devices.is_empty();
        let message = if available {
            String::new()
        } else {
            "Npcap is unavailable on Windows, or libpcap is unavailable on macOS/Linux.".to_owned()
        };
        Ok(Response::new(antiwire_proto::CaptureDevicesResponse {
            devices: devices.iter().map(capture_device_to_proto).collect(),
            available,
            message,
        }))
    }

    pub(super) async fn handle_start_capture(
        &self,
        request: Request<antiwire_proto::StartCaptureRequest>,
    ) -> Result<Response<antiwire_proto::CaptureSessionResponse>, Status> {
        let request = request.into_inner();
        let mut options = CaptureOptions {
            device_name: request.device_name,
            capture_filter: request.capture_filter,
            snap_length: request.snap_length,
            promiscuous: request.promiscuous,
            read_timeout_ms: request.read_timeout_ms,
            max_seconds: request.max_seconds,
            max_bytes: request.max_bytes,
            app_filter: None,
        };
        let app_path = request.app_path.trim().to_owned();
        let app_name = application_name(&request.app_name, &app_path);
        let counter = Arc::clone(&self.active_connections);
        let capture = Arc::clone(&self.capture);
        // Blocking: the tracker is asked for flows, and a start may discover
        // interfaces and wait for the interface to open. Status and stop
        // requests do not wait behind it.
        blocking("capture start", move || -> Result<(), Status> {
            if !app_path.is_empty() {
                let source = Arc::new(TrackedApplication { counter, app_path });
                if source.flows().is_none() {
                    return Err(Status::failed_precondition(
                        "Application capture needs connection attribution, which is not available.",
                    ));
                }
                options.app_filter = Some(AppFilter {
                    app_name,
                    source,
                    hold: CAPTURE_APP_FLOW_HOLD,
                    refresh: CAPTURE_APP_FLOW_REFRESH,
                    hold_budget_bytes: CAPTURE_APP_HOLD_MEMORY_BUDGET,
                });
            }
            capture
                .start(options)
                .and_then(CaptureStartup::wait)
                .map_err(|error| capture_error_status(&error))
        })
        .await??;
        Ok(Response::new(antiwire_proto::CaptureSessionResponse {
            capture_id: CaptureId.to_string(),
            started: true,
            message: "Capture started.".to_owned(),
        }))
    }

    pub(super) fn handle_stop_capture(
        &self,
        request: Request<antiwire_proto::CaptureControl>,
    ) -> Response<antiwire_proto::ActionResponse> {
        if let Err(missing) = CaptureId::from_proto(&request.into_inner().capture_id) {
            return Response::new(refused(missing.message()));
        }
        Response::new(match self.capture.stop() {
            Ok(()) => done("Capture is stopping."),
            Err(error) => refused(error),
        })
    }

    pub(super) fn handle_get_capture_status(
        &self,
        request: Request<antiwire_proto::CaptureControl>,
    ) -> Result<Response<antiwire_proto::CaptureStatus>, Status> {
        let id = CaptureId::from_proto(&request.into_inner().capture_id)?;
        Ok(Response::new(capture_status_to_proto(
            id,
            &self.capture.snapshot(),
        )))
    }

    /// Sends the status now, again at each change, and at the sampling
    /// interval for the counters while the capture runs; ends with the
    /// capture.
    pub(super) fn handle_stream_capture_status(
        &self,
        request: Request<antiwire_proto::CaptureControl>,
    ) -> Result<Response<super::StreamCaptureStatusStream>, Status> {
        let id = CaptureId::from_proto(&request.into_inner().capture_id)?;
        let capture = Arc::clone(&self.capture);
        let mut changes = capture.status_changes();
        let interval = Duration::from_millis(
            u64::try_from(CAPTURE_STATS_SAMPLE_MIN_INTERVAL_MS).unwrap_or(500),
        );
        Ok(Response::new(spawn_stream(
            IPC_STATUS_STREAM_CAPACITY,
            &self.shutdown,
            |sink| async move {
                loop {
                    changes.mark_unchanged();
                    let mut active = false;
                    let sent = sink
                        .send_with(|| {
                            let status = capture_status_to_proto(id, &capture.snapshot());
                            active = status.active;
                            status
                        })
                        .await;
                    if sent.is_err() || !active {
                        return;
                    }
                    tokio::select! {
                        () = tokio::time::sleep(interval) => {}
                        sender = changes.changed() => if sender.is_err() { return },
                    }
                }
            },
        )))
    }

    /// Streams the live frames of the capture current when it opens. Only
    /// the newest stream receives them; an older one ends.
    pub(super) fn handle_stream_captured_packets(
        &self,
        request: Request<antiwire_proto::CaptureControl>,
    ) -> Result<Response<super::StreamCapturedPacketsStream>, Status> {
        CaptureId::from_proto(&request.into_inner().capture_id)?;
        let reader = self.capture.frame_reader();
        Ok(Response::new(spawn_stream(
            IPC_PACKET_STREAM_CAPACITY,
            &self.shutdown,
            |sink| async move {
                while let Some(frames) = reader.next_frames().await {
                    let mut frames = frames.into_iter();
                    while let Some(frame) = frames.next() {
                        // Room first, so the frame is moved into the reply, not copied.
                        let Ok(permit) = sink.reserve().await else {
                            // The client went away, often to reopen the stream.
                            // What it never received goes to the next reader.
                            reader.give_back(std::iter::once(frame).chain(frames).collect());
                            return;
                        };
                        permit.send(capture_frame_to_proto(frame));
                    }
                }
            },
        )))
    }

    pub(super) async fn handle_download_capture(
        &self,
        request: Request<antiwire_proto::CaptureControl>,
    ) -> Result<Response<super::DownloadCaptureStream>, Status> {
        CaptureId::from_proto(&request.into_inner().capture_id)?;
        let capture = Arc::clone(&self.capture);
        let reader = blocking("capture reader", move || capture.capture_reader())
            .await?
            .map_err(|error| capture_error_status(&error))?;
        let reader = tokio::fs::File::from_std(reader);
        // Ends with the client or with the server, like every other stream.
        Ok(Response::new(spawn_stream(
            IPC_DOWNLOAD_STREAM_CAPACITY,
            &self.shutdown,
            |sink| async move {
                if let Err(status) = send_capture_file(&sink, reader).await {
                    sink.fail(status).await;
                }
            },
        )))
    }
}

/// Sends the capture file in chunks, the last one marked. An empty file is one
/// empty last chunk. Returns once the client is gone.
async fn send_capture_file(
    sink: &StreamSink<antiwire_proto::CaptureChunk>,
    mut reader: tokio::fs::File,
) -> Result<(), Status> {
    const CHUNK_SIZE: u64 = 64 * 1024;
    let internal = |error: std::io::Error| Status::internal(error.to_string());
    let length = reader.metadata().await.map_err(internal)?.len();
    let mut offset = 0_u64;
    loop {
        let requested = (length - offset).min(CHUNK_SIZE);
        let mut data = vec![
            0_u8;
            usize::try_from(requested)
                .map_err(|_| Status::internal("chunk too large"))?
        ];
        reader.read_exact(&mut data).await.map_err(internal)?;
        offset += requested;
        let last = offset >= length;
        let chunk = antiwire_proto::CaptureChunk { data, last };
        if sink.send(chunk).await.is_err() || last {
            return Ok(());
        }
    }
}

/// An application whose live flows are read from the connection tracker.
struct TrackedApplication {
    counter: Arc<dyn ActiveConnectionCounter>,
    app_path: String,
}

impl AppFlowSource for TrackedApplication {
    fn flows(&self) -> Option<Vec<FlowTuple>> {
        self.counter.application_flows(&self.app_path)
    }
}

/// The name shown for a capture restricted to `app_path`: the trimmed
/// `app_name` when given, else the file name of the path.
fn application_name(app_name: &str, app_path: &str) -> String {
    let app_name = app_name.trim();
    if !app_name.is_empty() {
        return app_name.to_owned();
    }
    // Windows paths use backslashes, which `Path` does not split on elsewhere.
    app_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(app_path)
        .to_owned()
}

fn capture_error_status(error: &CaptureError) -> Status {
    match error {
        CaptureError::AlreadyActive
        | CaptureError::NotActive
        | CaptureError::StillActive
        | CaptureError::NoCaptureData
        | CaptureError::PcapUnavailable(_) => Status::failed_precondition(error.to_string()),
        CaptureError::DeviceNotFound(_) | CaptureError::InvalidFilter(_) => {
            Status::invalid_argument(error.to_string())
        }
        CaptureError::StartFailed(_) | CaptureError::StartTimeout | CaptureError::Storage(_) => {
            Status::internal(error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_app_name_wins_and_is_trimmed() {
        assert_eq!(
            application_name("  Browser  ", r"C:\Apps\Foo.exe"),
            "Browser"
        );
    }

    #[test]
    fn app_name_defaults_to_the_file_name_of_the_path() {
        assert_eq!(application_name("", r"C:\Apps\Foo.exe"), "Foo.exe");
        assert_eq!(application_name("  ", "/usr/bin/curl"), "curl");
        assert_eq!(application_name("", "curl"), "curl");
    }
}
