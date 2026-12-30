//! gRPC routing for the domain-specific handler modules.
//!
//! Each module adds its handlers to [`ServiceParts`](crate::service::ServiceParts): they take the request
//! message and return the reply message, and stay in the owning domain. The
//! trait implementation below only dispatches, through [`delegate_rpcs!`].

mod ai_decisions;
mod capture;
mod domain_lookup;
mod network_mapping;
mod notifications;
mod rules;
mod settings;
mod signer_changes;
mod traffic;
mod updates;

use antiwire_proto::antiwire_service_server::AntiwireService;
use antiwire_proto::{
    ActionResponse, ActiveApplicationsResponse, ActivityBucketsRequest, ActivityBucketsResponse,
    AdvancedAiDecisionRequest, AiDecision, AiDecisionsRequest, AiDecisionsResponse, AlertRequest,
    AlertsResponse, ApplicationHistoryRequest, ApplicationHistoryResponse,
    ApplicationLogSummaryRequest, ApplicationLogSummaryResponse, CaptureChunk, CaptureControl,
    CaptureDevicesResponse, CaptureSessionResponse, CaptureStatus, CapturedPacket,
    CertificateSearchRequest, CertificateSearchResponse, CountryRule, CountryStatisticsResponse,
    DeleteAiDecisionRequest, DeleteHistoryRequest, DeleteHistoryResponse, DnsRecordsRequest,
    DnsRecordsResponse, Empty, ExplainDomainBlockRequest, ExplainDomainBlockResponse,
    InstallUpdateRequest, LogRequest, LogResponse, LookupDomainRequest, LookupDomainResponse,
    NetworkDeviceWatch, NetworkMapRequest, NetworkMapResponse, NetworkMappingState,
    NetworkScanRange, NotificationEvent, RefreshAiDecisionRequest, Rule, RulesResponse,
    SeenSubdomainsRequest, SeenSubdomainsResponse, SettingsRequest, SettingsResponse,
    SignerChangesResponse, SignerDecisionRequest, StartCaptureRequest, StatsResponse, TrafficEvent,
    UpdateSettingsResponse, UpdateStatus,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::service::ServiceImpl;

/// Every server stream: items queued by a task, see [`crate::stream`].
pub(super) type ServerStream<T> = ReceiverStream<Result<T, Status>>;

/// Implements [`AntiwireService`] for [`ServiceImpl`] by calling the
/// [`ServiceParts`](crate::service::ServiceParts) handler of the same name with the request message.
///
/// Each entry is the handler's own signature: `async` when it awaits, and
/// `Result<Reply>` when it can fail with a status. A `type` entry names a
/// server stream and the items it sends.
///
/// The whole implementation comes out of one expansion, because
/// `#[tonic::async_trait]` rewrites only the methods it can see.
macro_rules! delegate_rpcs {
    (@munch [$($done:tt)*]) => {
        #[tonic::async_trait]
        impl AntiwireService for ServiceImpl {
            $($done)*
        }
    };
    (@munch [$($done:tt)*] type $stream:ident = $item:ty; $($rest:tt)*) => {
        delegate_rpcs!(@munch [$($done)* type $stream = ServerStream<$item>;] $($rest)*);
    };
    (@munch [$($done:tt)*] async fn $name:ident($req:ty) -> Result<$reply:ty>; $($rest:tt)*) => {
        delegate_rpcs!(@munch [$($done)*
            async fn $name(&self, request: Request<$req>) -> Result<Response<$reply>, Status> {
                self.0.$name(request.into_inner()).await.map(Response::new)
            }
        ] $($rest)*);
    };
    (@munch [$($done:tt)*] async fn $name:ident($req:ty) -> $reply:ty; $($rest:tt)*) => {
        delegate_rpcs!(@munch [$($done)*
            async fn $name(&self, request: Request<$req>) -> Result<Response<$reply>, Status> {
                Ok(Response::new(self.0.$name(request.into_inner()).await))
            }
        ] $($rest)*);
    };
    (@munch [$($done:tt)*] fn $name:ident($req:ty) -> Result<$reply:ty>; $($rest:tt)*) => {
        delegate_rpcs!(@munch [$($done)*
            async fn $name(&self, request: Request<$req>) -> Result<Response<$reply>, Status> {
                self.0.$name(request.into_inner()).map(Response::new)
            }
        ] $($rest)*);
    };
    (@munch [$($done:tt)*] fn $name:ident($req:ty) -> $reply:ty; $($rest:tt)*) => {
        delegate_rpcs!(@munch [$($done)*
            async fn $name(&self, request: Request<$req>) -> Result<Response<$reply>, Status> {
                Ok(Response::new(self.0.$name(request.into_inner())))
            }
        ] $($rest)*);
    };
    ($($entries:tt)*) => {
        delegate_rpcs!(@munch [] $($entries)*);
    };
}

delegate_rpcs! {
    // Traffic
    async fn get_stats(Empty) -> Result<StatsResponse>;
    async fn get_active_applications(Empty) -> Result<ActiveApplicationsResponse>;
    type StreamRealtimeTrafficStream = TrafficEvent;
    fn stream_realtime_traffic(Empty) -> ServerStream<TrafficEvent>;
    async fn get_connection_logs(LogRequest) -> Result<LogResponse>;
    async fn get_application_log_summaries(ApplicationLogSummaryRequest)
        -> Result<ApplicationLogSummaryResponse>;
    async fn get_application_history(ApplicationHistoryRequest)
        -> Result<ApplicationHistoryResponse>;
    async fn get_signer_changes(Empty) -> Result<SignerChangesResponse>;
    async fn decide_signer_change(SignerDecisionRequest) -> Result<ActionResponse>;
    async fn get_country_statistics(Empty) -> Result<CountryStatisticsResponse>;
    async fn get_activity_buckets(ActivityBucketsRequest) -> Result<ActivityBucketsResponse>;
    async fn delete_history(DeleteHistoryRequest) -> Result<DeleteHistoryResponse>;

    // Rules
    async fn get_rules(Empty) -> Result<RulesResponse>;
    async fn add_rule(Rule) -> Result<ActionResponse>;
    async fn remove_rule(Rule) -> Result<ActionResponse>;
    async fn add_country_rule(CountryRule) -> Result<ActionResponse>;
    async fn remove_country_rule(CountryRule) -> Result<ActionResponse>;
    fn explain_domain_block(ExplainDomainBlockRequest) -> ExplainDomainBlockResponse;

    // AI decisions
    async fn get_ai_decisions(AiDecisionsRequest) -> Result<AiDecisionsResponse>;
    async fn delete_ai_decision(DeleteAiDecisionRequest) -> ActionResponse;
    async fn refresh_ai_decision(RefreshAiDecisionRequest) -> Result<AiDecision>;
    async fn advanced_ai_decision(AdvancedAiDecisionRequest) -> Result<AiDecision>;

    // Domain lookups
    async fn lookup_domain(LookupDomainRequest) -> LookupDomainResponse;
    async fn lookup_dns_records(DnsRecordsRequest) -> Result<DnsRecordsResponse>;
    async fn get_seen_subdomains(SeenSubdomainsRequest) -> Result<SeenSubdomainsResponse>;
    async fn search_certificates(CertificateSearchRequest) -> Result<CertificateSearchResponse>;

    // Settings
    async fn get_settings(Empty) -> Result<SettingsResponse>;
    async fn update_settings(SettingsRequest) -> Result<UpdateSettingsResponse>;
    async fn sync_hosts_blocklist(Empty) -> ActionResponse;
    async fn refresh_geo_database(Empty) -> ActionResponse;

    // Alerts
    type StreamNotificationsStream = NotificationEvent;
    fn stream_notifications(Empty) -> ServerStream<NotificationEvent>;
    async fn get_alerts(Empty) -> Result<AlertsResponse>;
    async fn dismiss_alert(AlertRequest) -> Result<ActionResponse>;
    async fn clear_alerts(Empty) -> Result<ActionResponse>;

    // Capture
    async fn list_capture_devices(Empty) -> Result<CaptureDevicesResponse>;
    async fn start_capture(StartCaptureRequest) -> Result<CaptureSessionResponse>;
    fn stop_capture(CaptureControl) -> ActionResponse;
    fn get_capture_status(CaptureControl) -> Result<CaptureStatus>;
    type StreamCaptureStatusStream = CaptureStatus;
    fn stream_capture_status(CaptureControl) -> Result<ServerStream<CaptureStatus>>;
    type StreamCapturedPacketsStream = CapturedPacket;
    fn stream_captured_packets(CaptureControl) -> Result<ServerStream<CapturedPacket>>;
    type DownloadCaptureStream = CaptureChunk;
    async fn download_capture(CaptureControl) -> Result<ServerStream<CaptureChunk>>;

    // Network mapping
    async fn get_network_mapping_state(Empty) -> Result<NetworkMappingState>;
    async fn scan_network(NetworkMapRequest) -> Result<NetworkMapResponse>;
    async fn stop_network_scan(Empty) -> ActionResponse;
    async fn clear_network_devices(Empty) -> ActionResponse;
    async fn save_network_scan_range(NetworkScanRange) -> ActionResponse;
    async fn remove_network_scan_range(NetworkScanRange) -> ActionResponse;
    async fn save_network_device_watch(NetworkDeviceWatch) -> ActionResponse;
    async fn remove_network_device_watch(NetworkDeviceWatch) -> ActionResponse;
    fn update_oui_database(Empty) -> ActionResponse;

    // Updates
    fn get_update_status(Empty) -> UpdateStatus;
    fn install_update(InstallUpdateRequest) -> ActionResponse;
    async fn check_for_updates(Empty) -> UpdateStatus;
}
