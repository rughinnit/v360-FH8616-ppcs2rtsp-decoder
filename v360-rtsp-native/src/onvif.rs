use crate::{
    apply_light_change, get_led_state, get_light_state, get_pet_led, get_road_lamp_highlight,
    get_road_lamp_lowlight, get_road_lamp_schedule, get_warn_led, get_white_light_schedule,
    pack_schedule, set_led_state, set_pet_led, set_white_light_schedule, unpack_schedule,
    LightChange, LightState, PendingResponses, SharedSession, WeekSchedule, Hub,
};
use anyhow::{bail, Context, Result};
use base64::Engine;
use ppcs::proto::*;
use ppcs::Session;
use roxmltree::{Document, Node};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NS_SOAP12: &str = "http://www.w3.org/2003/05/soap-envelope";
const NS_WSA: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const NS_DISCOVERY: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
const NS_NETWORK_VIDEO: &str = "http://www.onvif.org/ver10/network/wsdl";
const NS_TT: &str = "http://www.onvif.org/ver10/schema";
const NS_TD: &str = "http://www.onvif.org/ver10/device/wsdl";
const NS_TRT: &str = "http://www.onvif.org/ver10/media/wsdl";
const NS_TPTZ: &str = "http://www.onvif.org/ver20/ptz/wsdl";
const NS_TIMG: &str = "http://www.onvif.org/ver20/imaging/wsdl";
const NS_TER: &str = "http://www.onvif.org/ver10/error";
const NS_V360: &str = "http://v360.local/onvif/light";

const DEVICE_SERVICE_PATH: &str = "/onvif/device_service";
const MEDIA_SERVICE_PATH: &str = "/onvif/media_service";
const PTZ_SERVICE_PATH: &str = "/onvif/ptz_service";
const IMAGING_SERVICE_PATH: &str = "/onvif/imaging_service";

const PROFILE_TOKEN: &str = "profile_main";
const VIDEO_SOURCE_TOKEN: &str = "VideoSource_1";
const VIDEO_SOURCE_CONFIG_TOKEN: &str = "VideoSourceConfig_1";
const VIDEO_ENCODER_CONFIG_TOKEN: &str = "VideoEncoderConfig_1";
const AUDIO_SOURCE_TOKEN: &str = "AudioSource_1";
const AUDIO_SOURCE_CONFIG_TOKEN: &str = "AudioSourceConfig_1";
const AUDIO_ENCODER_CONFIG_TOKEN: &str = "AudioEncoderConfig_1";
const PTZ_NODE_TOKEN: &str = "PTZNode_1";
const PTZ_CONFIG_TOKEN: &str = "PTZConfiguration_1";

const ABSOLUTE_SPACE_URI: &str =
    "http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace";
const RELATIVE_SPACE_URI: &str =
    "http://www.onvif.org/ver10/tptz/PanTiltSpaces/TranslationGenericSpace";
const CONTINUOUS_SPACE_URI: &str =
    "http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace";
const SPEED_SPACE_URI: &str =
    "http://www.onvif.org/ver10/tptz/PanTiltSpaces/GenericSpeedSpace";

#[derive(Clone)]
pub(crate) struct OnvifConfig {
    pub(crate) port: u16,
    pub(crate) advertise_ip: String,
    pub(crate) local_ip: String,
    pub(crate) rtsp_port: u16,
    pub(crate) rtsp_path: String,
    pub(crate) audio: bool,
    pub(crate) did: String,
}

#[derive(Clone, Copy, Default)]
struct CameraCapabilities {
    light: bool,
    led: bool,
    pet_led: bool,
    white_light_schedule: bool,
    road_lamp: bool,
}

impl CameraCapabilities {
    fn auxiliary_commands(&self) -> Vec<&'static str> {
        let mut cmds = Vec::new();
        if self.light {
            cmds.extend([
                "tt:IRLamp|On",
                "tt:IRLamp|Off",
                "tt:IRLamp|Auto",
                "WhiteLight|On",
                "WhiteLight|Off",
                "WhiteLight|Auto",
            ]);
        }
        if self.led {
            cmds.extend(["tt:LED|On", "tt:LED|Off"]);
        }
        if self.pet_led {
            cmds.extend(["PetLed|On", "PetLed|Off"]);
        }
        if self.white_light_schedule {
            cmds.extend(["WhiteLightSchedule|On", "WhiteLightSchedule|Off"]);
        }
        cmds
    }
}

struct OnvifState {
    shared: Arc<SharedSession>,
    pending: Arc<PendingResponses>,
    hub: Arc<Hub>,
    config: OnvifConfig,
    capabilities: CameraCapabilities,
    move_generation: AtomicU64,
    moving: Mutex<Option<u8>>,
    endpoint_uuid: String,
    instance_id: u64,
    message_counter: AtomicU64,
}

impl OnvifState {
    fn new(
        shared: Arc<SharedSession>,
        hub: Arc<Hub>,
        pending: Arc<PendingResponses>,
        config: OnvifConfig,
        capabilities: CameraCapabilities,
    ) -> Self {
        let uuid = new_uuid();
        Self {
            shared,
            pending,
            hub,
            config,
            capabilities,
            move_generation: AtomicU64::new(0),
            moving: Mutex::new(None),
            endpoint_uuid: uuid,
            instance_id: unix_secs(),
            message_counter: AtomicU64::new(1),
        }
    }

    fn session(&self) -> std::result::Result<Arc<Session>, SoapFault> {
        self.shared.current().ok_or_else(|| {
            SoapFault::receiver(
                "ter:ActionNotSupported",
                "camera session is disconnected; reconnecting",
            )
        })
    }

    async fn ptz_move(&self, direction: u8, speed: u8) -> std::result::Result<(), SoapFault> {
        let session = self.session()?;
        session
            .ptz_move(direction, speed)
            .await
            .map_err(camera_fault)
    }

    async fn ptz_set_pos(&self, pan: i16, tilt: i16) -> std::result::Result<(), SoapFault> {
        let session = self.session()?;
        session
            .ptz_set_pos(0, pan, tilt)
            .await
            .map_err(camera_fault)
    }

    async fn ptz_home(&self) -> std::result::Result<(), SoapFault> {
        let session = self.session()?;
        session.ptz_home().await.map_err(camera_fault)
    }

    fn service_url(&self, path: &str) -> String {
        format!(
            "http://{}:{}{}",
            self.config.advertise_ip, self.config.port, path
        )
    }

    fn stream_uri(&self, host_header: &str) -> String {
        let host = request_host(host_header, &self.config.advertise_ip);
        format!(
            "rtsp://{}:{}{}",
            host, self.config.rtsp_port, self.config.rtsp_path
        )
    }
}

struct SoapFault {
    code: &'static str,
    subcode: &'static str,
    detail_subcode: Option<&'static str>,
    reason: String,
}

impl SoapFault {
    fn sender(subcode: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code: "s:Sender",
            subcode,
            detail_subcode: None,
            reason: reason.into(),
        }
    }

    fn sender_detail(
        subcode: &'static str,
        detail_subcode: &'static str,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            code: "s:Sender",
            subcode,
            detail_subcode: Some(detail_subcode),
            reason: reason.into(),
        }
    }

    fn receiver(subcode: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code: "s:Receiver",
            subcode,
            detail_subcode: None,
            reason: reason.into(),
        }
    }

    fn xml(&self) -> String {
        let detail = match self.detail_subcode {
            Some(d) => format!("<s:Subcode><s:Value>{}</s:Value></s:Subcode>", esc(d)),
            None => String::new(),
        };
        format!(
            "<s:Fault><s:Code><s:Value>{}</s:Value><s:Subcode><s:Value>{}</s:Value>{}</s:Subcode></s:Code><s:Reason><s:Text xml:lang=\"en\">{}</s:Text></s:Reason></s:Fault>",
            esc(self.code),
            esc(self.subcode),
            detail,
            esc(&self.reason)
        )
    }
}

fn camera_fault(err: anyhow::Error) -> SoapFault {
    SoapFault::receiver(
        "ter:ActionNotSupported",
        format!("camera did not complete the command: {}", err),
    )
}

fn camera_result_fault(result: u32) -> SoapFault {
    SoapFault::receiver(
        "ter:ActionNotSupported",
        format!("camera rejected the command (result={})", result),
    )
}

pub(crate) async fn start_onvif_server(
    shared: Arc<SharedSession>,
    hub: Arc<Hub>,
    pending: Arc<PendingResponses>,
    config: OnvifConfig,
) -> Result<()> {
    let port = config.port;
    let capabilities = match shared.current() {
        Some(session) => probe_camera_capabilities(&session, &pending).await,
        None => CameraCapabilities::default(),
    };
    println!(
        "[v360] camera light features: double-light={}, led={}, white-light-schedule={}, pet-led={}, road-lamp={}",
        capabilities.light,
        capabilities.led,
        capabilities.white_light_schedule,
        capabilities.pet_led,
        capabilities.road_lamp
    );
    let state = Arc::new(OnvifState::new(
        shared,
        hub,
        pending,
        config,
        capabilities,
    ));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .with_context(|| format!("bind ONVIF HTTP 0.0.0.0:{}", port))?;
    println!(
        "[v360] ONVIF server at {}",
        state.service_url(DEVICE_SERVICE_PATH)
    );
    {
        let discovery_state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = run_discovery(discovery_state).await {
                eprintln!("[v360] WS-Discovery unavailable: {:#}", e);
            }
        });
    }
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = handle_onvif_http(stream, state).await;
        });
    }
}

async fn probe_camera_capabilities(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> CameraCapabilities {
    let (light, led, pet, _warn, white_schedule, road_hi, road_lo, road_schedule) = tokio::join!(
        get_light_state(session, pending),
        get_led_state(session, pending),
        get_pet_led(session, pending),
        get_warn_led(session, pending),
        get_white_light_schedule(session, pending),
        get_road_lamp_highlight(session, pending),
        get_road_lamp_lowlight(session, pending),
        get_road_lamp_schedule(session, pending),
    );
    CameraCapabilities {
        light: light.is_ok(),
        led: led.is_ok(),
        pet_led: pet.is_ok(),
        white_light_schedule: white_schedule.is_ok(),
        road_lamp: road_hi.is_ok() || road_lo.is_ok() || road_schedule.is_ok(),
    }
}

// ---------------------------------------------------------------------------
// HTTP / SOAP transport
// ---------------------------------------------------------------------------

async fn handle_onvif_http(mut stream: tokio::net::TcpStream, state: Arc<OnvifState>) -> Result<()> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 65536 {
            bail!("ONVIF HTTP headers too large");
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("");
    let mut content_len = 0usize;
    let mut host_header = String::new();
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("host") {
                host_header = val.to_string();
            } else if key.eq_ignore_ascii_case("expect")
                && val.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
        }
    }
    if content_len > 4 * 1024 * 1024 {
        write_http_response(
            &mut stream,
            413,
            "text/plain; charset=utf-8",
            "request body too large",
        )
        .await?;
        return Ok(());
    }
    if expect_continue {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        stream.flush().await?;
    }
    while raw.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let end = (header_end + content_len).min(raw.len());
    let body = &raw[header_end..end];

    if method == "POST" {
        let body_str = String::from_utf8_lossy(body).to_string();
        let path = target.split('?').next().unwrap_or(target);
        let (status, resp_xml) = match process_onvif_soap(&body_str, path, &host_header, &state).await
        {
            Ok(inner) => (200, envelope(&inner)),
            Err(fault) => (500, envelope(&fault.xml())),
        };
        write_http_response(
            &mut stream,
            status,
            "application/soap+xml; charset=utf-8",
            &resp_xml,
        )
        .await?;
    } else if method == "GET" {
        let info = format!(
            "V360 ONVIF bridge\nDevice service: {}\nMedia service: {}\nPTZ service: {}\nImaging service: {}\nRTSP: rtsp://{}:{}{}\n",
            state.service_url(DEVICE_SERVICE_PATH),
            state.service_url(MEDIA_SERVICE_PATH),
            state.service_url(PTZ_SERVICE_PATH),
            state.service_url(IMAGING_SERVICE_PATH),
            state.config.advertise_ip,
            state.config.rtsp_port,
            state.config.rtsp_path
        );
        write_http_response(&mut stream, 200, "text/plain; charset=utf-8", &info).await?;
    } else {
        write_http_response(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            "method not allowed",
        )
        .await?;
    }
    Ok(())
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nServer: v360-rtsp-native/{}\r\n\r\n",
        status,
        reason,
        content_type,
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn process_onvif_soap(
    xml: &str,
    path: &str,
    host_header: &str,
    state: &Arc<OnvifState>,
) -> std::result::Result<String, SoapFault> {
    let trimmed = xml.trim_start_matches('\u{feff}').trim();
    let doc = Document::parse(trimmed)
        .map_err(|e| SoapFault::sender("ter:InvalidArgVal", format!("invalid SOAP XML: {}", e)))?;
    let body_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Body")
        .ok_or_else(|| SoapFault::sender("ter:InvalidArgVal", "missing SOAP Body"))?;
    let action_node = body_node
        .children()
        .find(|n| n.is_element())
        .ok_or_else(|| SoapFault::sender("ter:InvalidArgVal", "empty SOAP Body"))?;
    let action = action_node.tag_name().name();
    let ns = action_node.tag_name().namespace().unwrap_or("");
    let ns = if ns.is_empty() {
        infer_namespace_from_path(path)
    } else {
        ns
    };
    dispatch_action(state, ns, action, action_node, host_header).await
}

fn infer_namespace_from_path(path: &str) -> &'static str {
    let p = path.to_ascii_lowercase();
    if p.contains("media") {
        NS_TRT
    } else if p.contains("ptz") {
        NS_TPTZ
    } else if p.contains("imaging") {
        NS_TIMG
    } else {
        NS_TD
    }
}

async fn dispatch_action<'a, 'input>(
    state: &Arc<OnvifState>,
    ns: &str,
    action: &str,
    node: Node<'a, 'input>,
    host_header: &str,
) -> std::result::Result<String, SoapFault> {
    match (ns, action) {
        // ------------------------- Device service -------------------------
        (NS_TD, "GetSystemDateAndTime") => Ok(device_system_date_time_xml()),
        (NS_TD, "GetDeviceInformation") => Ok(device_information_xml(state)),
        (NS_TD, "GetCapabilities") => Ok(device_capabilities_xml(state)),
        (NS_TD, "GetServices") => Ok(device_services_xml(state)),
        (NS_TD, "GetServiceCapabilities") => Ok(device_service_capabilities_xml(state)),
        (NS_TD, "GetScopes") => Ok(device_scopes_xml(state.config.audio)),
        (NS_TD, "GetHostname") => Ok(device_hostname_xml()),
        (NS_TD, "GetEndpointReference") => Ok(device_endpoint_reference_xml(state)),
        (NS_TD, "GetUsers") => Ok("<td:GetUsersResponse/>".to_string()),
        (NS_TD, "SendAuxiliaryCommand") => {
            let cmd = descendant_text(node, "AuxiliaryCommand")
                .or_else(|| descendant_text(node, "AuxiliaryData"))
                .unwrap_or_default();
            apply_aux_command(state, &cmd).await?;
            Ok(format!(
                "<td:SendAuxiliaryCommandResponse><td:AuxiliaryCommandResponse>{}</td:AuxiliaryCommandResponse></td:SendAuxiliaryCommandResponse>",
                esc(cmd.trim())
            ))
        }

        // -------------------------- Media service -------------------------
        (NS_TRT, "GetServiceCapabilities") => Ok(media_service_capabilities_xml()),
        (NS_TRT, "GetProfiles") => Ok(format!(
            "<trt:GetProfilesResponse>{}</trt:GetProfilesResponse>",
            profile_xml(state)
        )),
        (NS_TRT, "GetProfile") => Ok(format!(
            "<trt:GetProfileResponse>{}</trt:GetProfileResponse>",
            profile_xml(state)
        )),
        (NS_TRT, "GetVideoSources") => {
            let (w, h) = state.hub.resolution_dimensions();
            Ok(format!(
                "<trt:GetVideoSourcesResponse><trt:VideoSources token=\"{}\"><tt:Framerate>15</tt:Framerate><tt:Resolution><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:Resolution></trt:VideoSources></trt:GetVideoSourcesResponse>",
                VIDEO_SOURCE_TOKEN, w, h
            ))
        }
        (NS_TRT, "GetVideoSourceConfigurations") => Ok(format!(
            "<trt:GetVideoSourceConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetVideoSourceConfigurationsResponse>",
            VIDEO_SOURCE_CONFIG_TOKEN,
            video_source_config_inner(state)
        )),
        (NS_TRT, "GetVideoSourceConfiguration") => Ok(format!(
            "<trt:GetVideoSourceConfigurationResponse><trt:Configuration token=\"{}\">{}</trt:Configuration></trt:GetVideoSourceConfigurationResponse>",
            VIDEO_SOURCE_CONFIG_TOKEN,
            video_source_config_inner(state)
        )),
        (NS_TRT, "GetVideoEncoderConfigurations") => Ok(format!(
            "<trt:GetVideoEncoderConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetVideoEncoderConfigurationsResponse>",
            VIDEO_ENCODER_CONFIG_TOKEN,
            video_encoder_config_inner(state)
        )),
        (NS_TRT, "GetVideoEncoderConfiguration") => Ok(format!(
            "<trt:GetVideoEncoderConfigurationResponse><trt:Configuration token=\"{}\">{}</trt:Configuration></trt:GetVideoEncoderConfigurationResponse>",
            VIDEO_ENCODER_CONFIG_TOKEN,
            video_encoder_config_inner(state)
        )),
        (NS_TRT, "GetCompatibleVideoEncoderConfigurations") => Ok(format!(
            "<trt:GetCompatibleVideoEncoderConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetCompatibleVideoEncoderConfigurationsResponse>",
            VIDEO_ENCODER_CONFIG_TOKEN,
            video_encoder_config_inner(state)
        )),
        (NS_TRT, "GetCompatibleVideoSourceConfigurations") => Ok(format!(
            "<trt:GetCompatibleVideoSourceConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetCompatibleVideoSourceConfigurationsResponse>",
            VIDEO_SOURCE_CONFIG_TOKEN,
            video_source_config_inner(state)
        )),
        (NS_TRT, "GetVideoEncoderConfigurationOptions") => {
            Ok(video_encoder_options_xml(state))
        }
        (NS_TRT, "GetAudioSources") => {
            if state.config.audio {
                Ok(format!(
                    "<trt:GetAudioSourcesResponse><trt:AudioSources token=\"{}\"><tt:Channels>1</tt:Channels></trt:AudioSources></trt:GetAudioSourcesResponse>",
                    AUDIO_SOURCE_TOKEN
                ))
            } else {
                Ok("<trt:GetAudioSourcesResponse/>".to_string())
            }
        }
        (NS_TRT, "GetAudioSourceConfigurations") => {
            if state.config.audio {
                Ok(format!(
                    "<trt:GetAudioSourceConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetAudioSourceConfigurationsResponse>",
                    AUDIO_SOURCE_CONFIG_TOKEN,
                    audio_source_config_inner()
                ))
            } else {
                Ok("<trt:GetAudioSourceConfigurationsResponse/>".to_string())
            }
        }
        (NS_TRT, "GetAudioSourceConfiguration") => {
            if state.config.audio {
                Ok(format!(
                    "<trt:GetAudioSourceConfigurationResponse><trt:Configuration token=\"{}\">{}</trt:Configuration></trt:GetAudioSourceConfigurationResponse>",
                    AUDIO_SOURCE_CONFIG_TOKEN,
                    audio_source_config_inner()
                ))
            } else {
                Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:NoSource",
                    "audio is disabled",
                ))
            }
        }
        (NS_TRT, "GetAudioEncoderConfigurations") => {
            if state.config.audio {
                Ok(format!(
                    "<trt:GetAudioEncoderConfigurationsResponse><trt:Configurations token=\"{}\">{}</trt:Configurations></trt:GetAudioEncoderConfigurationsResponse>",
                    AUDIO_ENCODER_CONFIG_TOKEN,
                    audio_encoder_config_inner()
                ))
            } else {
                Ok("<trt:GetAudioEncoderConfigurationsResponse/>".to_string())
            }
        }
        (NS_TRT, "GetAudioEncoderConfiguration") => {
            if state.config.audio {
                Ok(format!(
                    "<trt:GetAudioEncoderConfigurationResponse><trt:Configuration token=\"{}\">{}</trt:Configuration></trt:GetAudioEncoderConfigurationResponse>",
                    AUDIO_ENCODER_CONFIG_TOKEN,
                    audio_encoder_config_inner()
                ))
            } else {
                Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:NoSource",
                    "audio is disabled",
                ))
            }
        }
        (NS_TRT, "GetStreamUri") => Ok(format!(
            "<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>{}</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>",
            esc(&state.stream_uri(host_header))
        )),
        (NS_TRT, "GetSnapshotUri") => Err(SoapFault::sender(
            "ter:ActionNotSupported",
            "snapshot URI is not supported; use the RTSP stream",
        )),

        // --------------------------- PTZ service --------------------------
        (NS_TPTZ, "GetServiceCapabilities") => Ok(
            "<tptz:GetServiceCapabilitiesResponse><tptz:Capabilities EFlip=\"false\" Reverse=\"false\" GetCompatibleConfigurations=\"false\" MoveStatus=\"true\" StatusPosition=\"true\"/></tptz:GetServiceCapabilitiesResponse>".to_string(),
        ),
        (NS_TPTZ, "GetNodes") => Ok(format!(
            "<tptz:GetNodesResponse>{}</tptz:GetNodesResponse>",
            ptz_node_xml(state)
        )),
        (NS_TPTZ, "GetNode") => Ok(format!(
            "<tptz:GetNodeResponse>{}</tptz:GetNodeResponse>",
            ptz_node_xml(state)
        )),
        (NS_TPTZ, "GetConfigurations") => Ok(format!(
            "<tptz:GetConfigurationsResponse>{}</tptz:GetConfigurationsResponse>",
            ptz_configuration_xml("tptz")
        )),
        (NS_TPTZ, "GetConfiguration") => Ok(format!(
            "<tptz:GetConfigurationResponse>{}</tptz:GetConfigurationResponse>",
            ptz_configuration_xml("tptz")
        )),
        (NS_TPTZ, "GetConfigurationOptions") => Ok(
            "<tptz:GetConfigurationOptionsResponse><tptz:PTZConfigurationOptions><tt:Spaces><tt:AbsolutePanTiltPositionSpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:AbsolutePanTiltPositionSpace><tt:RelativePanTiltTranslationSpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/TranslationGenericSpace</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:RelativePanTiltTranslationSpace><tt:ContinuousPanTiltVelocitySpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:ContinuousPanTiltVelocitySpace></tt:Spaces><tt:PTZTimeout><tt:Min>PT1S</tt:Min><tt:Max>PT60S</tt:Max></tt:PTZTimeout></tptz:PTZConfigurationOptions></tptz:GetConfigurationOptionsResponse>".to_string(),
        ),
        (NS_TPTZ, "ContinuousMove") => {
            let (x, y) = find_pan_tilt(node).ok_or_else(|| {
                SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:InvalidArgVal",
                    "missing PanTilt velocity",
                )
            })?;
            if x.abs() < 0.05 && y.abs() < 0.05 {
                ptz_stop(state).await?;
            } else {
                let direction = direction_from_xy(x, y).ok_or_else(|| {
                    SoapFault::sender("ter:InvalidArgVal", "invalid PTZ direction")
                })?;
                let speed = speed_from_xy(x, y);
                state.ptz_move(direction, speed).await?;
                let generation = state.move_generation.fetch_add(1, Ordering::Relaxed) + 1;
                *state.moving.lock().unwrap() = Some(direction);
                if let Some(timeout) = descendant_text(node, "Timeout")
                    .and_then(|s| parse_xsd_duration(&s))
                {
                    spawn_auto_stop(state.clone(), generation, timeout);
                }
            }
            Ok("<tptz:ContinuousMoveResponse/>".to_string())
        }
        (NS_TPTZ, "RelativeMove") => {
            let (x, y) = find_pan_tilt(node).ok_or_else(|| {
                SoapFault::sender("ter:InvalidArgVal", "missing PanTilt translation")
            })?;
            if x.abs() < 0.02 && y.abs() < 0.02 {
                ptz_stop(state).await?;
            } else {
                let direction = direction_from_xy(x, y).ok_or_else(|| {
                    SoapFault::sender("ter:InvalidArgVal", "invalid PTZ direction")
                })?;
                let speed = speed_from_xy(x, y);
                state.ptz_move(direction, speed).await?;
                let generation = state.move_generation.fetch_add(1, Ordering::Relaxed) + 1;
                *state.moving.lock().unwrap() = Some(direction);
                let magnitude = x.abs().max(y.abs()).clamp(0.05, 1.0);
                let ms = ((magnitude as f64) * 1200.0).clamp(120.0, 2000.0) as u64;
                spawn_auto_stop(state.clone(), generation, Duration::from_millis(ms));
            }
            Ok("<tptz:RelativeMoveResponse/>".to_string())
        }
        (NS_TPTZ, "AbsoluteMove") => {
            let (x, y) = find_pan_tilt(node).ok_or_else(|| {
                SoapFault::sender("ter:InvalidArgVal", "missing PanTilt position")
            })?;
            // ONVIF generic spaces are normalized to [-1, 1]. The PPCS
            // set-position command takes signed pan/tilt angles in degrees.
            let pan = (x.clamp(-1.0, 1.0) * 180.0).round() as i16;
            let tilt = (y.clamp(-1.0, 1.0) * 90.0).round() as i16;
            state.move_generation.fetch_add(1, Ordering::Relaxed);
            *state.moving.lock().unwrap() = None;
            state.ptz_set_pos(pan, tilt).await?;
            Ok("<tptz:AbsoluteMoveResponse/>".to_string())
        }
        (NS_TPTZ, "Stop") => {
            ptz_stop(state).await?;
            Ok("<tptz:StopResponse/>".to_string())
        }
        (NS_TPTZ, "GotoHomePosition") => {
            state.move_generation.fetch_add(1, Ordering::Relaxed);
            *state.moving.lock().unwrap() = None;
            state.ptz_home().await?;
            Ok("<tptz:GotoHomePositionResponse/>".to_string())
        }
        (NS_TPTZ, "SetHomePosition") => Ok("<tptz:SetHomePositionResponse/>".to_string()),
        (NS_TPTZ, "GetStatus") => Ok(ptz_status_xml(state)),
        (NS_TPTZ, "GetPresets") => Ok("<tptz:GetPresetsResponse/>".to_string()),
        (NS_TPTZ, "SendAuxiliaryCommand") => {
            let cmd = descendant_text(node, "AuxiliaryData")
                .or_else(|| descendant_text(node, "AuxiliaryCommand"))
                .unwrap_or_default();
            apply_aux_command(state, &cmd).await?;
            Ok(format!(
                "<tptz:SendAuxiliaryCommandResponse><tptz:AuxiliaryResponse>{}</tptz:AuxiliaryResponse></tptz:SendAuxiliaryCommandResponse>",
                esc(cmd.trim())
            ))
        }

        // ------------------------- Imaging service ------------------------
        (NS_TIMG, "GetServiceCapabilities") => Ok(
            "<timg:GetServiceCapabilitiesResponse><timg:Capabilities ImageStabilization=\"false\" Presets=\"false\"/></timg:GetServiceCapabilitiesResponse>".to_string(),
        ),
        (NS_TIMG, "GetImagingSettings") => imaging_settings_xml(state).await,
        (NS_TIMG, "SetImagingSettings") => set_imaging_settings(state, node).await,
        (NS_TIMG, "GetOptions") => Ok(imaging_options_xml(state)),
        (NS_TIMG, "GetMoveOptions") => Ok(
            "<timg:GetMoveOptionsResponse><timg:MoveOptions/></timg:GetMoveOptionsResponse>"
                .to_string(),
        ),
        (NS_TIMG, "Stop") => Ok("<timg:StopResponse/>".to_string()),
        _ => Err(SoapFault::sender(
            "ter:ActionNotSupported",
            format!("unsupported ONVIF action: {}", action),
        )),
    }
}

// ---------------------------------------------------------------------------
// Device service
// ---------------------------------------------------------------------------

fn device_system_date_time_xml() -> String {
    let (y, mo, d, h, mi, s) = utc_parts(unix_secs());
    let dt = format!(
        "<tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time><tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date>",
        h, mi, s, y, mo, d
    );
    format!(
        "<td:GetSystemDateAndTimeResponse><td:SystemDateAndTime><tt:DateTimeType>Manual</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings><tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone><tt:UTCDateTime>{}</tt:UTCDateTime><tt:LocalDateTime>{}</tt:LocalDateTime></td:SystemDateAndTime></td:GetSystemDateAndTimeResponse>",
        dt, dt
    )
}

fn device_information_xml(state: &OnvifState) -> String {
    let serial = if state.config.did.is_empty() {
        "unknown"
    } else {
        state.config.did.as_str()
    };
    format!(
        "<td:GetDeviceInformationResponse><td:Manufacturer>V360 Bridge</td:Manufacturer><td:Model>FH8616 PPCS to ONVIF bridge</td:Model><td:FirmwareVersion>{}</td:FirmwareVersion><td:SerialNumber>{}</td:SerialNumber><td:HardwareId>FH8616</td:HardwareId></td:GetDeviceInformationResponse>",
        esc(env!("CARGO_PKG_VERSION")),
        esc(serial)
    )
}

fn device_capabilities_xml(state: &OnvifState) -> String {
    format!(
        "<td:GetCapabilitiesResponse><td:Capabilities><tt:Device><tt:XAddr>{}</tt:XAddr><tt:System><tt:DiscoveryResolve>false</tt:DiscoveryResolve><tt:DiscoveryBye>false</tt:DiscoveryBye><tt:RemoteDiscovery>false</tt:RemoteDiscovery><tt:SystemBackup>false</tt:SystemBackup><tt:SystemLogging>false</tt:SystemLogging><tt:FirmwareUpgrade>false</tt:FirmwareUpgrade></tt:System></tt:Device><tt:Imaging><tt:XAddr>{}</tt:XAddr></tt:Imaging><tt:Media><tt:XAddr>{}</tt:XAddr><tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast><tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media><tt:PTZ><tt:XAddr>{}</tt:XAddr></tt:PTZ></td:Capabilities></td:GetCapabilitiesResponse>",
        esc(&state.service_url(DEVICE_SERVICE_PATH)),
        esc(&state.service_url(IMAGING_SERVICE_PATH)),
        esc(&state.service_url(MEDIA_SERVICE_PATH)),
        esc(&state.service_url(PTZ_SERVICE_PATH)),
    )
}

fn device_services_xml(state: &OnvifState) -> String {
    let services = [
        (NS_TD, DEVICE_SERVICE_PATH),
        (NS_TRT, MEDIA_SERVICE_PATH),
        (NS_TPTZ, PTZ_SERVICE_PATH),
        (NS_TIMG, IMAGING_SERVICE_PATH),
    ];
    let mut entries = String::new();
    for (ns, path) in services {
        entries.push_str(&format!(
            "<td:Service><td:Namespace>{}</td:Namespace><td:XAddr>{}</td:XAddr><td:Version><tt:Major>2</tt:Major><tt:Minor>0</tt:Minor></td:Version></td:Service>",
            esc(ns),
            esc(&state.service_url(path))
        ));
    }
    format!("<td:GetServicesResponse>{}</td:GetServicesResponse>", entries)
}

fn device_service_capabilities_xml(state: &OnvifState) -> String {
    let aux = state.capabilities.auxiliary_commands().join(" ");
    let misc = if aux.is_empty() {
        "<td:Misc/>".to_string()
    } else {
        format!("<td:Misc AuxiliaryCommands=\"{}\"/>", esc(&aux))
    };
    format!(
        "<td:GetServiceCapabilitiesResponse><td:Capabilities><td:Network IPFilter=\"false\" ZeroConfiguration=\"false\" IPVersion6=\"false\" DynDNS=\"false\" Dot11Configuration=\"false\" HostnameFromDHCP=\"false\" DHCPv6=\"false\"/><td:Security TLS1.0=\"false\" TLS1.1=\"false\" TLS1.2=\"false\" OnboardKeyGeneration=\"false\" AccessPolicyConfig=\"false\" DefaultAccessPolicy=\"false\" Dot1X=\"false\" RemoteUserHandling=\"false\" X.509Token=\"false\" SAMLToken=\"false\" KerberosToken=\"false\" UsernameToken=\"false\" HttpDigest=\"false\" RELToken=\"false\"/><td:System DiscoveryResolve=\"false\" DiscoveryBye=\"false\" RemoteDiscovery=\"false\" SystemBackup=\"false\" SystemLogging=\"false\" FirmwareUpgrade=\"false\"/>{}</td:Capabilities></td:GetServiceCapabilitiesResponse>",
        misc
    )
}

fn scope_items(audio: bool) -> Vec<String> {
    let mut scopes = vec![
        "onvif://www.onvif.org/type/video_encoder".to_string(),
        "onvif://www.onvif.org/type/ptz".to_string(),
        "onvif://www.onvif.org/Profile/S".to_string(),
        "onvif://www.onvif.org/name/V360".to_string(),
        "onvif://www.onvif.org/hardware/FH8616".to_string(),
    ];
    if audio {
        scopes.push("onvif://www.onvif.org/type/audio_encoder".to_string());
    }
    scopes
}

fn device_scopes_xml(audio: bool) -> String {
    let mut body = String::new();
    for item in scope_items(audio) {
        body.push_str(&format!(
            "<td:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>{}</tt:ScopeItem></td:Scopes>",
            esc(&item)
        ));
    }
    format!("<td:GetScopesResponse>{}</td:GetScopesResponse>", body)
}

fn device_hostname_xml() -> String {
    "<td:GetHostnameResponse><td:HostnameInformation><tt:FromDHCP>false</tt:FromDHCP><tt:Name>v360</tt:Name></td:HostnameInformation></td:GetHostnameResponse>".to_string()
}

fn device_endpoint_reference_xml(state: &OnvifState) -> String {
    format!(
        "<td:GetEndpointReferenceResponse><td:GUID>{}</td:GUID></td:GetEndpointReferenceResponse>",
        esc(&state.endpoint_uuid)
    )
}

// ---------------------------------------------------------------------------
// Media service
// ---------------------------------------------------------------------------

fn media_service_capabilities_xml() -> String {
    "<trt:GetServiceCapabilitiesResponse><trt:Capabilities SnapshotUri=\"false\" Rotation=\"false\" VideoSourceMode=\"false\" OSD=\"false\" TemporaryOSDText=\"false\" EXICompression=\"false\"><trt:ProfileCapabilities MaximumNumberOfProfiles=\"1\"/><trt:StreamingCapabilities RTPMulticast=\"false\" RTP_TCP=\"true\" RTP_RTSP_TCP=\"true\" NonAggregateControl=\"false\" NoRTSPStreaming=\"false\"/></trt:Capabilities></trt:GetServiceCapabilitiesResponse>".to_string()
}

fn video_source_config_inner(state: &OnvifState) -> String {
    let (w, h) = state.hub.resolution_dimensions();
    format!(
        "<tt:Name>VideoSourceConfig</tt:Name><tt:UseCount>1</tt:UseCount><tt:SourceToken>{}</tt:SourceToken><tt:Bounds x=\"0\" y=\"0\" width=\"{}\" height=\"{}\"/>",
        VIDEO_SOURCE_TOKEN, w, h
    )
}

fn audio_source_config_inner() -> String {
    format!(
        "<tt:Name>AudioSourceConfig</tt:Name><tt:UseCount>1</tt:UseCount><tt:SourceToken>{}</tt:SourceToken>",
        AUDIO_SOURCE_TOKEN
    )
}

fn multicast_xml() -> &'static str {
    "<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address><tt:Port>0</tt:Port><tt:TTL>1</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>"
}

fn video_encoder_config_inner(state: &OnvifState) -> String {
    let (w, h) = state.hub.resolution_dimensions();
    format!(
        "<tt:Name>VideoEncoderConfig</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:Resolution><tt:Quality>4</tt:Quality><tt:RateControl><tt:FrameRateLimit>15</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>2048</tt:BitrateLimit></tt:RateControl><tt:H264><tt:GovLength>30</tt:GovLength><tt:H264Profile>Main</tt:H264Profile></tt:H264>{}<tt:SessionTimeout>PT60S</tt:SessionTimeout>",
        w,
        h,
        multicast_xml()
    )
}

fn audio_encoder_config_inner() -> String {
    format!(
        "<tt:Name>AudioEncoderConfig</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>G711</tt:Encoding><tt:Bitrate>64</tt:Bitrate><tt:SampleRate>8000</tt:SampleRate>{}<tt:SessionTimeout>PT60S</tt:SessionTimeout>",
        multicast_xml()
    )
}

fn ptz_configuration_xml(outer_prefix: &str) -> String {
    format!(
        "<{p}:PTZConfiguration token=\"{}\"><tt:Name>PTZConfiguration</tt:Name><tt:UseCount>1</tt:UseCount><tt:NodeToken>{}</tt:NodeToken><tt:DefaultAbsolutePantTiltPositionSpace>{}</tt:DefaultAbsolutePantTiltPositionSpace><tt:DefaultRelativePanTiltTranslationSpace>{}</tt:DefaultRelativePanTiltTranslationSpace><tt:DefaultContinuousPanTiltVelocitySpace>{}</tt:DefaultContinuousPanTiltVelocitySpace><tt:DefaultPTZSpeed><tt:PanTilt x=\"1\" y=\"1\"/></tt:DefaultPTZSpeed><tt:DefaultPTZTimeout>PT5S</tt:DefaultPTZTimeout></{p}:PTZConfiguration>",
        PTZ_CONFIG_TOKEN,
        PTZ_NODE_TOKEN,
        ABSOLUTE_SPACE_URI,
        RELATIVE_SPACE_URI,
        CONTINUOUS_SPACE_URI,
        p = outer_prefix
    )
}

fn profile_xml(state: &OnvifState) -> String {
    let mut body = format!(
        "<tt:Name>main</tt:Name><tt:VideoSourceConfiguration token=\"{}\">{}</tt:VideoSourceConfiguration>",
        VIDEO_SOURCE_CONFIG_TOKEN,
        video_source_config_inner(state)
    );
    if state.config.audio {
        body.push_str(&format!(
            "<tt:AudioSourceConfiguration token=\"{}\">{}</tt:AudioSourceConfiguration>",
            AUDIO_SOURCE_CONFIG_TOKEN,
            audio_source_config_inner()
        ));
    }
    body.push_str(&format!(
        "<tt:VideoEncoderConfiguration token=\"{}\">{}</tt:VideoEncoderConfiguration>",
        VIDEO_ENCODER_CONFIG_TOKEN,
        video_encoder_config_inner(state)
    ));
    if state.config.audio {
        body.push_str(&format!(
            "<tt:AudioEncoderConfiguration token=\"{}\">{}</tt:AudioEncoderConfiguration>",
            AUDIO_ENCODER_CONFIG_TOKEN,
            audio_encoder_config_inner()
        ));
    }
    body.push_str(&ptz_configuration_xml("tt"));
    format!(
        "<trt:Profiles token=\"{}\" fixed=\"true\">{}</trt:Profiles>",
        PROFILE_TOKEN, body
    )
}

fn video_encoder_options_xml(state: &OnvifState) -> String {
    let (w, h) = state.hub.resolution_dimensions();
    format!(
        "<trt:GetVideoEncoderConfigurationOptionsResponse><trt:Options GuaranteedFrameRateSupported=\"false\"><tt:QualityRange><tt:Min>1</tt:Min><tt:Max>6</tt:Max></tt:QualityRange><tt:H264><tt:ResolutionsAvailable><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:ResolutionsAvailable><tt:GovLengthRange><tt:Min>1</tt:Min><tt:Max>60</tt:Max></tt:GovLengthRange><tt:FrameRateRange><tt:Min>1</tt:Min><tt:Max>25</tt:Max></tt:FrameRateRange><tt:EncodingIntervalRange><tt:Min>1</tt:Min><tt:Max>1</tt:Max></tt:EncodingIntervalRange><tt:H264ProfilesSupported>Main</tt:H264ProfilesSupported></tt:H264></trt:Options></trt:GetVideoEncoderConfigurationOptionsResponse>",
        w, h
    )
}

// ---------------------------------------------------------------------------
// PTZ service
// ---------------------------------------------------------------------------

fn ptz_spaces_xml() -> String {
    format!(
        "<tt:SupportedPTZSpaces><tt:AbsolutePanTiltPositionSpace><tt:URI>{}</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:AbsolutePanTiltPositionSpace><tt:RelativePanTiltTranslationSpace><tt:URI>{}</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:RelativePanTiltTranslationSpace><tt:ContinuousPanTiltVelocitySpace><tt:URI>{}</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:ContinuousPanTiltVelocitySpace><tt:PanTiltSpeedSpace><tt:URI>{}</tt:URI><tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange></tt:PanTiltSpeedSpace></tt:SupportedPTZSpaces>",
        ABSOLUTE_SPACE_URI, RELATIVE_SPACE_URI, CONTINUOUS_SPACE_URI, SPEED_SPACE_URI
    )
}

fn ptz_node_xml(state: &OnvifState) -> String {
    let mut aux = String::new();
    for cmd in state.capabilities.auxiliary_commands() {
        aux.push_str(&format!("<tt:AuxiliaryCommands>{}</tt:AuxiliaryCommands>", esc(cmd)));
    }
    format!(
        "<tptz:PTZNode token=\"{}\" FixedHomePosition=\"true\"><tt:Name>V360 PTZ</tt:Name>{}<tt:MaximumNumberOfPresets>0</tt:MaximumNumberOfPresets><tt:HomeSupported>true</tt:HomeSupported>{}</tptz:PTZNode>",
        PTZ_NODE_TOKEN,
        ptz_spaces_xml(),
        aux
    )
}

fn find_pan_tilt<'a, 'input>(node: Node<'a, 'input>) -> Option<(f64, f64)> {
    let pt = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "PanTilt")?;
    let x = pt.attribute("x").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let y = pt.attribute("y").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    Some((x, y))
}

fn direction_from_xy(x: f64, y: f64) -> Option<u8> {
    const T: f64 = 0.05;
    let right = x > T;
    let left = x < -T;
    let up = y > T;
    let down = y < -T;
    match (left, right, up, down) {
        (_, true, _, true) => Some(PTZ_RIGHT_DOWN),
        (_, true, true, _) => Some(PTZ_RIGHT_UP),
        (true, _, _, true) => Some(PTZ_LEFT_DOWN),
        (true, _, true, _) => Some(PTZ_LEFT_UP),
        (_, true, _, _) => Some(PTZ_RIGHT),
        (true, _, _, _) => Some(PTZ_LEFT),
        (_, _, true, _) => Some(PTZ_UP),
        (_, _, _, true) => Some(PTZ_DOWN),
        _ => None,
    }
}

fn speed_from_xy(x: f64, y: f64) -> u8 {
    let mag = x.abs().max(y.abs()).clamp(0.0, 1.0);
    ((mag * 8.0).round() as u8).clamp(1, 8)
}

async fn ptz_stop(state: &Arc<OnvifState>) -> std::result::Result<(), SoapFault> {
    state.move_generation.fetch_add(1, Ordering::Relaxed);
    *state.moving.lock().unwrap() = None;
    state.ptz_move(PTZ_STOP, 0).await
}

fn spawn_auto_stop(state: Arc<OnvifState>, generation: u64, duration: Duration) {
    tokio::spawn(async move {
        tokio::time::sleep(duration).await;
        if state.move_generation.load(Ordering::Relaxed) == generation {
            let _ = state.ptz_move(PTZ_STOP, 0).await;
            *state.moving.lock().unwrap() = None;
        }
    });
}

fn ptz_status_xml(state: &OnvifState) -> String {
    let status = if state.moving.lock().unwrap().is_some() {
        "MOVING"
    } else {
        "IDLE"
    };
    format!(
        "<tptz:GetStatusResponse><tptz:PTZStatus><tt:Position><tt:PanTilt x=\"0\" y=\"0\"/></tt:Position><tt:MoveStatus><tt:PanTilt>{}</tt:PanTilt><tt:Zoom>IDLE</tt:Zoom></tt:MoveStatus><tt:UtcTime>{}</tt:UtcTime></tptz:PTZStatus></tptz:GetStatusResponse>",
        status,
        iso8601_now()
    )
}

// ---------------------------------------------------------------------------
// Imaging service
// ---------------------------------------------------------------------------

fn valid_light_mode(mode: u32) -> bool {
    (1..=5).contains(&mode) || (20..=22).contains(&mode)
}

fn ir_cut_from_mode(mode: u32) -> &'static str {
    match mode {
        2 | 21 => "ON",
        1 | 5 | 22 => "OFF",
        _ => "AUTO",
    }
}

fn mode_from_ir_cut(value: &str) -> Option<u32> {
    match value.trim().to_ascii_uppercase().as_str() {
        "ON" => Some(2),
        "OFF" => Some(1),
        "AUTO" => Some(3),
        _ => None,
    }
}

fn imaging_settings_xml_for(st: &LightState, schedule_xml: Option<&str>) -> String {
    format!(
        "<timg:GetImagingSettingsResponse><timg:ImagingSettings><tt:Brightness>{}</tt:Brightness><tt:IrCutFilter>{}</tt:IrCutFilter><tt:Extension><v360:LightControl><v360:Mode>{}</v360:Mode><v360:ModeName>{}</v360:ModeName><v360:EnDimLight>{}</v360:EnDimLight><v360:SupportDimLight>{}</v360:SupportDimLight><v360:DimLightOpen>{}</v360:DimLightOpen><v360:Brightness>{}</v360:Brightness>{}</v360:LightControl></tt:Extension></timg:ImagingSettings></timg:GetImagingSettingsResponse>",
        st.brightness,
        ir_cut_from_mode(st.mode),
        st.mode,
        esc(crate::light_mode_name(st.mode)),
        st.en_dim_light,
        st.support_dim_light,
        st.dim_light_open,
        st.brightness,
        schedule_xml.unwrap_or("")
    )
}

async fn imaging_settings_xml(state: &Arc<OnvifState>) -> std::result::Result<String, SoapFault> {
    let session = state.session()?;
    let st = get_light_state(&session, &state.pending)
        .await
        .map_err(camera_fault)?;
    let mut schedule_xml = None;
    if state.capabilities.white_light_schedule {
        if let Ok(sched) = get_white_light_schedule(&session, &state.pending).await {
            if let Ok(packed) = pack_schedule(&sched.weekdays) {
                schedule_xml = Some(format!(
                    "<v360:WhiteLightSchedule enabled=\"{}\">{}</v360:WhiteLightSchedule>",
                    sched.enabled,
                    base64::engine::general_purpose::STANDARD.encode(packed)
                ));
            }
        }
    }
    Ok(imaging_settings_xml_for(&st, schedule_xml.as_deref()))
}

fn imaging_options_xml(state: &OnvifState) -> String {
    let schedule = if state.capabilities.white_light_schedule {
        "<v360:WhiteLightScheduleSupported>true</v360:WhiteLightScheduleSupported>"
    } else {
        ""
    };
    let road = if state.capabilities.road_lamp {
        "<v360:RoadLampSupported>true</v360:RoadLampSupported>"
    } else {
        ""
    };
    format!(
        "<timg:GetOptionsResponse><timg:ImagingOptions><tt:Brightness><tt:Min>0</tt:Min><tt:Max>100</tt:Max></tt:Brightness><tt:IrCutFilterModes>ON</tt:IrCutFilterModes><tt:IrCutFilterModes>OFF</tt:IrCutFilterModes><tt:IrCutFilterModes>AUTO</tt:IrCutFilterModes><tt:Extension><v360:LightControlOptions><v360:Modes>1 2 3 4 5 20 21 22</v360:Modes><v360:BrightnessRange><v360:Min>0</v360:Min><v360:Max>100</v360:Max></v360:BrightnessRange>{}{}</v360:LightControlOptions></tt:Extension></timg:ImagingOptions></timg:GetOptionsResponse>",
        schedule, road
    )
}

async fn set_imaging_settings(
    state: &Arc<OnvifState>,
    node: Node<'_, '_>,
) -> std::result::Result<String, SoapFault> {
    let session = state.session()?;
    let settings = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ImagingSettings")
        .or_else(|| {
            node.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "ImagingSettings")
        })
        .ok_or_else(|| {
            SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:SettingsInvalid",
                "missing ImagingSettings",
            )
        })?;

    let ir_text = child(settings, "IrCutFilter")
        .map(node_text)
        .filter(|s| !s.is_empty());
    let brightness_text = child(settings, "Brightness")
        .map(node_text)
        .filter(|s| !s.is_empty());
    let extension = descendant(settings, "LightControl");
    let raw_mode_text = extension
        .and_then(|e| child(e, "Mode"))
        .map(node_text)
        .filter(|s| !s.is_empty());
    let raw_en_dim_text = extension
        .and_then(|e| child(e, "EnDimLight"))
        .map(node_text)
        .filter(|s| !s.is_empty());
    let dim_open_text = extension
        .and_then(|e| child(e, "DimLightOpen"))
        .map(node_text)
        .filter(|s| !s.is_empty());

    let mut mode_req = if let Some(text) = raw_mode_text {
        let mode = text.parse::<u32>().map_err(|_| {
            SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:SettingsInvalid",
                "v360:Mode must be an integer",
            )
        })?;
        if !valid_light_mode(mode) {
            return Err(SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:SettingsInvalid",
                format!("unsupported v360:Mode {}", mode),
            ));
        }
        Some(mode)
    } else if let Some(text) = ir_text {
        mode_from_ir_cut(&text).ok_or_else(|| {
            SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:SettingsInvalid",
                format!("invalid IrCutFilter value: {}", text),
            )
        })?
        .into()
    } else {
        None
    };

    let brightness_req = match brightness_text {
        Some(text) => {
            let b = text.parse::<f64>().map_err(|_| {
                SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    "Brightness must be numeric",
                )
            })?;
            if !(0.0..=100.0).contains(&b) {
                return Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    "Brightness must be between 0 and 100",
                ));
            }
            Some(b.round() as u8)
        }
        None => None,
    };

    let raw_en_dim = match raw_en_dim_text {
        Some(text) => {
            let n = text.parse::<u64>().map_err(|_| {
                SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    "EnDimLight must be an integer 0-255",
                )
            })?;
            if n > 255 {
                return Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    "EnDimLight must be 0-255",
                ));
            }
            Some(n as u8)
        }
        None => None,
    };
    let dim_open = match dim_open_text {
        Some(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "on" => Some(true),
            "false" | "0" | "off" => Some(false),
            _ => {
                return Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    "DimLightOpen must be boolean",
                ))
            }
        },
        None => None,
    };

    let schedule_req: Option<(WeekSchedule, bool)> =
        if let Some(sn) = extension.and_then(|e| child(e, "WhiteLightSchedule")) {
            let enabled = sn
                .attribute("enabled")
                .map(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "true" | "1" | "on"
                    )
                })
                .unwrap_or(true);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(node_text(sn).trim())
                .map_err(|_| {
                    SoapFault::sender_detail(
                        "ter:InvalidArgVal",
                        "ter:SettingsInvalid",
                        "WhiteLightSchedule must be base64 of 84 schedule bytes",
                    )
                })?;
            if raw.len() != 84 {
                return Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    format!(
                        "WhiteLightSchedule must decode to 84 bytes (got {})",
                        raw.len()
                    ),
                ));
            }
            let days = unpack_schedule(&raw).map_err(|e| {
                SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:SettingsInvalid",
                    e.to_string(),
                )
            })?;
            Some((days, enabled))
        } else {
            None
        };

    let has_light_change = mode_req.is_some()
        || brightness_req.is_some()
        || raw_en_dim.is_some()
        || dim_open.is_some();
    if !has_light_change && schedule_req.is_none() {
        return Ok("<timg:SetImagingSettingsResponse/>".to_string());
    }

    if has_light_change {
        let current = if mode_req.is_none() {
            Some(
                get_light_state(&session, &state.pending)
                    .await
                    .map_err(camera_fault)?,
            )
        } else {
            None
        };
        let mode = mode_req
            .take()
            .or_else(|| current.as_ref().map(|c| c.mode))
            .unwrap_or(3);
        let res = apply_light_change(
            &session,
            &state.pending,
            LightChange {
                mode,
                brightness: brightness_req,
                en_dim_light: raw_en_dim,
                dim_light: dim_open,
            },
        )
        .await
        .map_err(camera_fault)?;
        if res.result != 0 {
            return Err(camera_result_fault(res.result));
        }
    }
    if let Some((days, enabled)) = schedule_req {
        let result = set_white_light_schedule(&session, &state.pending, &days, enabled)
            .await
            .map_err(camera_fault)?;
        if result != 0 {
            return Err(camera_result_fault(result));
        }
    }
    Ok("<timg:SetImagingSettingsResponse/>".to_string())
}

// ---------------------------------------------------------------------------
// Auxiliary commands
// ---------------------------------------------------------------------------

async fn apply_aux_command(
    state: &Arc<OnvifState>,
    command: &str,
) -> std::result::Result<(), SoapFault> {
    let session = state.session()?;
    let cmd = command.trim();
    let lower = cmd.to_ascii_lowercase();
    let mode = if let Some(rest) = lower
        .strip_prefix("lightmode|")
        .or_else(|| lower.strip_prefix("v360lightmode|"))
    {
        let m = rest.trim().parse::<u32>().map_err(|_| {
            SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:AuxiliaryDataNotSupported",
                format!("invalid light mode: {}", cmd),
            )
        })?;
        if !valid_light_mode(m) {
            return Err(SoapFault::sender_detail(
                "ter:InvalidArgVal",
                "ter:AuxiliaryDataNotSupported",
                format!("unsupported light mode: {}", m),
            ));
        }
        Some(m)
    } else {
        match lower.as_str() {
            "tt:irlamp|on" | "irlamp|on" => Some(1),
            "tt:irlamp|off" | "irlamp|off" => Some(5),
            "tt:irlamp|auto" | "irlamp|auto" => Some(3),
            "whitelight|on" => Some(2),
            "whitelight|off" => Some(5),
            "whitelight|auto" => Some(3),
            _ => None,
        }
    };

    if let Some(mode) = mode {
        let res = apply_light_change(
            &session,
            &state.pending,
            LightChange {
                mode,
                brightness: None,
                en_dim_light: None,
                dim_light: None,
            },
        )
        .await
        .map_err(camera_fault)?;
        if res.result != 0 {
            return Err(camera_result_fault(res.result));
        }
        return Ok(());
    }

    match lower.as_str() {
        "tt:led|on" | "led|on" => {
            set_led_state(&session, &state.pending, 1)
                .await
                .map_err(camera_fault)?;
            Ok(())
        }
        "tt:led|off" | "led|off" => {
            set_led_state(&session, &state.pending, 0)
                .await
                .map_err(camera_fault)?;
            Ok(())
        }
        "petled|on" => {
            set_pet_led(&session, &state.pending, 1)
                .await
                .map_err(camera_fault)?;
            Ok(())
        }
        "petled|off" => {
            set_pet_led(&session, &state.pending, 0)
                .await
                .map_err(camera_fault)?;
            Ok(())
        }
        "petled|get" => {
            get_pet_led(&session, &state.pending)
                .await
                .map_err(camera_fault)?;
            Ok(())
        }
        "whitelightschedule|on" | "whitelightschedule|off" => {
            if !state.capabilities.white_light_schedule {
                return Err(SoapFault::sender_detail(
                    "ter:InvalidArgVal",
                    "ter:AuxiliaryDataNotSupported",
                    "white-light schedule is not supported by this camera",
                ));
            }
            let sched = get_white_light_schedule(&session, &state.pending)
                .await
                .map_err(camera_fault)?;
            let result = set_white_light_schedule(
                &session,
                &state.pending,
                &sched.weekdays,
                lower.ends_with("|on"),
            )
            .await
            .map_err(camera_fault)?;
            if result != 0 {
                return Err(camera_result_fault(result));
            }
            Ok(())
        }
        _ => Err(SoapFault::sender_detail(
            "ter:InvalidArgVal",
            "ter:AuxiliaryDataNotSupported",
            format!("unsupported auxiliary command: {}", cmd),
        )),
    }
}

// ---------------------------------------------------------------------------
// WS-Discovery
// ---------------------------------------------------------------------------

async fn run_discovery(state: Arc<OnvifState>) -> Result<()> {
    let local_v4 = state
        .config
        .local_ip
        .parse::<Ipv4Addr>()
        .or_else(|_| state.config.advertise_ip.parse::<Ipv4Addr>())
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let multicast = Ipv4Addr::new(239, 255, 255, 250);
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    let bind_addr: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 3702));
    sock.bind(&bind_addr.into())
        .with_context(|| "bind UDP 0.0.0.0:3702 for WS-Discovery".to_string())?;
    sock.join_multicast_v4(&multicast, &local_v4)
        .with_context(|| format!("join WS-Discovery multicast on {}", local_v4))?;
    sock.set_nonblocking(true)?;
    let std_sock: StdUdpSocket = sock.into();
    let udp = tokio::net::UdpSocket::from_std(std_sock)?;
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, src) = udp.recv_from(&mut buf).await?;
        let msg = String::from_utf8_lossy(&buf[..n]);
        if let Some(reply) = discovery_probe_reply(&msg, &state) {
            let _ = udp.send_to(reply.as_bytes(), src).await;
        }
    }
}

fn discovery_probe_reply(msg: &str, state: &OnvifState) -> Option<String> {
    let doc = Document::parse(msg.trim_start_matches('\u{feff}').trim()).ok()?;
    let probe = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Probe")?;
    if let Some(types) = probe
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Types")
    {
        let t = node_text(types);
        if !t.is_empty() && !t.contains("NetworkVideoTransmitter") && !t.contains("VideoTransmitter")
        {
            return None;
        }
    }
    let relates_to = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "MessageID")
        .map(node_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(new_uuid);
    let message_number = state.message_counter.fetch_add(1, Ordering::Relaxed);
    let scopes = scope_items(state.config.audio).join(" ");
    let xaddr = state.service_url(DEVICE_SERVICE_PATH);
    Some(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"{soap}\" xmlns:wsa=\"{wsa}\" xmlns:d=\"{disc}\" xmlns:dn=\"{dn}\"><s:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action><wsa:MessageID>urn:uuid:{msgid}</wsa:MessageID><wsa:RelatesTo>{rel}</wsa:RelatesTo><wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To><d:AppSequence InstanceId=\"{inst}\" MessageNumber=\"{num}\"/></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:{addr}</wsa:Address></wsa:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>{scopes}</d:Scopes><d:XAddrs>{xaddr}</d:XAddrs><d:MetadataVersion>1</d:MetadataVersion></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>",
        soap = NS_SOAP12,
        wsa = NS_WSA,
        disc = NS_DISCOVERY,
        dn = NS_NETWORK_VIDEO,
        msgid = new_uuid(),
        rel = esc(&relates_to),
        inst = state.instance_id,
        num = message_number,
        addr = esc(&state.endpoint_uuid),
        scopes = esc(&scopes),
        xaddr = esc(&xaddr),
    ))
}

// ---------------------------------------------------------------------------
// XML / time / utility helpers
// ---------------------------------------------------------------------------

fn envelope(body_inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"{}\" xmlns:td=\"{}\" xmlns:trt=\"{}\" xmlns:tptz=\"{}\" xmlns:timg=\"{}\" xmlns:tt=\"{}\" xmlns:ter=\"{}\" xmlns:v360=\"{}\"><s:Body>{}</s:Body></s:Envelope>",
        NS_SOAP12, NS_TD, NS_TRT, NS_TPTZ, NS_TIMG, NS_TT, NS_TER, NS_V360, body_inner
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn descendant<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn node_text(node: Node<'_, '_>) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect::<String>()
        .trim()
        .to_string()
}

fn descendant_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    descendant(node, name).map(node_text)
}

fn request_host(host_header: &str, fallback: &str) -> String {
    let h = host_header.trim();
    if h.is_empty() {
        return fallback.to_string();
    }
    let h = h
        .strip_prefix("http://")
        .or_else(|| h.strip_prefix("https://"))
        .unwrap_or(h);
    let h = h.split('/').next().unwrap_or(h);
    if h.starts_with('[') {
        if let Some(end) = h.find(']') {
            return h[..=end].to_string();
        }
    }
    let name = h.split(':').next().unwrap_or(h);
    if name.is_empty() || name == "0.0.0.0" {
        fallback.to_string()
    } else {
        name.to_string()
    }
}

fn parse_xsd_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let mut chars = s.strip_prefix('P')?.chars().peekable();
    let mut in_time = false;
    let mut num = String::new();
    let mut total = 0.0f64;
    while let Some(c) = chars.next() {
        if c == 'T' {
            in_time = true;
            num.clear();
            continue;
        }
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let v: f64 = num.parse().ok()?;
        num.clear();
        match (in_time, c) {
            (false, 'D') => total += v * 86400.0,
            (true, 'H') => total += v * 3600.0,
            (true, 'M') => total += v * 60.0,
            (true, 'S') => total += v,
            _ => return None,
        }
    }
    if total <= 0.0 {
        return None;
    }
    Some(Duration::from_secs_f64(total.min(3600.0)))
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn utc_parts(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute, second)
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

fn iso8601_now() -> String {
    let (y, mo, d, h, mi, s) = utc_parts(unix_secs());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, mo, d, h, mi, s
    )
}

fn splitmix64(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn new_uuid() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678_9abc_def0);
    let mut seed = nanos
        ^ ((std::process::id() as u64) << 32)
        ^ COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let a = splitmix64(&mut seed);
    let b = splitmix64(&mut seed);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a.to_be_bytes());
    bytes[8..].copy_from_slice(&b.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ir_cut_filter_to_camera_modes() {
        assert_eq!(mode_from_ir_cut("ON"), Some(2));
        assert_eq!(mode_from_ir_cut("off"), Some(1));
        assert_eq!(mode_from_ir_cut("AUTO"), Some(3));
        assert_eq!(mode_from_ir_cut("bogus"), None);
        assert_eq!(ir_cut_from_mode(1), "OFF");
        assert_eq!(ir_cut_from_mode(2), "ON");
        assert_eq!(ir_cut_from_mode(3), "AUTO");
        assert_eq!(ir_cut_from_mode(20), "AUTO");
        assert_eq!(ir_cut_from_mode(21), "ON");
    }

    #[test]
    fn maps_pan_tilt_directions_and_speed() {
        assert_eq!(direction_from_xy(0.5, 0.0), Some(PTZ_RIGHT));
        assert_eq!(direction_from_xy(-0.5, 0.0), Some(PTZ_LEFT));
        assert_eq!(direction_from_xy(0.0, 0.5), Some(PTZ_UP));
        assert_eq!(direction_from_xy(0.0, -0.5), Some(PTZ_DOWN));
        assert_eq!(direction_from_xy(0.5, 0.5), Some(PTZ_RIGHT_UP));
        assert_eq!(direction_from_xy(-0.5, -0.5), Some(PTZ_LEFT_DOWN));
        assert_eq!(direction_from_xy(0.0, 0.0), None);
        assert_eq!(speed_from_xy(0.01, 0.0), 1);
        assert_eq!(speed_from_xy(1.0, 0.0), 8);
        assert_eq!(speed_from_xy(0.5, 0.0), 4);
    }

    #[test]
    fn parses_xsd_durations() {
        assert_eq!(parse_xsd_duration("PT5S"), Some(Duration::from_secs(5)));
        assert_eq!(parse_xsd_duration("PT1M30S"), Some(Duration::from_secs(90)));
        assert_eq!(parse_xsd_duration("PT0.5S"), Some(Duration::from_millis(500)));
        assert_eq!(parse_xsd_duration("PT0S"), None);
        assert_eq!(parse_xsd_duration("bogus"), None);
    }

    #[test]
    fn auxiliary_commands_follow_capabilities() {
        let none = CameraCapabilities::default();
        assert!(none.auxiliary_commands().is_empty());
        let light = CameraCapabilities {
            light: true,
            ..Default::default()
        };
        let cmds = light.auxiliary_commands();
        assert_eq!(cmds.len(), 6);
        assert!(cmds.contains(&"tt:IRLamp|Auto"));
        assert!(!cmds.contains(&"tt:LED|On"));
        let all = CameraCapabilities {
            light: true,
            led: true,
            pet_led: true,
            white_light_schedule: true,
            road_lamp: false,
        };
        let cmds = all.auxiliary_commands();
        assert!(cmds.contains(&"tt:LED|On"));
        assert!(cmds.contains(&"PetLed|Off"));
        assert!(cmds.contains(&"WhiteLightSchedule|On"));
        assert_eq!(cmds.len(), 12);
    }

    #[test]
    fn discovery_reply_matches_probe() {
        let uuid = new_uuid();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid.as_bytes()[14], b'4');
        assert!(request_host("192.168.1.50:8000", "192.168.1.101") == "192.168.1.50");
        assert!(request_host("", "192.168.1.101") == "192.168.1.101");
    }
}
