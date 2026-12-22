use crate::steering::PpsSteeringConfig;
use anyhow::{Result, bail};
use config::Config;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use xlb_common::config::ebpf::Strategy;
use xlb_common::config::routing::RoutingMode;
use xlb_common::consts;
use xlb_common::net::Proto;
use xlb_common::types::PortMapping;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, JsonSchema)]
pub struct Host {
    pub name: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BackendSource {
    Static {
        backends: Vec<Host>,
    },
    #[allow(dead_code)]
    Kubernetes {
        namespace: String,
        service: String,
    },
}

#[repr(C)]
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListenAddr {
    /// Will attach to the interface and primary ip of
    /// associated with the default network route
    #[default]
    Auto,
    /// Specify an ipv4 listen addr, also used to determine
    /// the target interface
    Ip(String),
}

#[derive(Debug, Clone, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OtelProtocol {
    #[default]
    Grpc,
    Http,
}

/// OpenTelemetry configuration for metrics export
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct OtelConfig {
    /// Enable/disable OTEL metrics export
    #[serde(default)]
    pub enabled: bool,
    /// OTLP endpoint (e.g., "http://otel-collector:4317" for gRPC)
    pub endpoint: String,
    /// Export interval in seconds
    #[serde(default = "default_otel_export_interval")]
    pub export_interval_secs: u64,
    /// Optional headers for authentication (e.g., API keys)
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Protocol: grpc or http/protobuf
    #[serde(default)]
    pub protocol: OtelProtocol,
}

const fn default_otel_export_interval() -> u64 {
    10
}

/// Optional HTTP Basic authentication for administrative routes.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AdminAuthConfig {
    /// Username accepted by the administrative UI and status API.
    #[serde(default = "default_admin_username")]
    pub username: String,
}

fn default_admin_username() -> String {
    "admin".to_owned()
}

/// HTTP listener for health, readiness, and administrative status.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AdminConfig {
    /// Address on which the admin API listens.
    #[serde(default = "default_admin_address")]
    pub address: IpAddr,
    /// TCP port on which the admin API listens.
    #[serde(default = "default_admin_port")]
    pub port: u16,
    /// Protect the administrative UI and status API with HTTP Basic auth.
    /// The password is read from `XLB_ADMIN_PASSWORD` at startup.
    #[serde(default)]
    pub auth: Option<AdminAuthConfig>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            address: default_admin_address(),
            port: default_admin_port(),
            auth: None,
        }
    }
}

impl AdminConfig {
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.port)
    }
}

const fn default_admin_address() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

const fn default_admin_port() -> u16 {
    9090
}

/// How the dataplane attaches to interfaces.
///
/// Native driver mode is the intended fast path. Generic/SKB mode runs the same
/// program later, after skb allocation, and transmits via the skb/netdev path
/// instead of the driver's XDP transmit queues. That path picks a queue with
/// `netdev_core_pick_tx` and takes its lock, but deliberately bypasses the qdisc
/// layer and packet taps.
///
/// Which performs better is hardware dependent and should be measured, not
/// assumed. On virtio-net in particular, dedicated XDP transmit queues are only
/// allocated when `curr_queue_pairs + nr_cpu_ids <= max_queue_pairs`; otherwise
/// `XDP_TX` and `XDP_REDIRECT` share the regular transmit queues. Clouds that
/// expose one queue pair per vCPU never satisfy that condition, which makes the
/// two modes worth A/B testing there.
#[derive(Debug, Clone, Copy, Deserialize, Default, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XdpAttachMode {
    /// Attempt native driver mode, fall back to generic/SKB on failure.
    #[default]
    Auto,
    /// Require native driver mode, never falling back to generic. Applies to
    /// every selected interface, so an interface that cannot attach natively
    /// aborts startup.
    Native,
    /// Always attach in generic/SKB mode.
    Skb,
}

/// Capacity inputs that cannot always be discovered from virtual hardware.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ResourceConfig {
    /// Per-interface network capacity in megabits per second.
    ///
    /// Physical NIC drivers usually report this through sysfs. Cloud and
    /// virtual NICs commonly report an unknown speed, in which case this
    /// value supplies the denominator for network utilization.
    #[serde(default)]
    pub network_capacity_mbps: Option<u64>,
    /// Maximum number of directional flow entries in the eBPF `FLOW_MAP` hash map
    /// (2 entries per active connection). Resized at eBPF load time; defaults to
    /// `1_000_000` (500,000 concurrent connections).
    #[serde(default = "default_max_active_flows")]
    pub max_active_flows: u32,
}

pub const MIN_ACTIVE_FLOWS: u32 = 1_024;
pub const MAX_CONFIGURABLE_ACTIVE_FLOWS: u32 = 16_000_000;

const fn default_max_active_flows() -> u32 {
    consts::MAX_ACTIVE_FLOWS
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            network_capacity_mbps: None,
            max_active_flows: default_max_active_flows(),
        }
    }
}

/// The user facing application config
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub struct XlbConfig {
    /// Optional service name attached to OTEL metrics.
    /// Defaults to "xlb" when omitted.
    pub name: Option<String>,
    /// The IP address to "listen" on which is the expected
    /// dest IP value for inbound packets of interest.
    /// Default to auto which will pick the primary address
    /// of the interface associated with the default route.
    #[serde(default)]
    pub listen: ListenAddr,
    /// The target protocol to proxy to the backends e.g.
    /// tcp or udp
    #[serde(default)]
    pub proto: Proto,
    /// The port mappings of inbound to backend dest
    /// ports. E.g. [80 -> 8080], [443 -> 443]
    pub ports: Vec<PortMapping>,
    /// The source of backend hosts to load balance to
    pub provider: BackendSource,
    /// Routing mode of either nat or dsr, presently
    /// only nat is supported
    #[serde(default)]
    pub mode: RoutingMode,
    /// Backend selection strategy (`round_robin` or `p2c_pps`).
    #[serde(default)]
    pub strategy: Strategy,
    /// Tuning knobs for PPS-based steering (`strategy: p2c_pps`).
    #[serde(default)]
    pub steering: PpsSteeringConfig,
    /// The duration by which an inactive flow,
    /// which has not seen any closure, is considered
    /// orphaned. Values below five minutes are raised
    /// to five minutes at startup.
    #[serde(default = "default_orphan_ttl_secs")]
    pub orphan_ttl_secs: u32,
    /// Reactive grace period after a shutdown signal.
    /// Matching TCP packets that arrive during this
    /// window receive a reset before XLB exits.
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout: u32,
    /// Optional OpenTelemetry metrics configuration
    #[serde(default)]
    pub otel: Option<OtelConfig>,
    /// Local health, readiness, and administrative status API.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Optional resource-capacity overrides for virtualized environments.
    #[serde(default)]
    pub resources: ResourceConfig,
    /// Interfaces the dataplane attaches to.
    ///
    /// Empty (the default) keeps the historical behaviour: attach to every
    /// interface whose name does not start with one of a fixed set of prefixes
    /// (`lo`, `cilium`, `lxc`, `anchor`, `cpbridge`, `docker0`, `virbr`). That
    /// is a name heuristic, not device-type detection: it does not recognise
    /// every CNI, and a bridge named e.g. `br0` is still selected.
    ///
    /// Listing interfaces explicitly replaces the heuristic entirely and is the
    /// precise option where the topology is known. It must include the listen
    /// interface and every interface backends return traffic on; for same-host
    /// container backends that is the veth, not just the uplink.
    ///
    /// Startup fails only if a listed interface does not exist, or if the listen
    /// interface is not listed. Completeness is NOT validated: omitting a
    /// backend return interface still silently breaks reverse NAT for it. The
    /// set is also resolved once at startup, so veths created later are never
    /// attached.
    #[serde(default)]
    pub xdp_interfaces: Vec<String>,
    /// How the dataplane attaches to interfaces: `auto` (native with generic
    /// fallback), `native` (require native, fail startup otherwise), or `skb`
    /// (force generic). Defaults to `auto`, the historical behaviour.
    #[serde(default)]
    pub xdp_attach_mode: XdpAttachMode,
}

pub const MIN_ORPHAN_TTL_SECS: u32 = 5 * 60;

const fn default_orphan_ttl_secs() -> u32 {
    MIN_ORPHAN_TTL_SECS
}
const fn default_shutdown_timeout() -> u32 {
    15
}

impl XlbConfig {
    pub fn load(path: PathBuf) -> Result<XlbConfig> {
        let mut config = Config::builder()
            .add_source(config::File::from(path.to_path_buf()))
            .build()?
            .try_deserialize::<XlbConfig>()?;

        if config.ports.is_empty() || config.ports.len() > 8 {
            bail!("Number of port mappings must be between 1 and 8");
        }

        config.validate_supported()?;
        config.orphan_ttl_secs = normalize_orphan_ttl_secs(config.orphan_ttl_secs);

        Ok(config)
    }

    fn validate_supported(&self) -> Result<()> {
        if self.admin.port == 0 {
            bail!("Admin API port must be between 1 and 65535");
        }
        if let Some(auth) = &self.admin.auth
            && (auth.username.trim().is_empty() || auth.username.contains(':'))
        {
            bail!("Admin auth username must be non-empty and cannot contain ':'");
        }
        if self.resources.network_capacity_mbps == Some(0) {
            bail!("Network capacity must be greater than zero megabits per second");
        }
        if self.resources.max_active_flows < MIN_ACTIVE_FLOWS
            || self.resources.max_active_flows > MAX_CONFIGURABLE_ACTIVE_FLOWS
        {
            bail!(
                "resources.max_active_flows must be between {} and {} directional flow entries",
                MIN_ACTIVE_FLOWS,
                MAX_CONFIGURABLE_ACTIVE_FLOWS
            );
        }
        if !self.resources.max_active_flows.is_multiple_of(2) {
            bail!(
                "resources.max_active_flows must be even (each connection uses 2 directional entries)"
            );
        }
        if !self.steering.ewma_alpha.is_finite()
            || self.steering.ewma_alpha <= 0.0
            || self.steering.ewma_alpha > 1.0
        {
            bail!("steering.ewma_alpha must be in (0.0, 1.0]");
        }
        if !self.steering.min_ramp_factor.is_finite()
            || self.steering.min_ramp_factor <= 0.0
            || self.steering.min_ramp_factor > 1.0
        {
            bail!("steering.min_ramp_factor must be in (0.0, 1.0]");
        }
        if !self.steering.pps_floor.is_finite() || self.steering.pps_floor < 1.0 {
            bail!("steering.pps_floor must be finite and >= 1.0");
        }

        if self.proto != Proto::Tcp {
            bail!("Unsupported protocol 'udp': XLB currently supports only IPv4/TCP");
        }
        if self.mode != RoutingMode::Nat {
            bail!("Unsupported routing mode 'dsr': XLB currently supports only NAT");
        }

        if let ListenAddr::Ip(value) = &self.listen {
            let listen_ip = value.parse::<IpAddr>()?;
            self.validate_listen_ip(listen_ip)?;
        }

        if let BackendSource::Static { backends } = &self.provider
            && let Some(backend) = backends.iter().find(|backend| backend.ip.is_ipv6())
        {
            bail!(
                "Unsupported IPv6 backend '{}' ({}): XLB currently supports only IPv4 backends",
                backend.name,
                backend.ip
            );
        }

        Ok(())
    }

    /// Validate an explicitly configured or auto-detected listen address.
    pub(crate) fn validate_listen_ip(&self, listen_ip: IpAddr) -> Result<()> {
        if listen_ip.is_ipv6() {
            bail!(
                "Unsupported IPv6 listen address '{}': XLB currently supports only IPv4/TCP",
                listen_ip
            );
        }
        Ok(())
    }
}

fn normalize_orphan_ttl_secs(orphan_ttl_secs: u32) -> u32 {
    if orphan_ttl_secs < MIN_ORPHAN_TTL_SECS {
        log::warn!(
            "orphan_ttl_secs={} is below the safe minimum; enforcing {} seconds (5 minutes)",
            orphan_ttl_secs,
            MIN_ORPHAN_TTL_SECS
        );
        MIN_ORPHAN_TTL_SECS
    } else {
        orphan_ttl_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::schema_for;
    use std::fs;

    const MINIMAL_CONFIG: &str = r#"
name: config-test
listen: auto
proto: tcp
ports:
  - local_port: 80
    remote_port: 8080
provider:
  static:
    backends:
      - name: backend-1
        ip: 127.0.0.1
mode: nat
shutdown_timeout: 15
"#;

    fn load_test_config(name: &str, yaml: &str) -> Result<XlbConfig> {
        let path = std::env::temp_dir().join(format!(
            "xlb-{name}-{}-{}.yaml",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        fs::write(&path, yaml).expect("write test config");
        let result = XlbConfig::load(path.clone());
        fs::remove_file(path).expect("remove test config");
        result
    }

    #[test]
    fn schema_allows_values_below_effective_orphan_ttl_minimum() {
        let schema = schema_for!(XlbConfig);
        let properties = schema
            .schema
            .object
            .expect("config schema is an object")
            .properties;
        let orphan_ttl = properties
            .get("orphan_ttl_secs")
            .expect("orphan TTL is in the schema")
            .clone()
            .into_object();

        assert_eq!(
            orphan_ttl
                .number
                .expect("orphan TTL has numeric validation")
                .minimum,
            Some(0.0)
        );
    }

    #[test]
    fn raises_orphan_ttl_below_five_minutes() {
        assert_eq!(
            normalize_orphan_ttl_secs(MIN_ORPHAN_TTL_SECS - 1),
            MIN_ORPHAN_TTL_SECS
        );
    }

    #[test]
    fn preserves_orphan_ttl_at_or_above_five_minutes() {
        assert_eq!(
            normalize_orphan_ttl_secs(MIN_ORPHAN_TTL_SECS),
            MIN_ORPHAN_TTL_SECS
        );
        assert_eq!(normalize_orphan_ttl_secs(900), 900);
    }

    #[test]
    fn load_raises_orphan_ttl_below_five_minutes() {
        let yaml = format!("{MINIMAL_CONFIG}\norphan_ttl_secs: 299\n");
        let config = load_test_config("short-orphan-ttl", &yaml)
            .expect("short orphan TTL must be normalized during config loading");

        assert_eq!(config.orphan_ttl_secs, MIN_ORPHAN_TTL_SECS);
    }

    #[test]
    fn load_defaults_orphan_ttl_to_five_minutes() {
        let config = load_test_config("default-orphan-ttl", MINIMAL_CONFIG)
            .expect("config without orphan TTL must load");

        assert_eq!(config.orphan_ttl_secs, MIN_ORPHAN_TTL_SECS);
    }

    #[test]
    fn load_defaults_admin_api_to_localhost() {
        let config =
            load_test_config("default-admin", MINIMAL_CONFIG).expect("minimal config must load");

        assert_eq!(config.admin.address, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.admin.port, 9090);
        assert!(config.admin.auth.is_none());
        assert_eq!(
            config.admin.socket_addr(),
            "127.0.0.1:9090".parse().expect("valid socket address")
        );
        assert_eq!(config.resources.network_capacity_mbps, None);
        assert_eq!(config.xdp_attach_mode, XdpAttachMode::Auto);
        assert!(config.xdp_interfaces.is_empty());
    }

    #[test]
    fn load_accepts_an_explicit_interface_list() {
        let yaml = format!("{MINIMAL_CONFIG}\nxdp_interfaces:\n  - ens3\n  - ens4\n");
        let config = load_test_config("xdp-interfaces", &yaml)
            .expect("an explicit interface list must load");

        assert_eq!(config.xdp_interfaces, vec!["ens3", "ens4"]);
    }

    #[test]
    fn load_accepts_virtual_nic_capacity_override() {
        let yaml = format!("{MINIMAL_CONFIG}\nresources:\n  network_capacity_mbps: 2000\n");
        let config = load_test_config("network-capacity", &yaml)
            .expect("positive network capacity must load");

        assert_eq!(config.resources.network_capacity_mbps, Some(2_000));
    }

    #[test]
    fn load_accepts_explicit_xdp_attach_modes() {
        for (value, expected) in [
            ("auto", XdpAttachMode::Auto),
            ("native", XdpAttachMode::Native),
            ("skb", XdpAttachMode::Skb),
        ] {
            let yaml = format!("{MINIMAL_CONFIG}\nxdp_attach_mode: {value}\n");
            let config = load_test_config(&format!("xdp-attach-{value}"), &yaml)
                .expect("documented attach mode must load");

            assert_eq!(config.xdp_attach_mode, expected);
        }
    }

    #[test]
    fn load_rejects_unknown_xdp_attach_mode() {
        let yaml = format!("{MINIMAL_CONFIG}\nxdp_attach_mode: driver\n");

        load_test_config("xdp-attach-unknown", &yaml)
            .expect_err("an unrecognized attach mode must not silently default");
    }

    #[test]
    fn load_defaults_strategy_to_round_robin_and_accepts_p2c_pps() {
        let default_cfg =
            load_test_config("default-strategy", MINIMAL_CONFIG).expect("default config must load");
        assert_eq!(default_cfg.strategy, Strategy::RoundRobin);

        let yaml = format!(
            "{MINIMAL_CONFIG}\nstrategy: p2c_pps\nsteering:\n  ewma_alpha: 0.3\n  ramp_duration_secs: 45\n  min_ramp_factor: 0.2\n  pps_floor: 50.0\n"
        );
        let cfg = load_test_config("p2c-strategy", &yaml).expect("p2c_pps config must load");
        assert_eq!(cfg.strategy, Strategy::P2cPps);
        assert_eq!(cfg.steering.ewma_alpha, 0.3);
        assert_eq!(cfg.steering.ramp_duration_secs, 45);
        assert_eq!(cfg.steering.min_ramp_factor, 0.2);
        assert_eq!(cfg.steering.pps_floor, 50.0);
    }

    #[test]
    fn load_rejects_invalid_steering_parameters() {
        let bad_strategy = format!("{MINIMAL_CONFIG}\nstrategy: magic\n");
        assert!(load_test_config("bad-strategy", &bad_strategy).is_err());

        let bad_alpha = format!("{MINIMAL_CONFIG}\nsteering:\n  ewma_alpha: 0.0\n");
        assert!(load_test_config("bad-alpha", &bad_alpha).is_err());

        let bad_ramp = format!("{MINIMAL_CONFIG}\nsteering:\n  min_ramp_factor: 1.5\n");
        assert!(load_test_config("bad-ramp", &bad_ramp).is_err());

        let bad_floor = format!("{MINIMAL_CONFIG}\nsteering:\n  pps_floor: 0.5\n");
        assert!(load_test_config("bad-floor", &bad_floor).is_err());
    }

    #[test]
    fn load_rejects_zero_virtual_nic_capacity() {
        let yaml = format!("{MINIMAL_CONFIG}\nresources:\n  network_capacity_mbps: 0\n");
        let error = load_test_config("zero-network-capacity", &yaml)
            .expect_err("zero network capacity cannot produce utilization");

        assert!(error.to_string().contains("Network capacity"));
    }

    #[test]
    fn load_defaults_and_validates_max_active_flows() {
        assert_eq!(ResourceConfig::default().max_active_flows, consts::MAX_ACTIVE_FLOWS);
        let default_cfg =
            load_test_config("default-max-flows", MINIMAL_CONFIG).expect("default config loads");
        assert_eq!(default_cfg.resources.max_active_flows, consts::MAX_ACTIVE_FLOWS);

        for valid in [MIN_ACTIVE_FLOWS, 4_000_000, MAX_CONFIGURABLE_ACTIVE_FLOWS] {
            let yaml = format!("{MINIMAL_CONFIG}\nresources:\n  max_active_flows: {valid}\n");
            let cfg = load_test_config(&format!("valid-max-flows-{valid}"), &yaml)
                .expect("valid max_active_flows must load");
            assert_eq!(cfg.resources.max_active_flows, valid);
        }

        for invalid in [0, 512, 1023, 1025, MAX_CONFIGURABLE_ACTIVE_FLOWS + 2] {
            let yaml = format!("{MINIMAL_CONFIG}\nresources:\n  max_active_flows: {invalid}\n");
            assert!(
                load_test_config(&format!("invalid-max-flows-{invalid}"), &yaml).is_err(),
                "expected max_active_flows={invalid} to fail validation"
            );
        }
    }

    #[test]
    fn load_rejects_zero_admin_port() {
        let yaml = format!("{MINIMAL_CONFIG}\nadmin:\n  port: 0\n");
        let error = load_test_config("zero-admin-port", &yaml)
            .expect_err("port zero would make the advertised endpoint unstable");

        assert!(error.to_string().contains("Admin API port"));
    }

    #[test]
    fn load_accepts_admin_auth_without_storing_a_password() {
        let yaml = format!("{MINIMAL_CONFIG}\nadmin:\n  auth:\n    username: operator\n");
        let config = load_test_config("admin-auth", &yaml).expect("valid admin auth must load");
        let auth = config.admin.auth.expect("admin auth is configured");

        assert_eq!(auth.username, "operator");
    }

    #[test]
    fn load_rejects_invalid_admin_auth_usernames() {
        for (name, username) in [("blank", "   "), ("colon", "ops:user")] {
            let yaml = format!("{MINIMAL_CONFIG}\nadmin:\n  auth:\n    username: {username:?}\n");
            let error = load_test_config(name, &yaml).expect_err("invalid username must fail");
            assert!(error.to_string().contains("Admin auth username"));
        }
    }

    #[test]
    fn load_rejects_unsupported_protocol_and_routing_mode() {
        let udp = MINIMAL_CONFIG.replace("proto: tcp", "proto: udp");
        let udp_error = load_test_config("udp", &udp).expect_err("UDP must fail fast");
        assert!(udp_error.to_string().contains("Unsupported protocol 'udp'"));

        let dsr = MINIMAL_CONFIG.replace("mode: nat", "mode: dsr");
        let dsr_error = load_test_config("dsr", &dsr).expect_err("DSR must fail fast");
        assert!(
            dsr_error
                .to_string()
                .contains("Unsupported routing mode 'dsr'")
        );
    }

    #[test]
    fn load_rejects_explicit_ipv6_listen_and_static_backend() {
        let ipv6_listen = MINIMAL_CONFIG.replace("listen: auto", "listen:\n  ip: \"2001:db8::10\"");
        let listen_error = load_test_config("ipv6-listen", &ipv6_listen)
            .expect_err("IPv6 listener must fail fast");
        assert!(
            listen_error
                .to_string()
                .contains("Unsupported IPv6 listen address")
        );

        let ipv6_backend = MINIMAL_CONFIG.replace("127.0.0.1", "2001:db8::20");
        let backend_error = load_test_config("ipv6-backend", &ipv6_backend)
            .expect_err("IPv6 backend must fail fast");
        assert!(
            backend_error
                .to_string()
                .contains("Unsupported IPv6 backend 'backend-1'")
        );
    }

    #[test]
    fn runtime_listen_validation_catches_ipv6_auto_detection() {
        let config =
            load_test_config("runtime-listen", MINIMAL_CONFIG).expect("minimal config should load");

        assert!(
            config
                .validate_listen_ip("192.0.2.10".parse().expect("valid IPv4 test address"))
                .is_ok()
        );
        assert!(
            config
                .validate_listen_ip("2001:db8::10".parse().expect("valid IPv6 test address"))
                .is_err()
        );
    }
}
