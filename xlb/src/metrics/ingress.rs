use crate::r#loop::utils::{LbFlowStats, format_ip};
use anyhow::Result;
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use xlb_common::consts;

struct IngressMetrics {
    bandwidth_mbps: Gauge<f64>,
    packets_per_second: Gauge<f64>,
    flows_active: Gauge<u64>,
    nat_port_utilization: Gauge<f64>,
    closures: Counter<u64>,
    bytes_transferred: Counter<u64>,
}

static METRICS: std::sync::OnceLock<IngressMetrics> = std::sync::OnceLock::new();

/// Initialize ingress (ToServer) metrics instruments
pub fn init(meter: &Meter) -> Result<()> {
    let metrics = IngressMetrics {
        bandwidth_mbps: meter
            .f64_gauge("xlb.ingress.mbps")
            .with_description("Bandwidth in Mbps from clients to backends")
            .build(),

        packets_per_second: meter
            .f64_gauge("xlb.ingress.pps")
            .with_description("Packets per second from clients to backends")
            .build(),

        flows_active: meter
            .u64_gauge("xlb.ingress.flows.active")
            .with_description("Active ingress flows per backend")
            .build(),

        nat_port_utilization: meter
            .f64_gauge("xlb.backend.nat_port.utilization")
            .with_description(
                "Worst-case NAT ephemeral port occupancy on this backend as a percentage of range",
            )
            .with_unit("%")
            .build(),

        closures: meter
            .u64_counter("xlb.ingress.flows.closed")
            .with_description("Connection closures initiated from client side")
            .build(),

        bytes_transferred: meter
            .u64_counter("xlb.ingress.bytes")
            .with_description("Total bytes transferred from clients to backends")
            .with_unit("By")
            .build(),
    };

    METRICS
        .set(metrics)
        .map_err(|_| anyhow::anyhow!("Ingress metrics already initialized"))?;

    Ok(())
}

/// Record ingress metrics per backend
pub fn log_ingress(stats: &LbFlowStats) {
    let Some(m) = METRICS.get() else { return };

    for (backend_ip, backend_stats) in &stats.backends {
        let backend_str = format_ip(*backend_ip);

        m.bandwidth_mbps.record(
            backend_stats.to_server.bandwidth_mbps,
            &[KeyValue::new("backend", backend_str.clone())],
        );

        m.packets_per_second.record(
            backend_stats.to_server.packets_per_second,
            &[KeyValue::new("backend", backend_str.clone())],
        );

        m.flows_active.record(
            backend_stats.to_server.active_conns as u64,
            &[KeyValue::new("backend", backend_str.clone())],
        );

        if stats.flow_map_complete {
            let port_pct = (f64::from(backend_stats.max_nat_port_conns)
                / f64::from(consts::EPHEMERAL_PORT_COUNT)
                * 100.0)
                .clamp(0.0, 100.0);
            m.nat_port_utilization
                .record(port_pct, &[KeyValue::new("backend", backend_str.clone())]);
        }

        m.closures.add(
            backend_stats.to_server.closed_fin_by_client as u64,
            &[
                KeyValue::new("backend", backend_str.clone()),
                KeyValue::new("type", "fin"),
            ],
        );

        m.closures.add(
            backend_stats.to_server.closed_rsts_by_client as u64,
            &[
                KeyValue::new("backend", backend_str.clone()),
                KeyValue::new("type", "rst"),
            ],
        );

        m.bytes_transferred.add(
            backend_stats.to_server.bytes_transferred,
            &[KeyValue::new("backend", backend_str)],
        );
    }
}
