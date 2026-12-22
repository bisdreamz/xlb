mod cpu;
mod network;

use cpu::CpuSampler;
use network::NetworkSampler;
use xlb_common::consts;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ResourceUtilization {
    pub cpu_percent: Option<f64>,
    pub host_cpu_percent: Option<f64>,
    pub process_cpu_percent: Option<f64>,
    pub network_percent: Option<f64>,
    pub flow_map_percent: Option<f64>,
    pub nat_port_percent: Option<f64>,
    pub overall_percent: Option<f64>,
}

impl ResourceUtilization {
    fn from_components(
        host_cpu_percent: Option<f64>,
        process_cpu_percent: Option<f64>,
        network_percent: Option<f64>,
        flow_entries: u64,
        max_active_flows: u32,
        max_nat_port_conns: u32,
        flow_map_complete: bool,
    ) -> Self {
        let cpu_percent = host_cpu_percent
            .zip(process_cpu_percent)
            .map(|(host, process)| host.max(process));
        let flow_map_percent = (flow_map_complete && max_active_flows > 0)
            .then(|| percent(flow_entries as f64, f64::from(max_active_flows)));
        let nat_port_percent = flow_map_complete
            .then(|| percent(f64::from(max_nat_port_conns), f64::from(consts::EPHEMERAL_PORT_COUNT)));
        let overall_percent = cpu_percent
            .zip(network_percent)
            .zip(flow_map_percent)
            .zip(nat_port_percent)
            .map(|(((cpu, network), flow_map), nat_port)| {
                cpu.max(network).max(flow_map).max(nat_port)
            });

        Self {
            cpu_percent,
            host_cpu_percent,
            process_cpu_percent,
            network_percent,
            flow_map_percent,
            nat_port_percent,
            overall_percent,
        }
    }
}

/// Samples the resources that bound one XLB instance.
///
/// Host CPU includes kernel and softirq work performed by XDP. Network
/// utilization is the busiest RX/TX direction across every interface where
/// XLB successfully attached. Flow-map utilization uses the configured
/// `FLOW_MAP` directional-entry capacity.
pub struct ResourceSampler {
    cpu: CpuSampler,
    network: NetworkSampler,
    max_active_flows: u32,
}

impl ResourceSampler {
    #[must_use]
    pub fn new(
        attached_interfaces: Vec<String>,
        network_capacity_mbps: Option<u64>,
        max_active_flows: u32,
    ) -> Self {
        Self {
            cpu: CpuSampler::new(),
            network: NetworkSampler::new(attached_interfaces, network_capacity_mbps),
            max_active_flows,
        }
    }

    pub fn sample(
        &mut self,
        flow_entries: u64,
        max_nat_port_conns: u32,
        flow_map_complete: bool,
    ) -> ResourceUtilization {
        let cpu = self.cpu.sample();
        let network_percent = self.network.sample();

        ResourceUtilization::from_components(
            cpu.host_percent,
            cpu.process_percent,
            network_percent,
            flow_entries,
            self.max_active_flows,
            max_nat_port_conns,
            flow_map_complete,
        )
    }
}

fn percent(value: f64, capacity: f64) -> f64 {
    if capacity <= 0.0 {
        return 0.0;
    }

    (value / capacity * 100.0).clamp(0.0, 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overall_resource_utilization_is_the_largest_component() {
        let utilization = ResourceUtilization::from_components(
            Some(45.0),
            Some(60.0),
            Some(72.0),
            u64::from(consts::MAX_ACTIVE_FLOWS) / 2,
            consts::MAX_ACTIVE_FLOWS,
            10_000,
            true,
        );

        assert_eq!(utilization.cpu_percent, Some(60.0));
        assert_eq!(utilization.flow_map_percent, Some(50.0));
        assert_eq!(utilization.nat_port_percent, Some(20.0));
        assert_eq!(utilization.overall_percent, Some(72.0));
    }

    #[test]
    fn overall_resource_utilization_requires_all_sampled_components() {
        let utilization = ResourceUtilization::from_components(
            Some(45.0),
            Some(55.0),
            None,
            u64::from(consts::MAX_ACTIVE_FLOWS),
            consts::MAX_ACTIVE_FLOWS,
            0,
            true,
        );

        assert_eq!(utilization.flow_map_percent, Some(100.0));
        assert_eq!(utilization.overall_percent, None);
    }

    #[test]
    fn incomplete_flow_snapshot_suppresses_flow_and_overall_utilization() {
        let utilization = ResourceUtilization::from_components(
            Some(45.0),
            Some(55.0),
            Some(65.0),
            10,
            consts::MAX_ACTIVE_FLOWS,
            25_000,
            false,
        );

        assert_eq!(utilization.flow_map_percent, None);
        assert_eq!(utilization.nat_port_percent, None);
        assert_eq!(utilization.overall_percent, None);
    }

    #[test]
    fn custom_max_active_flows_and_nat_port_utilization_control_overall() {
        let utilization = ResourceUtilization::from_components(
            Some(10.0),
            Some(10.0),
            Some(10.0),
            1_000_000,
            4_000_000,
            40_000,
            true,
        );
        assert_eq!(utilization.flow_map_percent, Some(25.0));
        assert_eq!(utilization.nat_port_percent, Some(80.0));
        assert_eq!(utilization.overall_percent, Some(80.0));

        let zero_cap = ResourceUtilization::from_components(
            Some(10.0),
            Some(10.0),
            Some(10.0),
            100,
            0,
            0,
            true,
        );
        assert_eq!(zero_cap.flow_map_percent, None);
        assert_eq!(zero_cap.overall_percent, None);
    }

    #[test]
    fn percentages_are_bounded() {
        assert_eq!(percent(150.0, 100.0), 100.0);
        assert_eq!(percent(0.0, 100.0), 0.0);
        assert_eq!(percent(100.0, 0.0), 0.0);
    }
}
