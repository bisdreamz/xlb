<script setup lang="ts">
import { computed, ref } from 'vue'
import CloseBreakdown from '../components/CloseBreakdown.vue'
import ComingSoon from '../components/ComingSoon.vue'
import HelpTip from '../components/HelpTip.vue'
import MetricCard from '../components/MetricCard.vue'
import UPlotChart from '../components/UPlotChart.vue'
import { useStatusStore } from '../stores/status'

const status = useStatusStore()
const range = ref<'5m' | '15m' | '30m'>('15m')
const lifecycleView = ref<'volume' | 'close'>('volume')
const integer = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 })

const rangePoints = computed(() => ({ '5m': 300, '15m': 900, '30m': 1_800 })[range.value])
const rangeLabel = computed(
  () => ({ '5m': '5 minutes', '15m': '15 minutes', '30m': '30 minutes' })[range.value],
)
const tail = <T,>(values: ReadonlyArray<T>): T[] => values.slice(-rangePoints.value)

const connectionSeries = computed(() => [
  { name: 'Opened', color: '#ef4b23', values: tail(status.history.openedKps) },
  { name: 'Closed', color: '#167452', values: tail(status.history.closedKps) },
])

const hasCloseBreakdown = computed(
  () => status.snapshot.value.connections.closed_fin_by_client_per_second !== undefined,
)

const handshakeLatency = computed(() => status.snapshot.value.handshake_latency)
const hasHandshakeData = computed(() => (handshakeLatency.value?.samples_total ?? 0) > 0)
const formatMs = (v: number | null | undefined) => {
  if (v === null || v === undefined) return '—'
  if (v < 0.01) return '< 0.01 ms'
  return `${v.toFixed(2)} ms`
}
const handshakeSeries = computed(() => [
  { name: 'p50', color: '#167452', values: tail(status.history.handshakeP50Ms) },
  { name: 'p95', color: '#ef4b23', values: tail(status.history.handshakeP95Ms) },
  { name: 'p99', color: '#7b3422', values: tail(status.history.handshakeP99Ms) },
])
</script>

<template>
  <section class="route-hero page-shell">
    <div>
      <p class="eyebrow-label"><i></i> Connections</p>
      <h1>How traffic sessions behave.</h1>
      <p>Separate connection volume from close behavior, idle removals, and backend response latency.</p>
    </div>
    <div class="route-hero__facts">
      <div>
        <span>Active</span><strong>{{ integer.format(status.snapshot.value.connections.active) }}</strong>
      </div>
      <div>
        <span>Idle removals</span
        ><strong>{{ status.snapshot.value.connections.orphaned_per_second.toFixed(1) }}/s</strong>
      </div>
    </div>
  </section>

  <section class="connection-summary-grid page-shell">
    <MetricCard
      index="01"
      label="Active connections"
      :value="integer.format(status.snapshot.value.connections.active)"
      :detail="`${integer.format(status.snapshot.value.connections.active_clients)} active clients`"
      :history="status.history.activeConnections"
    />
    <MetricCard
      index="02"
      label="Opened"
      :value="`${integer.format(status.snapshot.value.connections.opened_per_second)}/s`"
      :detail="`${integer.format(status.snapshot.value.connections.opened_total)} process total`"
      :history="status.history.openedKps"
    />
    <MetricCard
      index="03"
      label="Closed"
      :value="`${integer.format(status.snapshot.value.connections.closed_per_second)}/s`"
      :detail="`${integer.format(status.snapshot.value.connections.closed_total)} process total`"
      :history="status.history.closedKps"
    />
    <MetricCard
      index="04"
      label="Idle-timeout removal"
      :value="`${status.snapshot.value.connections.orphaned_per_second.toFixed(1)}/s`"
      :detail="`${integer.format(status.snapshot.value.connections.orphaned_total)} process total`"
      tone="orange"
      :history="status.history.orphanedRate"
    />
  </section>

  <section class="page-shell connection-route-panel">
    <article class="panel connection-panel">
      <header class="panel-head">
        <div>
          <span class="section-index">01 / Connection behavior</span>
          <h2>Connection lifecycle</h2>
          <p>Opened and closed volume share one scale. Close details separate the actor and reason.</p>
        </div>
        <div class="range-control" aria-label="Chart time range">
          <button
            v-for="option in ['5m', '15m', '30m'] as const"
            :key="option"
            type="button"
            :class="{ active: range === option }"
            @click="range = option"
          >
            {{ option }}
          </button>
        </div>
      </header>
      <div class="connection-view-tabs" aria-label="Connection graph">
        <button
          type="button"
          :class="{ active: lifecycleView === 'volume' }"
          @click="lifecycleView = 'volume'"
        >
          Opened and closed
        </button>
        <button
          type="button"
          :disabled="!hasCloseBreakdown"
          :title="hasCloseBreakdown ? undefined : 'Close breakdown unavailable from this status payload'"
          :class="{ active: lifecycleView === 'close' && hasCloseBreakdown }"
          @click="hasCloseBreakdown && (lifecycleView = 'close')"
        >
          Close breakdown <span v-if="!hasCloseBreakdown">Unavailable</span>
        </button>
      </div>
      <UPlotChart
        v-if="lifecycleView === 'volume' || !hasCloseBreakdown"
        :series="connectionSeries"
        unit="k/s"
        :range-label="rangeLabel"
      />
      <CloseBreakdown
        v-else
        :client-normal-history="tail(status.history.clientFinRate)"
        :client-reset-history="tail(status.history.clientRstRate)"
        :backend-normal-history="tail(status.history.backendFinRate)"
        :backend-reset-history="tail(status.history.backendRstRate)"
        :idle-timeout-history="tail(status.history.orphanedRate)"
        :client-normal-current="status.snapshot.value.connections.closed_fin_by_client_per_second ?? 0"
        :client-reset-current="status.snapshot.value.connections.closed_rst_by_client_per_second ?? 0"
        :backend-normal-current="status.snapshot.value.connections.closed_fin_by_server_per_second ?? 0"
        :backend-reset-current="status.snapshot.value.connections.closed_rst_by_server_per_second ?? 0"
        :idle-timeout-current="status.snapshot.value.connections.orphaned_per_second"
        :range-label="rangeLabel"
      />
    </article>
  </section>

  <section class="page-shell connection-latency-layout">
    <article class="panel latency-panel">
      <header class="panel-head">
        <div>
          <span class="section-index">02 / Passive backend latency</span>
          <h2>Backend connection response</h2>
          <p>Time from a client SYN reaching XLB until the selected backend returns SYN-ACK.</p>
        </div>
        <span v-if="hasHandshakeData" class="planned-badge">
          {{ integer.format(handshakeLatency?.samples_per_second ?? 0) }}/s sampled
        </span>
      </header>
      <template v-if="hasHandshakeData">
        <dl class="detail-list" style="margin-bottom: 1rem">
          <div><dt>p50</dt><dd>{{ formatMs(handshakeLatency?.p50_ms) }}</dd></div>
          <div><dt>p95</dt><dd>{{ formatMs(handshakeLatency?.p95_ms) }}</dd></div>
          <div><dt>p99</dt><dd>{{ formatMs(handshakeLatency?.p99_ms) }}</dd></div>
          <div><dt>Total samples</dt><dd>{{ integer.format(handshakeLatency?.samples_total ?? 0) }}</dd></div>
        </dl>
        <UPlotChart :series="handshakeSeries" unit=" ms" :range-label="rangeLabel" />
      </template>
      <ComingSoon
        v-else
        title="Waiting for backend handshake samples"
        description="Passive TCP handshake latency (SYN to SYN-ACK) will populate automatically as new connections complete."
      />
    </article>

    <aside class="connection-meaning panel">
      <span class="section-index">Reading the signals</span>
      <h2>What deserves attention?</h2>
      <dl>
        <div>
          <dt>
            Unexpected reset
            <HelpTip
              explanation="A client or backend terminated a connection immediately instead of using the normal close sequence."
            />
          </dt>
          <dd>Investigate when its share rises above the application's normal baseline.</dd>
        </div>
        <div>
          <dt>No close received</dt>
          <dd>
            Usually the strongest signal. It can also mean XLB's idle timeout is shorter than the
            application's connection lifetime.
          </dd>
        </div>
        <div>
          <dt>Backend response</dt>
          <dd>Passive SYN to SYN-ACK latency highlights reachable but overloaded backends.</dd>
        </div>
      </dl>
    </aside>
  </section>
</template>
