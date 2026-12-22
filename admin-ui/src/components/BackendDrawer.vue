<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import type { Backend } from '../types'
import CloseBreakdown from './CloseBreakdown.vue'
import ComingSoon from './ComingSoon.vue'
import HelpTip from './HelpTip.vue'
import UPlotChart from './UPlotChart.vue'

type HistoryView = 'connections' | 'closures' | 'latency' | 'traffic'

const props = defineProps<{
  backend: Backend | null
  sampleDescription: string
}>()

const emit = defineEmits<{
  close: []
}>()

const integer = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 })
const bytes = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 2 })
const duration = (seconds: number | null) => {
  if (seconds === null) return 'Unavailable'
  const days = Math.floor(seconds / 86_400)
  const hours = Math.floor((seconds % 86_400) / 3_600)
  const minutes = Math.floor((seconds % 3_600) / 60)
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${minutes}m`
  if (minutes > 0) return `${minutes}m`
  return `${seconds}s`
}
const historyView = ref<HistoryView>('connections')
const historyViews: HistoryView[] = ['connections', 'closures', 'latency', 'traffic']
const historyViewLabels: Record<HistoryView, string> = {
  connections: 'Activity',
  closures: 'Close breakdown',
  latency: 'Latency',
  traffic: 'Traffic',
}
const formatMs = (v: number | null | undefined) => {
  if (v === null || v === undefined) return '—'
  if (v < 0.01) return '< 0.01 ms'
  return `${v.toFixed(2)} ms`
}
const hasCloseData = computed(() => Boolean(props.backend?.hasCloseBreakdown))
const hasLatencyData = computed(() => (props.backend?.handshakeSamplesTotal ?? 0) > 0)
const unavailableView = (view: HistoryView) =>
  (view === 'closures' && !hasCloseData.value) || (view === 'latency' && !hasLatencyData.value)
const drawer = ref<HTMLElement | null>(null)
const closeButton = ref<HTMLButtonElement | null>(null)
let returnFocus: HTMLElement | null = null

const close = () => emit('close')
const handleKeydown = (event: KeyboardEvent) => {
  if (event.key === 'Escape') {
    event.preventDefault()
    close()
    return
  }
  if (event.key !== 'Tab' || !drawer.value) return

  const focusable = [
    ...drawer.value.querySelectorAll<HTMLElement>(
      'button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  ]
  if (!focusable.length) {
    event.preventDefault()
    drawer.value.focus()
    return
  }

  const first = focusable[0]
  const last = focusable.at(-1)!
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first.focus()
  }
}

watch(
  () => props.backend,
  async (backend, previous) => {
    if (backend && !previous) {
      returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
      await nextTick()
      const focusTarget = closeButton.value ?? drawer.value
      focusTarget?.focus()
    } else if (!backend && previous) {
      await nextTick()
      returnFocus?.focus()
      returnFocus = null
    }
  },
  { immediate: true },
)

const chartSeries = computed(() => {
  if (!props.backend) return []

  if (historyView.value === 'traffic') {
    return [
      { name: 'Ingress', color: '#ef4b23', values: props.backend.ingressHistory, fill: true },
      { name: 'Egress', color: '#167452', values: props.backend.egressHistory },
    ]
  }

  if (historyView.value === 'latency') {
    return [
      { name: 'p50', color: '#167452', values: props.backend.handshakeP50History ?? [] },
      { name: 'p95', color: '#ef4b23', values: props.backend.handshakeP95History ?? [] },
      { name: 'p99', color: '#7b3422', values: props.backend.handshakeP99History ?? [] },
    ]
  }

  return [
    { name: 'Opened', color: '#ef4b23', values: props.backend.openedHistory },
    { name: 'Closed', color: '#167452', values: props.backend.closedHistory },
  ]
})

const chartTitle = computed(
  () =>
    ({
      connections: 'Connection lifecycle',
      closures: 'Close breakdown',
      latency: 'TCP handshake latency',
      traffic: 'Traffic rate',
    })[historyView.value],
)

const chartUnit = computed(
  () =>
    ({
      connections: ' /s',
      closures: ' /s',
      latency: ' ms',
      traffic: ' Mbps',
    })[historyView.value],
)
</script>

<template>
  <Teleport to="body">
    <Transition name="drawer">
      <div v-if="backend" class="drawer-layer" @click.self="close">
        <aside
          ref="drawer"
          class="backend-drawer"
          role="dialog"
          aria-modal="true"
          aria-labelledby="backend-drawer-title"
          tabindex="-1"
          @keydown="handleKeydown"
        >
          <header class="backend-drawer__head">
            <div>
              <span class="eyebrow-label">Backend drill-down</span>
              <h2 id="backend-drawer-title">{{ backend.name }}</h2>
              <p>{{ backend.ip }}</p>
            </div>
            <button
              ref="closeButton"
              class="icon-button"
              type="button"
              aria-label="Close backend details"
              @click="close"
            >
              ×
            </button>
          </header>

          <div class="backend-drawer__state">
            <span class="state-label" :class="`state-label--${backend.state}`">{{ backend.state }}</span>
            <span>{{ sampleDescription }}</span>
          </div>

          <section class="drawer-section">
            <div class="drawer-section__title">
              <span>Current load</span>
              <small>1s sample rate</small>
            </div>
            <div class="drawer-metrics">
              <div>
                <span>Active connections</span
                ><strong>{{ integer.format(backend.activeConnections) }}</strong>
              </div>
              <div>
                <span>Active clients</span><strong>{{ integer.format(backend.activeClients) }}</strong>
              </div>
              <div>
                <span>New / sec</span><strong>{{ integer.format(backend.newConnectionsPerSecond) }}</strong>
              </div>
              <div>
                <span>Closed / sec</span
                ><strong>{{ integer.format(backend.closedConnectionsPerSecond) }}</strong>
              </div>
              <div>
                <span>Ingress</span
                ><strong>{{ integer.format(backend.ingressMbps) }} <small>Mbps</small></strong>
              </div>
              <div>
                <span>Egress</span
                ><strong>{{ integer.format(backend.egressMbps) }} <small>Mbps</small></strong>
              </div>
              <div>
                <span>Packet rate</span
                ><strong>{{ integer.format(backend.packetsPerSecond) }} <small>/ sec</small></strong>
              </div>
              <div>
                <span>Idle-timeout removals</span
                ><strong>{{ backend.orphanedPerSecond.toFixed(1) }} <small>/ sec</small></strong>
              </div>
            </div>
          </section>

          <section class="drawer-section drawer-chart-section backend-history">
            <div class="drawer-history-tabs" aria-label="Backend history metric">
              <button
                v-for="view in historyViews"
                :key="view"
                type="button"
                :class="{ active: historyView === view }"
                :disabled="unavailableView(view)"
                :title="
                  unavailableView(view) ? `${historyViewLabels[view]} waiting for data` : undefined
                "
                @click="historyView = view"
              >
                <span>{{ historyViewLabels[view] }}</span>
              </button>
            </div>
            <div class="drawer-section__title">
              <span>{{ chartTitle }}</span>
              <small>In-browser history</small>
            </div>
            <CloseBreakdown
              v-if="historyView === 'closures' && hasCloseData"
              stacked
              :client-normal-history="backend.clientFinHistory ?? []"
              :client-reset-history="backend.clientRstHistory ?? []"
              :backend-normal-history="backend.backendFinHistory ?? []"
              :backend-reset-history="backend.backendRstHistory ?? []"
              :idle-timeout-history="backend.orphanedHistory ?? []"
              :client-normal-current="backend.clientFinPerSecond ?? 0"
              :client-reset-current="backend.clientRstPerSecond ?? 0"
              :backend-normal-current="backend.backendFinPerSecond ?? 0"
              :backend-reset-current="backend.backendRstPerSecond ?? 0"
              :idle-timeout-current="backend.orphanedPerSecond"
              range-label="15 minutes"
            />
            <template v-else-if="!unavailableView(historyView)">
              <div class="drawer-chart-legend">
                <span v-for="item in chartSeries" :key="item.name"
                  ><i :style="{ background: item.color }"></i>{{ item.name }}</span
                >
                <small>Up to 15 minutes</small>
              </div>
              <UPlotChart
                :series="chartSeries"
                :unit="chartUnit"
                range-label="15 minutes"
                compact
              />
            </template>
            <ComingSoon
              v-else
              :title="`Waiting for ${chartTitle.toLowerCase()} samples`"
              description="Values will populate automatically as connections complete for this backend."
              compact
            />
            <p v-if="historyView === 'connections'" class="metric-boundary-note">
              Opened and closed connections share the same per-second scale. The current idle-timeout removal
              rate stays separate above because its volume can be much lower.
            </p>
          </section>

          <section class="drawer-section">
            <div class="drawer-section__title">
              <span>Passive TCP handshake</span>
              <small v-if="hasLatencyData">
                {{ integer.format(backend.handshakeSamplesPerSecond ?? 0) }}/s sampled
              </small>
              <small v-else>Waiting for samples</small>
            </div>
            <dl v-if="hasLatencyData" class="detail-list">
              <div><dt>p50</dt><dd>{{ formatMs(backend.handshakeP50Ms) }}</dd></div>
              <div><dt>p95</dt><dd>{{ formatMs(backend.handshakeP95Ms) }}</dd></div>
              <div><dt>p99</dt><dd>{{ formatMs(backend.handshakeP99Ms) }}</dd></div>
              <div>
                <dt>Total samples</dt>
                <dd>{{ integer.format(backend.handshakeSamplesTotal ?? 0) }}</dd>
              </div>
            </dl>
            <ComingSoon
              v-else
              title="Waiting for backend handshake samples"
              description="SYN to SYN-ACK latency will populate automatically as new connections complete on this backend."
              compact
            />
          </section>

          <section class="drawer-section">
            <div class="drawer-section__title">
              <span>Lifetime counters</span><small>Process lifetime</small>
            </div>
            <dl class="detail-list">
              <div>
                <dt>
                  Time in pool
                  <HelpTip
                    explanation="Time since this XLB instance discovered the backend. May include periods when it was not accepting new connections."
                  />
                </dt>
                <dd>{{ duration(backend.timeInPoolSeconds) }}</dd>
              </div>
              <div>
                <dt>
                  Time healthy
                  <HelpTip
                    explanation="Continuous time this backend has been accepting new connections. Resets to 0 on every readiness failure."
                  />
                </dt>
                <dd>{{ duration(backend.timeHealthySeconds ?? null) }}</dd>
              </div>
              <div>
                <dt>Readiness drops</dt>
                <dd>
                  {{
                    backend.readinessFailures === null || backend.readinessFailures === undefined
                      ? '—'
                      : integer.format(backend.readinessFailures)
                  }}
                </dd>
              </div>
              <div>
                <dt>NAT port usage</dt>
                <dd>
                  {{
                    backend.natPortPercent === null || backend.natPortPercent === undefined
                      ? '—'
                      : `${backend.natPortPercent.toFixed(1)}%`
                  }}
                </dd>
              </div>
              <div>
                <dt>Opened connections</dt>
                <dd>{{ integer.format(backend.openedTotal) }}</dd>
              </div>
              <div>
                <dt>Closed connections</dt>
                <dd>{{ integer.format(backend.closedTotal) }}</dd>
              </div>
              <div>
                <dt>Ingress bytes</dt>
                <dd>{{ bytes.format(backend.ingressBytesTotal) }}B</dd>
              </div>
              <div>
                <dt>Egress bytes</dt>
                <dd>{{ bytes.format(backend.egressBytesTotal) }}B</dd>
              </div>
            </dl>
          </section>

          <footer class="backend-drawer__footer">
            <span>Durable history</span>
            <strong>Use your OpenTelemetry backend for fleet-wide retention.</strong>
          </footer>
        </aside>
      </div>
    </Transition>
  </Teleport>
</template>
