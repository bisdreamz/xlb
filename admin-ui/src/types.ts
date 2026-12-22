export type BackendState = 'available' | 'draining'
export type BackendSortKey =
  | 'name'
  | 'state'
  | 'timeInPoolSeconds'
  | 'timeHealthySeconds'
  | 'activeConnections'
  | 'newConnectionsPerSecond'
  | 'ingressMbps'
  | 'egressMbps'
  | 'orphanedPerSecond'

export interface Backend {
  id: string
  name: string
  ip: string
  state: BackendState
  timeInPoolSeconds: number | null
  timeHealthySeconds?: number | null
  readinessFailures?: number | null
  natPortPercent?: number | null
  activeConnections: number
  activeClients: number
  newConnectionsPerSecond: number
  closedConnectionsPerSecond: number
  orphanedPerSecond: number
  ingressMbps: number
  egressMbps: number
  packetsPerSecond: number
  openedTotal: number
  closedTotal: number
  ingressBytesTotal: number
  egressBytesTotal: number
  ingressHistory: number[]
  egressHistory: number[]
  openedHistory: number[]
  closedHistory: number[]
  hasCloseBreakdown?: boolean
  clientFinPerSecond?: number
  clientRstPerSecond?: number
  backendFinPerSecond?: number
  backendRstPerSecond?: number
  clientFinHistory?: number[]
  clientRstHistory?: number[]
  backendFinHistory?: number[]
  backendRstHistory?: number[]
  orphanedHistory?: number[]
  handshakeP50Ms?: number | null
  handshakeP95Ms?: number | null
  handshakeP99Ms?: number | null
  handshakeSamplesPerSecond?: number
  handshakeSamplesTotal?: number
  handshakeP50History?: Array<number | null>
  handshakeP95History?: Array<number | null>
  handshakeP99History?: Array<number | null>
}

export interface ChartSeries {
  name: string
  color: string
  values: ReadonlyArray<number | null>
  fill?: boolean
}
