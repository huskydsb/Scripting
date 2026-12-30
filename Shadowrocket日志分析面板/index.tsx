/**
 * Shadowrocket 日志分析面板 (Shadowrocket Log Analyzer)
 * 读取并分析 Shadowrocket 实时日志：概览、活动流、分流统计、节点测速、域名发现与本地日志离线分析。
 * 日志服务默认地址 http://127.0.0.1:1082/api/log，可在设置页修改。
 * 更新：2026-12-30 18:42
 */
import {
  VStack,
  HStack,
  ZStack,
  Text,
  Image,
  RoundedRectangle,
  Capsule,
  Button,
  ScrollView,
  LazyVStack,
  Spacer,
  GeometryReader,
  TabView,
  Tab,
  TextField,
  Toggle,
  Navigation,
  Script,
  useState,
  useEffect,
  useMemo,
  useObservable,
  AbortController
} from "scripting"
import type { Color, MeshGradient } from "scripting"
import { fetch } from "scripting"

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms))
}

declare const TextDecoder: { new (label?: string): { decode(input?: any): string } }

function decodeChunk(value: any): string {
  if (value === null || value === undefined) return ""
  if (typeof value === "string") return value
  
  
  try {
    const nativeText = value.toRawString?.()
    if (nativeText !== null && nativeText !== undefined) return nativeText
  } catch { }
  try {
    if (typeof TextDecoder !== "undefined") return new TextDecoder("utf-8").decode(value)
  } catch { }
  return String(value)
}



const DEFAULT_SETTINGS: Settings = {
  host: "127.0.0.1",
  port: "1082",
  path: "/api/log",
  redact: true,
  refreshSeconds: 1,
  logLimit: 10000,
  autoStart: false
}
const CONFIG_KEY = "shadowrocket.panel.settings.v1"


const SNAPSHOT_KEY = "shadowrocket.panel.snapshot.v1"


let LOG_LIMIT = 10000
let detailSheetOpen = false
let detailSheetClosedAt = 0
let lastPublishedVersion = -1
let dataVersion = 0
const HOST_LIMIT = 50








function ambientTop(accent: Color): Color {
  const tint: Record<string, Color> = { "#0B6B80": "#6FA8BC", "#5B45C8": "#8B93D8", "#157A45": "#B7A6E8", "#9E4F00": "#F2C4D8" }
  return tint[String(accent)] || "#7FA8D8"
}
function ambientOf(accent: Color): MeshGradient {
  // 每页背景往自己的 accent 偏一点，切页有感知；基底仍是定版的蓝灰暖尾
  const tint: Record<string, [Color, Color]> = {
    "#0B6B80": ["#6FA8BC", "#7FB4C4"],
    "#5B45C8": ["#8B93D8", "#9AA0DC"],
    "#157A45": ["#B7A6E8", "#C9BDF0"],
    "#9E4F00": ["#F2C4D8", "#F7DCE8"]
  }
  const t: [Color, Color] = tint[String(accent)] || ["#7FA8D8", "#86A9D4"]
  const colors: Color[] = [
    t[0], "#8FB2DC", "#A8BDD6",
    t[1], "#B4C4D8", "#D8CDB8",
    "#93AECB", "#D5CCB8", "#E4D6BC"
  ]
  return {
    width: 3,
    height: 3,
    points: [
      [0, 0], [0.5, 0], [1, 0],
      [0, 0.5], [0.55, 0.45], [1, 0.55],
      [0, 1], [0.5, 1], [1, 1]
    ],
    colors,
    smoothsColors: true
  }
}

const LINE: Color = "#C3CCDA"
const WHITE: Color = "#101828"   
const MUTED: Color = "#3E4959"   
const BLUE: Color = "#0B72C4"
const CYAN: Color = "#0B6B80"
const GREEN: Color = "#157A45"
const ORANGE: Color = "#9E4F00"
const RED: Color = "#C02A3C"
const PURPLE: Color = "#5B45C8"
const PINK: Color = "#A32BB0"


const ON_COLOR_MUTED: Color = "#3E4959"



const R_CARD = 28
const R_TILE = 16
const R_FIELD = 12
const PAD_CARD = 16


type Settings = {
  host: string
  port: string
  path: string
  redact: boolean
  refreshSeconds: number
  logLimit: number
  autoStart: boolean
}

type Snapshot = {
  build: string
  systemVersion: string
  startMode: string
  memoryUsed: string
  memoryFree: string
  memoryLimit: string
  networkPath: string
  networkQuality: string
  interfaceType: string
  interfaceName: string
  interfaceIndex: string
  dnsIPv4: string
  ssid: string
  primaryIP: string
  ipv4: string
  ipv6: string
  defaultGroup: string
  defaultServer: string
  routeType: string
  globalRouting: string
  serverCount: number
  serverReadMs: string
  routePrepareMs: string
  mitmHosts: string[]
  cronTaskList: string[]
  ruleSetList: [string, string][]
  proxies: number
  groups: number
  tcpStarted: number
  tcpRemoved: number
  tcpActive: number
  tcpConnects: number
  tcpMatchAvgMs: number
  tcpMatchSamples: number
  tcpConnectAvgMs: number
  tcpConnectSamples: number
  udpCreated: number
  udpClosed: number
  udpTimeouts: number
  udpActive: number
  udpPackets: number
  utunQueries: number
  udpTx: number
  udpRx: number
  dnsStarted: number
  dnsFinished: number
  dnsSuccess: number
  dnsLatencyAvgMs: number
  dnsLatencySamples: number
  dnsLatencyMaxMs: number
  direct: number
  proxied: number
  tailscale: number
  tailscaleRounds: number
  tailscaleStatus: string
  cronTasks: number
  ruleSets: number
  ruleSetOK: number
  ruleSetFail: number
  mitmExact: number
  mitmWildcard: number
  errorEvents: number
  rejected: number
  quicRejected: number
  udpProxied: number
  udpDirect: number
  ruleSummary: string
  dnsUpstreams: string[]
  tcpLifetimeAvgMs: number
  tcpLifetimeSamples: number
  mitmHandshakeOK: number
  mitmHandshakeFail: number
  mitmHitHosts: string[]
  derpPreferred: string
  derpBestMs: string
  fastopenHit: number
  fastopenTotal: number
  lookupCount: number
  loopbackCount: number
  scriptRuns: number
  certCacheHits: number
  proxyHits: [string, number, string][]
  directHits: [string, number, string][]
  rejectHits: [string, number, string][]
  activeTcpHosts: string[]
  fieldLogs: Record<string, string>
  dnsSamplesList: [string, number][]
  tcpCostList: [string, number][]
  udpSessionList: [string, string][]
  lookupHosts: [string, number][]
}



type RuntimeClock = { first: number | null; last: number | null; day: number }
type HostRank = { host: string; value: number; byTraffic: boolean }

type DomainRank = { host: string; hits: number; utunHits: number; sources: string[] }

type NodeTest = { name: string; ms: number; ok: boolean; at: number }
type MutableData = {
  snapshot: Snapshot
  logs: string[]
  minuteCounts: number[]
  currentMinute: number | null
  mitmCollecting: boolean
  mitm: Set<string>
  rulesets: Map<string, string>
  cronTasks: Set<string>
  pendingCron: string
  seen: Set<string>
  tcpIds: Set<string>
  tcpClosedIds: Set<string>
  directIds: Set<string>
  proxyIds: Set<string>
  dnsIds: Set<string>
  hostCounts: Map<string, number>
  hostTraffic: Map<string, number>
  tcpHosts: Map<string, string>
  tcpStreamBytes: Map<string, [number, number]>
  tcpOpenIds: Set<string>
  dnsStartTimes: Map<string, number>
  dnsHosts: Map<string, string>
  lookupMap: Map<string, number>
  udpSocketBytes: Map<string, [number, number]>
  udpSockets: Set<string>
  domains: Map<string, { hits: number; utunHits: number; sources: Set<string> }>
  ruleContext: string
  pendingRule: { result: string; url: string }
  hitMaps: Record<string, Map<string, { count: number; rule: string }>>
  testStreams: Map<string, { name: string; startedAt: number | null }>
  nodeTests: Map<string, { name: string; ms: number; ok: boolean; at: number }>
  tcpMatchSum: number
  tcpLifetimeSum: number
  dnsUpstreamSet: Set<string>
  mitmHitSet: Set<string>
  tcpConnectSum: number
  dnsLatencySum: number
  clock: RuntimeClock
  trafficUpload: number[]
  trafficDownload: number[]
  lines: number
  chars: number
  chunks: number
}

const EMPTY_SNAPSHOT: Snapshot = {
  build: "—", systemVersion: "—", startMode: "—", memoryUsed: "—", memoryFree: "—", memoryLimit: "—",
  networkPath: "等待日志", networkQuality: "—", interfaceType: "—", interfaceName: "—", interfaceIndex: "—", dnsIPv4: "—", ssid: "—", primaryIP: "—", ipv4: "—", ipv6: "—",
  defaultGroup: "—", defaultServer: "—", routeType: "—", globalRouting: "—", serverCount: 0, serverReadMs: "—", routePrepareMs: "—", mitmHosts: [], cronTaskList: [], ruleSetList: [], proxies: 0, groups: 0,
  tcpStarted: 0, tcpRemoved: 0, tcpActive: 0, tcpConnects: 0, tcpMatchAvgMs: 0, tcpMatchSamples: 0, tcpConnectAvgMs: 0, tcpConnectSamples: 0, udpCreated: 0, udpClosed: 0,
  udpTimeouts: 0, udpActive: 0, udpPackets: 0, utunQueries: 0, udpTx: 0, udpRx: 0, dnsStarted: 0, dnsFinished: 0,
  dnsSuccess: 0, dnsLatencyAvgMs: 0, dnsLatencySamples: 0, dnsLatencyMaxMs: 0, direct: 0, proxied: 0, tailscale: 0, tailscaleRounds: 0, tailscaleStatus: "等待日志", cronTasks: 0,
  ruleSets: 0, ruleSetOK: 0, ruleSetFail: 0, mitmExact: 0, mitmWildcard: 0,
  errorEvents: 0, rejected: 0, quicRejected: 0, udpProxied: 0, udpDirect: 0,
  ruleSummary: "—", dnsUpstreams: [], tcpLifetimeAvgMs: 0, tcpLifetimeSamples: 0,
  mitmHandshakeOK: 0, mitmHandshakeFail: 0, mitmHitHosts: [], derpPreferred: "—", derpBestMs: "—",
  fastopenHit: 0, fastopenTotal: 0, lookupCount: 0, loopbackCount: 0, scriptRuns: 0, certCacheHits: 0,
  proxyHits: [], directHits: [], rejectHits: [], activeTcpHosts: [], fieldLogs: {}, dnsSamplesList: [], tcpCostList: [], udpSessionList: [], lookupHosts: []
}

function newData(): MutableData {
  return {
    snapshot: { ...EMPTY_SNAPSHOT }, logs: [], minuteCounts: Array(12).fill(0),
    currentMinute: null, mitmCollecting: false, mitm: new Set(),
    rulesets: new Map(), cronTasks: new Set(), pendingCron: "", seen: new Set(),
    tcpIds: new Set(), tcpClosedIds: new Set(), directIds: new Set(), proxyIds: new Set(), dnsIds: new Set(),
    hostCounts: new Map(), hostTraffic: new Map(), tcpHosts: new Map(), tcpStreamBytes: new Map(), tcpOpenIds: new Set(), dnsStartTimes: new Map(), dnsHosts: new Map(), lookupMap: new Map(), udpSocketBytes: new Map(),
    udpSockets: new Set(), domains: new Map(), ruleContext: "", pendingRule: { result: "", url: "" }, hitMaps: { PROXY: new Map(), DIRECT: new Map(), REJECT: new Map() }, testStreams: new Map(), nodeTests: new Map(), tcpMatchSum: 0, tcpConnectSum: 0, dnsLatencySum: 0, tcpLifetimeSum: 0, dnsUpstreamSet: new Set(), mitmHitSet: new Set(),
    clock: { first: null, last: null, day: 0 }, trafficUpload: Array(12).fill(0), trafficDownload: Array(12).fill(0),
    lines: 0, chars: 0, chunks: 0
  }
}

function readSettings(): Settings {
  const saved = Storage.get<any>(CONFIG_KEY)
  if (!saved) return { ...DEFAULT_SETTINGS }
  const next: Settings = { ...DEFAULT_SETTINGS, ...saved }
  if (saved.logLimit === undefined) next.redact = true
  return next
}


function buildRanks(data: MutableData): { hosts: HostRank[]; domains: DomainRank[]; nodes: NodeTest[] } {
  const trafficRanks: HostRank[] = [...data.hostTraffic.entries()]
    .map(([host, value]) => ({ host, value, byTraffic: true }))
    .sort((a, b) => b.value - a.value)
  
  const countedRanks: HostRank[] = [...data.hostCounts.entries()]
    .filter(([host]) => !data.hostTraffic.has(host))
    .map(([host, value]) => ({ host, value, byTraffic: false }))
    .sort((a, b) => b.value - a.value)
  const domains: DomainRank[] = [...data.domains.entries()]
    .map(([host, entry]) => ({ host, hits: entry.hits, utunHits: entry.utunHits, sources: [...entry.sources] }))
    .sort((a, b) => b.hits - a.hits || b.utunHits - a.utunHits)
    .slice(0, HOST_LIMIT)
  const nodes: NodeTest[] = [...data.nodeTests.values()].sort((a, b) => a.ms - b.ms)
  return {
    hosts: [...trafficRanks, ...countedRanks].slice(0, HOST_LIMIT),
    domains,
    nodes
  }
}

function persistSnapshot(s: Snapshot) {
  Storage.set(SNAPSHOT_KEY, {
    ts: Date.now(),
    build: s.build, systemVersion: s.systemVersion, startMode: s.startMode,
    memoryUsed: s.memoryUsed, memoryFree: s.memoryFree, memoryLimit: s.memoryLimit,
    networkPath: s.networkPath, networkQuality: s.networkQuality,
    interfaceType: s.interfaceType, interfaceName: s.interfaceName, interfaceIndex: s.interfaceIndex,
    dnsIPv4: s.dnsIPv4, ssid: s.ssid, primaryIP: s.primaryIP, ipv4: s.ipv4, ipv6: s.ipv6,
    defaultGroup: s.defaultGroup, defaultServer: s.defaultServer,
    routeType: s.routeType, globalRouting: s.globalRouting,
    serverCount: s.serverCount, proxies: s.proxies, groups: s.groups,
    serverReadMs: s.serverReadMs, routePrepareMs: s.routePrepareMs,
    fieldLogs: s.fieldLogs
  })
}

function restoreSnapshot(): Partial<Snapshot> {
  const saved = Storage.get<any>(SNAPSHOT_KEY)
  if (!saved || typeof saved.ts !== "number") return {}
  if (Date.now() - saved.ts > 24 * 3600 * 1000) return {}
  const restored = { ...saved }
  delete restored.ts
  return restored
}

function buildUrl(settings: Settings): string {
  const host = settings.host.trim().replace(/^\[|\]$/g, "")
  const address = host.includes(":") ? `[${host}]` : host
  const path = settings.path.trim().startsWith("/") ? settings.path.trim() : "/" + settings.path.trim()
  return `http://${address}:${settings.port.trim()}${path || "/api/log"}`
}

function normalizeLogLine(raw: string): string {
  
  return raw
    .replace(/^\uFEFF/, "")
    .replace(/^\s*(?:data:\s?)+/i, "")
    .trim()
}



const LOG_TIME_RE = /^\[(?:\d{4}-\d{2}-\d{2}[ T])?(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\]/

function parseTime(line: string): number | null {
  const m = normalizeLogLine(line).match(LOG_TIME_RE)
  if (!m) return null
  const h = Number(m[1]), min = Number(m[2]), sec = Number(m[3])
  if (h > 23 || min > 59 || sec > 59) return null
  return h * 3600000 + min * 60000 + sec * 1000 + Number(((m[4] || "0") + "000").slice(0, 3))
}

function formatDuration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000))
  const days = Math.floor(total / 86400)
  const h = Math.floor((total % 86400) / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  const clock = `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`
  return days ? `${days}天 ${clock}` : clock
}

function formatClock(ms: number): string {
  const date = new Date(ms)
  return [date.getHours(), date.getMinutes(), date.getSeconds()]
    .map(value => String(value).padStart(2, "0"))
    .join(":")
}


function epochForLogTime(dayTime: number, reference = Date.now()): number {
  const date = new Date(reference)
  date.setHours(0, 0, 0, 0)
  let result = date.getTime() + dayTime
  if (result > reference + 12 * 3600000) result -= 86400000
  return result
}

function recordTime(line: string, data: MutableData) {
  const t = parseTime(line)
  if (t === null) return
  const c = data.clock
  
  
  if (c.first === null) c.first = t
  if (c.last !== null && t < c.last && c.last - t > 12 * 3600000) c.day++
  if (c.last === null || t >= c.last || c.last - t > 12 * 3600000) c.last = t
  let minute = Math.floor((c.day * 86400000 + t) / 60000)
  if (data.currentMinute === null) data.currentMinute = minute
  if (minute > data.currentMinute) {
    const gap = Math.min(12, minute - data.currentMinute)
    for (let i = 0; i < gap; i++) {
      data.minuteCounts.push(0); data.trafficUpload.push(0); data.trafficDownload.push(0)
    }
    data.minuteCounts = data.minuteCounts.slice(-12)
    data.trafficUpload = data.trafficUpload.slice(-12); data.trafficDownload = data.trafficDownload.slice(-12)
    data.currentMinute = minute
  } else if (minute < data.currentMinute && data.currentMinute - minute > 12 * 60) {
    minute += 24 * 60
    data.currentMinute = minute
    data.minuteCounts.push(0); data.trafficUpload.push(0); data.trafficDownload.push(0)
    data.minuteCounts = data.minuteCounts.slice(-12)
    data.trafficUpload = data.trafficUpload.slice(-12); data.trafficDownload = data.trafficDownload.slice(-12)
  }
  data.minuteCounts[data.minuteCounts.length - 1]++
}

function addMitm(content: string, data: MutableData) {
  const clean = content.replace(/^\[\d{2}:\d{2}:\d{2}(?:\.\d+)?\]\s*/, "")
  const end = clean.indexOf("]")
  const body = end >= 0 ? clean.slice(0, end) : clean
  for (const part of body.split(/[\n,]/)) {
    const host = part.trim().replace(/^['"]|['"]$/g, "").replace(/^\*/, "*").trim()
    if (host && host !== "[" && /^[A-Za-z0-9.*-]+$/.test(host)) data.mitm.add(host)
  }
  if (end >= 0) data.mitmCollecting = false
  data.snapshot.mitmHosts = [...data.mitm]
  data.snapshot.mitmWildcard = [...data.mitm].filter(x => x.includes("*")).length
  data.snapshot.mitmExact = data.mitm.size - data.snapshot.mitmWildcard
}

function cleanHost(host: string): string {
  return host.trim().replace(/[,:]+$/, "")
}

function addHost(host: string, data: MutableData) {
  const value = cleanHost(host)
  if (!value || value === "—" || value.includes(" ")) return
  data.hostCounts.set(value, (data.hostCounts.get(value) || 0) + 1)
}

function addHostTraffic(host: string, bytes: number, data: MutableData) {
  const value = cleanHost(host)
  if (!value || value === "—" || value.includes(" ") || !Number.isFinite(bytes) || bytes <= 0) return
  data.hostTraffic.set(value, (data.hostTraffic.get(value) || 0) + bytes)
}



function addDomain(host: string, source: string, data: MutableData) {
  const value = cleanHost(host)
  if (!value || value === "—" || value === "<null>" || value.includes(" ")) return
  
  if (/^-\d+$/.test(value) || /\.arpa$/i.test(value) || value.startsWith("_")) return
  const entry = data.domains.get(value)
  if (entry) {
    if (source === "UTUN") entry.utunHits++
    else entry.hits++
    entry.sources.add(source)
  } else {
    data.domains.set(value, { hits: source === "UTUN" ? 0 : 1, utunHits: source === "UTUN" ? 1 : 0, sources: new Set([source]) })
  }
}


function cleanNodeName(raw: string): string {
  const trimmed = raw.trim()
  const slash = trimmed.indexOf("/")
  const name = (slash >= 0 ? trimmed.slice(slash + 1) : trimmed).trim()
  return name || "未命名节点"
}

function processLine(line: string, data: MutableData) {
  dataVersion++
  const s = normalizeLogLine(line)
  if (!s) return
  const snap = data.snapshot
  
  
  if (isTimestampedLog(s) && snap.networkPath === "等待日志") snap.networkPath = "已收到日志"
  const once = (key: string) => {
    if (data.seen.has(key)) return false
    data.seen.add(key)
    if (data.seen.size > 12000) data.seen.clear()
    return true
  }
  let m: RegExpMatchArray | null
  const fieldPatterns: [string, RegExp][] = [
    ["build", /system initialized,\s*build\s*=>/i], ["systemVersion", /system version\s*=>/i],
    ["startMode", /system start mode\s*=>/i], ["memoryUsed", /memory used\s*=>/i],
    ["memoryFree", /current memory used\s*=>/i], ["memoryLimit", /system memory limit\s*=>/i],
    ["networkPath", /network path\s*=>/i], ["interfaceType", /interface type\s*=>/i],
    ["interfaceName", /interface name\s*=>/i], ["interfaceIndex", /interface index\s*=>/i],
    ["dnsIPv4", /system dns ipv4 server\s*=>/i], ["ssid", /hotspot network ssid\s*=>/i],
    ["primaryIP", /primary ip address\s*=>/i], ["ipv4", /supports ipv4\s*=>/i], ["ipv6", /supports ipv6\s*=>/i],
    ["defaultGroup", /use default group\s*=>/i], ["defaultServer", /use system default server\s*=>/i],
    ["globalRouting", /global routing\s*=>/i], ["routeType", /setup route type\s*=>/i],
    ["serverCount", /read all servers done\s*=>/i]
  ]
  for (const [key, re] of fieldPatterns) if (re.test(s)) snap.fieldLogs = { ...snap.fieldLogs, [key]: s }

  if (/system initialized,\s*build\s*=>|route manager setup route type\s*=>/i.test(s)) {
    data.cronTasks.clear(); data.pendingCron = ""
    data.rulesets.clear(); data.mitm.clear(); data.mitmCollecting = false
    snap.cronTasks = 0; snap.ruleSets = 0; snap.ruleSetOK = 0; snap.ruleSetFail = 0
    snap.mitmHosts = []; snap.cronTaskList = []; snap.ruleSetList = []; snap.mitmExact = 0; snap.mitmWildcard = 0
    snap.proxies = 0; snap.groups = 0; snap.serverCount = 0
  }

  m = s.match(/system initialized,\s*build\s*=>\s*(.+)/i); if (m) snap.build = m[1].trim()
  m = s.match(/system version\s*=>\s*(.+)/i); if (m) snap.systemVersion = m[1].trim()
  m = s.match(/system start mode\s*=>\s*(.+)/i); if (m) snap.startMode = m[1].trim()
  m = s.match(/memory used\s*=>\s*([\d.]+)\s*MB/i); if (m) snap.memoryUsed = m[1]
  m = s.match(/current memory used\s*=>\s*[\d.]+\s*MB\s+free\s*=>\s*([\d.]+)\s*MB/i); if (m) snap.memoryFree = m[1]
  m = s.match(/system memory limit\s*=>\s*(.+)/i); if (m) snap.memoryLimit = m[1].trim()
  m = s.match(/network path\s*=>\s*(.+)/i)
  if (m) {
    const path = m[1].trim().split(/,\s*interface:/i)[0]
    snap.networkPath = /unsatisfied/i.test(path) ? "网络未连接" : /satisfied/i.test(path) ? "网络已连接" : path.slice(0, 32)
    const quality = m[1].match(/LQM:\s*([^,\s]+)/i)
    if (quality) snap.networkQuality = quality[1]
    
    
    const iface = m[1].match(/interface:\s*([^,\s\[]+)(?:\[([^\]]+)\])?/i)
    if (iface) {
      
      if (iface[1] && snap.interfaceName === "—") snap.interfaceName = iface[1]
      if (iface[2] && snap.interfaceType === "—") snap.interfaceType = iface[2]
    }
  }
  m = s.match(/interface type\s*=>\s*(.+)/i); if (m) snap.interfaceType = m[1].trim()
  
  m = s.match(/interface name\s*=>\s*(.+)/i); if (m && !/utun interface name/i.test(s)) snap.interfaceName = m[1].trim()
  m = s.match(/interface index\s*=>\s*(.+)/i); if (m) snap.interfaceIndex = m[1].trim()
  m = s.match(/system dns ipv4 server\s*=>\s*(.+)/i); if (m) snap.dnsIPv4 = m[1].trim()
  m = s.match(/network fetch hotspot network ssid\s*=>\s*(.+)/i); if (m) snap.ssid = m[1].trim()
  m = s.match(/primary ip address\s*=>\s*(.+)/i); if (m) snap.primaryIP = m[1].trim()
  m = s.match(/supports ipv([46])\s*=>\s*(\d)/i); if (m) (m[1] === "4" ? snap.ipv4 = m[2] === "1" ? "支持" : "不支持" : snap.ipv6 = m[2] === "1" ? "支持" : "不支持")
  m = s.match(/use default group\s*=>\s*(.+)/i); if (m) snap.defaultGroup = m[1].trim()
  m = s.match(/use system default server\s*=>\s*(.+)/i); if (m) snap.defaultServer = m[1].trim()
  m = s.match(/setup route type\s*=>\s*(.+)/i); if (m) snap.routeType = m[1].trim()
  m = s.match(/global routing\s*=>\s*(.+)/i); if (m) snap.globalRouting = m[1].trim()
  m = s.match(/read all servers done\s*=>\s*(\d+)\s+time\s*=>\s*([\d.]+)\s*ms/i)
  if (m) { snap.serverCount = Number(m[1]); snap.serverReadMs = m[2] }
  m = s.match(/prepare routing server done\s*=>\s*([\d.]+)\s*ms/i); if (m) snap.routePrepareMs = m[1]
  m = s.match(/compiled policy summary\s*=>\s*proxies\s*:\s*(\d+)\s*,\s*groups\s*:\s*(\d+)/i)
  if (m) { snap.proxies = Number(m[1]); snap.groups = Number(m[2]) }

  if (/mitm hostname\s*=>\s*\[/i.test(s)) {
    data.mitm.clear()
    snap.mitmHosts = []
    snap.mitmExact = 0
    snap.mitmWildcard = 0
    data.mitmCollecting = true
    const listBracket = s.indexOf("[", s.indexOf("mitm hostname"))
    addMitm(listBracket >= 0 ? s.slice(listBracket + 1) : "", data)
  } else if (data.mitmCollecting) addMitm(s, data)

  m = s.match(/script cron expr\s*=>\s*\[([^\]]+)\]/i)
  if (m) data.pendingCron = m[1].trim()
  m = s.match(/script cron evaluate next\s*=>\s*(.*?)\s+script\s*=>\s*(\S+)/i)
  if (m) {
    const expr = data.pendingCron || "cron"
    data.cronTasks.add(`${m[2]}|${expr}`)
    data.pendingCron = ""
    snap.cronTasks = data.cronTasks.size
    snap.cronTaskList = [...data.cronTasks]
  }

  m = s.match(/rule-set url\s+(\S+)\s*=>\s*(success|failed|failure|error)/i)
  if (m) {
    data.rulesets.set(m[1], m[2].toLowerCase())
    snap.ruleSets = data.rulesets.size
    snap.ruleSetList = [...data.rulesets.entries()]
    snap.ruleSetOK = [...data.rulesets.values()].filter(x => x === "success").length
    snap.ruleSetFail = data.rulesets.size - snap.ruleSetOK
  }

  if (/tailscale: probing derp region/i.test(s) && once(s)) snap.tailscale++
  if (/tailscale: derp latency round completed/i.test(s) && once(s)) snap.tailscaleRounds++
  if (/tailscale: connected to network/i.test(s)) snap.tailscaleStatus = "已连接"
  if (/tailscale: reconnecting control plane|tailscale: control stream stale/i.test(s)) snap.tailscaleStatus = "正在重连"
  const normalPeerClose = /socket closed by remote peer reason\s*=>\s*none/i.test(s)
  const expectedNoise = /tailscale: udp sendto .*failed: no route to host/i.test(s) || /udp tunnel disconnect .*reason\s*=>\s*timeout/i.test(s)
  const meaningfulError = !normalPeerClose && !expectedNoise && !/ERR_IDLE_CLOSE/i.test(s) && !/local tcp error\s*=>\s*\S+\s+error\s*=>\s*,/i.test(s) && (/\berror\s*=>\s*(?!,|none)/i.test(s) || /\b(exception|failed|failure|timed out|no route to host)\b/i.test(s))
  if (meaningfulError && once(s)) snap.errorEvents++
  
  
  
  
  if (/udp tunnel match rule/i.test(s)) { data.ruleContext = "udp"; data.pendingRule = { result: "", url: "" } }
  else if (/tcp rule\s*=>/i.test(s)) { data.ruleContext = "tcp"; data.pendingRule = { result: "", url: "" } }
  m = s.match(/^\s*result\s*=\s*(.+?),?\s*$/i); if (m) data.pendingRule.result = m[1]
  m = s.match(/^\s*url\s*=\s*(\S+?),?\s*$/i); if (m) data.pendingRule.url = m[1]
  const hitType = /\btype\s*=\s*(PROXY|DIRECT|REJECT)\b/i.exec(s)
  if (hitType) {
    const kind = hitType[1].toUpperCase()
    if (kind === "PROXY") { snap.proxied++; if (data.ruleContext === "udp") snap.udpProxied++ }
    if (kind === "DIRECT") { snap.direct++; if (data.ruleContext === "udp") snap.udpDirect++ }
    if (kind === "REJECT") snap.rejected++
    const parts = data.pendingRule.result.split(",")
    const rawHost = data.pendingRule.url || (/^DOMAIN/i.test(parts[0]) ? parts[1] : "")
    const host = rawHost ? cleanHost(rawHost).replace(/:\d+$/, "") : "（无域名）"
    const rule = /^DOMAIN/i.test(parts[0]) ? parts.slice(0, 2).join(",") : parts[0]
    const map = data.hitMaps[kind]
    const cur = map.get(host)
    if (cur) cur.count++; else map.set(host, { count: 1, rule })
    const sorted = [...map.entries()].map(([h, v]) => [h, v.count, v.rule] as [string, number, string]).sort((a, b) => b[1] - a[1])
    if (kind === "PROXY") snap.proxyHits = sorted
    if (kind === "DIRECT") snap.directHits = sorted
    if (kind === "REJECT") snap.rejectHits = sorted
  }
  if (/result\s*=.*BLOCK-QUIC/i.test(s)) snap.quicRejected++

  
  
  m = s.match(/(?:tcp|proxy) stream\s*<<?([^>\s]+)>?\s+start host\s*=>\s*(\S+)/i)
  if (m && once(s)) {
    data.tcpIds.add(m[1]); data.tcpOpenIds.add(m[1]); data.tcpHosts.set(m[1], cleanHost(m[2]))
    snap.tcpStarted++; snap.tcpActive = data.tcpOpenIds.size; snap.activeTcpHosts = [...data.tcpOpenIds].map(id => data.tcpHosts.get(id) || id); addHost(m[2], data); addDomain(m[2], "TCP", data)
  }
  
  m = s.match(/(?:tcp|proxy) stream\s*<<?([^>\s]+)>?.*?(?:total\s*=>\s*(\d+)\s*)?(?:transmit|tx)\s*=>\s*(\d+)\s*(?:receive|rx)\s*=>\s*(\d+)/i)
  if (m && once(s)) {
    const id = m[1], tx = Number(m[3]), rx = Number(m[4]), previous = data.tcpStreamBytes.get(id)
    const delta = previous ? Math.max(0, tx - previous[0]) + Math.max(0, rx - previous[1]) : tx + rx
    data.tcpStreamBytes.set(id, [tx, rx])
    const host = data.tcpHosts.get(id)
    if (host) addHostTraffic(host, delta, data)
  }
  m = s.match(/(?:tcp|proxy) stream\s*<<?([^>\s]+)>?\s+remove host/i)
  if (m && once(s)) { data.tcpClosedIds.add(m[1]); if (data.tcpIds.has(m[1])) snap.tcpRemoved++; data.tcpOpenIds.delete(m[1]); snap.tcpActive = data.tcpOpenIds.size; snap.activeTcpHosts = [...data.tcpOpenIds].map(id => data.tcpHosts.get(id) || id) }
  if (/(?:tcp|proxy) stream .*connect to host/i.test(s) && once("conn:" + s)) snap.tcpConnects++
  m = s.match(/(?:tcp|proxy) stream\s*<([^>]+)>\s*(?:tcp )?direct\s*=>/i)
  if (m && once(s)) { data.directIds.add(m[1]) }
  m = s.match(/(?:tcp|proxy) stream\s*<([^>]+)>\s*proxy lookup host\s*=>/i)
  
  if (m && once(s)) { data.proxyIds.add(m[1]) }
  m = s.match(/(?:tcp|proxy) stream .*match (?:tcp|raw|https) request.*cost\s*=>\s*([\d.]+)\s*ms/i)
  if (m && once("matchcost:" + s)) { data.tcpMatchSum += Number(m[1]); snap.tcpMatchSamples++; snap.tcpMatchAvgMs = data.tcpMatchSum / snap.tcpMatchSamples }
  m = s.match(/(?:tcp|proxy) stream .*connect to host.*cost\s*=>\s*([\d.]+)\s*ms/i)
  
  if (m && once("conncost:" + s)) { data.tcpConnectSum += Number(m[1]); snap.tcpConnectSamples++; snap.tcpConnectAvgMs = data.tcpConnectSum / snap.tcpConnectSamples; const hm = s.match(/connect to host\s*=>\s*(\S+)/i); snap.tcpCostList = [...snap.tcpCostList.slice(-199), [hm ? hm[1] : "连接", Number(m[1])]] }

  m = s.match(/utun query\s*=>\s*(\S+)\s+type\s*=>/i)
  if (m && once(s)) { snap.utunQueries++; addHost(m[1], data); addDomain(m[1], "UTUN", data) }
  m = s.match(/utun response dummy ip\s*=>\s*(\S+)\s+response\s*=>/i)
  if (m && once(s)) addHost(m[1], data)
  
  m = s.match(/dns query\s*<(\d+)>\s*did start(?:\s*=>\s*\d+#(\S+))?/i)
  if (m && once(s)) {
    snap.dnsStarted++
    const t = parseTime(s); if (t !== null) data.dnsStartTimes.set(m[1], t)
    if (m[2]) { addDomain(m[2], "DNS", data); data.dnsHosts.set(m[1], m[2]) }
  }
  m = s.match(/dns query\s*<(\d+)>\s*did finish\s*(\d+)#.*?=>\s*(success|failed|failure|error|timeout)/i)
  if (m && once(s)) {
    snap.dnsFinished++
    if (m[3].toLowerCase() === "success") snap.dnsSuccess++
    const started = data.dnsStartTimes.get(m[1]), ended = parseTime(s)
    if (m[1] === m[2] && started !== undefined && ended !== null) {
      const elapsed = ended >= started ? ended - started : ended + 86400000 - started
      data.dnsLatencySum += elapsed; snap.dnsLatencySamples++; snap.dnsLatencyAvgMs = data.dnsLatencySum / snap.dnsLatencySamples
      snap.dnsLatencyMaxMs = Math.max(snap.dnsLatencyMaxMs, elapsed)
      snap.dnsSamplesList = [...snap.dnsSamplesList.slice(-199), [data.dnsHosts.get(m[1]) || `查询 ${m[1]}`, elapsed]]
      data.dnsStartTimes.delete(m[1])
    }
  }

  
  if (/udp tunnel create (?:direct|proxy) relay/i.test(s) && once(s)) snap.udpCreated++
  if (/udp tunnel disconnect .*reason\s*=>\s*timeout/i.test(s) && once(s)) snap.udpTimeouts++
  m = s.match(/udp tunnel (?:did )?close socket\s*=>\s*\S+\s+total\s*=>\s*(\d+)\s+transmit\s*=>\s*(\d+)\s+receive\s*=>\s*(\d+)/i)
  if (m && once(s)) {
    const endpointMatch = s.match(/udp tunnel (?:did )?close socket\s*=>\s*(\S+)\s+total\s*=>/i)
    const endpoint = endpointMatch?.[1] || m[1]
    const tx = Number(m[2]), rx = Number(m[3])
    const previous = data.udpSocketBytes.get(endpoint)
    const upDelta = previous ? (tx >= previous[0] ? tx - previous[0] : tx) : tx
    const downDelta = previous ? (rx >= previous[1] ? rx - previous[1] : rx) : rx
    if (!previous) snap.udpClosed++
    data.udpSocketBytes.set(endpoint, [tx, rx])
    snap.udpTx += upDelta; snap.udpRx += downDelta
    snap.udpSessionList = [...snap.udpSessionList.slice(-199), [endpoint, `↑${formatBytes(tx)} ↓${formatBytes(rx)}`]]
    const bucket = data.trafficUpload.length - 1
    data.trafficUpload[bucket] += upDelta; data.trafficDownload[bucket] += downDelta
  }

  
  
  m = s.match(/udp socket local host\s*=>\s*(\S+)/i)
  if (m) { data.udpSockets.add(m[1]); snap.udpActive = data.udpSockets.size }
  m = s.match(/udp socket close\s*=>\s*(\S+)/i)
  if (m) { data.udpSockets.delete(m[1]); snap.udpActive = data.udpSockets.size }
  if (/udp tunnel send packet to (?:relay )?server/i.test(s)) snap.udpPackets++

  
  
  m = s.match(/tls sniffer catch domain\s+(\S+)\s*=>\s*(\S+)/i)
  if (m) addDomain(m[2], "SNI", data)

  
  
  
  m = s.match(/test stream\s*<(\d+)>\s*\[([^\]]*)\]\s*=>.*?type\s*=>\s*\S+\s+start\b/i)
  if (m) {
    data.testStreams.set(m[1], { name: cleanNodeName(m[2]), startedAt: parseTime(s) })
  }
  m = s.match(/test stream\s*<(\d+)>\s*\[([^\]]*)\]\s*=>.*?close reason\s*=>\s*(.*)$/i)
  if (m) {
    const started = data.testStreams.get(m[1])
    const ended = parseTime(s)
    if (started && started.startedAt !== null && ended !== null) {
      const delta = ended >= started.startedAt ? ended - started.startedAt : ended + 86400000 - started.startedAt
      data.nodeTests.set(started.name, {
        name: started.name,
        ms: delta,
        ok: /completed|success/i.test(m[3]),
        at: Date.now()
      })
    }
    data.testStreams.delete(m[1])
  }

  m = s.match(/rule summary\s*=>\s*(.+)$/i)
  if (m) snap.ruleSummary = m[1].trim()
  m = s.match(/dns tunnel create (direct|proxy|fallback) server\s+(\S+)/i)
  if (m) { data.dnsUpstreamSet.add(`${m[1]} ${m[2]}`); snap.dnsUpstreams = [...data.dnsUpstreamSet] }
  m = s.match(/local tcp did close\s*=>\s*\S+,\s*state\s*=>\s*\d+,\s*cost\s*=>\s*([\d.]+)\s*ms/i)
  if (m && once("lifetime:" + s)) { data.tcpLifetimeSum += Number(m[1]); snap.tcpLifetimeSamples++; snap.tcpLifetimeAvgMs = data.tcpLifetimeSum / snap.tcpLifetimeSamples }
  m = s.match(/mitm ssl handshake (success|failed|failure|error)\s*=>\s*(\S+)/i)
  if (m && once("mitmhs:" + s)) {
    if (/success/i.test(m[1])) { snap.mitmHandshakeOK++; data.mitmHitSet.add(cleanHost(m[2])); snap.mitmHitHosts = [...data.mitmHitSet] }
    else snap.mitmHandshakeFail++
  }
  m = s.match(/DERP latency round completed,\s*preferred_derp=(\d+).*?best=(\d+)ms/i)
  if (m) { snap.derpPreferred = m[1]; snap.derpBestMs = m[2] }
  m = s.match(/connect to host\s*=>.*fastopen\s*=>\s*(\d)/i)
  if (m && once("fastopen:" + s)) { snap.fastopenTotal++; if (m[1] === "1") snap.fastopenHit++ }
  if (/lookup host\s*=>/i.test(s) && once("lookup:" + s)) { snap.lookupCount++; const lm = s.match(/lookup host\s*=>\s*(\S+)/i); if (lm) { data.lookupMap.set(lm[1], (data.lookupMap.get(lm[1]) || 0) + 1); snap.lookupHosts = [...data.lookupMap.entries()].sort((a, b) => b[1] - a[1]) } }
  if (/loopback\s*=>\s*1/i.test(s) && once("loopback:" + s)) snap.loopbackCount++
  if (/script (?:webkit|evaluate|run|execute)|script .*did finish/i.test(s) && once("scriptrun:" + s)) snap.scriptRuns++
  if (/mitm cert reading from cache/i.test(s) && once("certcache:" + s)) snap.certCacheHits++
}

function maskHost(host: string): string {
  if (!host || host === "—" || host === "等待日志") return "—"
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":")) return "•••"
  const parts = host.split(".")
  if (parts.length < 3) return "•••"
  return `•••.${parts.slice(-2).join(".")}`
}

function maskWiFi(ssid: string): string {
  if (!ssid || ssid === "—" || ssid === "等待日志") return "—"
  return "•••"
}

function safeLog(line: string, redact: boolean): string {
  if (!redact) return line
  return line
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "•••.•••.•••.•••")
    .replace(/\b[0-9a-f]{8}-(?:[0-9a-f-]{27,})\b/gi, "•••")
    .replace(/(ssid\s*=>\s*).*/i, "$1•••")
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, "•••@•••")
    .replace(/\bhttps?:\/\/[^\s"'<>]+/gi, "https://•••")
    .replace(/(?:[a-z0-9-]+\.)+[a-z]{2,}/gi, "•••.•••")
}

function safeError(message: string, redact: boolean): string {
  const text = redact
    ? message.replace(/https?:\/\/[^\s)]+/g, "•••")
    : message
  return text.length > 180 ? text.slice(0, 180) + "…" : text
}



function Page({ children, spacing = 14, accent = BLUE, fixed = false, sheet }: { children: any; spacing?: number; accent?: Color; fixed?: boolean; sheet?: any }) {
  return (
    <GeometryReader>
      {(proxy) => (
        <ScrollView
          background={<RoundedRectangle fill={{ gradient: [{ color: ambientTop(accent), location: 0 }, { color: "#D8CDB8", location: 1 }], startPoint: { x: 0, y: 0 }, endPoint: { x: 1, y: 1 } }} cornerRadius={0} />}
          frame={{ maxWidth: "infinity", maxHeight: "infinity" }}
          environments={{ colorScheme: "light" }}
          scrollDismissesKeyboard={"interactively"}
          scrollDisabled={fixed}
          ignoresSafeArea={true}
          sheet={sheet}
        >
          <VStack
            alignment="leading"
            spacing={spacing + 2}
            padding={{ top: 18, leading: 16, bottom: 96, trailing: 16 }}
            frame={{ maxWidth: "infinity" }}
          >
            {children}
          </VStack>
        </ScrollView>
      )}
    </GeometryReader>
  )
}

function Header({ title, subtitle, accent = BLUE, centered = false, icon, iconColors }: { title: string; subtitle: string; accent?: Color; centered?: boolean; icon?: string; iconColors?: [string, string] }) {
  if (centered) {
    return (
      <VStack alignment="center" spacing={4} padding={{ top: 6, bottom: 6 }} frame={{ maxWidth: "infinity" }}>
        <Text font={20} fontWeight="bold" foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{title}</Text>
        <Text font={11} foregroundStyle={ON_COLOR_MUTED} lineLimit={2} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{subtitle}</Text>
      </VStack>
    )
  }
  return (
    <HStack alignment="center" spacing={12} padding={{ top: 6, bottom: 6 }} frame={{ maxWidth: "infinity" }}>
      {icon ? (
        <VStack alignment="center" frame={{ width: 34, height: 34 }}>
          <Image systemName={icon} font={24} fontWeight="semibold" foregroundStyle={(iconColors ? iconColors[1] : "#32ADE6") as Color} />
        </VStack>
      ) : (
        <VStack
          background={<RoundedRectangle fill={accent} cornerRadius={3} />}
          frame={{ width: 5, height: 30 }}
        />
      )}
      <VStack alignment="leading" spacing={3} frame={{ maxWidth: "infinity" }}>
        <Text font={20} fontWeight="bold" foregroundStyle={WHITE} lineLimit={1}>{title}</Text>
        <Text font={11} foregroundStyle={ON_COLOR_MUTED} lineLimit={2} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{subtitle}</Text>
      </VStack>
    </HStack>
  )
}



function GlassPanel({ radius, fill, shadowRadius = 0, shadowY = 0 }: {
  radius: number; fill: number; shadowRadius?: number; shadowY?: number
}) {
  return (
    <RoundedRectangle
      fill={{ color: "#FFFFFF", opacity: fill }}
      cornerRadius={radius}
      stroke={{ shapeStyle: "rgba(255,255,255,0.7)", strokeStyle: { lineWidth: 1 } }}
      shadow={shadowRadius > 0 ? { color: "rgba(70,90,130,0.18)", radius: shadowRadius, x: 0, y: shadowY } : undefined}
    />
  )
}


function UrlHint({ text }: { text: string }) {
  return (
    <Text font={11} foregroundStyle={MUTED} monospaced lineLimit={2} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>
      {text}
    </Text>
  )
}



function ListWindow({ count, rowHeight, children }: { count: number; rowHeight: number; children: any }) {
  const rows = Math.max(1, Math.min(count, 10))
  return (
    <ScrollView axes="vertical" frame={{ maxWidth: "infinity", height: rows * rowHeight }}>
      <VStack alignment="leading" spacing={0} padding={{ trailing: 14 }} frame={{ maxWidth: "infinity" }}>{children}</VStack>
    </ScrollView>
  )
}

function Card({
  title,
  subtitle,
  accent = BLUE,
  height,
  compact = false,
  centered = false,
  indent = true,
  children
}: { title: string; subtitle?: string; accent?: Color; height?: number; compact?: boolean; centered?: boolean; indent?: boolean; children: any }) {
  return (
    <VStack
      alignment={centered ? "center" : "leading"}
      spacing={compact ? 6 : 10}
      padding={compact ? 12 : PAD_CARD}
      background={<GlassPanel radius={R_CARD} fill={0.48} shadowRadius={10} shadowY={5} />}
      frame={{ maxWidth: "infinity", height }}
    >
      {centered ? (
        <VStack alignment="center" spacing={2} frame={{ maxWidth: "infinity" }}>
          <Text font={15} fontWeight="bold" foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{title}</Text>
          {subtitle ? (
            <Text font={11} foregroundStyle={ON_COLOR_MUTED} lineLimit={2} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>
              {subtitle}
            </Text>
          ) : null}
        </VStack>
      ) : (
        <HStack alignment="center" spacing={8} frame={{ maxWidth: "infinity" }}>
          <VStack
            background={<RoundedRectangle fill={accent} cornerRadius={2} />}
            frame={{ width: 3, height: 14 }}
          />
          <VStack alignment="leading" spacing={2} frame={{ maxWidth: "infinity" }}>
            <Text font={15} fontWeight="bold" foregroundStyle={WHITE} lineLimit={1}>{title}</Text>
            {subtitle ? (
              <Text font={11} foregroundStyle={ON_COLOR_MUTED} lineLimit={2} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
                {subtitle}
              </Text>
            ) : null}
          </VStack>
        </HStack>
      )}
      {indent && !centered ? (
        <VStack alignment="leading" spacing={10} padding={{ leading: 11, trailing: 11 }} frame={{ maxWidth: "infinity" }}>
          {children}
        </VStack>
      ) : children}
    </VStack>
  )
}

function PressableTile({ children, onTap }: { children: any; onTap?: () => void }) {
  const [scale, setScale] = useState(1)
  const [taps, setTaps] = useState(0)
  const press = () => {
    setTaps(taps + 1)
    setScale(0.97)
    setTimeout(() => setScale(1), 160)
    if (onTap) onTap()
  }
  return (
    <VStack
      frame={{ maxWidth: "infinity" }}
      scaleEffect={scale}
      opacity={scale < 1 ? 0.88 : 1}
      sensoryFeedback={{ trigger: taps, feedback: "impactSoft" }}
      onTapGesture={press}
    >
      {children}
    </VStack>
  )
}

function MetricTile({
  title,
  value,
  sub,
  unit,
  accent = BLUE,
  dense = false,
  onTap
}: { title: string; value: string; sub?: string; unit?: string; accent?: Color; dense?: boolean; onTap?: () => void }) {
  const valueFont = dense ? 13 : 17
  return (
    <PressableTile onTap={onTap}>
    <VStack
      alignment="center"
      spacing={0}
      padding={10}
      background={<GlassPanel radius={R_TILE} fill={0.58} />}
      frame={{ maxWidth: "infinity", height: 90 }}
    >
      
      <VStack alignment="center" spacing={0} frame={{ maxWidth: "infinity", height: 28 }}>
        <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} lineLimit={2} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>
          {title}
        </Text>
      </VStack>
      <HStack alignment="center" spacing={4} frame={{ maxWidth: "infinity", height: sub ? 26 : 42 }}>
        <Text
          font={valueFont}
          fontWeight="bold"
          foregroundStyle={accent}
          monospacedDigit
          lineLimit={2}
          multilineTextAlignment="center"
        >
          {value}
        </Text>
        {unit ? <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED}>{unit}</Text> : null}
      </HStack>
      {sub ? <Text font={11} fontWeight="semibold" foregroundStyle={accent} monospacedDigit lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity", height: 16 }}>{sub}</Text> : null}
    </VStack>
    </PressableTile>
  )
}

function WideMetricTile({ title, value, accent = BLUE, onTap }: { title: string; value: string; accent?: Color; onTap?: () => void }) {
  return (
    <PressableTile onTap={onTap}>
    <VStack
      alignment="center"
      spacing={0}
      padding={10}
      background={<GlassPanel radius={R_TILE} fill={0.58} />}
      frame={{ maxWidth: "infinity", height: 90 }}
    >
      <VStack alignment="leading" spacing={0} frame={{ maxWidth: "infinity", height: 28 }}>
        <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{title}</Text>
      </VStack>
      <VStack alignment="center" spacing={0} frame={{ maxWidth: "infinity", height: 42 }}>
        <Text font={17} fontWeight="bold" foregroundStyle={accent} lineLimit={2} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{value || "—"}</Text>
      </VStack>
    </VStack>
    </PressableTile>
  )
}

function IOSVersionTile({ value, accent = BLUE, onTap }: { value: string; accent?: Color; onTap?: () => void }) {
  const versionMatch = value.match(/Version\s+([^\s(]+)/i)
  const buildMatch = value.match(/\(([^)]+)\)/)
  const version = versionMatch?.[1] || "—"
  const build = buildMatch?.[1] || "—"
  return (
    <PressableTile onTap={onTap}>
    <VStack
      alignment="center"
      spacing={0}
      padding={10}
      background={<GlassPanel radius={R_TILE} fill={0.58} />}
      frame={{ maxWidth: "infinity", height: 90 }}
    >
      <VStack alignment="center" spacing={0} frame={{ maxWidth: "infinity", height: 28 }}>
        <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>iOS 版本</Text>
      </VStack>
      <VStack alignment="center" spacing={0} frame={{ maxWidth: "infinity", height: 42 }}>
        <Text font={17} fontWeight="bold" foregroundStyle={accent} monospacedDigit lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{version}</Text>
        <Text font={11} foregroundStyle={ON_COLOR_MUTED} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>{build === "—" ? "—" : `(${build})`}</Text>
      </VStack>
    </VStack>
    </PressableTile>
  )
}

function Pair({ left, right }: { left: any; right: any; height?: number }) {
  return (
    <HStack alignment="top" spacing={10} frame={{ maxWidth: "infinity" }}>
      <VStack alignment="leading" spacing={0} frame={{ maxWidth: "infinity" }}>{left}</VStack>
      <VStack alignment="leading" spacing={0} frame={{ maxWidth: "infinity" }}>{right}</VStack>
    </HStack>
  )
}



function Divider() {
  return <VStack background={LINE} frame={{ maxWidth: "infinity", minHeight: 1 }} />
}

const SHADOWROCKET_ICON = "https://raw.githubusercontent.com/LOWERTOP/Shadowrocket-First/main/img/Shadowrocket_trans.png"

function DetailSheet({ title, rows, redact, onClose, width, height, maskLeft = true }: { title: string; rows: [string, string][]; redact: boolean; onClose: () => void; width: number; height: number; maskLeft?: boolean }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => { detailSheetOpen = true; return () => { detailSheetOpen = false; detailSheetClosedAt = Date.now() } }, [])
  const copyAll = () => {
    Pasteboard.setString(title + "\n" + rows.map(r => `${redact && maskLeft ? maskHost(r[0]) : r[0]}\t${r[1]}`).join("\n"))
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }
  const btnW = 168
  return (
    <VStack alignment="leading" spacing={10} padding={{ top: 20, leading: 18, bottom: 34, trailing: 18 }} frame={{ maxWidth: "infinity", maxHeight: "infinity", alignment: "topLeading" }} background={ambientOf(BLUE)} ignoresSafeArea={true} presentationDetents={[0.75]} presentationDragIndicator="visible">
      <Text font={17} fontWeight="bold" foregroundStyle={WHITE} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>{title}</Text>
      <ScrollView frame={{ maxWidth: "infinity", maxHeight: "infinity" }}>
        <LazyVStack alignment="leading" spacing={8} padding={{ trailing: 14 }} frame={{ maxWidth: "infinity" }}>
          {rows.length ? rows.slice(0, 100).map((r, i) => r[1].includes(" 次 · ") ? (
            <VStack key={i} alignment="leading" spacing={4} padding={{ top: 10, bottom: 10, leading: 12, trailing: 12 }} background={<GlassPanel radius={14} fill={0.55} />} frame={{ maxWidth: "infinity", alignment: "leading" }}>
              <HStack alignment="center" spacing={8} frame={{ maxWidth: "infinity" }}>
                <Text font={11} fontWeight="semibold" foregroundStyle={MUTED} monospacedDigit frame={{ width: 22, alignment: "trailing" }}>{i + 1}</Text>
                <Text font={12} fontWeight="medium" foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{redact && maskLeft ? maskHost(r[0]) : r[0]}</Text>
                <Text font={12} fontWeight="semibold" foregroundStyle={BLUE} monospacedDigit>{r[1].split(" · ")[0]}</Text>
              </HStack>
              <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" padding={{ leading: 30 }} frame={{ maxWidth: "infinity", alignment: "leading" }}>匹配规则：{r[1].split(" · ").slice(1).join(" · ")}</Text>
            </VStack>
          ) : r[0] === "日志原文" ? (
            <VStack key={i} alignment="leading" spacing={6} padding={{ top: 10, bottom: 10, leading: 12, trailing: 12 }} background={<GlassPanel radius={14} fill={0.55} />} frame={{ maxWidth: "infinity", alignment: "leading" }}>
              <HStack alignment="center" spacing={8}>
                <Text font={11} fontWeight="semibold" foregroundStyle={MUTED} monospacedDigit frame={{ width: 22, alignment: "trailing" }}>{i + 1}</Text>
                <Text font={12} fontWeight="medium" foregroundStyle={WHITE}>{r[0]}</Text>
              </HStack>
              <Text font={12} fontWeight="semibold" foregroundStyle={BLUE} multilineTextAlignment="leading" padding={{ leading: 30 }} frame={{ maxWidth: "infinity", alignment: "leading" }}>{r[1]}</Text>
            </VStack>
          ) : (
            <HStack key={i} alignment="center" spacing={8} padding={{ top: 10, bottom: 10, leading: 12, trailing: 12 }} background={<GlassPanel radius={14} fill={0.55} />} frame={{ maxWidth: "infinity" }}>
              <Text font={11} fontWeight="semibold" foregroundStyle={MUTED} monospacedDigit frame={{ width: 22, alignment: "trailing" }}>{i + 1}</Text>
              <Text font={12} fontWeight="medium" foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{redact && maskLeft ? maskHost(r[0]) : r[0]}</Text>
              <Text font={12} fontWeight="semibold" foregroundStyle={BLUE} monospacedDigit multilineTextAlignment="trailing" frame={{ alignment: "trailing" }}>{r[1]}</Text>
            </HStack>
          )) : <Text font={12} foregroundStyle={MUTED}>暂无数据，开始监控后累积</Text>}
          {rows.length > 100 ? <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>显示前 100 / 共 {rows.length} 条，复制可拿全部</Text> : null}
        </LazyVStack>
      </ScrollView>
      <RoundedRectangle fill="#FFFFFF" cornerRadius={1} opacity={0.45} frame={{ maxWidth: "infinity", height: 1 }} />
      <HStack alignment="center" spacing={12} frame={{ maxWidth: "infinity", alignment: "center" }}>
        <Button action={onClose}>
          <ZStack alignment="center" frame={{ width: btnW, height: 52 }}>
            <Capsule fill="#D6E9FA" frame={{ width: btnW, height: 52 }} />
            <HStack alignment="center" spacing={6}>
              <Image systemName="xmark" font={13} fontWeight="bold" foregroundStyle={MUTED} />
              <Text font={15} fontWeight="semibold" foregroundStyle={WHITE}>关闭</Text>
            </HStack>
          </ZStack>
        </Button>
        <Button action={copyAll}>
          <ZStack alignment="center" frame={{ width: btnW, height: 52 }}>
            <Capsule fill={copied ? "#30D158" : "#007AFF"} frame={{ width: btnW, height: 52 }} />
            <HStack alignment="center" spacing={6}>
              <Image systemName={copied ? "checkmark" : "doc.on.doc"} font={13} fontWeight="bold" foregroundStyle="#FFFFFF" />
              <Text font={15} fontWeight="semibold" foregroundStyle="#FFFFFF">{copied ? "已复制" : "复制"}</Text>
            </HStack>
          </ZStack>
        </Button>
      </HStack>
    </VStack>
  )
}
function OverviewPage(props: {
  running: boolean; status: string; httpCode: string; lastUpdate: string; uptime: string; fetchLatency: string;
  startedAt: number | null; now: number;
  snapshot: Snapshot; error: string; minuteCounts: number[];
  redact: boolean; start: () => void; stop: () => void; logs: string[]
}) {
  const s = props.snapshot
  const [detail, setDetail] = useState<{ title: string; rows: [string, string][]; maskLeft?: boolean } | null>(null)
  const [detailClosedAt, setDetailClosedAt] = useState(0)
  const closeDetail = () => { setDetailClosedAt(Date.now()); setDetail(null) }
  const FIELD_RAW: Record<string, string> = { build: "system initialized, build", systemVersion: "system version", startMode: "system start mode", memoryUsed: "memory used", memoryFree: "current memory used / free", memoryLimit: "system memory limit", networkPath: "network path", interfaceType: "interface type", interfaceName: "interface name", interfaceIndex: "interface index", dnsIPv4: "system dns ipv4 server", ssid: "hotspot network ssid", primaryIP: "primary ip address", ipv4: "supports ipv4", ipv6: "supports ipv6", defaultGroup: "use default group", defaultServer: "use system default server", globalRouting: "global routing", networkQuality: "network path (LQM)" }
  const fieldDetail = (title: string, value: string, key: string) => () => {
    const raw = s.fieldLogs[key] || [...props.logs].reverse().find(l => l.toLowerCase().includes((FIELD_RAW[key] || key).toLowerCase())) || ""
    const rawValue = raw.includes("=>") ? raw.split("=>").slice(1).join("=>").trim() : value
    setDetail({ title, rows: [["日志字段", FIELD_RAW[key] || key], ["日志内容", props.redact ? safeLog(rawValue, true) : rawValue], ["日志原文", raw ? (props.redact ? safeLog(raw, true) : raw) : "未抓到原文，重启小火箭后自动补上"]] as [string, string][], maskLeft: false })
  }
  const pending = props.running && props.status.indexOf("正在连接") >= 0
  return (
    <Page sheet={detail ? { isPresented: true, onChanged: (v: boolean) => { if (!v) closeDetail() }, content: <DetailSheet title={detail.title} rows={detail.rows} redact={props.redact} onClose={closeDetail} width={0} height={0} maskLeft={detail.maskLeft} /> } : undefined}>
      <VStack
        alignment="leading"
        spacing={14}
        padding={16}
        background={<GlassPanel radius={R_CARD} fill={0.58} shadowRadius={12} shadowY={6} />}
        frame={{ maxWidth: "infinity" }}
      >
        
        <HStack alignment="center" spacing={12} padding={{ leading: 11, trailing: 11 }} frame={{ maxWidth: "infinity" }}>
          <Image
            imageUrl={SHADOWROCKET_ICON}
            resizable={true}
            frame={{ width: 46, height: 46 }}
            clipShape={"capsule"}
            placeholder={
              <VStack alignment="center" frame={{ width: 46, height: 46 }} background={<RoundedRectangle fill={"#2F6F58"} cornerRadius={999} />}>
                <Text font={20} fontWeight="bold" foregroundStyle="#FFFFFF" lineLimit={1}>S</Text>
              </VStack>
            }
          />
          <VStack alignment="center" spacing={2} frame={{ maxWidth: "infinity" }}>
            <Text font={20} fontWeight="bold" foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>Shadowrocket 日志分析面板</Text>
            <Text font={11} foregroundStyle={MUTED} lineLimit={1} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>实时日志 · 分流统计 · 节点测速</Text>
          </VStack>
        </HStack>

        <HStack alignment="top" spacing={10} frame={{ maxWidth: "infinity" }}>
          {[["开启时间", props.startedAt === null ? "—" : formatClock(props.startedAt), BLUE], ["监控时长", props.startedAt === null ? "—" : formatDuration(props.now - props.startedAt), PURPLE], ["服务延迟", props.fetchLatency, GREEN]].map(([label, value, color]) => (
            <VStack key={label} alignment="center" spacing={3} padding={10} background={<GlassPanel radius={16} fill={0.50} />}>
              <Text font={11} foregroundStyle={MUTED} lineLimit={1} multilineTextAlignment="center" frame={{ width: 86 }}>{label}</Text>
              <Text font={16} fontWeight="bold" foregroundStyle={color as Color} monospacedDigit lineLimit={1} multilineTextAlignment="center" frame={{ width: 86 }}>{value}</Text>
            </VStack>
          ))}
        </HStack>

        <VStack padding={{ leading: 11, trailing: 11 }} frame={{ maxWidth: "infinity" }}>
        <HStack alignment="center" spacing={6} padding={{ leading: 12, trailing: 12, top: 10, bottom: 10 }} background={<GlassPanel radius={16} fill={0.50} />} frame={{ maxWidth: "infinity" }}>
          <Text font={15} fontWeight="semibold" foregroundStyle={WHITE} lineLimit={1}>实时监控</Text>
          <Text font={11} foregroundStyle={MUTED} monospacedDigit lineLimit={1}>HTTP {props.httpCode} · 更新于 {props.lastUpdate}</Text>
          <Spacer minLength={0} />
          <Toggle
            title=""
            value={props.running}
            onChanged={value => { if (pending) return; if (!value && Date.now() - detailClosedAt < 1500) return; if (value) { props.start() } else { props.stop() } }}
            toggleStyle="switch"
            tint={GREEN}
            disabled={pending}
            accessibilityLabel="实时监控"
            accessibilityValue={props.running ? "运行中" : "已停止"}
            frame={{ width: 52 }}
          />
        </HStack>
        </VStack>
        {props.error ? <Text font={11} foregroundStyle={RED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity" }}>{props.error}</Text> : null}
      </VStack>

      <Card title="系统运行" subtitle="初始化状态与内存占用" accent={PURPLE}>
        <Pair
          left={<MetricTile title="Shadowrocket 版本" value={s.build} accent={PURPLE} onTap={fieldDetail("Shadowrocket 版本", String(s.build), "build")} />}
          right={<IOSVersionTile value={s.systemVersion} accent={BLUE} onTap={fieldDetail("iOS 版本", s.systemVersion, "systemVersion")} />}
        />
        <Pair
          left={<MetricTile title="启动模式" value={s.startMode} accent={PURPLE} onTap={fieldDetail("启动模式", String(s.startMode), "startMode")} />}
          right={<MetricTile title="内存限制" value={s.memoryLimit} accent={MUTED} onTap={fieldDetail("内存限制", String(s.memoryLimit), "memoryLimit")} />}
        />
        <Pair
          left={<MetricTile title="已用内存" value={s.memoryUsed === "—" ? "—" : `${s.memoryUsed} MB`} onTap={fieldDetail("已用内存", s.memoryUsed === "—" ? "—" : `${s.memoryUsed} MB`, "memoryUsed")} accent={BLUE} />}
          right={<MetricTile title="可用内存" value={s.memoryFree === "—" ? "—" : `${s.memoryFree} MB`} onTap={fieldDetail("可用内存", s.memoryFree === "—" ? "—" : `${s.memoryFree} MB`, "memoryFree")} accent={GREEN} />}
        />
      </Card>

      <Card title="当前代理" subtitle="当前路由使用的默认策略与节点" accent={BLUE}>
        <Pair
          left={<MetricTile title="策略组" value={s.defaultGroup} accent={PURPLE} onTap={fieldDetail("策略组", String(s.defaultGroup), "defaultGroup")} />}
          right={<MetricTile title="全局模式" value={s.globalRouting} accent={BLUE} onTap={fieldDetail("全局模式", String(s.globalRouting), "globalRouting")} />}
        />
        <WideMetricTile title="代理节点" value={s.defaultServer} accent={BLUE} onTap={fieldDetail("代理节点", s.defaultServer, "defaultServer")} />
      </Card>

      <Card title="网络状态" subtitle="连接、接口与本机网络信息" accent={CYAN}>
        <Pair
          left={<MetricTile title="连接状态" value={s.networkPath} accent={s.networkPath === "网络已连接" ? GREEN : RED} onTap={fieldDetail("连接状态", String(s.networkPath), "networkPath")} />}
          right={<MetricTile title="接口类型" value={s.interfaceType} accent={CYAN} onTap={fieldDetail("接口类型", String(s.interfaceType), "interfaceType")} />}
        />
        <Pair
          left={<MetricTile title="接口名称" value={s.interfaceName} accent={BLUE} onTap={fieldDetail("接口名称", String(s.interfaceName), "interfaceName")} />}
          right={<MetricTile title="接口索引" value={s.interfaceIndex} accent={PURPLE} onTap={fieldDetail("接口索引", String(s.interfaceIndex), "interfaceIndex")} />}
        />
        <Pair
          left={<MetricTile title="本机 IP" value={props.redact ? maskHost(s.primaryIP) : s.primaryIP} accent={BLUE} onTap={fieldDetail("本机 IP", props.redact ? maskHost(s.primaryIP) : s.primaryIP, "primaryIP")} />}
          right={<MetricTile title="DNS 服务器" value={props.redact ? maskHost(s.dnsIPv4) : s.dnsIPv4} accent={CYAN} onTap={fieldDetail("DNS 服务器", props.redact ? maskHost(s.dnsIPv4) : s.dnsIPv4, "dnsIPv4")} />}
        />
        <Pair
          left={<MetricTile title="网络协议" value={`IPv4 ${s.ipv4}\nIPv6 ${s.ipv6}`} accent={PURPLE} onTap={fieldDetail("网络协议", `IPv4 ${s.ipv4} · IPv6 ${s.ipv6}`, "ipv4")} />}
          right={<MetricTile title="网络质量" value={s.networkQuality} accent={s.networkQuality === "good" ? GREEN : ORANGE} onTap={fieldDetail("网络质量", String(s.networkQuality), "networkQuality")} />}
        />
        <WideMetricTile title="Wi‑Fi 名称" value={props.redact ? maskWiFi(s.ssid) : s.ssid} accent={CYAN} onTap={fieldDetail("Wi‑Fi 名称", props.redact ? maskWiFi(s.ssid) : s.ssid, "ssid")} />
      </Card>

      <Card title="连接质量" subtitle="当前监控窗口的实时连接指标" accent={BLUE}>
        <Pair
          left={<MetricTile title="TCP 活跃" value={String(s.tcpActive)} accent={BLUE} onTap={() => setDetail({ title: `TCP 活跃连接 · ${s.activeTcpHosts.length}`, rows: s.activeTcpHosts.map(h => [h, "活跃"] as [string, string]) })} />}
          right={<MetricTile title="TCP 成功" value={String(s.tcpConnects)} accent={GREEN} onTap={() => setDetail({ title: `TCP 建连 · ${s.tcpConnects}`, rows: s.tcpCostList.map(r => [r[0], `${r[1]} ms`] as [string, string]) })} />}
        />
        <Pair
          left={<MetricTile title="TCP 平均连接" value={s.tcpConnectSamples ? `${s.tcpConnectAvgMs.toFixed(1)} ms` : "—"} accent={BLUE} onTap={() => setDetail({ title: "TCP 建连耗时样本", rows: s.tcpCostList.map(r => [r[0], `${r[1]} ms`] as [string, string]) })} />}
          right={<MetricTile title="DNS 平均耗时" value={s.dnsLatencySamples ? `${s.dnsLatencyAvgMs.toFixed(1)} ms` : "—"} accent={CYAN} onTap={() => setDetail({ title: "DNS 查询耗时", rows: s.dnsSamplesList.map(r => [r[0], `${r[1]} ms`] as [string, string]) })} />}
        />
      </Card>

      <Card title="规则命中" subtitle="当前监控窗口的代理与阻断统计" accent={PINK}>
        <Pair
          left={<MetricTile title="代理命中" value={String(s.proxied)} sub={`TCP ${s.proxied - s.udpProxied} · UDP ${s.udpProxied}`} accent={BLUE} onTap={() => setDetail({ title: `代理命中 · ${s.proxied}`, rows: s.proxyHits.map(h => [h[0], `${h[1]} 次 · ${h[2]}`] as [string, string]) })} />}
          right={<MetricTile title="直连命中" value={String(s.direct)} sub={`TCP ${s.direct - s.udpDirect} · UDP ${s.udpDirect}`} accent={GREEN} onTap={() => setDetail({ title: `直连命中 · ${s.direct}`, rows: s.directHits.map(h => [h[0], `${h[1]} 次 · ${h[2]}`] as [string, string]) })} />}
        />
        <Pair
          left={<MetricTile title="阻断命中" value={s.quicRejected ? `${s.rejected}（QUIC ${s.quicRejected}）` : String(s.rejected)} accent={RED} onTap={() => setDetail({ title: `阻断命中 · ${s.rejected}`, rows: s.rejectHits.map(h => [h[0], `${h[1]} 次 · ${h[2]}`] as [string, string]) })} />}
          right={<MetricTile title="MITM 规则" value={String(s.mitmExact + s.mitmWildcard)} accent={PINK} onTap={() => setDetail({ title: "MITM 主机清单", rows: s.mitmHosts.map(h => [h, "MITM"] as [string, string]) })} />}
        />
      </Card>


      

    </Page>
  )
}



type ActivityKind = "TCP" | "UDP" | "DNS" | "规则" | "Tailscale" | "其他"

function activityKind(line: string): ActivityKind {
  if (/rule manager|rule-set|script cron|routing rule|policy summary|tcp stream .*tcp rule|udp tunnel .*rule/i.test(line)) return "规则"
  if (/udp tunnel|udp socket/i.test(line)) return "UDP"
  if (/dns query|dns response|dns over|utun query|utun response/i.test(line)) return "DNS"
  if (/tcp stream|tcp tunnel|tcp direct|proxy stream/i.test(line)) return "TCP"
  if (/tailscale|\bDERP\b/i.test(line)) return "Tailscale"
  return "其他"
}

function isMeaningfulError(line: string): boolean {
  if (/socket closed by remote peer reason\s*=>\s*none/i.test(line)) return false
  if (/tailscale: udp sendto .*failed: no route to host/i.test(line)) return false
  if (/udp tunnel disconnect .*reason\s*=>\s*timeout/i.test(line)) return false
  if (/ERR_IDLE_CLOSE/i.test(line)) return false
  if (/local tcp error\s*=>\s*\S+\s+error\s*=>\s*,/i.test(line)) return false
  return /\berror\s*=>\s*(?!,|none)|\b(exception|failed|failure|timed out|no route to host)\b/i.test(line)
}

function isNoiseLine(line: string): boolean {
  return /utun (query|response dummy ip)\s*=>/i.test(line) || /tailscale: probing derp region/i.test(line)
}

function isTimestampedLog(line: string): boolean {
  return LOG_TIME_RE.test(line)
}

function kindAccent(kind: ActivityKind): Color {
  if (kind === "UDP") return CYAN
  if (kind === "DNS") return CYAN
  if (kind === "规则") return PURPLE
  if (kind === "Tailscale") return PINK
  return BLUE
}



function consoleKindColor(kind: ActivityKind): Color {
  if (kind === "UDP") return "#4FD1E8"
  if (kind === "DNS") return "#2DD4BF"
  if (kind === "规则") return "#C4A7FF"
  if (kind === "Tailscale") return "#FF8FD6"
  if (kind === "TCP") return "#6CB8FF"
  return "#8FA3BF"
}

const logRowCache = new Map<string, { time: string; shown: string; error: boolean; kind: string; kindLabel: string }>()

function LogRow({ line, redact, id }: { line: string; redact: boolean; id?: string }) {
  const cacheKey = (redact ? "1" : "0") + line
  let cached = logRowCache.get(cacheKey)
  if (!cached) {
    const match = line.match(LOG_TIME_RE)
    const body = match ? line.slice(match[0].length).trim() : line
    const kind = activityKind(line)
    cached = {
      time: match ? `${match[1]}:${match[2]}:${match[3]}` : "LIVE",
      shown: safeLog(body, redact),
      error: isMeaningfulError(line),
      kind,
      kindLabel: kind === "Tailscale" ? "TS" : kind
    }
    if (logRowCache.size > 2000) logRowCache.clear()
    logRowCache.set(cacheKey, cached)
  }
  const { time, shown, error, kind, kindLabel } = cached
  return (
    <HStack {...({ id } as any)} alignment="top" spacing={6} padding={{ top: 2, bottom: 2 }} frame={{ maxWidth: "infinity" }}>
      <Text font={10} monospaced foregroundStyle={error ? "#FF7A85" : "#7D8CA3"} lineLimit={1} frame={{ width: 54, alignment: "leading" }}>{time}</Text>
      <Text font={10} fontWeight="bold" monospaced foregroundStyle={error ? "#FF7A85" : consoleKindColor(kind as ActivityKind)} lineLimit={1} frame={{ width: 28, alignment: "leading" }}>{kindLabel}</Text>
      <Text font={11} monospaced foregroundStyle={error ? "#FF9AA3" : "#D6DEEB"} multilineTextAlignment="leading" lineSpacing={2} frame={{ maxWidth: "infinity", alignment: "leading" }}>
        {shown}
      </Text>
    </HStack>
  )
}



const ACTIVITY_TYPES = ["全部", "TCP", "UDP", "DNS", "规则", "Tailscale"]
const CHIP_COLORS: Record<string, Color> = { "全部": "#1C1C1E", TCP: "#007AFF", UDP: "#32ADE6", DNS: "#00C7BE", "规则": "#AF52DE", Tailscale: "#FF2D92" }


let activityType = "全部"
let activityQueryText = ""
let activityOnlyErrors = false

function lineInType(line: string, type: string): boolean {
  if (type === "全部") return true
  return activityKind(line) === type
}

function matchesLogQuery(line: string, query: string, redact: boolean): boolean {
  const tokens = query.replace(/\u3000/g, " ").trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (!tokens.length) return true
  
  const shown = safeLog(line, redact).toLowerCase()
  const raw = line.toLowerCase()
  const notes = [
    activityKind(line),
    isMeaningfulError(line) ? "异常 错误 失败 error failed failure" : "",
    /\bdirect\b/i.test(line) ? "直连" : "",
    /\bproxy\b/i.test(line) ? "代理" : "",
    /timeout|timed out/i.test(line) ? "超时" : "",
    /\bdns\b/i.test(line) ? "域名" : ""
  ].join(" ").toLowerCase()
  const haystack = `${shown}\n${raw}\n${notes}`
  return tokens.every(token => haystack.includes(token))
}

function ActivityPage({ logs, redact, snapshot, ingest }: {
  logs: string[]; redact: boolean; snapshot: Snapshot; ingest: { lines: number; chars: number }
}) {
  const [type, setType] = useState(activityType)
  const [query, setQuery] = useState(activityQueryText)
  const [onlyErrors, setOnlyErrors] = useState(activityOnlyErrors)
  const [paused, setPaused] = useState(false)
  const [frozen, setFrozen] = useState<string[]>([])
  const [follow, setFollow] = useState(true)
  const [scrollId, setScrollId] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const selectType = (id: string) => {
    activityType = id
    setType(id)
  }
  const updateQuery = (value: string) => {
    const next = typeof value === "string" ? value : value == null ? "" : String(value)
    activityQueryText = next
    setQuery(next)
  }
  const toggleErrors = () => {
    const next = !onlyErrors
    activityOnlyErrors = next
    setOnlyErrors(next)
  }
  
  const togglePause = () => {
    if (paused) {
      setPaused(false)
      setFrozen([])
    } else {
      setFrozen(logs)
      setPaused(true)
    }
  }
  const resetFilters = () => {
    updateQuery("")
    selectType("全部")
    if (onlyErrors) toggleErrors()
  }

  const source = paused ? frozen : logs
  const keyword = query.trim()
  
  
  const matching = useMemo(() => {
    
    if (type === "全部" && !onlyErrors && query.trim() === "") return source.filter(line => !isNoiseLine(line))
    return source.filter(line =>
      lineInType(line, type) &&
      (!onlyErrors || isMeaningfulError(line)) &&
      matchesLogQuery(line, query, redact)
    )
  }, [source, type, onlyErrors, query, redact])
  const visible = useMemo(() => {
    const entries: string[] = []
    const tail = matching.length > 700 ? matching.slice(matching.length - 700) : matching
    for (const line of tail) {
      if (LOG_TIME_RE.test(line) || !entries.length) entries.push(line)
      else entries[entries.length - 1] += "\n" + line
    }
    return entries.length > 300 ? entries.slice(entries.length - 300) : entries
  }, [matching])
  const lastLogId = visible.length ? `log-${visible.length - 1}` : null
  useEffect(() => {
    if (follow && !paused && lastLogId) setScrollId(lastLogId)
  }, [follow, paused, lastLogId])
  const onConsoleScroll = (id: string | number | null) => {
    if (typeof id !== "string") return
    setScrollId(id)
    const idx = Number(id.replace("log-", ""))
    if (follow && Number.isFinite(idx) && idx < visible.length - 3) setFollow(false)
  }
  const accent = type === "全部" ? BLUE : kindAccent(type as ActivityKind)
  const filtering = keyword.length > 0 || type !== "全部" || onlyErrors
  const stats = `TCP ${snapshot.tcpActive} 活跃 · 代理 ${snapshot.proxied} · 直连 ${snapshot.direct} · 异常 ${snapshot.errorEvents}`
  return (
    <GeometryReader>
      {(proxy) => (
    <Page accent={CYAN} spacing={12} fixed={true}>
      <Header title="活动" subtitle={`实时日志 · ${stats}`} accent={CYAN} icon="waveform.path" iconColors={["#0B5E73", "#0B5E73"]} />
      
      <VStack
        alignment="leading"
        spacing={10}
        padding={12}
        background={<GlassPanel radius={R_CARD} fill={0.52} shadowRadius={8} shadowY={4} />}
        frame={{ maxWidth: "infinity" }}
      >
        <HStack spacing={4} frame={{ maxWidth: "infinity" }}>
          {ACTIVITY_TYPES.map(id => (
            <Button key={id} action={() => selectType(id)} buttonStyle="plain">
              <Text
                font={11}
                fontWeight={type === id ? "semibold" : "regular"}
                foregroundStyle={type === id ? "#FFFFFF" : MUTED}
                lineLimit={1}
                frame={{ width: Math.max(44, (proxy.size.width - 76) / 6), height: 32 }}
                background={<Capsule fill={type === id ? CHIP_COLORS[id] : "#E6EBF2"} />}
              >
                {id}
              </Text>
            </Button>
          ))}
        </HStack>

        <HStack alignment="center" spacing={8} frame={{ maxWidth: "infinity" }}>
          <HStack
            alignment="center"
            spacing={4}
            padding={{ leading: 10, trailing: 6, top: 4, bottom: 4 }}
            background={<GlassPanel radius={R_FIELD} fill={0.50} />}
            frame={{ maxWidth: "infinity", height: 36 }}
          >
            <TextField
              title=""
              value={query}
              onChanged={updateQuery}
              prompt="搜索"
              textFieldStyle="plain"
              autocorrectionDisabled={true}
              textInputAutocapitalization="never"
              keyboardType="webSearch"
              submitLabel="search"
              frame={{ maxWidth: "infinity" }}
            />
            {keyword ? <Button title="清除" action={() => updateQuery("")} buttonStyle="borderless" controlSize="small" tint={BLUE} /> : null}
          </HStack>
          <Button
            title="只看异常"
            action={toggleErrors}
            buttonStyle={onlyErrors ? "borderedProminent" : "bordered"}
            buttonBorderShape="capsule"
            controlSize="small"
            tint={onlyErrors ? RED : MUTED}
          />
          {filtering ? <Button title="重置" action={resetFilters} buttonStyle="borderless" controlSize="small" tint={BLUE} /> : null}
          <Button
            title={follow ? "跟随中" : "跟随最新"}
            action={() => { setFollow(true); if (lastLogId) setScrollId(lastLogId) }}
            buttonStyle={follow ? "borderedProminent" : "bordered"}
            buttonBorderShape="capsule"
            controlSize="small"
            tint={follow ? GREEN : MUTED}
          />
          <Button
            title={paused ? "继续" : "暂停"}
            action={togglePause}
            buttonStyle="bordered"
            buttonBorderShape="capsule"
            controlSize="small"
            tint={paused ? ORANGE : MUTED}
          />
        </HStack>
        {paused ? (
          <Text font={11} foregroundStyle={ORANGE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity" }}>
            已暂停显示 · 新日志仍在后台接收，点「继续」恢复
          </Text>
        ) : null}
      </VStack>
      <ZStack alignment="topTrailing" frame={{ maxWidth: "infinity" }}>
      <Card
        title={`日志 · ${matching.length}`}
        subtitle={visible.length
          ? (paused ? `已暂停 · 显示最近 ${visible.length} / 全部 ${matching.length} 条` : `显示最近 ${visible.length} / 全部 ${matching.length} 条 · 自动跟随最新`)
          : "当前条件下没有匹配结果"}
        accent={accent}
      >
        {visible.length ? (
          <ScrollView
            axes="vertical"
            defaultScrollAnchor="bottom"
            scrollPosition={{ value: scrollId, onChanged: onConsoleScroll, anchor: "bottom" }}
            background={<RoundedRectangle fill="#0B1220" cornerRadius={16} />}
            frame={{ maxWidth: "infinity", height: Math.max(220, proxy.size.height - 310) }}
          >
            <LazyVStack alignment="leading" spacing={0} scrollTargetLayout={true} padding={{ top: 8, leading: 10, bottom: 8, trailing: 10 }} frame={{ maxWidth: "infinity" }}>
              {visible.map((line, i) => (
                <LogRow key={`log-${i}`} id={`log-${i}`} line={line} redact={redact} />
              ))}
            </LazyVStack>
          </ScrollView>
        ) : (
          <VStack alignment="leading" spacing={4} padding={{ top: 10, bottom: 10 }} frame={{ maxWidth: "infinity", height: Math.max(220, proxy.size.height - 310), alignment: "topLeading" }}>
            <Text font={15} fontWeight="medium" foregroundStyle={WHITE}>没有匹配的日志</Text>
            <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
              {keyword ? `尝试更换关键词，或清除「${type}」筛选。` : "开始监控后，这里会实时显示日志。"}
            </Text>
          </VStack>
        )}
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" padding={{ top: 6 }} frame={{ maxWidth: "infinity", alignment: "leading" }}>
          显示最近 {visible.length} / 全部 {matching.length} 条 · 缓冲 {logs.length} 行 · 累计读入 {ingest.lines} 行 / {Math.round(ingest.chars / 1024)} KB
        </Text>
      </Card>
      <Button
        action={() => { void Pasteboard.setString(matching.map(line => safeLog(line, redact)).join("\n")); setCopied(true); setTimeout(() => setCopied(false), 1500) }}
        buttonStyle="plain"
        padding={{ top: 12, trailing: 12 }}
      >
        <Text font={11} fontWeight="semibold" foregroundStyle={copied ? "#FFFFFF" : BLUE} lineLimit={1} frame={{ width: 52, height: 26 }} background={<Capsule fill={copied ? GREEN : "#E6EBF2"} />}>{copied ? "已复制" : "复制"}</Text>
      </Button>
      </ZStack>
    </Page>
      )}
    </GeometryReader>
  )
}



function ExpandableCard({ title, subtitle, accent, children }: { title: string; subtitle: string; accent: Color; children: any }) {
  const [expanded, setExpanded] = useState(false)
  return (
    <Card title={title} subtitle={subtitle} accent={accent}>
      <Button
        title={expanded ? "收起明细" : "展开全部明细"}
        action={() => setExpanded(!expanded)}
        buttonStyle="bordered"
        buttonBorderShape="capsule"
        controlSize="small"
        tint={accent}
        frame={{ maxWidth: "infinity" }}
      />
      {expanded ? children : null}
    </Card>
  )
}

function HostTrafficRankRow({ rank, maxValue, index, redact }: { rank: HostRank; maxValue: number; index: number; redact: boolean }) {
  
  const accent = rank.byTraffic ? CYAN : PURPLE
  const filled = rank.value > 0 ? Math.max(1, Math.round((rank.value / Math.max(1, maxValue)) * 8)) : 0
  const label = redact ? maskHost(rank.host) : rank.host
  const valueTone = rank.byTraffic
    ? CYAN
    : rank.value >= 50 ? RED : rank.value >= 20 ? ORANGE : rank.value >= 8 ? PURPLE : MUTED
  return (
    <VStack alignment="leading" spacing={4} padding={{ top: 5, bottom: 5 }} frame={{ maxWidth: "infinity" }}>
      <HStack alignment="center" spacing={8} frame={{ maxWidth: "infinity" }}>
        <Text font={12} fontWeight="bold" foregroundStyle={MUTED} monospacedDigit lineLimit={1} frame={{ width: 20 }}>{index + 1}</Text>
        <Text font={12} foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{label}</Text>
        <Text font={12} fontWeight="bold" foregroundStyle={valueTone} monospacedDigit lineLimit={1} multilineTextAlignment="trailing" frame={{ width: 72, alignment: "trailing" }}>
          {rank.byTraffic ? formatBytes(rank.value) : `${rank.value} 次`}
        </Text>
      </HStack>
      <HStack spacing={2} frame={{ maxWidth: "infinity" }}>
        {Array.from({ length: 8 }, (_, segment) => (
          <VStack
            key={`traffic-segment-${segment}`}
            background={<RoundedRectangle fill={segment < filled ? accent : LINE} cornerRadius={2} />}
            frame={{ maxWidth: "infinity", height: 4 }}
          />
        ))}
      </HStack>
    </VStack>
  )
}


function NodeTestRow({ item }: { item: NodeTest }) {
  const tone = !item.ok ? RED : item.ms < 200 ? GREEN : item.ms < 600 ? ORANGE : RED
  return (
    <HStack alignment="center" spacing={8} padding={{ top: 4, bottom: 4 }} frame={{ maxWidth: "infinity" }}>
      <Text font={12} foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{item.name}</Text>
      <Text font={12} fontWeight="bold" foregroundStyle={tone} monospacedDigit lineLimit={1} multilineTextAlignment="trailing" frame={{ width: 64, alignment: "trailing" }}>
        {item.ok ? `${item.ms} ms` : "失败"}
      </Text>
    </HStack>
  )
}



function DomainRow({ item, index, redact }: { item: DomainRank; index: number; redact: boolean }) {
  return (
    <VStack alignment="leading" spacing={2} padding={{ top: 5, bottom: 5 }} frame={{ maxWidth: "infinity" }}>
      <HStack alignment="center" spacing={6} frame={{ maxWidth: "infinity" }}>
        <Text font={11} fontWeight="bold" foregroundStyle={MUTED} monospacedDigit lineLimit={1} frame={{ width: 18 }}>{index + 1}</Text>
        <Text font={12} foregroundStyle={WHITE} lineLimit={1} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{redact ? maskHost(item.host) : item.host}</Text>
        <Text font={11} fontWeight="bold" foregroundStyle={CYAN} monospacedDigit lineLimit={1} multilineTextAlignment="trailing" frame={{ width: 32, alignment: "trailing" }}>{item.hits}</Text>
      </HStack>
      <HStack alignment="center" spacing={0} padding={{ leading: 24 }} frame={{ maxWidth: "infinity" }}>
        <Text font={11} fontWeight="medium" foregroundStyle={MUTED} lineLimit={1} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{item.sources.join(" · ")}{item.utunHits ? ` · UTUN 查询 ${item.utunHits}` : ""}</Text>
      </HStack>
    </VStack>
  )
}

function AnalysisPage({ snapshot: s, hosts, domains, nodes, redact, uptime, logs }: {
  snapshot: Snapshot; hosts: HostRank[]; domains: DomainRank[]; nodes: NodeTest[]; redact: boolean; uptime: string; logs: string[]
}) {
  const unclassified = Math.max(0, s.tcpStarted - (s.direct - s.udpDirect) - (s.proxied - s.udpProxied))
  const [detail, setDetail] = useState<{ title: string; rows: [string, string][]; maskLeft?: boolean } | null>(null)
  const show = (title: string, rows: [string, string][], maskLeft = true) => () => setDetail({ title, rows, maskLeft })
  const hitRows = (hits: [string, number, string][]) => hits.map(h => [h[0], `${h[1]} 次 · ${h[2]}`] as [string, string])
  const fieldRows = (label: string, value: string) => {
    const raw = [...logs].reverse().find(l => l.toLowerCase().includes(label.toLowerCase())) || ""
    return [["日志字段", label], ["日志内容", value], ["日志原文", raw ? (redact ? safeLog(raw, true) : raw) : "未抓到原文，重启小火箭后自动补上"]] as [string, string][]
  }
  
  const { trafficMax, countMax } = useMemo(() => ({
    trafficMax: Math.max(1, ...hosts.filter(item => item.byTraffic).map(item => item.value)),
    countMax: Math.max(1, ...hosts.filter(item => !item.byTraffic).map(item => item.value))
  }), [hosts])
  return (
    <Page accent={PURPLE} sheet={detail ? { isPresented: true, onChanged: (v: boolean) => { if (!v) setDetail(null) }, content: <DetailSheet title={detail.title} rows={detail.rows} redact={redact} onClose={() => setDetail(null)} width={0} height={0} maskLeft={detail.maskLeft} /> } : undefined}>
      <Header title="分析" subtitle="趋势 · 耗时 · 分流 · 配置明细" accent={PURPLE} icon="chart.bar.xaxis" iconColors={["#4A34B8", "#4A34B8"]} />
      <Card title="代理与直连分布" subtitle="本窗口的路由去向（TCP + UDP）" accent={CYAN}>
        <Pair left={<MetricTile title="直连记录" value={String(s.direct)} accent={CYAN} onTap={show(`直连命中 · ${s.direct}`, hitRows(s.directHits))} />} right={<MetricTile title="代理记录" value={String(s.proxied)} accent={PURPLE} onTap={show(`代理命中 · ${s.proxied}`, hitRows(s.proxyHits))} />} />
        <Pair left={<MetricTile title="尚未归类 TCP" value={String(unclassified)} accent={ORANGE} onTap={show("尚未归类 TCP", fieldRows("tcpStarted - direct - proxied", String(unclassified)), false)} />} right={<MetricTile title="TCP 开始记录" value={String(s.tcpStarted)} accent={BLUE} onTap={show("TCP 开始记录", s.activeTcpHosts.map(h => [h, "活跃"] as [string, string]))} />} />
      </Card>

      <Card title="连接与 DNS 耗时" subtitle="本窗口的建连与解析延迟" accent={CYAN}>
        <Pair left={<MetricTile title="TCP 规则匹配均值" value={s.tcpMatchSamples ? s.tcpMatchAvgMs.toFixed(1) : "—"} unit="ms" accent={BLUE} onTap={show("TCP 建连耗时样本", s.tcpCostList.map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} right={<MetricTile title="DNS 日志耗时均值" value={s.dnsLatencySamples ? s.dnsLatencyAvgMs.toFixed(1) : "—"} unit="ms" accent={CYAN} onTap={show("DNS 查询耗时", s.dnsSamplesList.map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} />
        <Pair left={<MetricTile title="TCP 建连均值" value={s.tcpConnectSamples ? s.tcpConnectAvgMs.toFixed(1) : "—"} unit="ms" accent={CYAN} onTap={show("TCP 建连耗时样本", s.tcpCostList.map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} right={<MetricTile title="DNS 最大耗时" value={s.dnsLatencySamples ? s.dnsLatencyMaxMs.toFixed(0) : "—"} unit="ms" accent={CYAN} onTap={show("DNS 查询耗时（慢到快）", [...s.dnsSamplesList].sort((a,b)=>b[1]-a[1]).map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} />
        <Pair left={<MetricTile title="TCP 耗时样本" value={String(s.tcpMatchSamples + s.tcpConnectSamples)} accent={BLUE} onTap={show("TCP 建连耗时样本", s.tcpCostList.map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} right={<MetricTile title="DNS 时延样本" value={String(s.dnsLatencySamples)} accent={CYAN} onTap={show("DNS 查询耗时", s.dnsSamplesList.map(r => [r[0], `${r[1]} ms`] as [string, string]))} />} />
        <Pair left={<MetricTile title="连接存活均值" value={s.tcpLifetimeSamples ? (s.tcpLifetimeAvgMs / 1000).toFixed(1) : "—"} unit="s" accent={PURPLE} onTap={show("连接存活", fieldRows("local tcp did close", `${s.tcpLifetimeSamples} 个样本 · 均值 ${(s.tcpLifetimeAvgMs/1000).toFixed(1)} s`), false)} />} right={<MetricTile title="FastOpen 命中" value={s.fastopenTotal ? `${s.fastopenHit}/${s.fastopenTotal}` : "—"} accent={GREEN} dense onTap={show("FastOpen", fieldRows("fastopen", `${s.fastopenHit} / ${s.fastopenTotal}`), false)} />} />
      </Card>

      <Card title={`节点测速 · ${nodes.length}`} subtitle="来自组内 test stream 的握手耗时" accent={GREEN}>
        {nodes.slice(0, 8).map((item, i) => (
          <VStack key={`node-${item.name}-${i}`} alignment="leading" frame={{ maxWidth: "infinity" }}>
            <NodeTestRow item={item} />
            {i < Math.min(7, nodes.length - 1) ? <Divider /> : null}
          </VStack>
        ))}
        {!nodes.length ? <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待节点测速日志（test stream）。</Text> : null}
      </Card>

      <Card title="UDP 实时会话" subtitle="socket 活跃数、包量与收发字节" accent={BLUE}>
        <Pair
          left={<MetricTile title="活跃 socket" value={String(s.udpActive)} accent={CYAN} onTap={show("UDP 会话", s.udpSessionList)} />}
          right={<MetricTile title="发送包" value={String(s.udpPackets)} accent={BLUE} onTap={show("UDP 会话", s.udpSessionList)} />}
        />
        <Pair
          left={<MetricTile title="创建记录" value={String(s.udpCreated)} accent={CYAN} onTap={show("UDP 会话", s.udpSessionList)} />}
          right={<MetricTile title="关闭（去重）" value={String(s.udpClosed)} accent={PURPLE} onTap={show("UDP 关闭会话", s.udpSessionList)} />}
        />
        <Pair
          left={<MetricTile title="超时断开" value={String(s.udpTimeouts)} accent={RED} onTap={show("UDP 超时", fieldRows("udp tunnel disconnect", String(s.udpTimeouts)), false)} />}
          right={<MetricTile title="收发字节" value={`${formatBytes(s.udpTx)} ↑\n${formatBytes(s.udpRx)} ↓`} accent={GREEN} onTap={show("UDP 会话流量", s.udpSessionList)} />}
        />
      </Card>

      <Card
        title={`流量排行 · ${hosts.length}`}
        subtitle="按流量优先、次数补充，窗口内可滚动"
        accent={ORANGE}
      >
        {hosts.length ? (
          <ListWindow count={hosts.length} rowHeight={44}>
            {hosts.map((rank, i) => (
              <VStack key={`host-rank-${rank.host}-${i}`} alignment="leading" frame={{ maxWidth: "infinity" }}>
                <HostTrafficRankRow rank={rank} maxValue={rank.byTraffic ? trafficMax : countMax} index={i} redact={redact} />
                {i < hosts.length - 1 ? <Divider /> : null}
              </VStack>
            ))}
          </ListWindow>
        ) : <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待 TCP、DNS 或 UTUN 主机记录。</Text>}
      </Card>

      <Card title={`域名发现 · ${domains.length}`} subtitle="按 TCP / DNS / SNI 命中排行，UTUN 查询单独标注" accent={CYAN}>
        {domains.length ? (
          <ListWindow count={domains.length} rowHeight={44}>
            {domains.map((item, i) => (
              <VStack key={`domain-${item.host}-${i}`} alignment="leading" frame={{ maxWidth: "infinity" }}>
                <DomainRow item={item} index={i} redact={redact} />
                {i < domains.length - 1 ? <Divider /> : null}
              </VStack>
            ))}
          </ListWindow>
        ) : <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待 DNS、SNI 或 TCP 目标域名。</Text>}
      </Card>

      <Card title="深度监控" subtitle="MITM 实际命中、DNS 上游与杂项计数" accent={PURPLE}>
        <Pair
          left={<MetricTile title="MITM 握手成功 / 失败" value={`${s.mitmHandshakeOK} / ${s.mitmHandshakeFail}`} accent={s.mitmHandshakeFail ? RED : GREEN} dense onTap={show("MITM 实际解密域名", s.mitmHitHosts.map(h => [h, "已解密"] as [string, string]))} />}
          right={<MetricTile title="MITM 实际解密域名" value={String(s.mitmHitHosts.length)} accent={PINK} onTap={show("MITM 实际解密域名", s.mitmHitHosts.map(h => [h, "已解密"] as [string, string]))} />}
        />
        <VStack alignment="center" spacing={4} padding={10} background={<GlassPanel radius={R_TILE} fill={0.58} />} frame={{ maxWidth: "infinity" }}>
          <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>实际解密域名名单</Text>
          <Text font={12} fontWeight="semibold" foregroundStyle={PINK} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>{s.mitmHitHosts.length ? s.mitmHitHosts.slice(0, 12).map(h => redact ? maskHost(h) : h).join(" · ") : "—"}</Text>
        </VStack>
        <VStack alignment="leading" spacing={4} padding={10} background={<GlassPanel radius={R_TILE} fill={0.58} />} frame={{ maxWidth: "infinity" }}>
          <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>DNS 上游</Text>
          {s.dnsUpstreams.length ? s.dnsUpstreams.map(u => (
            <Text key={u} font={12} fontWeight="semibold" foregroundStyle={u.startsWith("direct") ? "#30D158" : u.startsWith("fallback") ? "#FF9500" : "#007AFF"} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>{redact ? u.replace(/https?:\/\/[^\s/]+/g, "https://•••") : u}</Text>
          )) : <Text font={12} foregroundStyle={MUTED}>—</Text>}
        </VStack>
        <Pair
          left={<MetricTile title="域名解析记录" value={String(s.lookupCount)} accent={BLUE} onTap={show("域名解析记录", s.lookupHosts.map(r => [r[0], `${r[1]} 次`] as [string, string]))} />}
          right={<MetricTile title="UDP 规则匹配" value={String(s.udpProxied + s.udpDirect + s.quicRejected)} accent={PURPLE} onTap={show("UDP 规则匹配", [...hitRows(s.proxyHits), ...hitRows(s.directHits), ...hitRows(s.rejectHits)])} />}
        />
        <Pair
          left={<MetricTile title="脚本运行记录" value={String(s.scriptRuns)} accent={GREEN} onTap={show("脚本运行记录", fieldRows("script", String(s.scriptRuns)), false)} />}
          right={<MetricTile title="MITM 证书缓存命中" value={String(s.certCacheHits)} accent={ORANGE} onTap={show("MITM 证书缓存", fieldRows("mitm cert reading from cache", String(s.certCacheHits)), false)} />}
        />
        <Pair
          left={<MetricTile title="网络质量 LQM" value={s.networkQuality} accent={CYAN} onTap={show("网络质量 LQM", fieldRows("network path (LQM)", s.networkQuality), false)} />}
          right={<MetricTile title="接口索引" value={s.interfaceIndex} accent={BLUE} onTap={show("接口索引", fieldRows("interface index", s.interfaceIndex), false)} />}
        />
        <Pair
          left={<MetricTile title="节点读取耗时" value={s.serverReadMs} unit="ms" accent={PURPLE} onTap={show("节点读取耗时", fieldRows("read all servers done", `${s.serverReadMs} ms`), false)} />}
          right={<MetricTile title="路由准备耗时" value={s.routePrepareMs} unit="ms" accent={PURPLE} onTap={show("路由准备耗时", fieldRows("route manager", `${s.routePrepareMs} ms`), false)} />}
        />
      </Card>

      <Card title="路由与规则统计" subtitle="配置规模、默认路由与规则状态" accent={BLUE}>
        <Pair
          left={<MetricTile title="服务器" value={String(s.serverCount)} accent={CYAN} onTap={show("服务器", fieldRows("read all servers done", String(s.serverCount)), false)} />}
          right={<MetricTile title="代理 / 策略组" value={`${s.proxies} / ${s.groups}`} accent={PURPLE} dense onTap={show("代理 / 策略组", fieldRows("read all servers done", `${s.proxies} / ${s.groups}`), false)} />}
        />
        <Pair
          left={<WideMetricTile title="默认策略组" value={s.defaultGroup} accent={PURPLE} onTap={show("默认策略组", fieldRows("use default group", s.defaultGroup), false)} />}
          right={<WideMetricTile title="默认节点" value={safeLog(s.defaultServer, redact)} accent={BLUE} onTap={show("默认节点", fieldRows("use system default server", s.defaultServer), false)} />}
        />
        <Pair
          left={<MetricTile title="RuleSet 成功 / 失败" value={`${s.ruleSetOK} / ${s.ruleSetFail}`} accent={s.ruleSetFail ? RED : GREEN} dense onTap={show("规则集明细", s.ruleSetList.map(r => [r[0], r[1]] as [string, string]))} />}
          right={<MetricTile title="MITM 精确 / 通配符" value={`${s.mitmExact} / ${s.mitmWildcard}`} accent={PINK} dense onTap={show("MITM 主机清单", s.mitmHosts.map(h => [h, "MITM"] as [string, string]))} />}
        />
        <WideMetricTile title="Tailscale 状态" value={`${s.tailscaleStatus} · ${s.tailscaleRounds} 轮`} accent={CYAN} onTap={show("Tailscale 状态", fieldRows("tailscale:", `${s.tailscaleStatus} · ${s.tailscaleRounds} 轮`), false)} />
        <VStack alignment="center" spacing={4} padding={10} background={<GlassPanel radius={R_TILE} fill={0.58} />} frame={{ maxWidth: "infinity" }}>
          <Text font={11} fontWeight="medium" foregroundStyle={ON_COLOR_MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>规则库规模</Text>
          {s.ruleSummary === "—" ? <Text font={12} foregroundStyle={MUTED}>—</Text> : s.ruleSummary.split(",").map(part => {
            const kv = part.trim().split(":")
            const labels: Record<string, string> = { domain: "域名规则", ip: "IP 段规则", asns: "ASN 规则", geoip: "GeoIP 规则", script: "脚本规则", "user-agent": "UA 规则", "domain-wildcards": "通配符域名", "url-rewrite": "URL 重写", "logical-rules": "逻辑组合规则" }
            const colors: Record<string, Color> = { domain: "#007AFF", ip: "#32ADE6", asns: "#00C7BE", geoip: "#30D158", script: "#AF52DE", "user-agent": "#FF9500", "domain-wildcards": "#FF2D92", "url-rewrite": "#FF3B30", "logical-rules": "#5E5CE6" }
            return (
              <HStack key={kv[0]} spacing={8} padding={{ leading: 28, trailing: 28 }} frame={{ maxWidth: "infinity" }}>
                <Text font={12} fontWeight="medium" foregroundStyle={colors[kv[0]] || BLUE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{labels[kv[0]] || kv[0]}</Text>
                <Text font={12} fontWeight="semibold" foregroundStyle={colors[kv[0]] || BLUE} monospacedDigit multilineTextAlignment="trailing" frame={{ alignment: "trailing" }}>{kv[1]} 条</Text>
              </HStack>
            )
          })}
        </VStack>
        <Pair
          left={<MetricTile title="首选 DERP" value={s.derpPreferred} accent={PINK} onTap={show("首选 DERP", fieldRows("preferred_derp", s.derpPreferred), false)} />}
          right={<MetricTile title="DERP 最佳延迟" value={s.derpBestMs} unit="ms" accent={PINK} onTap={show("DERP 最佳延迟", fieldRows("DERP latency round completed", `${s.derpBestMs} ms`), false)} />}
        />
      </Card>

      <ExpandableCard title={`规则集明细 · ${s.ruleSets}`} subtitle="每个 URL 最近一次结果" accent={GREEN}>
        {s.ruleSetList.length ? (
          <ListWindow count={s.ruleSetList.length} rowHeight={44}>
            {s.ruleSetList.map(([url, result], i) => (
              <VStack key={`ruleset-${i}`} alignment="leading" spacing={0} frame={{ maxWidth: "infinity" }}>
                <HStack alignment="top" spacing={6} padding={{ top: 4, bottom: 4 }} frame={{ maxWidth: "infinity" }}>
                  <Text font={11} fontWeight="bold" foregroundStyle={MUTED} monospacedDigit lineLimit={1} frame={{ width: 22 }}>{i + 1}</Text>
                  <Text font={11} foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{(redact ? url.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "•••.•••.•••.•••").replace(/\b[0-9a-f]{8}-(?:[0-9a-f-]{27,})\b/gi, "•••") : url).replace(/([\/._\-?&=])/g, "$1\u200b")}</Text>
                  <Text font={11} fontWeight="bold" foregroundStyle={result === "success" ? GREEN : RED} lineLimit={1} multilineTextAlignment="trailing" frame={{ width: 52, alignment: "trailing" }}>{result}</Text>
                </HStack>
                {i < s.ruleSetList.length - 1 ? <Divider /> : null}
              </VStack>
            ))}
          </ListWindow>
        ) : <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待规则集更新日志。</Text>}
      </ExpandableCard>

      <ExpandableCard title={`定时任务 · ${s.cronTasks}`} subtitle="脚本地址与 cron 表达式" accent={PURPLE}>
        {s.cronTaskList.length ? (
          <ListWindow count={s.cronTaskList.length} rowHeight={48}>
            {s.cronTaskList.map((task, i) => {
              const parts = task.split("|")
              return (
                <VStack key={`cron-${i}`} alignment="leading" spacing={0} frame={{ maxWidth: "infinity" }}>
                  <HStack alignment="top" spacing={6} padding={{ top: 4, bottom: 4 }} frame={{ maxWidth: "infinity" }}>
                    <Text font={11} fontWeight="bold" foregroundStyle={MUTED} monospacedDigit lineLimit={1} frame={{ width: 22 }}>{i + 1}</Text>
                    <VStack alignment="leading" spacing={2} frame={{ maxWidth: "infinity" }}>
                      <Text font={11} foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{(redact ? parts[0].replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "•••.•••.•••.•••").replace(/\b[0-9a-f]{8}-(?:[0-9a-f-]{27,})\b/gi, "•••") : parts[0]).replace(/([\/._\-?&=])/g, "$1\u200b")}</Text>
                      <Text font={11} foregroundStyle={ORANGE} lineLimit={1} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{parts[1] || "cron"}</Text>
                    </VStack>
                  </HStack>
                  {i < s.cronTaskList.length - 1 ? <Divider /> : null}
                </VStack>
              )
            })}
          </ListWindow>
        ) : <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待定时任务日志。</Text>}
      </ExpandableCard>

      <ExpandableCard title={`MITM 主机清单 · ${s.mitmHosts.length}`} subtitle="精确域名与通配符" accent={PINK}>
        {s.mitmHosts.length ? (
          <ListWindow count={s.mitmHosts.length} rowHeight={30}>
            {s.mitmHosts.map((host, i) => (
              <VStack key={`mitm-${i}`} alignment="leading" spacing={0} frame={{ maxWidth: "infinity" }}>
                <HStack alignment="center" spacing={6} padding={{ top: 4, bottom: 4 }} frame={{ maxWidth: "infinity" }}>
                  <Text font={11} fontWeight="bold" foregroundStyle={MUTED} monospacedDigit lineLimit={1} frame={{ width: 22 }}>{i + 1}</Text>
                  <Text font={12} foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>{(redact ? host.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "•••.•••.•••.•••") : host).replace(/([\/._\-?&=])/g, "$1\u200b")}</Text>
                  <Text font={11} fontWeight="bold" foregroundStyle={PINK} lineLimit={1} multilineTextAlignment="trailing" frame={{ width: 52, alignment: "trailing" }}>{host.includes("*") ? "通配符" : "精确"}</Text>
                </HStack>
                {i < s.mitmHosts.length - 1 ? <Divider /> : null}
              </VStack>
            ))}
          </ListWindow>
        ) : <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="leading">等待 MITM 主机名日志。</Text>}
      </ExpandableCard>

      <VStack alignment="leading" spacing={3} padding={12} background={<GlassPanel radius={16} fill={0.50} />} frame={{ maxWidth: "infinity" }}>
        <Text font={11} fontWeight="semibold" foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>统计口径 · 日志跨度 {uptime}</Text>
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>TCP 耗时取日志 cost 字段 · DNS 时延按查询 ID 起止时间差估算 · UDP 字节来自 socket 关闭记录，非实时速率</Text>
      </VStack>
    </Page>
  )
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B"
  const units = ["B", "KB", "MB", "GB"]
  let n = bytes, i = 0
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
  return `${n < 10 && i > 0 ? n.toFixed(1) : Math.round(n)} ${units[i]}`
}



function shadowrocketURL(url: string, autoclose: boolean): string {
  if (!autoclose) return url
  return `${url}${url.includes("?") ? "&" : "?"}autoclose=true`
}


const CTRL_ROW_HEIGHT = 44
const CTRL_BUTTON_WIDTH = 84

function URLSchemesPage() {
  const [autoclose, setAutoclose] = useState(false)
  const [nodeName, setNodeName] = useState("")
  const [subscriptionURL, setSubscriptionURL] = useState("")
  const [configURL, setConfigURL] = useState("")
  const [moduleURL, setModuleURL] = useState("")
  const [status, setStatus] = useState("")

  const launch = async (url: string, label: string, input: string) => {
    if (!input.trim()) {
      setStatus(`请先填写${label}`)
      return
    }
    const opened = await Safari.openURL(shadowrocketURL(url, autoclose))
    setStatus(opened ? `已触发：${label}` : `无法打开：${label}`)
  }
  const action = async (url: string, label: string) => {
    const opened = await Safari.openURL(shadowrocketURL(url, autoclose))
    setStatus(opened ? `已触发：${label}` : `无法打开：${label}`)
  }
  const selectURL = `shadowrocket://select?s=${encodeURIComponent(nodeName.trim())}`
  const addURL = `shadowrocket://add/${subscriptionURL.trim()}`
  const configAddURL = `shadowrocket://config/add/${configURL.trim()}`
  const installURL = `shadowrocket://install?module=${encodeURIComponent(moduleURL.trim())}`

  return (
    <Page accent={GREEN}>
      <Header title="控制" subtitle="通过 URL-Schemes 触发 Shadowrocket 动作" accent={GREEN} icon="slider.horizontal.3" iconColors={["#0E6B38", "#0E6B38"]} />
      <Card title="执行方式" subtitle="动作触发完成后是否退出 Shadowrocket" accent={CYAN} centered>
        <HStack alignment="center" spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <Text font={15} foregroundStyle={WHITE}>动作后退出 Shadowrocket</Text>
          <Toggle title="" value={autoclose} onChanged={setAutoclose} toggleStyle="switch" tint={CYAN} frame={{ width: 52 }} />
        </HStack>
        <UrlHint text="所有动作附加 ?autoclose=true" />
      </Card>

      <Card title="VPN 隧道" subtitle="连接、断开或切换" accent={GREEN} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <Button title="启动" action={() => action("shadowrocket://connect", "启动 VPN 隧道")} buttonStyle="borderedProminent" buttonBorderShape="capsule" tint={GREEN} frame={{ width: 100, height: CTRL_ROW_HEIGHT }} />
          <Button title="停止" action={() => action("shadowrocket://disconnect", "停止 VPN 隧道")} buttonStyle="bordered" buttonBorderShape="capsule" tint={RED} frame={{ width: 100, height: CTRL_ROW_HEIGHT }} />
          <Button title="切换" action={() => action("shadowrocket://toggle", "切换 VPN 开关状态")} buttonStyle="bordered" buttonBorderShape="capsule" tint={CYAN} frame={{ width: 100, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}><Text font={9} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 100 }}>connect/open</Text><Text font={9} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 100 }}>disconnect/close</Text><Text font={9} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 100 }}>toggle</Text></HStack>
      </Card>

      <Card title="全局路由" subtitle="代理 / 配置 / 直连 / 场景" accent={PURPLE} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          {[['代理', 'proxy'], ['配置', 'config'], ['直连', 'direct'], ['场景', 'scene']].map(([title, route]) => (
            <Button key={route} title={title} action={() => action(`shadowrocket://route/${route}`, `全局路由 · ${title}`)} buttonStyle="bordered" buttonBorderShape="capsule" tint={PURPLE} frame={{ width: 76, height: CTRL_ROW_HEIGHT }} />
          ))}
        </HStack>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 76 }}>route/proxy</Text><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 76 }}>route/config</Text><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 76 }}>route/direct</Text><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 76 }}>route/scene</Text></HStack>
      </Card>

      <Card title="快捷动作" subtitle="连通性测试与订阅更新" accent={ORANGE} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <Button title="连通性测试" action={() => action("shadowrocket://connectivity-test", "连通性测试")} buttonStyle="bordered" buttonBorderShape="capsule" tint={BLUE} frame={{ width: 108, height: CTRL_ROW_HEIGHT }} />
          <Button title="更新订阅" action={() => action("shadowrocket://update-subs", "更新订阅")} buttonStyle="bordered" buttonBorderShape="capsule" tint={GREEN} frame={{ width: 108, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 108 }}>connectivity-test</Text><Text font={10} foregroundStyle={MUTED} monospaced lineLimit={1} multilineTextAlignment="center" frame={{ width: 108 }}>update-subs</Text></HStack>
      </Card>

      <Card title="节点" subtitle="按名称切换到指定节点" accent={BLUE} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <VStack
            padding={{ leading: 10, trailing: 10 }}
            background={<GlassPanel radius={R_FIELD} fill={0.50} />}
            frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}
          >
            <TextField title="" value={nodeName} onChanged={setNodeName} prompt="节点名称" textFieldStyle="plain" autocorrectionDisabled={true} textInputAutocapitalization="never" frame={{ maxWidth: "infinity" }} />
          </VStack>
          <Button title="执行" action={() => launch(selectURL, "节点名称", nodeName)} buttonStyle="borderedProminent" buttonBorderShape="capsule" tint={BLUE} frame={{ width: CTRL_BUTTON_WIDTH, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <UrlHint text="shadowrocket://select?s={节点名称}" />
      </Card>

      <Card title="订阅" subtitle="添加订阅或单节点链接" accent={ORANGE} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <VStack
            padding={{ leading: 10, trailing: 10 }}
            background={<GlassPanel radius={R_FIELD} fill={0.50} />}
            frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}
          >
            <TextField title="" value={subscriptionURL} onChanged={setSubscriptionURL} prompt="https://example.com/subscription" textFieldStyle="plain" autocorrectionDisabled={true} textInputAutocapitalization="never" keyboardType="URL" submitLabel="done" frame={{ maxWidth: "infinity" }} />
          </VStack>
          <Button title="执行" action={() => launch(addURL, "订阅或节点 URL", subscriptionURL)} buttonStyle="borderedProminent" buttonBorderShape="capsule" tint={ORANGE} frame={{ width: CTRL_BUTTON_WIDTH, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <UrlHint text="shadowrocket://add/{url}" />
      </Card>

      <Card title="配置" subtitle="安装并启用配置文件" accent={PINK} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <VStack
            padding={{ leading: 10, trailing: 10 }}
            background={<GlassPanel radius={R_FIELD} fill={0.50} />}
            frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}
          >
            <TextField title="" value={configURL} onChanged={setConfigURL} prompt="https://example.com/config.conf" textFieldStyle="plain" autocorrectionDisabled={true} textInputAutocapitalization="never" keyboardType="URL" submitLabel="done" frame={{ maxWidth: "infinity" }} />
          </VStack>
          <Button title="执行" action={() => launch(configAddURL, "配置 URL", configURL)} buttonStyle="borderedProminent" buttonBorderShape="capsule" tint={PINK} frame={{ width: CTRL_BUTTON_WIDTH, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <UrlHint text="shadowrocket://config/add/{url}" />
      </Card>

      <Card title="模块" subtitle="安装并启用模块" accent={PURPLE} centered>
        <HStack spacing={10} frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}>
          <VStack
            padding={{ leading: 10, trailing: 10 }}
            background={<GlassPanel radius={R_FIELD} fill={0.50} />}
            frame={{ maxWidth: "infinity", height: CTRL_ROW_HEIGHT }}
          >
            <TextField title="" value={moduleURL} onChanged={setModuleURL} prompt="https://example.com/module.sgmodule" textFieldStyle="plain" autocorrectionDisabled={true} textInputAutocapitalization="never" keyboardType="URL" submitLabel="done" frame={{ maxWidth: "infinity" }} />
          </VStack>
          <Button title="执行" action={() => launch(installURL, "模块 URL", moduleURL)} buttonStyle="borderedProminent" buttonBorderShape="capsule" tint={PURPLE} frame={{ width: CTRL_BUTTON_WIDTH, height: CTRL_ROW_HEIGHT }} />
        </HStack>
        <UrlHint text="shadowrocket://install?module={url}" />
      </Card>

      {status ? (
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity" }}>
          {status}
        </Text>
      ) : null}
    </Page>
  )
}



function SettingsPage(props: {
  settings: Settings; onSettings: (s: Settings) => void;
  onSave: () => void; onTest: () => void;
  testStatus: string; status: string; httpCode: string; fetchLatency: string;
  onPickLocal: () => void; localStatus: string
}) {
  const s = props.settings
  const update = (patch: Partial<Settings>) => props.onSettings({ ...s, ...patch })
  return (
    <Page accent={ORANGE}>
      <Header title="设置" subtitle="日志服务 · 隐私 · 缓冲" accent={ORANGE} icon="gearshape.fill" iconColors={["#B35C00", "#B35C00"]} />
      <Card title="日志服务地址" subtitle="填写 Shadowrocket 日志服务的地址，先测试连接再保存" accent={BLUE} indent={true}>
        <VStack spacing={10} frame={{ maxWidth: "infinity" }}>
          <VStack alignment="leading" spacing={4} frame={{ maxWidth: "infinity" }}>
            <Text font={12} fontWeight="semibold" foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>IP 地址或主机名</Text>
            <VStack padding={12} background={<GlassPanel radius={12} fill={0.45} />} frame={{ maxWidth: "infinity" }}>
              <TextField title="IP 地址或主机名" value={s.host} onChanged={value => update({ host: value.trim() })} prompt="127.0.0.1" keyboardType="URL" autocorrectionDisabled={true} textInputAutocapitalization="never" submitLabel="next" />
            </VStack>
            <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" lineLimit={2} frame={{ maxWidth: "infinity", alignment: "leading" }}>
              同一台设备填 127.0.0.1；局域网访问填设备 IP，并确认日志服务允许访问。
            </Text>
          </VStack>

          <VStack alignment="leading" spacing={4} frame={{ maxWidth: "infinity" }}>
            <Text font={12} fontWeight="semibold" foregroundStyle={WHITE} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>端口 / 路径</Text>
            <HStack alignment="top" spacing={10} frame={{ maxWidth: "infinity" }}>
              <VStack frame={{ maxWidth: "infinity" }}>
                <VStack alignment="leading" spacing={4} frame={{ maxWidth: "infinity" }}>
                  <VStack padding={12} background={<GlassPanel radius={12} fill={0.45} />} frame={{ maxWidth: "infinity" }}>
                    <TextField title="端口" value={s.port} onChanged={value => update({ port: value.replace(/[^0-9]/g, "") })} prompt="1082" keyboardType="numberPad" autocorrectionDisabled={true} submitLabel="next" />
                  </VStack>
                  <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>默认 1082</Text>
                </VStack>
              </VStack>
              <VStack frame={{ maxWidth: "infinity" }}>
                <VStack alignment="leading" spacing={4} frame={{ maxWidth: "infinity" }}>
                  <VStack padding={12} background={<GlassPanel radius={12} fill={0.45} />} frame={{ maxWidth: "infinity" }}>
                    <TextField title="路径" value={s.path} onChanged={value => update({ path: value.trim() })} prompt="/api/log" keyboardType="URL" autocorrectionDisabled={true} textInputAutocapitalization="never" submitLabel="done" />
                  </VStack>
                  <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>默认 /api/log</Text>
                </VStack>
              </VStack>
            </HStack>
          </VStack>
        </VStack>
        <Text font={11} foregroundStyle={BLUE} monospaced multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>当前地址：{buildUrl(s)}</Text>
      </Card>


      <Card title="连接状态" subtitle="测试当前地址，确认可达后再保存" accent={CYAN} indent={true}>
        <VStack alignment="center" spacing={2} padding={12} background={<GlassPanel radius={12} fill={0.45} />} frame={{ maxWidth: "infinity" }}>
          <Text font={12} fontWeight="semibold" foregroundStyle={props.testStatus.includes("成功") ? GREEN : props.testStatus.includes("失败") ? RED : WHITE} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>
            {props.testStatus || props.status}
          </Text>
          <Text font={12} foregroundStyle={MUTED} multilineTextAlignment="center" frame={{ maxWidth: "infinity", alignment: "center" }}>HTTP {props.httpCode} · 响应延迟 {props.fetchLatency}</Text>
        </VStack>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}>
          <Button title="测试连接" action={props.onTest} buttonStyle="bordered" buttonBorderShape="roundedRectangle" controlSize="regular" frame={{ maxWidth: "infinity" }} />
          <Button title="保存设置" action={props.onSave} buttonStyle="borderedProminent" buttonBorderShape="roundedRectangle" controlSize="regular" frame={{ maxWidth: "infinity" }} />
        </HStack>
      </Card>

      <Card title="监控方式" subtitle="自动：打开面板即开始监控；手动：到概览页点开始" accent={GREEN} indent={true}>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}>
          {[{ v: false, t: "手动开启" }, { v: true, t: "自动开启" }].map(item => (
            <Button
              key={`auto-${item.t}`}
              title={item.t}
              action={() => { update({ autoStart: item.v }); Storage.set(CONFIG_KEY, { ...s, autoStart: item.v }) }}
              buttonStyle={s.autoStart === item.v ? "borderedProminent" : "bordered"}
              buttonBorderShape="capsule"
              controlSize="small"
              tint={s.autoStart === item.v ? GREEN : MUTED}
              frame={{ maxWidth: "infinity", height: 40 }}
            />
          ))}
        </HStack>
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
          当前：{s.autoStart ? "自动开启" : "手动开启"} · 切换立即保存
        </Text>
      </Card>

      <Card title="隐私与显示" subtitle="控制日志与排行中的敏感内容" accent={PINK} indent={true}>
        <Toggle title="隐藏 IP、Wi‑Fi、域名与凭据" value={s.redact} onChanged={value => update({ redact: value })} toggleStyle="switch" tint={GREEN} />
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
          开启后 IP、DNS、Wi‑Fi、主机名、UUID 与链接都会脱敏，默认开启。
        </Text>
      </Card>

      <Card title="日志缓冲" subtitle="决定活动页能回看多少历史，越大越占内存" accent={PURPLE} indent={true}>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}>
          {[{ v: 5000, t: "5 千", c: "#007AFF" }, { v: 10000, t: "1 万", c: "#00C7BE" }, { v: 20000, t: "2 万", c: "#AF52DE" }, { v: 50000, t: "5 万", c: "#FF2D92" }].map(item => (
            <Button
              key={`limit-${item.v}`}
              title={item.t}
              action={() => update({ logLimit: item.v })}
              buttonStyle={s.logLimit === item.v ? "borderedProminent" : "bordered"}
              buttonBorderShape="capsule"
              controlSize="small"
              tint={s.logLimit === item.v ? (item.c as Color) : MUTED}
              frame={{ maxWidth: "infinity", height: 40 }}
            />
          ))}
        </HStack>
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
          当前上限 {s.logLimit} 行 · 下次开始监控时生效
        </Text>
      </Card>

      <Card title="本地日志分析" subtitle="选一个 PacketTunnel 日志，结果填到「分析」页" accent={GREEN} indent={true}>
        <Button
          title="选择日志文件"
          action={props.onPickLocal}
          buttonStyle="borderedProminent"
          buttonBorderShape="roundedRectangle"
          controlSize="regular"
          tint={GREEN}
          frame={{ maxWidth: "infinity" }}
        />
        <Text font={11} foregroundStyle={MUTED} multilineTextAlignment="leading" frame={{ maxWidth: "infinity", alignment: "leading" }}>
          {props.localStatus || "支持 Files / iCloud Drive 中的日志文件"}
        </Text>
      </Card>

      <Card title="面板刷新频率" subtitle="只控制界面刷新，不影响后台日志接收" accent={CYAN} indent={true}>
        <HStack spacing={10} frame={{ maxWidth: "infinity" }}>
          {[{ v: 1, c: "#30D158" }, { v: 2, c: "#007AFF" }, { v: 5, c: "#FF9500" }].map(item => (
            <Button
              key={`refresh-${item.v}`}
              title={`${item.v} 秒`}
              action={() => update({ refreshSeconds: item.v })}
              buttonStyle={s.refreshSeconds === item.v ? "borderedProminent" : "bordered"}
              buttonBorderShape="capsule"
              controlSize="small"
              tint={s.refreshSeconds === item.v ? (item.c as Color) : MUTED}
              frame={{ maxWidth: "infinity", height: 40 }}
            />
          ))}
        </HStack>
      </Card>

    </Page>
  )
}



function MainView() {
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS)
  const [running, setRunning] = useState(false)
  const [status, setStatus] = useState("等待连接")
  const [httpCode, setHttpCode] = useState("—")
  const [lastUpdate, setLastUpdate] = useState("—")
  const [fetchLatency, setFetchLatency] = useState("—")
  const [uptime, setUptime] = useState("—")
  const [startedAt, setStartedAt] = useState<number | null>(null)
  const [now, setNow] = useState(Date.now())
  const [error, setError] = useState("")
  const [testStatus, setTestStatus] = useState("")
  const [localStatus, setLocalStatus] = useState("")
  const [snapshot, setSnapshot] = useState<Snapshot>({ ...EMPTY_SNAPSHOT })
  const [logs, setLogs] = useState<string[]>([])
  const [ingest, setIngest] = useState({ lines: 0, chars: 0 })
  const [minuteCounts, setMinuteCounts] = useState<number[]>(Array(12).fill(0))
  const [trafficUpload, setTrafficUpload] = useState<number[]>(Array(12).fill(0))
  const [trafficDownload, setTrafficDownload] = useState<number[]>(Array(12).fill(0))
  const [hosts, setHosts] = useState<HostRank[]>([])
  const [domains, setDomains] = useState<DomainRank[]>([])
  const [nodes, setNodes] = useState<NodeTest[]>([])
  const selection = useObservable<number>(0)

  useEffect(() => {
    const saved = readSettings()
    setSettings(saved)
    monitorRefreshSeconds = saved.refreshSeconds
    LOG_LIMIT = saved.logLimit || 10000
    if (saved.autoStart) void startMonitoring(saved)
  }, [])

  
  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [running])

  useEffect(() => {
    if (!running) return
    let cancelled = false
    const probe = async () => {
      const startedAt = Date.now()
      const abort = new AbortController()
      const timeout = setTimeout(() => abort.abort(), 4000)
      try {
        const response = await fetch(buildUrl(settings), { method: "GET", signal: abort.signal, headers: { "Cache-Control": "no-cache" }, allowInsecureRequest: true })
        if (!cancelled) {
          setHttpCode(String(response.status))
          setFetchLatency(`${Date.now() - startedAt} ms`)
        }
        abort.abort()
      } catch { }
      clearTimeout(timeout)
    }
    const timer = setInterval(() => { void probe() }, 10000)
    return () => { cancelled = true; clearInterval(timer) }
  }, [running, settings.host, settings.port, settings.path])

  async function testConnection() {
    setTestStatus("正在测试连接…")
    setError("")
    setHttpCode("—")
    setFetchLatency("—")
    const requestStartedAt = Date.now()
    const config = settings
    const abort = new AbortController()
    const timer = setTimeout(() => abort.abort(), 7000)
    try {
      const response = await fetch(buildUrl(config), {
        method: "GET",
        signal: abort.signal,
        headers: {
          "Accept": "text/plain, text/event-stream, application/octet-stream",
          "Cache-Control": "no-cache"
        },
        allowInsecureRequest: true,
        debugLabel: "Shadowrocket日志分析面板 · 连接测试"
      })
      setHttpCode(String(response.status))
      setFetchLatency(`${Date.now() - requestStartedAt} ms`)
      
      
      const testStream: any = response.dataStream || response.body
      if (testStream) {
        const reader = testStream.getReader()
        try { await reader.cancel() } catch { }
      }
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      setTestStatus(`连接成功 · HTTP ${response.status}`)
    } catch (e: any) {
      setTestStatus(`连接失败 · ${safeError(String(e), settings.redact)}`)
    } finally {
      clearTimeout(timer)
      abort.abort()
    }
  }

  async function startMonitoring(nextSettings?: Settings) {
    if (monitorRunning) return
    const config = nextSettings || settings
    if (!config.host.trim() || !/^\d{1,5}$/.test(config.port) || Number(config.port) < 1 || Number(config.port) > 65535) {
      setStatus("连接参数无效")
      setError("请在设置页填写有效的地址和 1–65535 范围内的端口")
      return
    }
    const data = newData()
    let previousFirstLine = ""
    let previousLineCount = 0
    Object.assign(data.snapshot, restoreSnapshot())
    const abort = new AbortController()
    const runId = ++monitorGeneration
    let lastPublish = 0
    let lastPersist = 0
    let lastHeavy = 0
    let lastLogsLength = -1
    let lastLogsTail = ""
    let retryDelay = 1500
    monitorAbort = abort
    monitorRunning = true
    
    setStartedAt(null)
    setNow(Date.now())
    setRunning(true)
    setStatus("正在连接")
    setError("")
    setHttpCode("—")
    setFetchLatency("—")
    setSnapshot({ ...data.snapshot })
    setLogs([])
    setIngest({ lines: 0, chars: 0 })
    setUptime("—")
    setMinuteCounts(Array(12).fill(0))
    setTrafficUpload(Array(12).fill(0))
    setTrafficDownload(Array(12).fill(0))
    setHosts([])
    setDomains([])
    setNodes([])

    const publish = (force: boolean) => {
      if (detailSheetOpen || Date.now() - detailSheetClosedAt < 700) return
      if (monitorGeneration !== runId) return
      const now = Date.now()
      if (!force && lastPublish && now - lastPublish < monitorRefreshSeconds * 1000) return
      if (!force && dataVersion === lastPublishedVersion) return
      lastPublishedVersion = dataVersion
      setSnapshot({ ...data.snapshot })
      setLastUpdate(new Date().toLocaleTimeString())
      
      if (now - lastPersist > 5000) {
        lastPersist = now
        persistSnapshot(data.snapshot)
      }
      
      
      const tail = data.logs.length ? data.logs[data.logs.length - 1] : ""
      if (data.logs.length !== lastLogsLength || tail !== lastLogsTail) {
        lastLogsLength = data.logs.length
        lastLogsTail = tail
        setLogs([...data.logs])
      }
      setIngest({ lines: data.lines, chars: data.chars })
      setMinuteCounts([...data.minuteCounts])
      setTrafficUpload([...data.trafficUpload])
      setTrafficDownload([...data.trafficDownload])
      
      if (force || now - lastHeavy > 3000) {
        lastHeavy = now
        const ranks = buildRanks(data)
        setHosts(ranks.hosts)
        setDomains(ranks.domains)
        setNodes(ranks.nodes)
      }
      if (data.clock.first !== null) {
        
         
           
           
           
           
           
         setStartedAt(previous => previous === null ? epochForLogTime(data.clock.first as number, now) : previous)
         if (data.clock.last !== null) {
           const elapsed = data.clock.day * 86400000 + (data.clock.last - data.clock.first)
           setUptime(formatDuration(Math.max(0, elapsed)))
         }
       }
      setLastUpdate(new Date().toLocaleTimeString())
      lastPublish = now
    }

    while (monitorRunning && monitorGeneration === runId) {
      try {
        const requestStartedAt = Date.now()
        
        const liveUrl = `${buildUrl(config)}${buildUrl(config).includes("?") ? "&" : "?"}_sr_session=${runId}-${Date.now()}`
        const response = await fetch(liveUrl, {
          method: "GET",
          signal: abort.signal,
          headers: {
            "Accept": "text/plain, text/event-stream, application/octet-stream",
            "Cache-Control": "no-cache"
          },
          allowInsecureRequest: true,
          debugLabel: "Shadowrocket日志分析面板 · 实时日志"
        })
        setHttpCode(String(response.status))
        setFetchLatency(`${Date.now() - requestStartedAt} ms`)
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        
        
        
        const stream: any = response.dataStream || response.body
        if (!stream) throw new Error("响应没有可读取的数据流；请检查日志服务路径")
        const reader = stream.getReader()
        retryDelay = 1500
        setStatus("实时监控 · 已连接，等待日志")
        publish(true)

        let sawFirstChunk = false
        let buffer = ""
        let streamFirstLine: string | null = null
        let streamLineCount = 0
        let skipRemaining = 0

        while (monitorRunning && monitorGeneration === runId) {
          const result = await reader.read()
          if (result.done) break
          if (!result.value) continue
          const decoded = decodeChunk(result.value)
          data.chars += decoded.length; data.chunks++
          if (!sawFirstChunk) {
            sawFirstChunk = true
            setStatus("实时监控")
          }
          buffer += decoded
          const parts = buffer.split(/\r?\n|\r/)
          buffer = parts.pop() || ""
          for (const rawLine of parts) {
            const line = normalizeLogLine(rawLine)
              .replace(/^\uFEFF/, "")
              .replace(/^\s*(?:data:\s?)+/i, "")
              .trim()
            if (!line || line === "[DONE]" || line === "event: message") continue
            if (streamFirstLine === null) {
              streamFirstLine = line
              if (previousFirstLine && line === previousFirstLine) {
                skipRemaining = previousLineCount
                setStatus("正在同步增量…")
              }
            }
            streamLineCount++
            if (skipRemaining > 0) { skipRemaining--; continue }
            try {
              recordTime(line, data)
              processLine(line, data)
            } catch { }
            data.lines++
            
            data.logs.push(line)
            if (data.logs.length > LOG_LIMIT) data.logs = data.logs.slice(-LOG_LIMIT)
          }
          publish(false)
        }
        if (buffer.trim()) {
          const line = normalizeLogLine(buffer)
            .replace(/^\uFEFF/, "")
            .replace(/^\s*(?:data:\s?)+/i, "")
            .trim()
          streamLineCount++
          const skipTail = skipRemaining > 0
          if (skipTail) skipRemaining--
          if (!skipTail && line) {
            try {
              recordTime(line, data)
              processLine(line, data)
            } catch { }
            data.lines++
            data.logs.push(line)
            if (data.logs.length > LOG_LIMIT) data.logs = data.logs.slice(-LOG_LIMIT)
          }
        }
        publish(true)
        if (streamFirstLine) {
          previousFirstLine = streamFirstLine
          previousLineCount = streamLineCount
          setStatus("实时监控")
        }
        try { await reader.cancel() } catch { }
        if (monitorRunning && monitorGeneration === runId) {
          setStatus("连接中断，正在重连")
          await sleep(1200)
        }
      } catch (e: any) {
        if (!monitorRunning || monitorGeneration !== runId) break
        const message = safeError(String(e), config.redact)
        if (/超时|timeout/i.test(message) && data.lines > 0) {
          setStatus("日志连接超时，正在重连")
          setError("")
        } else {
          setStatus("连接异常")
          setError(message)
        }
        await sleep(retryDelay)
        retryDelay = Math.min(Math.round(retryDelay * 1.8), 15000)
      }
    }
    if (monitorGeneration === runId) {
      monitorRunning = false
      monitorAbort = null
      setRunning(false)
      setStatus("已停止")
    }
  }

  function stopMonitoring() {
    monitorRunning = false
    monitorGeneration++
    monitorAbort?.abort()
    monitorAbort = null
    
    setRunning(false)
    setStatus("已停止")
    setHttpCode("—")
    setLastUpdate("—")
    setFetchLatency("—")
    setUptime("—")
    setStartedAt(null)
    setError("")
    setSnapshot({ ...EMPTY_SNAPSHOT })
    setLogs([])
    setIngest({ lines: 0, chars: 0 })
    setMinuteCounts(Array(12).fill(0))
    setTrafficUpload(Array(12).fill(0))
    setTrafficDownload(Array(12).fill(0))
    setHosts([])
    setDomains([])
    setNodes([])
  }

  function saveSettings() {
    const normalized = {
      ...settings,
      host: settings.host.trim(),
      port: settings.port.trim(),
      path: settings.path.trim() || "/api/log"
    }
    if (!normalized.host || !/^\d{1,5}$/.test(normalized.port) || Number(normalized.port) < 1 || Number(normalized.port) > 65535) {
      setTestStatus("设置无效 · 请检查 IP 和 1–65535 范围内的端口")
      return
    }
    setSettings(normalized)
    monitorRefreshSeconds = normalized.refreshSeconds
    LOG_LIMIT = normalized.logLimit || 10000
    Storage.set(CONFIG_KEY, normalized)
    setTestStatus("设置已保存")
  }

  
  
  
  
  async function analyzeLocalFile() {
    if (running) {
      setLocalStatus("请先停止实时监控，再分析本地文件")
      return
    }

    let paths: string[] = []
    try {
      setLocalStatus("正在选择文件…")
      paths = await DocumentPicker.pickFiles()
    } catch (e: any) {
      setLocalStatus(`选择文件失败：${String(e)}`)
      return
    }
    if (!paths || paths.length === 0) {
      setLocalStatus("已取消选择")
      return
    }

    
    const rawPath = paths[0]
    const path = rawPath.startsWith("file://")
      ? decodeURIComponent(rawPath.replace("file://", ""))
      : rawPath

    let text = ""
    try {
      setLocalStatus("正在读取文件…")
      
      try {
        text = await FileManager.readAsString(path)
      } catch {
        try {
          text = await FileManager.readAsString(path, "utf-8")
        } catch {
          const bytes = await FileManager.readAsBytes(path)
          text = decodeChunk(bytes)
        }
      }
    } catch (e: any) {
      setLocalStatus(`读取失败：${String(e)}`)
      return
    }
    if (!text || !text.length) {
      setLocalStatus("文件为空，或不是文本格式")
      return
    }

    let data: MutableData
    let ranks: { hosts: HostRank[]; domains: DomainRank[]; nodes: NodeTest[] }
    try {
      setLocalStatus("正在解析…")
      data = newData()
      const rawLines = text.split(/\r?\n/)
      const CHUNK = 2000
      for (let idx = 0; idx < rawLines.length; idx++) {
        const raw = rawLines[idx]
        const line = normalizeLogLine(raw)
          .replace(/^\uFEFF/, "")
          .replace(/^\s*(?:data:\s?)+/i, "")
          .trim()
        if (!line || line === "[DONE]") continue
        try {
          recordTime(line, data)
          processLine(line, data)
        } catch { }
        data.lines++
        data.logs.push(line)
        if (data.logs.length > LOG_LIMIT) data.logs = data.logs.slice(-LOG_LIMIT)
        if (idx > 0 && idx % CHUNK === 0) {
          setLocalStatus(`正在解析… ${Math.round((idx / rawLines.length) * 100)}%（${idx}/${rawLines.length} 行）`)
          await sleep(0)
        }
      }
      ranks = buildRanks(data)
    } catch (e: any) {
      setLocalStatus(`解析失败：${String(e)}`)
      return
    }

    try {
      setRunning(false)
      setStartedAt(data.clock.first !== null ? epochForLogTime(data.clock.first, Date.now()) : null)
      setNow(Date.now())
      setSnapshot({ ...data.snapshot })
      setLogs([...data.logs])
      setIngest({ lines: data.lines, chars: text.length })
      setHosts(ranks.hosts)
      setDomains(ranks.domains)
      setNodes(ranks.nodes)
      setStatus("本地日志")
      setError("")
    } catch (e: any) {
      setLocalStatus(`结果展示失败：${String(e)}`)
      return
    }

    const fileName = path.split("/").pop() || path
    setLocalStatus(`${fileName} · ${data.lines} 行 · ${ranks.domains.length} 个域名 · ${Math.round(text.length / 1024)} KB`)
    try { selection.value = 2 } catch { }
  }

  const statusLabel = running ? status : status === "正在停止" || status === "本地日志" ? status : "已停止"
  return (
    <TabView selection={selection} environments={{ colorScheme: "light" }}>
      <Tab title="概览" systemImage="square.grid.2x2.fill" value={0}>
        <OverviewPage
          running={running}
          status={statusLabel}
          httpCode={httpCode}
          lastUpdate={lastUpdate}
          uptime={uptime}
          fetchLatency={fetchLatency}
          startedAt={startedAt}
          now={now}
          snapshot={snapshot}
          error={error}
          minuteCounts={minuteCounts}
          redact={settings.redact}
          logs={logs}
          start={startMonitoring}
          stop={stopMonitoring}
        />
      </Tab>
      <Tab title="活动" systemImage="waveform.path" value={1}>
        {useMemo(() => <ActivityPage logs={logs} redact={settings.redact} snapshot={snapshot} ingest={ingest} />, [logs, settings.redact, snapshot])}
      </Tab>
      <Tab title="分析" systemImage="chart.bar.xaxis" value={2}>
        <AnalysisPage
          snapshot={snapshot}
          hosts={hosts}
          domains={domains}
          nodes={nodes}
          redact={settings.redact}
          uptime={uptime}
          logs={logs}
        />
      </Tab>
      <Tab title="控制" systemImage="slider.horizontal.3" value={3}>
        {useMemo(() => <URLSchemesPage />, [])}
      </Tab>
      <Tab title="设置" systemImage="gearshape.fill" value={4}>
        <SettingsPage
          settings={settings}
          onSettings={next => {
            setSettings(next)
            monitorRefreshSeconds = next.refreshSeconds
            LOG_LIMIT = next.logLimit || 10000
          }}
          onSave={saveSettings}
          onTest={testConnection}
          testStatus={testStatus}
          status={statusLabel}
          httpCode={httpCode}
          fetchLatency={fetchLatency}
          onPickLocal={analyzeLocalFile}
          localStatus={localStatus}
        />
      </Tab>
    </TabView>
  )
}



let monitorAbort: AbortController | null = null
let monitorRunning = false
let monitorGeneration = 0
let monitorRefreshSeconds = 1

async function run() {
  await Navigation.present({ element: <MainView /> })
  monitorAbort?.abort()
  Script.exit()
}

run()