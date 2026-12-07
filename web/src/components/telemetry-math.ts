import {
  displayNameOrTag,
  getLatencyTier,
  groupLabel,
  groupSelectedLabel,
  modeOutboundLabel,
  type LatencyTier,
  type ModeResponse,
  type OnsetKind,
  type OnsetMarker,
  type OutboundGroup,
  type OutboundMember,
  type RateSample,
} from '../api.ts';

export interface TransitExitInfo {
  label: string;
  subtitle: string;
  memberTag?: string;
  groupTag?: string;
  rttMs?: number;
  state?: string;
  breakerOpen?: boolean;
  tier?: LatencyTier;
}

export type FlDelayTone = 'ok' | 'warn' | 'err' | 'muted';

/** FlClash delay discipline: < 600ms calm green, >= 600ms amber, timeout/error soft red. */
export function getFlDelayTone(
  ms: number | null | undefined,
  state?: string,
  breakerOpen = false,
): FlDelayTone {
  if (breakerOpen) return 'err';
  const st = (state ?? '').trim().toLowerCase();
  const failed =
    st === 'down' || st === 'timeout' || st === 'unreachable' || st === 'error' || st === 'failed';
  if (ms === undefined || ms === null || ms <= 0) {
    return failed ? 'err' : 'muted';
  }
  return ms < 600 ? 'ok' : 'warn';
}

export function splitRateParts(bytesPerSec: number): { value: string; unit: string } {
  const n = Number.isFinite(bytesPerSec) && bytesPerSec > 0 ? bytesPerSec : 0;
  if (n < 1024) return { value: String(Math.round(n)), unit: 'B/s' };
  if (n < 1024 * 1024) return { value: (n / 1024).toFixed(1), unit: 'KiB/s' };
  if (n < 1024 * 1024 * 1024) return { value: (n / (1024 * 1024)).toFixed(2), unit: 'MiB/s' };
  return { value: (n / (1024 * 1024 * 1024)).toFixed(2), unit: 'GiB/s' };
}

export function formatUptimeClock(ms: number): string {
  if (!Number.isFinite(ms) || ms < 1000) return '';
  const totalSec = Math.floor(ms / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const pad = (v: number) => String(v).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

export interface SmoothWavePaths {
  line: string;
  area: string;
  peak: number;
  hasSignal: boolean;
}

/** Smooth Gaussian-filtered clamped Catmull-Rom Bezier waveform, scaled independently per series. */
export function buildSmoothWavePaths(
  rawSamples: readonly number[],
  width = 240,
  height = 68,
  minScale = 1024,
): SmoothWavePaths {
  const peak = rawSamples.reduce((acc, v) => (Number.isFinite(v) && v > acc ? v : acc), 0);
  const hasSignal = rawSamples.length >= 2 && peak > 0;
  if (!hasSignal) {
    return { line: '', area: '', peak: 0, hasSignal: false };
  }
  const count = Math.min(rawSamples.length, 28);
  const slice = rawSamples.slice(-count).map((v) => (Number.isFinite(v) && v > 0 ? v : 0));
  const kernel = [0.12, 0.22, 0.32, 0.22, 0.12];
  const smoothed = slice.map((_, idx) => {
    let sum = 0;
    let wSum = 0;
    for (let k = -2; k <= 2; k++) {
      const j = idx + k;
      if (j < 0 || j >= slice.length) continue;
      const w = kernel[k + 2];
      sum += slice[j] * w;
      wSum += w;
    }
    return wSum > 0 ? sum / wSum : 0;
  });
  const slopes = smoothed.map((v, i) => {
    if (i === 0 || i === smoothed.length - 1) return 0;
    const raw = (smoothed[i + 1] - smoothed[i - 1]) * 0.5;
    const lim = 3 * v;
    return Math.max(-lim, Math.min(lim, raw));
  });
  let maxSmoothed = peak;
  for (let i = 0; i < smoothed.length; i++) {
    if (smoothed[i] > maxSmoothed) maxSmoothed = smoothed[i];
  }
  const top = Math.max(minScale, maxSmoothed * 1.14);
  const padTop = 6;
  const padBottom = 4;
  const usableH = Math.max(4, height - padTop - padBottom);
  const toY = (v: number) =>
    Math.max(padTop, Math.min(height - padBottom, height - padBottom - (v / top) * usableH));
  const step = width / Math.max(1, smoothed.length - 1);

  let line = `M 0.0 ${toY(smoothed[0]).toFixed(1)}`;
  for (let i = 1; i < smoothed.length; i++) {
    const x0 = (i - 1) * step;
    const x1 = i * step;
    const cx1 = x0 + step / 3;
    const cy1 = toY(smoothed[i - 1] + slopes[i - 1] / 3);
    const cx2 = x1 - step / 3;
    const cy2 = toY(smoothed[i] - slopes[i] / 3);
    const y1 = toY(smoothed[i]);
    line += ` C ${cx1.toFixed(1)} ${cy1.toFixed(1)} ${cx2.toFixed(1)} ${cy2.toFixed(1)} ${x1.toFixed(1)} ${y1.toFixed(1)}`;
  }
  const bottom = (height + 4).toFixed(1);
  const area = `${line} L ${width.toFixed(1)} ${bottom} L 0.0 ${bottom} Z`;
  return { line, area, peak, hasSignal: true };
}

export function resolveTransitExit(
  mode: ModeResponse | null,
  groups: OutboundGroup[],
  labels: { direct: string; global: string; noGroup: string; fallbackSub: string },
): TransitExitInfo {
  const activeMode = mode?.mode ?? 'rule';
  if (activeMode === 'direct') {
    return { label: labels.direct, subtitle: labels.direct };
  }

  const primary = groups[0] ?? null;
  if (activeMode === 'global') {
    const target = mode?.outbound?.trim() ?? '';
    if (target) {
      const asGroup = groups.find((g) => g.name === target);
      if (asGroup) {
        const active = asGroup.members.find((m) => m.name === asGroup.selected);
        return {
          label: groupSelectedLabel(asGroup) || groupLabel(asGroup),
          subtitle: groupLabel(asGroup),
          memberTag: active?.name,
          groupTag: asGroup.name,
          rttMs: active?.latency_ms,
          state: active?.state,
          breakerOpen: active?.breaker_open,
          tier: active ? (active.breaker_open ? 'down' : getLatencyTier(active.latency_ms, active.state)) : undefined,
        };
      }
      for (const g of groups) {
        const mem = g.members.find((m) => m.name === target);
        if (mem) {
          return {
            label: displayNameOrTag(mem.display_name, displayNameOrTag(mode?.outbound_display_name, mem.name)),
            subtitle: groupLabel(g),
            memberTag: mem.name,
            groupTag: g.name,
            rttMs: mem.latency_ms,
            state: mem.state,
            breakerOpen: mem.breaker_open,
            tier: mem.breaker_open ? 'down' : getLatencyTier(mem.latency_ms, mem.state),
          };
        }
      }
      return { label: modeOutboundLabel(mode, groups) || labels.global, subtitle: labels.global };
    }
  }

  if (!primary) return { label: labels.noGroup, subtitle: labels.fallbackSub };
  const active = primary.members.find((m) => m.name === primary.selected);
  return {
    label: groupSelectedLabel(primary) || labels.noGroup,
    subtitle: groupLabel(primary),
    memberTag: active?.name,
    groupTag: primary.name,
    rttMs: active?.latency_ms,
    state: active?.state,
    breakerOpen: active?.breaker_open,
    tier: active ? (active.breaker_open ? 'down' : getLatencyTier(active.latency_ms, active.state)) : undefined,
  };
}

export const SPECTRUM_TIERS: readonly LatencyTier[] = [
  'fast',
  'good',
  'mid',
  'slow',
  'down',
  'unprobed',
];

export interface SpectrumStats {
  total: number;
  probed: number;
  p50: number | null;
  maxHealthy: number;
  counts: Record<LatencyTier, number>;
}

export interface MappedOnsetMarker {
  x: number;
  labelX: number;
  label: string;
  kind: OnsetKind;
}

export function computeGroupSpectrum(
  members: OutboundMember[],
  getLatency: (m: OutboundMember) => number | null = (m) => m.latency_ms ?? null,
  getState: (m: OutboundMember) => string = (m) => m.state,
): SpectrumStats {
  const counts: Record<LatencyTier, number> = {
    fast: 0,
    good: 0,
    mid: 0,
    slow: 0,
    down: 0,
    unprobed: 0,
  };
  const healthy: number[] = [];

  for (const m of members) {
    const ms = getLatency(m);
    const st = getState(m);
    const tier: LatencyTier = m.breaker_open ? 'down' : getLatencyTier(ms, st);
    counts[tier]++;
    if (!m.breaker_open && tier !== 'down' && tier !== 'unprobed' && ms !== null && ms > 0) {
      healthy.push(ms);
    }
  }

  healthy.sort((a, b) => a - b);
  let p50: number | null = null;
  if (healthy.length > 0) {
    const mid = Math.floor(healthy.length / 2);
    p50 =
      healthy.length % 2 === 1
        ? Math.round(healthy[mid])
        : Math.round((healthy[mid - 1] + healthy[mid]) / 2);
  }

  return {
    total: members.length,
    probed: healthy.length,
    p50,
    maxHealthy: healthy.length > 0 ? healthy[healthy.length - 1] : 0,
    counts,
  };
}

export function computeRelativeMeterScale(
  ms: number | null | undefined,
  maxHealthy: number,
  isHealthy: boolean,
): number {
  if (!isHealthy || ms === null || ms === undefined || ms <= 0) return 0;
  const denom = Math.max(maxHealthy, 250);
  return Math.min(1, Math.max(0.06, ms / denom));
}

export function mapOnsetMarkersToX(
  markers: OnsetMarker[],
  history: RateSample[],
  width = 400,
): MappedOnsetMarker[] {
  if (markers.length === 0 || history.length < 2) return [];
  const startTs = history[0].ts;
  const endTs = history[history.length - 1].ts;
  const span = Math.max(1, endTs - startTs);
  const mapped: MappedOnsetMarker[] = [];

  for (const m of markers) {
    if (m.ts < startTs) continue;
    const ratio = Math.min(1, Math.max(0, (m.ts - startTs) / span));
    const x = ratio * width;
    const labelX = Math.min(width - 34, Math.max(34, x));
    mapped.push({ x, labelX, label: m.label, kind: m.kind });
  }
  return mapped;
}

export function formatChartAriaSummary(
  peakLabel: string,
  markers: readonly Pick<MappedOnsetMarker, 'label'>[],
  tr: (key: 'chart.aria', params: { peak: string; markers: string }) => string,
): string {
  const markerText =
    markers.length === 0
      ? '0'
      : `${markers.length} (${markers.map((m) => m.label).join(', ')})`;
  return tr('chart.aria', { peak: peakLabel, markers: markerText });
}
