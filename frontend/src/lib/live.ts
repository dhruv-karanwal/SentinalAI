// The live data source (wave J, 2026-12-10): alerts from Wazuh agents on consenting teammates'
// laptops, read by backend `live-ingest` into scenario `live`. No ground truth: platform demo only.

/** the backend's LIVE_SCENARIO (app/platform/live.py) */
export const LIVE_SCENARIO = 'live';
/** how often the console re-reads the stored count while `live` is chosen (live-ingest polls every 5 s) */
export const LIVE_POLL_MS = 10_000;

export const isLive = (scenario: string | null): boolean => scenario === LIVE_SCENARIO;

export function sourceOf(scenario: string | null): { label: string; note: string } {
  return isLive(scenario)
    ? { label: 'live Wazuh agents', note: 'Alerts from Wazuh agents on consenting teammates’ laptops, as they arrive. Live data has no ground truth: a platform demo, never study data.' }
    : { label: 'dataset replay', note: 'Alerts are replayed from the AIT-ADS dataset (dev scenarios). Nothing here is live traffic.' };
}

/** alerts stored since the screen was last loaded; never negative */
export const newAlerts = (seen: number | null, now: number): number => (seen === null ? 0 : Math.max(0, now - seen));

/** dashboards reload by themselves; work screens (selection, scroll, filters) wait for a click */
export const autoRefreshes = (path: string): boolean => path === '/overview' || path === '/executive';
